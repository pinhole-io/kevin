pub(super) const VIEWER_JS: &str = r#"(() => {
  "use strict";

  const params = new URLSearchParams(window.location.search);
  const token = params.get("token") || "";
  window.history.replaceState(null, "", window.location.pathname);

  const sessionId = document.body.dataset.sessionId || "";
  const interactive = document.body.dataset.interactive === "true";
  const canvas = document.getElementById("screen");
  const ctx = canvas.getContext("2d", { alpha: false });
  const statusEl = document.getElementById("status");
  const geomEl = document.getElementById("geometry");

  const setStatus = (text) => {
    if (statusEl) statusEl.textContent = text;
  };

  if (!token || !sessionId) {
    setStatus("Missing live-view token");
    return;
  }

  const wsProto = window.location.protocol === "https:" ? "wss:" : "ws:";
  const wsUrl = `${wsProto}//${window.location.host}/live/${encodeURIComponent(sessionId)}?token=${encodeURIComponent(token)}`;
  const ws = new WebSocket(wsUrl, ["binary"]);
  ws.binaryType = "arraybuffer";

  let buf = new Uint8Array(0);
  let phase = "version";
  let fbWidth = 1280;
  let fbHeight = 800;
  let pendingRects = 0;
  let currentRect = null;

  const appendBytes = (chunk) => {
    const incoming = new Uint8Array(chunk);
    if (buf.length === 0) {
      buf = incoming;
      return;
    }
    const merged = new Uint8Array(buf.length + incoming.length);
    merged.set(buf, 0);
    merged.set(incoming, buf.length);
    buf = merged;
  };

  const consume = (n) => {
    const slice = buf.subarray(0, n);
    buf = buf.subarray(n);
    return slice;
  };

  const readU16 = (arr, off) => (arr[off] << 8) | arr[off + 1];
  const readU32 = (arr, off) =>
    ((arr[off] * 0x1000000) + ((arr[off + 1] << 16) | (arr[off + 2] << 8) | arr[off + 3])) >>> 0;
  const readI32 = (arr, off) =>
    (arr[off] << 24) | (arr[off + 1] << 16) | (arr[off + 2] << 8) | arr[off + 3];

  const sendBytes = (bytes) => {
    if (ws.readyState === WebSocket.OPEN) {
      ws.send(bytes);
    }
  };

  const sendSetPixelFormat = () => {
    // 32 bpp, 24-bit depth, little-endian, true-colour, RGB shifts 0/8/16 (matches Canvas RGBA layout).
    const msg = new Uint8Array(20);
    msg[0] = 0; // SetPixelFormat
    msg[4] = 32; // bits-per-pixel
    msg[5] = 24; // depth
    msg[6] = 0; // little-endian
    msg[7] = 1; // true-colour
    msg[8] = 0; msg[9] = 255; // red-max
    msg[10] = 0; msg[11] = 255; // green-max
    msg[12] = 0; msg[13] = 255; // blue-max
    msg[14] = 0; // red-shift
    msg[15] = 8; // green-shift
    msg[16] = 16; // blue-shift
    sendBytes(msg);
  };

  const sendSetEncodings = () => {
    // Advertise CopyRect (1) and Raw (0).
    const msg = new Uint8Array(12);
    msg[0] = 2; // SetEncodings
    msg[2] = 0; msg[3] = 2; // 2 encodings
    // CopyRect = 1
    msg[4] = 0; msg[5] = 0; msg[6] = 0; msg[7] = 1;
    // Raw = 0
    msg[8] = 0; msg[9] = 0; msg[10] = 0; msg[11] = 0;
    sendBytes(msg);
  };

  const sendFramebufferUpdateRequest = (incremental) => {
    const msg = new Uint8Array(10);
    msg[0] = 3;
    msg[1] = incremental ? 1 : 0;
    msg[6] = (fbWidth >> 8) & 0xff;
    msg[7] = fbWidth & 0xff;
    msg[8] = (fbHeight >> 8) & 0xff;
    msg[9] = fbHeight & 0xff;
    sendBytes(msg);
  };

  const processBuffer = () => {
    while (true) {
      if (phase === "version") {
        if (buf.length < 12) return;
        consume(12);
        sendBytes(new TextEncoder().encode("RFB 003.008\n"));
        phase = "security_types";
      } else if (phase === "security_types") {
        if (buf.length < 1) return;
        const count = buf[0];
        if (count === 0) {
          setStatus("VNC security negotiation failed");
          ws.close();
          return;
        }
        if (buf.length < 1 + count) return;
        consume(1 + count);
        sendBytes(new Uint8Array([1])); // SecurityType None (1)
        phase = "security_result";
      } else if (phase === "security_result") {
        if (buf.length < 4) return;
        const status = readU32(buf, 0);
        consume(4);
        if (status !== 0) {
          setStatus("VNC authentication rejected");
          ws.close();
          return;
        }
        sendBytes(new Uint8Array([1])); // ClientInit shared = 1
        phase = "server_init";
      } else if (phase === "server_init") {
        if (buf.length < 24) return;
        const nameLen = readU32(buf, 20);
        if (buf.length < 24 + nameLen) return;
        fbWidth = readU16(buf, 0);
        fbHeight = readU16(buf, 2);
        consume(24 + nameLen);
        canvas.width = fbWidth;
        canvas.height = fbHeight;
        if (geomEl) geomEl.textContent = `${fbWidth}×${fbHeight}`;
        setStatus("Connected");
        sendSetPixelFormat();
        sendSetEncodings();
        sendFramebufferUpdateRequest(false);
        phase = "messages";
        if (interactive) canvas.focus();
      } else if (phase === "messages") {
        if (pendingRects > 0 || currentRect !== null) {
          if (currentRect === null) {
            if (buf.length < 12) return;
            const hdr = consume(12);
            currentRect = {
              x: readU16(hdr, 0),
              y: readU16(hdr, 2),
              w: readU16(hdr, 4),
              h: readU16(hdr, 6),
              enc: readI32(hdr, 8),
            };
          }
          const r = currentRect;
          if (r.enc === 0) {
            // Raw encoding (w * h * 4 bytes)
            const byteLen = r.w * r.h * 4;
            if (byteLen > 0) {
              if (buf.length < byteLen) return;
              const raw = consume(byteLen);
              const img = ctx.createImageData(r.w, r.h);
              const dst = img.data;
              dst.set(raw);
              for (let i = 3; i < byteLen; i += 4) {
                dst[i] = 255;
              }
              ctx.putImageData(img, r.x, r.y);
            }
          } else if (r.enc === 1) {
            // CopyRect encoding (4 bytes: srcX, srcY)
            if (buf.length < 4) return;
            const src = consume(4);
            const srcX = readU16(src, 0);
            const srcY = readU16(src, 2);
            if (r.w > 0 && r.h > 0) {
              const region = ctx.getImageData(srcX, srcY, r.w, r.h);
              ctx.putImageData(region, r.x, r.y);
            }
          } else {
            setStatus(`Unsupported RFB encoding ${r.enc}`);
            ws.close();
            return;
          }
          currentRect = null;
          pendingRects -= 1;
          if (pendingRects === 0) {
            sendFramebufferUpdateRequest(true);
          }
          continue;
        }

        if (buf.length < 1) return;
        const msgType = buf[0];
        if (msgType === 0) {
          // FramebufferUpdate
          if (buf.length < 4) return;
          const hdr = consume(4);
          pendingRects = readU16(hdr, 2);
          if (pendingRects === 0) {
            sendFramebufferUpdateRequest(true);
          }
        } else if (msgType === 1) {
          // SetColourMapEntries
          if (buf.length < 6) return;
          const numColours = readU16(buf, 4);
          const total = 6 + numColours * 6;
          if (buf.length < total) return;
          consume(total);
        } else if (msgType === 2) {
          // Bell
          consume(1);
        } else if (msgType === 3) {
          // ServerCutText
          if (buf.length < 8) return;
          const textLen = readU32(buf, 4);
          if (buf.length < 8 + textLen) return;
          consume(8 + textLen);
        } else {
          setStatus(`Unknown RFB message ${msgType}`);
          ws.close();
          return;
        }
      }
    }
  };

  ws.addEventListener("open", () => setStatus("Handshaking…"));
  ws.addEventListener("message", (ev) => {
    appendBytes(ev.data);
    processBuffer();
  });
  ws.addEventListener("close", () => setStatus("Disconnected"));
  ws.addEventListener("error", () => setStatus("Connection error"));

  if (!interactive) {
    return;
  }

  let buttonMask = 0;

  const canvasCoords = (ev) => {
    const rect = canvas.getBoundingClientRect();
    if (rect.width <= 0 || rect.height <= 0) return { x: 0, y: 0 };
    const x = Math.max(0, Math.min(fbWidth - 1, Math.round(((ev.clientX - rect.left) / rect.width) * fbWidth)));
    const y = Math.max(0, Math.min(fbHeight - 1, Math.round(((ev.clientY - rect.top) / rect.height) * fbHeight)));
    return { x, y };
  };

  const sendPointer = (mask, x, y) => {
    const msg = new Uint8Array(6);
    msg[0] = 5;
    msg[1] = mask & 0xff;
    msg[2] = (x >> 8) & 0xff;
    msg[3] = x & 0xff;
    msg[4] = (y >> 8) & 0xff;
    msg[5] = y & 0xff;
    sendBytes(msg);
  };

  const domButtonBit = (btn) => {
    if (btn === 0) return 1;
    if (btn === 1) return 2;
    if (btn === 2) return 4;
    return 0;
  };

  canvas.addEventListener("contextmenu", (ev) => ev.preventDefault());
  canvas.addEventListener("mousemove", (ev) => {
    const { x, y } = canvasCoords(ev);
    sendPointer(buttonMask, x, y);
  });
  canvas.addEventListener("mousedown", (ev) => {
    ev.preventDefault();
    canvas.focus();
    buttonMask |= domButtonBit(ev.button);
    const { x, y } = canvasCoords(ev);
    sendPointer(buttonMask, x, y);
  });
  window.addEventListener("mouseup", (ev) => {
    const bit = domButtonBit(ev.button);
    if ((buttonMask & bit) === 0) return;
    buttonMask &= ~bit;
    const { x, y } = canvasCoords(ev);
    sendPointer(buttonMask, x, y);
  });
  canvas.addEventListener(
    "wheel",
    (ev) => {
      ev.preventDefault();
      const { x, y } = canvasCoords(ev);
      let wheelBit = 0;
      if (ev.deltaY < 0) wheelBit = 8;
      else if (ev.deltaY > 0) wheelBit = 16;
      else if (ev.deltaX < 0) wheelBit = 32;
      else if (ev.deltaX > 0) wheelBit = 64;
      if (wheelBit !== 0) {
        sendPointer(buttonMask | wheelBit, x, y);
        sendPointer(buttonMask, x, y);
      }
    },
    { passive: false }
  );

  const SPECIAL_KEYSYMS = {
    Backspace: 0xff08,
    Tab: 0xff09,
    Enter: 0xff0d,
    Escape: 0xff1b,
    Insert: 0xff63,
    Delete: 0xffff,
    Home: 0xff50,
    End: 0xff57,
    PageUp: 0xff55,
    PageDown: 0xff56,
    ArrowLeft: 0xff51,
    ArrowUp: 0xff52,
    ArrowRight: 0xff53,
    ArrowDown: 0xff54,
    Shift: 0xffe1,
    Control: 0xffe3,
    Alt: 0xffe9,
    Meta: 0xffeb,
    CapsLock: 0xffe5,
    F1: 0xffbe,
    F2: 0xffbf,
    F3: 0xffc0,
    F4: 0xffc1,
    F5: 0xffc2,
    F6: 0xffc3,
    F7: 0xffc4,
    F8: 0xffc5,
    F9: 0xffc6,
    F10: 0xffc7,
    F11: 0xffc8,
    F12: 0xffc9,
  };

  const eventToKeysym = (ev) => {
    if (SPECIAL_KEYSYMS[ev.key] !== undefined) {
      return SPECIAL_KEYSYMS[ev.key];
    }
    if (ev.key && [...ev.key].length === 1) {
      const cp = ev.key.codePointAt(0);
      if (cp >= 0x20 && cp <= 0xff) return cp;
      if (cp > 0xff) return (0x01000000 | cp) >>> 0;
    }
    return null;
  };

  const sendKey = (down, keysym) => {
    const msg = new Uint8Array(8);
    msg[0] = 4;
    msg[1] = down ? 1 : 0;
    msg[4] = (keysym >>> 24) & 0xff;
    msg[5] = (keysym >>> 16) & 0xff;
    msg[6] = (keysym >>> 8) & 0xff;
    msg[7] = keysym & 0xff;
    sendBytes(msg);
  };

  canvas.addEventListener("keydown", (ev) => {
    const ks = eventToKeysym(ev);
    if (ks !== null) {
      ev.preventDefault();
      sendKey(true, ks);
    }
  });
  canvas.addEventListener("keyup", (ev) => {
    const ks = eventToKeysym(ev);
    if (ks !== null) {
      ev.preventDefault();
      sendKey(false, ks);
    }
  });
})();
"#;
