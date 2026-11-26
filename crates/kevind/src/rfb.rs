//! Stateful RFC 6143 (RFB 3.8) client-to-server stream filter enforcing view-only live-view tokens.

/// RFB client-to-server `SetPixelFormat` message type (RFC 6143 §7.5.1).
const RFB_SET_PIXEL_FORMAT: u8 = 0;
/// RFB client-to-server `SetEncodings` message type (RFC 6143 §7.5.2).
const RFB_SET_ENCODINGS: u8 = 2;
/// RFB client-to-server `FramebufferUpdateRequest` message type (RFC 6143 §7.5.3).
const RFB_FRAMEBUFFER_UPDATE_REQUEST: u8 = 3;
/// RFB client-to-server `KeyEvent` message type (RFC 6143 §7.5.4).
const RFB_KEY_EVENT: u8 = 4;
/// RFB client-to-server `PointerEvent` message type (RFC 6143 §7.5.5).
const RFB_POINTER_EVENT: u8 = 5;
/// RFB client-to-server `ClientCutText` message type (RFC 6143 §7.5.6).
const RFB_CLIENT_CUT_TEXT: u8 = 6;
/// QEMU client message extension type (`255`, subtype `0` = extended key event).
const RFB_QEMU_CLIENT_MESSAGE: u8 = 255;

/// Pseudo-encoding advertising QEMU extended keyboard events (`-258`).
const ENCODING_QEMU_EXTENDED_KEY_EVENT: i32 = -258;

/// Upper bound on `ClientCutText` payload size accepted by the stream parser (`4 MiB`).
const MAX_CUT_TEXT_LEN: usize = 4 * 1024 * 1024;
/// Upper bound on buffered incomplete frame bytes (`5 MiB`).
const MAX_PENDING_BUFFER_BYTES: usize = 5 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FilterPhase {
    /// Waiting for 12-byte `"RFB xxx.yyy\n"` client `ProtocolVersion`.
    HandshakeVersion,
    /// Waiting for 1-byte client `SecurityType` selection (RFB 3.7 / 3.8).
    HandshakeSecurityType,
    /// Waiting for 1-byte `ClientInit` (`shared-flag`).
    HandshakeClientInit,
    /// Framed client-to-server messages.
    Messages,
}

/// Stateful RFC 6143 client-to-server stream parser that strips interactive input
/// (`KeyEvent`, `PointerEvent`, `ClientCutText`, and `QEMUExtendedKeyEvent`) on view-only tokens,
/// even when messages are coalesced behind `FramebufferUpdateRequest` or split across frames.
#[derive(Debug)]
pub struct RfbClientFilter {
    interactive: bool,
    phase: FilterPhase,
    buf: Vec<u8>,
    drop_remaining: usize,
}

impl RfbClientFilter {
    /// Creates a new stream filter starting at the RFB `ProtocolVersion` handshake.
    #[must_use]
    pub fn new(interactive: bool) -> Self {
        Self {
            interactive,
            phase: FilterPhase::HandshakeVersion,
            buf: Vec::with_capacity(256),
            drop_remaining: 0,
        }
    }

    /// Creates a stream filter positioned directly at the post-handshake message phase.
    #[cfg(test)]
    #[must_use]
    pub fn new_post_handshake(interactive: bool) -> Self {
        Self {
            interactive,
            phase: FilterPhase::Messages,
            buf: Vec::with_capacity(256),
            drop_remaining: 0,
        }
    }

    /// Feeds raw client bytes into the filter and returns the sanitized bytes safe to forward
    /// to the guest VNC server. Returns `Err` on malformed/unsupported framing so the caller
    /// closes the connection fail-closed.
    pub fn filter(&mut self, mut chunk: &[u8]) -> Result<Vec<u8>, &'static str> {
        let mut out = Vec::new();

        if self.drop_remaining > 0 {
            let take = self.drop_remaining.min(chunk.len());
            self.drop_remaining -= take;
            chunk = &chunk[take..];
            if self.drop_remaining > 0 {
                return Ok(out);
            }
        }

        if self.buf.len().saturating_add(chunk.len()) > MAX_PENDING_BUFFER_BYTES {
            return Err("RFB client frame exceeded maximum pending buffer size");
        }
        self.buf.extend_from_slice(chunk);

        loop {
            match self.phase {
                FilterPhase::HandshakeVersion => {
                    if self.buf.len() < 12 {
                        break;
                    }
                    let ver: [u8; 12] = self.buf[..12]
                        .try_into()
                        .map_err(|_| "invalid RFB version slice")?;
                    if &ver[..4] != b"RFB " || ver[11] != b'\n' {
                        return Err("invalid client RFB ProtocolVersion banner");
                    }
                    let minor = std::str::from_utf8(&ver[8..11])
                        .ok()
                        .and_then(|s| s.parse::<u16>().ok())
                        .unwrap_or(8);
                    self.buf.drain(..12);
                    out.extend_from_slice(&ver);
                    // RFB 3.3 skips the 1-byte client SecurityType selection.
                    self.phase = if minor <= 3 {
                        FilterPhase::HandshakeClientInit
                    } else {
                        FilterPhase::HandshakeSecurityType
                    };
                }
                FilterPhase::HandshakeSecurityType => {
                    if self.buf.is_empty() {
                        break;
                    }
                    let sec = self.buf[0];
                    self.buf.drain(..1);
                    // Guest Xvnc strictly uses SecurityTypes None (1). Reject unknown auth
                    // handshakes on view-only tokens so variable-length auth frames cannot desync.
                    if !self.interactive && sec != 1 {
                        return Err("unsupported RFB security type for view-only session");
                    }
                    out.push(sec);
                    self.phase = FilterPhase::HandshakeClientInit;
                }
                FilterPhase::HandshakeClientInit => {
                    if self.buf.is_empty() {
                        break;
                    }
                    let shared = self.buf[0];
                    self.buf.drain(..1);
                    // View-only clients must never send shared-flag == 0 to evict other viewers.
                    out.push(if self.interactive { shared } else { 1 });
                    self.phase = FilterPhase::Messages;
                }
                FilterPhase::Messages => {
                    if self.buf.is_empty() {
                        break;
                    }
                    match self.buf[0] {
                        RFB_SET_PIXEL_FORMAT => {
                            if self.buf.len() < 20 {
                                break;
                            }
                            out.extend_from_slice(&self.buf[..20]);
                            self.buf.drain(..20);
                        }
                        RFB_SET_ENCODINGS => {
                            if self.buf.len() < 4 {
                                break;
                            }
                            let count = u16::from_be_bytes([self.buf[2], self.buf[3]]) as usize;
                            let total = 4 + count * 4;
                            if self.buf.len() < total {
                                break;
                            }
                            if self.interactive {
                                out.extend_from_slice(&self.buf[..total]);
                            } else {
                                let pad = self.buf[1];
                                let mut kept = Vec::with_capacity(count);
                                for idx in 0..count {
                                    let off = 4 + idx * 4;
                                    let enc = i32::from_be_bytes([
                                        self.buf[off],
                                        self.buf[off + 1],
                                        self.buf[off + 2],
                                        self.buf[off + 3],
                                    ]);
                                    if enc != ENCODING_QEMU_EXTENDED_KEY_EVENT {
                                        kept.push(enc);
                                    }
                                }
                                let kept_u16 = kept.len() as u16;
                                out.push(RFB_SET_ENCODINGS);
                                out.push(pad);
                                out.extend_from_slice(&kept_u16.to_be_bytes());
                                for enc in kept {
                                    out.extend_from_slice(&enc.to_be_bytes());
                                }
                            }
                            self.buf.drain(..total);
                        }
                        RFB_FRAMEBUFFER_UPDATE_REQUEST => {
                            if self.buf.len() < 10 {
                                break;
                            }
                            out.extend_from_slice(&self.buf[..10]);
                            self.buf.drain(..10);
                        }
                        RFB_KEY_EVENT => {
                            if self.buf.len() < 8 {
                                break;
                            }
                            if self.interactive {
                                out.extend_from_slice(&self.buf[..8]);
                            }
                            self.buf.drain(..8);
                        }
                        RFB_POINTER_EVENT => {
                            if self.buf.len() < 6 {
                                break;
                            }
                            if self.interactive {
                                out.extend_from_slice(&self.buf[..6]);
                            }
                            self.buf.drain(..6);
                        }
                        RFB_CLIENT_CUT_TEXT => {
                            if self.buf.len() < 8 {
                                break;
                            }
                            let text_len = u32::from_be_bytes([
                                self.buf[4],
                                self.buf[5],
                                self.buf[6],
                                self.buf[7],
                            ]) as usize;
                            if text_len > MAX_CUT_TEXT_LEN {
                                return Err("RFB ClientCutText exceeds maximum allowed length");
                            }
                            if self.interactive {
                                let total = 8 + text_len;
                                if self.buf.len() < total {
                                    break;
                                }
                                out.extend_from_slice(&self.buf[..total]);
                                self.buf.drain(..total);
                            } else {
                                // Drop the 8B header immediately and stream-discard `text_len` bytes.
                                self.buf.drain(..8);
                                let avail = text_len.min(self.buf.len());
                                self.buf.drain(..avail);
                                self.drop_remaining = text_len - avail;
                                if self.drop_remaining > 0 {
                                    break;
                                }
                            }
                        }
                        RFB_QEMU_CLIENT_MESSAGE => {
                            if self.buf.len() < 2 {
                                break;
                            }
                            if self.buf[1] != 0 {
                                return Err("unsupported QEMU RFB client submessage type");
                            }
                            if self.buf.len() < 12 {
                                break;
                            }
                            if self.interactive {
                                out.extend_from_slice(&self.buf[..12]);
                            }
                            self.buf.drain(..12);
                        }
                        _ => {
                            return Err("unknown RFB client-to-server message type");
                        }
                    }
                }
            }
        }

        Ok(out)
    }
}

/// Stateless single-frame helper retained for backwards compatibility in callers/tests.
#[must_use]
pub fn is_rfb_input_message(frame: &[u8]) -> bool {
    matches!(
        frame.first().copied(),
        Some(RFB_KEY_EVENT | RFB_POINTER_EVENT | RFB_CLIENT_CUT_TEXT | RFB_QEMU_CLIENT_MESSAGE)
    )
}
