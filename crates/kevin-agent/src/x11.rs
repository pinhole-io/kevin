//! Pure-Rust X11 desktop controller using `x11rb` (`XShm` screenshots and `XTest` input).
//!
//! Avoids C `libX11` FFI so `kevin-agent` compiles cleanly to a static `x86_64-unknown-linux-musl` binary.

use std::collections::HashMap;
use std::io::Cursor;
use std::process::Stdio;
use std::time::{Duration, Instant};

use image::{ImageFormat as ImgFmt, RgbImage, imageops::FilterType};
use kevin_proto::v1::{
    ActRequest, ActResponse, ImageFormat, MouseButton, ScreenshotRequest, ScreenshotResponse,
    WaitResponse, act_request,
};
use thiserror::Error;
use x11rb::connection::Connection;
use x11rb::protocol::shm::ConnectionExt as ShmExt;
use x11rb::protocol::xproto::{self, AtomEnum, ConnectionExt as XprotoExt, ImageFormat as XImgFmt};
use x11rb::protocol::xtest::ConnectionExt as XtestExt;
use x11rb::rust_connection::RustConnection;

use crate::keys::{char_to_keysym, parse_chord};

/// Error returned by X11 screenshot or input operations.
#[derive(Debug, Error)]
pub enum DesktopError {
    /// Failed to connect to the guest Xvnc X11 server.
    #[error("X11 connection error: {0}")]
    Connect(String),
    /// X11 protocol request or reply error.
    #[error("X11 protocol error: {0}")]
    Protocol(String),
    /// Key chord or input validation failed.
    #[error("input error: {0}")]
    Input(String),
    /// Image encoding error.
    #[error("image encode error: {0}")]
    Encode(String),
}

/// Abstract desktop control interface implemented by [`X11Desktop`] in real guests.
pub trait DesktopController: Send + Sync {
    /// Captures a PNG or JPEG screenshot (with optional crop and downscale).
    fn screenshot(&self, req: &ScreenshotRequest) -> Result<ScreenshotResponse, DesktopError>;
    /// Dispatches a mouse, keyboard, wait, or screenshot action.
    fn act(&self, req: &ActRequest) -> Result<ActResponse, DesktopError>;
    /// Polls the framebuffer until consecutive frames match for `quiet_ms`.
    fn wait_for_settle(&self, quiet_ms: u64, timeout_ms: u64)
    -> Result<WaitResponse, DesktopError>;
    /// Polls X11 window titles until one contains `substring`.
    fn wait_for_window_title(
        &self,
        substring: &str,
        timeout_ms: u64,
    ) -> Result<WaitResponse, DesktopError>;
    /// Reads UTF-8 text from the X11 clipboard.
    fn read_clipboard(&self) -> Result<String, DesktopError>;
    /// Writes UTF-8 text to the X11 clipboard.
    fn write_clipboard(&self, text: &str) -> Result<(), DesktopError>;
}

/// X11 desktop driver targeting guest `Xvnc` (`DISPLAY=:1`).
pub struct X11Desktop {
    display: String,
}

impl X11Desktop {
    /// Creates a desktop driver targeting `display` (for example `":1"`).
    #[must_use]
    pub fn new(display: impl Into<String>) -> Self {
        Self {
            display: display.into(),
        }
    }

    fn connect(&self) -> Result<(RustConnection, usize), DesktopError> {
        RustConnection::connect(Some(&self.display))
            .map_err(|err| DesktopError::Connect(err.to_string()))
    }

    fn capture_raw_rgb(
        &self,
        conn: &RustConnection,
        screen_num: usize,
        x: i16,
        y: i16,
        width: u16,
        height: u16,
    ) -> Result<RgbImage, DesktopError> {
        let root = conn.setup().roots[screen_num].root;
        let bgra = match capture_with_xshm(conn, root, x, y, width, height) {
            Ok(bytes) => bytes,
            Err(_) => {
                // Fallback to standard X11 GetImage if XShm is unavailable.
                let reply = conn
                    .get_image(XImgFmt::Z_PIXMAP, root, x, y, width, height, u32::MAX)
                    .map_err(|e| DesktopError::Protocol(e.to_string()))?
                    .reply()
                    .map_err(|e| DesktopError::Protocol(e.to_string()))?;
                reply.data
            }
        };

        let pixel_count = usize::from(width) * usize::from(height);
        let mut rgb = Vec::with_capacity(pixel_count * 3);
        for chunk in bgra.as_chunks::<4>().0.iter().take(pixel_count) {
            rgb.push(chunk[2]); // R
            rgb.push(chunk[1]); // G
            rgb.push(chunk[0]); // B
        }
        RgbImage::from_raw(u32::from(width), u32::from(height), rgb).ok_or_else(|| {
            DesktopError::Encode(format!(
                "framebuffer size mismatch for {width}x{height} capture"
            ))
        })
    }
}

/// Captures an X11 drawable region via `MIT-SHM` (`XShmGetImage`) to avoid copying pixels over the X11 socket.
fn capture_with_xshm(
    conn: &RustConnection,
    root: xproto::Window,
    x: i16,
    y: i16,
    width: u16,
    height: u16,
) -> Result<Vec<u8>, DesktopError> {
    let _ = conn
        .shm_query_version()
        .map_err(|e| DesktopError::Protocol(e.to_string()))?
        .reply()
        .map_err(|e| DesktopError::Protocol(e.to_string()))?;

    let size = usize::from(width) * usize::from(height) * 4;
    if size == 0 {
        return Err(DesktopError::Input("empty screenshot region".to_owned()));
    }

    // SAFETY: Standard SysV shared memory allocation for MIT-SHM XShmGetImage.
    let shm_id = unsafe { libc::shmget(libc::IPC_PRIVATE, size, libc::IPC_CREAT | 0o600) };
    if shm_id < 0 {
        return Err(DesktopError::Protocol(
            std::io::Error::last_os_error().to_string(),
        ));
    }

    // SAFETY: `shm_id` was just allocated with length `size`.
    let shm_addr = unsafe { libc::shmat(shm_id, std::ptr::null(), 0) };
    // Mark segment for removal immediately so it cannot leak even if a thread exits early.
    // SAFETY: Removing IPC_RMID on our private segment leaves active attachments valid until detached.
    unsafe {
        libc::shmctl(shm_id, libc::IPC_RMID, std::ptr::null_mut());
    }
    if shm_addr == (-1_isize as *mut libc::c_void) {
        return Err(DesktopError::Protocol(
            std::io::Error::last_os_error().to_string(),
        ));
    }

    let result = (|| -> Result<Vec<u8>, DesktopError> {
        let seg = conn
            .generate_id()
            .map_err(|e| DesktopError::Protocol(e.to_string()))?;
        conn.shm_attach(seg, shm_id as u32, false)
            .map_err(|e| DesktopError::Protocol(e.to_string()))?;
        let _reply = conn
            .shm_get_image(
                root,
                x,
                y,
                width,
                height,
                u32::MAX,
                u8::from(XImgFmt::Z_PIXMAP),
                seg,
                0,
            )
            .map_err(|e| DesktopError::Protocol(e.to_string()))?
            .reply()
            .map_err(|e| DesktopError::Protocol(e.to_string()))?;
        let _ = conn.shm_detach(seg);
        let _ = conn.flush();

        // SAFETY: `shm_addr` points to `size` initialized bytes filled by `XShmGetImage`.
        let slice = unsafe { std::slice::from_raw_parts(shm_addr.cast::<u8>(), size) };
        Ok(slice.to_vec())
    })();

    // SAFETY: `shm_addr` was returned by `shmat` above.
    unsafe {
        libc::shmdt(shm_addr);
    }
    result
}

impl DesktopController for X11Desktop {
    fn screenshot(&self, req: &ScreenshotRequest) -> Result<ScreenshotResponse, DesktopError> {
        let (conn, screen_num) = self.connect()?;
        let screen = &conn.setup().roots[screen_num];
        let full_w = screen.width_in_pixels;
        let full_h = screen.height_in_pixels;

        let (x, y, w, h) = match req.region {
            Some(r) => {
                let x = (r.x.min(u32::from(full_w.saturating_sub(1)))) as i16;
                let y = (r.y.min(u32::from(full_h.saturating_sub(1)))) as i16;
                let max_w = full_w.saturating_sub(x as u16);
                let max_h = full_h.saturating_sub(y as u16);
                let w = (r.width.min(u32::from(max_w))).max(1) as u16;
                let h = (r.height.min(u32::from(max_h))).max(1) as u16;
                (x, y, w, h)
            }
            None => (0, 0, full_w, full_h),
        };

        let mut img = self.capture_raw_rgb(&conn, screen_num, x, y, w, h)?;
        if let Some(target) = req.downscale
            && target.width > 0
            && target.height > 0
            && (target.width != img.width() || target.height != img.height())
        {
            img = image::imageops::resize(&img, target.width, target.height, FilterType::Triangle);
        }

        let out_w = img.width();
        let out_h = img.height();
        let mut encoded = Cursor::new(Vec::new());
        let format = if req.format == ImageFormat::Jpeg as i32 {
            let quality = req.jpeg_quality.clamp(1, 100) as u8;
            let mut enc = image::codecs::jpeg::JpegEncoder::new_with_quality(&mut encoded, quality);
            enc.encode_image(&img)
                .map_err(|e| DesktopError::Encode(e.to_string()))?;
            ImageFormat::Jpeg as i32
        } else {
            img.write_to(&mut encoded, ImgFmt::Png)
                .map_err(|e| DesktopError::Encode(e.to_string()))?;
            ImageFormat::Png as i32
        };

        Ok(ScreenshotResponse {
            data: encoded.into_inner(),
            format,
            width: out_w,
            height: out_h,
            artifact_path: String::new(),
        })
    }

    fn act(&self, req: &ActRequest) -> Result<ActResponse, DesktopError> {
        let (conn, screen_num) = self.connect()?;
        let root = conn.setup().roots[screen_num].root;

        let mut screenshot = None;
        match &req.action {
            Some(act_request::Action::MouseMove(m)) => {
                move_pointer(&conn, root, m.x, m.y)?;
            }
            Some(act_request::Action::MouseClick(c)) => {
                if let (Some(x), Some(y)) = (c.x, c.y) {
                    move_pointer(&conn, root, x, y)?;
                }
                let button = match MouseButton::try_from(c.button).unwrap_or(MouseButton::Left) {
                    MouseButton::Left | MouseButton::Unspecified => 1,
                    MouseButton::Middle => 2,
                    MouseButton::Right => 3,
                };
                let clicks = c.clicks.clamp(1, 3);
                for idx in 0..clicks {
                    press_button(&conn, root, button)?;
                    release_button(&conn, root, button)?;
                    if idx + 1 < clicks {
                        std::thread::sleep(Duration::from_millis(35));
                    }
                }
            }
            Some(act_request::Action::MouseDrag(d)) => {
                move_pointer(&conn, root, d.start_x, d.start_y)?;
                press_button(&conn, root, 1)?;
                std::thread::sleep(Duration::from_millis(20));
                move_pointer(&conn, root, d.end_x, d.end_y)?;
                std::thread::sleep(Duration::from_millis(20));
                release_button(&conn, root, 1)?;
            }
            Some(act_request::Action::MouseScroll(s)) => {
                move_pointer(&conn, root, s.x, s.y)?;
                let v_steps = s.delta_y.clamp(-100, 100);
                let v_btn = if v_steps >= 0 { 5 } else { 4 };
                for _ in 0..v_steps.unsigned_abs() {
                    press_button(&conn, root, v_btn)?;
                    release_button(&conn, root, v_btn)?;
                }
                let h_steps = s.delta_x.clamp(-100, 100);
                let h_btn = if h_steps >= 0 { 7 } else { 6 };
                for _ in 0..h_steps.unsigned_abs() {
                    press_button(&conn, root, h_btn)?;
                    release_button(&conn, root, h_btn)?;
                }
            }
            Some(act_request::Action::Key(k)) => {
                let chord =
                    parse_chord(&k.chord).map_err(|e| DesktopError::Input(e.to_string()))?;
                let keymap = build_keysym_map(&conn)?;
                send_chord(&conn, root, &keymap, &chord.modifiers, chord.key)?;
            }
            Some(act_request::Action::TypeText(t)) => {
                let keymap = build_keysym_map(&conn)?;
                let delay = Duration::from_millis(u64::from(t.delay_ms.min(500)));
                for ch in t.text.chars() {
                    let ks = char_to_keysym(ch);
                    send_keysym_char(&conn, root, &keymap, ks)?;
                    if !delay.is_zero() {
                        std::thread::sleep(delay);
                    }
                }
            }
            Some(act_request::Action::Wait(w)) => {
                std::thread::sleep(Duration::from_millis(w.duration_ms.min(60_000)));
            }
            Some(act_request::Action::Screenshot(_)) => {
                screenshot = Some(self.screenshot(&ScreenshotRequest {
                    session_id: req.session_id.clone(),
                    format: ImageFormat::Png as i32,
                    jpeg_quality: 0,
                    region: None,
                    downscale: None,
                })?);
            }
            Some(act_request::Action::CursorPosition(_)) | None => {}
        }

        let ptr = conn
            .query_pointer(root)
            .map_err(|e| DesktopError::Protocol(e.to_string()))?
            .reply()
            .map_err(|e| DesktopError::Protocol(e.to_string()))?;

        Ok(ActResponse {
            cursor_x: u32::from(ptr.root_x.max(0) as u16),
            cursor_y: u32::from(ptr.root_y.max(0) as u16),
            screenshot,
            event_seq: 0,
        })
    }

    fn wait_for_settle(
        &self,
        quiet_ms: u64,
        timeout_ms: u64,
    ) -> Result<WaitResponse, DesktopError> {
        let start = Instant::now();
        let deadline = start + Duration::from_millis(timeout_ms.clamp(50, 300_000));
        let quiet = Duration::from_millis(quiet_ms.clamp(50, 60_000));
        let (conn, screen_num) = self.connect()?;
        let screen = &conn.setup().roots[screen_num];
        let mut last_bytes: Option<Vec<u8>> = None;
        let mut stable_since = Instant::now();

        while Instant::now() < deadline {
            let img = self.capture_raw_rgb(
                &conn,
                screen_num,
                0,
                0,
                screen.width_in_pixels,
                screen.height_in_pixels,
            )?;
            let raw = img.into_raw();
            if last_bytes.as_deref() == Some(raw.as_slice()) {
                if stable_since.elapsed() >= quiet {
                    return Ok(WaitResponse {
                        matched: true,
                        window_title: String::new(),
                        elapsed_ms: start.elapsed().as_millis() as u64,
                    });
                }
            } else {
                last_bytes = Some(raw);
                stable_since = Instant::now();
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        Ok(WaitResponse {
            matched: false,
            window_title: String::new(),
            elapsed_ms: start.elapsed().as_millis() as u64,
        })
    }

    fn wait_for_window_title(
        &self,
        substring: &str,
        timeout_ms: u64,
    ) -> Result<WaitResponse, DesktopError> {
        let start = Instant::now();
        let deadline = start + Duration::from_millis(timeout_ms.clamp(50, 300_000));
        let (conn, screen_num) = self.connect()?;
        let root = conn.setup().roots[screen_num].root;

        while Instant::now() < deadline {
            if let Some(title) = find_window_title(&conn, root, substring)? {
                return Ok(WaitResponse {
                    matched: true,
                    window_title: title,
                    elapsed_ms: start.elapsed().as_millis() as u64,
                });
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        Ok(WaitResponse {
            matched: false,
            window_title: String::new(),
            elapsed_ms: start.elapsed().as_millis() as u64,
        })
    }

    fn read_clipboard(&self) -> Result<String, DesktopError> {
        let output = std::process::Command::new("xclip")
            .args(["-o", "-selection", "clipboard"])
            .env("DISPLAY", &self.display)
            .stdin(Stdio::null())
            .output()
            .map_err(|e| DesktopError::Input(format!("xclip read failed: {e}")))?;
        Ok(String::from_utf8_lossy(&output.stdout).into_owned())
    }

    fn write_clipboard(&self, text: &str) -> Result<(), DesktopError> {
        use std::io::Write;
        let mut child = std::process::Command::new("xclip")
            .args(["-i", "-selection", "clipboard"])
            .env("DISPLAY", &self.display)
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|e| DesktopError::Input(format!("xclip write spawn failed: {e}")))?;
        if let Some(mut stdin) = child.stdin.take() {
            stdin
                .write_all(text.as_bytes())
                .map_err(|e| DesktopError::Input(format!("xclip stdin write failed: {e}")))?;
        }
        let _ = child.wait();
        Ok(())
    }
}

fn move_pointer(
    conn: &RustConnection,
    root: xproto::Window,
    x: u32,
    y: u32,
) -> Result<(), DesktopError> {
    conn.xtest_fake_input(
        xproto::MOTION_NOTIFY_EVENT,
        0,
        0,
        root,
        x.min(i16::MAX as u32) as i16,
        y.min(i16::MAX as u32) as i16,
        0,
    )
    .map_err(|e| DesktopError::Protocol(e.to_string()))?;
    conn.flush()
        .map_err(|e| DesktopError::Protocol(e.to_string()))
}

fn press_button(
    conn: &RustConnection,
    root: xproto::Window,
    button: u8,
) -> Result<(), DesktopError> {
    conn.xtest_fake_input(xproto::BUTTON_PRESS_EVENT, button, 0, root, 0, 0, 0)
        .map_err(|e| DesktopError::Protocol(e.to_string()))?;
    conn.flush()
        .map_err(|e| DesktopError::Protocol(e.to_string()))
}

fn release_button(
    conn: &RustConnection,
    root: xproto::Window,
    button: u8,
) -> Result<(), DesktopError> {
    conn.xtest_fake_input(xproto::BUTTON_RELEASE_EVENT, button, 0, root, 0, 0, 0)
        .map_err(|e| DesktopError::Protocol(e.to_string()))?;
    conn.flush()
        .map_err(|e| DesktopError::Protocol(e.to_string()))
}

fn build_keysym_map(conn: &RustConnection) -> Result<HashMap<u32, (u8, bool)>, DesktopError> {
    let min_kc = conn.setup().min_keycode;
    let max_kc = conn.setup().max_keycode;
    let count = max_kc.saturating_sub(min_kc).saturating_add(1);
    let reply = conn
        .get_keyboard_mapping(min_kc, count)
        .map_err(|e| DesktopError::Protocol(e.to_string()))?
        .reply()
        .map_err(|e| DesktopError::Protocol(e.to_string()))?;

    let per = usize::from(reply.keysyms_per_keycode);
    let mut map = HashMap::new();
    if per == 0 {
        return Ok(map);
    }
    for (idx, chunk) in reply.keysyms.chunks(per).enumerate() {
        let keycode = min_kc.saturating_add(idx as u8);
        if let Some(&normal) = chunk.first()
            && normal != 0
        {
            map.entry(normal).or_insert((keycode, false));
        }
        if let Some(&shifted) = chunk.get(1)
            && shifted != 0
        {
            map.entry(shifted).or_insert((keycode, true));
        }
    }
    Ok(map)
}

fn send_chord(
    conn: &RustConnection,
    root: xproto::Window,
    keymap: &HashMap<u32, (u8, bool)>,
    modifiers: &[u32],
    key: u32,
) -> Result<(), DesktopError> {
    let mut pressed = Vec::with_capacity(modifiers.len());
    for &m in modifiers {
        let (kc, _) = keymap
            .get(&m)
            .copied()
            .ok_or_else(|| DesktopError::Input(format!("modifier keysym 0x{m:x} unmapped")))?;
        conn.xtest_fake_input(xproto::KEY_PRESS_EVENT, kc, 0, root, 0, 0, 0)
            .map_err(|e| DesktopError::Protocol(e.to_string()))?;
        pressed.push(kc);
    }
    send_keysym_char(conn, root, keymap, key)?;
    for kc in pressed.into_iter().rev() {
        conn.xtest_fake_input(xproto::KEY_RELEASE_EVENT, kc, 0, root, 0, 0, 0)
            .map_err(|e| DesktopError::Protocol(e.to_string()))?;
    }
    conn.flush()
        .map_err(|e| DesktopError::Protocol(e.to_string()))
}

fn send_keysym_char(
    conn: &RustConnection,
    root: xproto::Window,
    keymap: &HashMap<u32, (u8, bool)>,
    keysym: u32,
) -> Result<(), DesktopError> {
    let Some(&(kc, needs_shift)) = keymap.get(&keysym) else {
        return Ok(());
    };
    let shift_kc = keymap.get(&0xFFE1).map(|(c, _)| *c);
    if needs_shift && let Some(skc) = shift_kc {
        conn.xtest_fake_input(xproto::KEY_PRESS_EVENT, skc, 0, root, 0, 0, 0)
            .map_err(|e| DesktopError::Protocol(e.to_string()))?;
    }
    conn.xtest_fake_input(xproto::KEY_PRESS_EVENT, kc, 0, root, 0, 0, 0)
        .map_err(|e| DesktopError::Protocol(e.to_string()))?;
    conn.xtest_fake_input(xproto::KEY_RELEASE_EVENT, kc, 0, root, 0, 0, 0)
        .map_err(|e| DesktopError::Protocol(e.to_string()))?;
    if needs_shift && let Some(skc) = shift_kc {
        conn.xtest_fake_input(xproto::KEY_RELEASE_EVENT, skc, 0, root, 0, 0, 0)
            .map_err(|e| DesktopError::Protocol(e.to_string()))?;
    }
    conn.flush()
        .map_err(|e| DesktopError::Protocol(e.to_string()))
}

fn find_window_title(
    conn: &RustConnection,
    root: xproto::Window,
    substring: &str,
) -> Result<Option<String>, DesktopError> {
    let net_wm_name = conn
        .intern_atom(false, b"_NET_WM_NAME")
        .ok()
        .and_then(|c| c.reply().ok())
        .map(|r| r.atom);
    let utf8_string = conn
        .intern_atom(false, b"UTF8_STRING")
        .ok()
        .and_then(|c| c.reply().ok())
        .map(|r| r.atom);

    let mut stack = vec![root];
    let mut visited = 0_usize;
    while let Some(win) = stack.pop() {
        visited += 1;
        if visited > 1024 {
            break;
        }
        // Prefer EWMH `_NET_WM_NAME` (what Chromium sets); fall back to ICCCM `WM_NAME`.
        if let (Some(atom), Some(utf8)) = (net_wm_name, utf8_string)
            && let Ok(cookie) = conn.get_property(false, win, atom, utf8, 0, 256)
            && let Ok(reply) = cookie.reply()
            && !reply.value.is_empty()
        {
            let title = String::from_utf8_lossy(&reply.value).into_owned();
            if title.contains(substring) {
                return Ok(Some(title));
            }
        }
        if let Ok(cookie) =
            conn.get_property(false, win, AtomEnum::WM_NAME, AtomEnum::STRING, 0, 256)
            && let Ok(reply) = cookie.reply()
            && !reply.value.is_empty()
        {
            let title = String::from_utf8_lossy(&reply.value).into_owned();
            if title.contains(substring) {
                return Ok(Some(title));
            }
        }
        if let Ok(cookie) = conn.query_tree(win)
            && let Ok(tree) = cookie.reply()
        {
            stack.extend(tree.children);
        }
    }
    Ok(None)
}
