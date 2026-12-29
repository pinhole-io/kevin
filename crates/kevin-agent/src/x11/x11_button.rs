use super::keysym::{build_keysym_map, send_chord, send_keysym_char};
use super::*;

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

pub(super) fn move_pointer(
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

pub(super) fn press_button(
    conn: &RustConnection,
    root: xproto::Window,
    button: u8,
) -> Result<(), DesktopError> {
    conn.xtest_fake_input(xproto::BUTTON_PRESS_EVENT, button, 0, root, 0, 0, 0)
        .map_err(|e| DesktopError::Protocol(e.to_string()))?;
    conn.flush()
        .map_err(|e| DesktopError::Protocol(e.to_string()))
}

pub(super) fn release_button(
    conn: &RustConnection,
    root: xproto::Window,
    button: u8,
) -> Result<(), DesktopError> {
    conn.xtest_fake_input(xproto::BUTTON_RELEASE_EVENT, button, 0, root, 0, 0, 0)
        .map_err(|e| DesktopError::Protocol(e.to_string()))?;
    conn.flush()
        .map_err(|e| DesktopError::Protocol(e.to_string()))
}

pub(super) fn find_window_title(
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
