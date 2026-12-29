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

mod keysym;
mod x11_button;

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
