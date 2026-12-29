//! Computer-use action schema matching Anthropic and OpenAI computer-use tool actions.

use kevin_proto::v1::{
    ActRequest, CursorPositionAction, KeyAction, MouseButton, MouseClickAction, MouseDragAction,
    MouseMoveAction, MouseScrollAction, ScreenshotAction, TypeTextAction, WaitAction, act_request,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::error::{Error, ErrorCode, Result};

mod click;

/// Serde-compatible desktop control action that maps 1:1 to model computer-use tool calls.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case")]
#[non_exhaustive]
pub enum Action {
    /// Capture a screenshot of the current desktop.
    Screenshot,
    /// Move the mouse cursor to absolute screen coordinates `[x, y]`.
    MouseMove {
        /// Target `[x, y]` pixel coordinates.
        coordinate: [u32; 2],
    },
    /// Left click at the given coordinate or current cursor position.
    LeftClick {
        /// Optional `[x, y]` coordinate to move to before clicking.
        #[serde(default)]
        coordinate: Option<[u32; 2]>,
    },
    /// Right click at the given coordinate or current cursor position.
    RightClick {
        /// Optional `[x, y]` coordinate to move to before clicking.
        #[serde(default)]
        coordinate: Option<[u32; 2]>,
    },
    /// Middle click at the given coordinate or current cursor position.
    MiddleClick {
        /// Optional `[x, y]` coordinate to move to before clicking.
        #[serde(default)]
        coordinate: Option<[u32; 2]>,
    },
    /// Double left click at the given coordinate or current cursor position.
    DoubleClick {
        /// Optional `[x, y]` coordinate to move to before clicking.
        #[serde(default)]
        coordinate: Option<[u32; 2]>,
    },
    /// Triple left click at the given coordinate or current cursor position.
    TripleClick {
        /// Optional `[x, y]` coordinate to move to before clicking.
        #[serde(default)]
        coordinate: Option<[u32; 2]>,
    },
    /// Press and drag with the left mouse button from `start_coordinate` to `coordinate`.
    LeftClickDrag {
        /// Drag origin `[x, y]`.
        start_coordinate: [u32; 2],
        /// Drag destination `[x, y]`.
        coordinate: [u32; 2],
    },
    /// Scroll the mouse wheel at `coordinate` by `(delta_x, delta_y)` wheel steps.
    Scroll {
        /// Scroll target `[x, y]`.
        coordinate: [u32; 2],
        /// Horizontal scroll delta (positive right, negative left).
        #[serde(default)]
        delta_x: i32,
        /// Vertical scroll delta (positive down, negative up).
        #[serde(default)]
        delta_y: i32,
    },
    /// Send a key or key chord in xdotool syntax (for example `"ctrl+shift+t"` or `"Return"`).
    Key {
        /// Key or modifier chord expression.
        text: String,
    },
    /// Type UTF-8 text with an optional inter-keystroke delay in milliseconds.
    Type {
        /// Text to type into the focused window.
        text: String,
        /// Optional per-character delay in milliseconds.
        #[serde(default)]
        delay_ms: Option<u32>,
    },
    /// Query the current mouse cursor `[x, y]` coordinates.
    CursorPosition,
    /// Pause for `duration_ms` milliseconds.
    Wait {
        /// Duration in milliseconds (bounded to 60_000 ms).
        duration_ms: u64,
    },
}

fn click_action(
    button: MouseButton,
    clicks: u32,
    coordinate: Option<[u32; 2]>,
) -> act_request::Action {
    act_request::Action::MouseClick(MouseClickAction {
        button: button as i32,
        clicks,
        x: coordinate.map(|c| c[0]),
        y: coordinate.map(|c| c[1]),
    })
}

/// Caps each scroll action to at most 6 X11 mouse-wheel notches (~600 px) so a single
/// scroll call never jumps past an entire page before the model inspects the next screenshot.
const MAX_SCROLL_TICKS_PER_ACTION: i32 = 6;
const PIXELS_PER_SCROLL_TICK: i64 = 100;
const PIXEL_HEURISTIC_THRESHOLD: i64 = 20;

fn normalize_scroll_ticks(raw: i64, always_pixels: bool) -> i32 {
    if raw == 0 {
        return 0;
    }
    let ticks = if always_pixels || raw.abs() > PIXEL_HEURISTIC_THRESHOLD {
        let magnitude = (raw.abs() + PIXELS_PER_SCROLL_TICK / 2) / PIXELS_PER_SCROLL_TICK;
        let magnitude = magnitude.max(1);
        if raw.is_negative() {
            -magnitude
        } else {
            magnitude
        }
    } else {
        raw
    };
    ticks.clamp(
        -i64::from(MAX_SCROLL_TICKS_PER_ACTION),
        i64::from(MAX_SCROLL_TICKS_PER_ACTION),
    ) as i32
}

fn parse_coord_or_xy(input: &Value) -> Result<[u32; 2]> {
    if input.get("coordinate").is_some() {
        return parse_coord(input.get("coordinate"));
    }
    if input.get("x").is_some() && input.get("y").is_some() {
        return Ok([parse_u32(input, "x")?, parse_u32(input, "y")?]);
    }
    parse_coord(None)
}

fn parse_coord(value: Option<&Value>) -> Result<[u32; 2]> {
    let arr = value.and_then(Value::as_array).ok_or_else(|| {
        Error::new(
            ErrorCode::InvalidArgument,
            "missing [x, y] 'coordinate' array",
            false,
        )
    })?;
    if arr.len() != 2 {
        return Err(Error::new(
            ErrorCode::InvalidArgument,
            "coordinate array must contain exactly 2 integers",
            false,
        ));
    }
    let x = arr[0]
        .as_u64()
        .and_then(|v| u32::try_from(v).ok())
        .ok_or_else(|| Error::new(ErrorCode::InvalidArgument, "invalid coordinate x", false))?;
    let y = arr[1]
        .as_u64()
        .and_then(|v| u32::try_from(v).ok())
        .ok_or_else(|| Error::new(ErrorCode::InvalidArgument, "invalid coordinate y", false))?;
    Ok([x, y])
}

fn parse_u32(obj: &Value, key: &str) -> Result<u32> {
    obj.get(key)
        .and_then(Value::as_u64)
        .and_then(|v| u32::try_from(v).ok())
        .ok_or_else(|| {
            Error::new(
                ErrorCode::InvalidArgument,
                format!("missing or invalid unsigned integer field '{key}'"),
                false,
            )
        })
}

fn normalize_openai_key(raw: &str) -> String {
    match raw.to_ascii_uppercase().as_str() {
        "CTRL" | "CONTROL" => "ctrl".to_owned(),
        "ALT" => "alt".to_owned(),
        "SHIFT" => "shift".to_owned(),
        "CMD" | "META" | "SUPER" => "super".to_owned(),
        "ENTER" | "RETURN" => "Return".to_owned(),
        "ESC" | "ESCAPE" => "Escape".to_owned(),
        "TAB" => "Tab".to_owned(),
        "SPACE" => "space".to_owned(),
        "BACKSPACE" => "BackSpace".to_owned(),
        "DELETE" => "Delete".to_owned(),
        "ARROWUP" | "UP" => "Up".to_owned(),
        "ARROWDOWN" | "DOWN" => "Down".to_owned(),
        "ARROWLEFT" | "LEFT" => "Left".to_owned(),
        "ARROWRIGHT" | "RIGHT" => "Right".to_owned(),
        _ => raw.to_owned(),
    }
}

#[cfg(test)]
mod tests;
