//! Computer-use action schema matching Anthropic and OpenAI computer-use tool actions.

use kevin_proto::v1::{
    ActRequest, CursorPositionAction, KeyAction, MouseButton, MouseClickAction, MouseDragAction,
    MouseMoveAction, MouseScrollAction, ScreenshotAction, TypeTextAction, WaitAction, act_request,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::error::{Error, ErrorCode, Result};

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

impl Action {
    /// Creates a [`Action::MouseMove`] action.
    #[must_use]
    pub const fn mouse_move(x: u32, y: u32) -> Self {
        Self::MouseMove { coordinate: [x, y] }
    }

    /// Creates a [`Action::LeftClick`] at `[x, y]`.
    #[must_use]
    pub const fn left_click(x: u32, y: u32) -> Self {
        Self::LeftClick {
            coordinate: Some([x, y]),
        }
    }

    /// Creates a [`Action::RightClick`] at `[x, y]`.
    #[must_use]
    pub const fn right_click(x: u32, y: u32) -> Self {
        Self::RightClick {
            coordinate: Some([x, y]),
        }
    }

    /// Creates a [`Action::MiddleClick`] at `[x, y]`.
    #[must_use]
    pub const fn middle_click(x: u32, y: u32) -> Self {
        Self::MiddleClick {
            coordinate: Some([x, y]),
        }
    }

    /// Creates a [`Action::DoubleClick`] at `[x, y]`.
    #[must_use]
    pub const fn double_click(x: u32, y: u32) -> Self {
        Self::DoubleClick {
            coordinate: Some([x, y]),
        }
    }

    /// Creates a [`Action::TripleClick`] at `[x, y]`.
    #[must_use]
    pub const fn triple_click(x: u32, y: u32) -> Self {
        Self::TripleClick {
            coordinate: Some([x, y]),
        }
    }

    /// Creates a [`Action::LeftClickDrag`] from `(start_x, start_y)` to `(end_x, end_y)`.
    #[must_use]
    pub const fn drag(start_x: u32, start_y: u32, end_x: u32, end_y: u32) -> Self {
        Self::LeftClickDrag {
            start_coordinate: [start_x, start_y],
            coordinate: [end_x, end_y],
        }
    }

    /// Creates a [`Action::Scroll`] at `(x, y)` with `(delta_x, delta_y)`.
    #[must_use]
    pub const fn scroll(x: u32, y: u32, delta_x: i32, delta_y: i32) -> Self {
        Self::Scroll {
            coordinate: [x, y],
            delta_x,
            delta_y,
        }
    }

    /// Creates a [`Action::Key`] chord in xdotool syntax (for example `"ctrl+l"`).
    #[must_use]
    pub fn key(chord: impl Into<String>) -> Self {
        Self::Key { text: chord.into() }
    }

    /// Creates a [`Action::Type`] action with the default inter-keystroke delay.
    #[must_use]
    pub fn type_text(text: impl Into<String>) -> Self {
        Self::Type {
            text: text.into(),
            delay_ms: None,
        }
    }

    /// Creates a [`Action::Type`] action with an explicit per-key delay in milliseconds.
    #[must_use]
    pub fn type_text_with_delay(text: impl Into<String>, delay_ms: u32) -> Self {
        Self::Type {
            text: text.into(),
            delay_ms: Some(delay_ms),
        }
    }

    /// Parses an Anthropic `computer` tool input JSON object into an [`Action`].
    ///
    /// Supports both direct `Action` fields and Anthropic's `scroll_direction` / `scroll_amount`
    /// and `duration` (seconds) conventions.
    pub fn from_anthropic_tool_input(input: &Value) -> Result<Self> {
        let Some(action_name) = input.get("action").and_then(Value::as_str) else {
            return Err(Error::new(
                ErrorCode::InvalidArgument,
                "missing string field 'action' in Anthropic computer-use input",
                false,
            ));
        };

        match action_name {
            "scroll" => {
                let coordinate = parse_coord_or_xy(input)?;
                if input.get("delta_x").is_some()
                    || input.get("delta_y").is_some()
                    || input.get("scroll_x").is_some()
                    || input.get("scroll_y").is_some()
                {
                    let (raw_x, x_is_pixels) = if let Some(v) = input.get("scroll_x") {
                        (v.as_i64().unwrap_or(0), true)
                    } else {
                        (
                            input.get("delta_x").and_then(Value::as_i64).unwrap_or(0),
                            false,
                        )
                    };
                    let (raw_y, y_is_pixels) = if let Some(v) = input.get("scroll_y") {
                        (v.as_i64().unwrap_or(0), true)
                    } else {
                        (
                            input.get("delta_y").and_then(Value::as_i64).unwrap_or(0),
                            false,
                        )
                    };
                    return Ok(Self::Scroll {
                        coordinate,
                        delta_x: normalize_scroll_ticks(raw_x, x_is_pixels),
                        delta_y: normalize_scroll_ticks(raw_y, y_is_pixels),
                    });
                }
                let amount = input
                    .get("scroll_amount")
                    .and_then(Value::as_i64)
                    .unwrap_or(3)
                    .clamp(1, i64::from(MAX_SCROLL_TICKS_PER_ACTION))
                    as i32;
                let direction = input
                    .get("scroll_direction")
                    .and_then(Value::as_str)
                    .unwrap_or("down");
                let (delta_x, delta_y) = match direction {
                    "up" => (0, -amount),
                    "down" => (0, amount),
                    "left" => (-amount, 0),
                    "right" => (amount, 0),
                    other => {
                        return Err(Error::new(
                            ErrorCode::InvalidArgument,
                            format!("unsupported scroll_direction '{other}'"),
                            false,
                        ));
                    }
                };
                Ok(Self::Scroll {
                    coordinate,
                    delta_x,
                    delta_y,
                })
            }
            "key" | "keypress" => {
                if let Some(text) = input
                    .get("text")
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
                {
                    return Ok(Self::key(text));
                }
                if let Some(key) = input
                    .get("key")
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
                {
                    return Ok(Self::key(normalize_openai_key(key)));
                }
                if let Some(keys) = input.get("keys").and_then(Value::as_array) {
                    let mut parts = Vec::with_capacity(keys.len());
                    for key in keys {
                        let s = key.as_str().ok_or_else(|| {
                            Error::new(
                                ErrorCode::InvalidArgument,
                                "computer-use 'keys' entries must be strings",
                                false,
                            )
                        })?;
                        parts.push(normalize_openai_key(s));
                    }
                    if !parts.is_empty() {
                        return Ok(Self::key(parts.join("+")));
                    }
                }
                Err(Error::new(
                    ErrorCode::InvalidArgument,
                    "action 'key' requires non-empty 'text', 'key', or 'keys'",
                    false,
                ))
            }
            "wait" => {
                let duration_ms = if let Some(ms) = input.get("duration_ms").and_then(Value::as_u64)
                {
                    ms
                } else if let Some(secs) = input.get("duration").and_then(Value::as_f64) {
                    (secs.clamp(0.0, 60.0) * 1000.0) as u64
                } else {
                    1000
                };
                Ok(Self::Wait {
                    duration_ms: duration_ms.min(60_000),
                })
            }
            _ => serde_json::from_value(input.clone()).map_err(|err| {
                Error::new(
                    ErrorCode::InvalidArgument,
                    format!("invalid Anthropic computer-use action: {err}"),
                    false,
                )
            }),
        }
    }

    /// Parses an OpenAI `computer_call` action JSON object (`type`-tagged) into an [`Action`].
    pub fn from_openai_computer_call(input: &Value) -> Result<Self> {
        let Some(kind) = input.get("type").and_then(Value::as_str) else {
            return Err(Error::new(
                ErrorCode::InvalidArgument,
                "missing string field 'type' in OpenAI computer_call action",
                false,
            ));
        };

        match kind {
            "screenshot" => Ok(Self::Screenshot),
            "move" => Ok(Self::mouse_move(
                parse_u32(input, "x")?,
                parse_u32(input, "y")?,
            )),
            "click" => {
                let x = parse_u32(input, "x")?;
                let y = parse_u32(input, "y")?;
                match input
                    .get("button")
                    .and_then(Value::as_str)
                    .unwrap_or("left")
                {
                    "left" => Ok(Self::left_click(x, y)),
                    "right" => Ok(Self::right_click(x, y)),
                    "wheel" | "middle" => Ok(Self::middle_click(x, y)),
                    other => Err(Error::new(
                        ErrorCode::InvalidArgument,
                        format!("unsupported mouse button '{other}'"),
                        false,
                    )),
                }
            }
            "double_click" => Ok(Self::double_click(
                parse_u32(input, "x")?,
                parse_u32(input, "y")?,
            )),
            "drag" => {
                let path = input.get("path").and_then(Value::as_array).ok_or_else(|| {
                    Error::new(
                        ErrorCode::InvalidArgument,
                        "OpenAI drag action requires non-empty 'path' array",
                        false,
                    )
                })?;
                let first = path.first().ok_or_else(|| {
                    Error::new(ErrorCode::InvalidArgument, "drag 'path' is empty", false)
                })?;
                let last = path.last().ok_or_else(|| {
                    Error::new(ErrorCode::InvalidArgument, "drag 'path' is empty", false)
                })?;
                Ok(Self::drag(
                    parse_u32(first, "x")?,
                    parse_u32(first, "y")?,
                    parse_u32(last, "x")?,
                    parse_u32(last, "y")?,
                ))
            }
            "scroll" => {
                let [x, y] = parse_coord_or_xy(input)?;
                let raw_x = input.get("scroll_x").and_then(Value::as_i64).unwrap_or(0);
                let raw_y = input.get("scroll_y").and_then(Value::as_i64).unwrap_or(0);
                Ok(Self::scroll(
                    x,
                    y,
                    normalize_scroll_ticks(raw_x, true),
                    normalize_scroll_ticks(raw_y, true),
                ))
            }
            "type" => {
                let text = input.get("text").and_then(Value::as_str).ok_or_else(|| {
                    Error::new(
                        ErrorCode::InvalidArgument,
                        "OpenAI type action requires 'text'",
                        false,
                    )
                })?;
                Ok(Self::type_text(text))
            }
            "keypress" => {
                let keys = input.get("keys").and_then(Value::as_array).ok_or_else(|| {
                    Error::new(
                        ErrorCode::InvalidArgument,
                        "OpenAI keypress action requires 'keys' array",
                        false,
                    )
                })?;
                let mut parts = Vec::with_capacity(keys.len());
                for key in keys {
                    let s = key.as_str().ok_or_else(|| {
                        Error::new(
                            ErrorCode::InvalidArgument,
                            "OpenAI keypress 'keys' entries must be strings",
                            false,
                        )
                    })?;
                    parts.push(normalize_openai_key(s));
                }
                if parts.is_empty() {
                    return Err(Error::new(
                        ErrorCode::InvalidArgument,
                        "OpenAI keypress 'keys' array must not be empty",
                        false,
                    ));
                }
                Ok(Self::key(parts.join("+")))
            }
            "wait" => {
                let duration_ms = input
                    .get("duration_ms")
                    .and_then(Value::as_u64)
                    .unwrap_or(1000)
                    .min(60_000);
                Ok(Self::Wait { duration_ms })
            }
            other => Err(Error::new(
                ErrorCode::InvalidArgument,
                format!("unsupported OpenAI computer_call action type '{other}'"),
                false,
            )),
        }
    }

    pub(crate) fn to_proto(&self, session_id: String) -> ActRequest {
        let action = match self {
            Self::Screenshot => act_request::Action::Screenshot(ScreenshotAction {}),
            Self::MouseMove { coordinate: [x, y] } => {
                act_request::Action::MouseMove(MouseMoveAction { x: *x, y: *y })
            }
            Self::LeftClick { coordinate } => click_action(MouseButton::Left, 1, *coordinate),
            Self::RightClick { coordinate } => click_action(MouseButton::Right, 1, *coordinate),
            Self::MiddleClick { coordinate } => click_action(MouseButton::Middle, 1, *coordinate),
            Self::DoubleClick { coordinate } => click_action(MouseButton::Left, 2, *coordinate),
            Self::TripleClick { coordinate } => click_action(MouseButton::Left, 3, *coordinate),
            Self::LeftClickDrag {
                start_coordinate: [sx, sy],
                coordinate: [ex, ey],
            } => act_request::Action::MouseDrag(MouseDragAction {
                start_x: *sx,
                start_y: *sy,
                end_x: *ex,
                end_y: *ey,
            }),
            Self::Scroll {
                coordinate: [x, y],
                delta_x,
                delta_y,
            } => act_request::Action::MouseScroll(MouseScrollAction {
                x: *x,
                y: *y,
                delta_x: *delta_x,
                delta_y: *delta_y,
            }),
            Self::Key { text } => act_request::Action::Key(KeyAction {
                chord: text.clone(),
            }),
            Self::Type { text, delay_ms } => act_request::Action::TypeText(TypeTextAction {
                text: text.clone(),
                delay_ms: delay_ms.unwrap_or(12),
            }),
            Self::CursorPosition => act_request::Action::CursorPosition(CursorPositionAction {}),
            Self::Wait { duration_ms } => act_request::Action::Wait(WaitAction {
                duration_ms: (*duration_ms).min(60_000),
            }),
        };
        ActRequest {
            session_id,
            action: Some(action),
        }
    }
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
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn anthropic_tool_input_maps_scroll_and_click() {
        let click = Action::from_anthropic_tool_input(&json!({
            "action": "left_click",
            "coordinate": [640, 400]
        }))
        .expect("parse click");
        assert_eq!(click, Action::left_click(640, 400));

        let scroll = Action::from_anthropic_tool_input(&json!({
            "action": "scroll",
            "coordinate": [500, 300],
            "scroll_direction": "down",
            "scroll_amount": 5
        }))
        .expect("parse scroll");
        assert_eq!(scroll, Action::scroll(500, 300, 0, 5));
    }

    #[test]
    fn anthropic_key_accepts_text_key_and_keys() {
        let from_text = Action::from_anthropic_tool_input(&json!({
            "action": "key",
            "text": "Return"
        }))
        .expect("parse text");
        assert_eq!(from_text, Action::key("Return"));

        let from_key = Action::from_anthropic_tool_input(&json!({
            "action": "key",
            "key": "Enter"
        }))
        .expect("parse key");
        assert_eq!(from_key, Action::key("Return"));

        let from_keys = Action::from_anthropic_tool_input(&json!({
            "action": "key",
            "keys": ["Control", "l"]
        }))
        .expect("parse keys");
        assert_eq!(from_keys, Action::key("ctrl+l"));
    }

    #[test]
    fn openai_computer_call_maps_keypress_and_drag() {
        let keys = Action::from_openai_computer_call(&json!({
            "type": "keypress",
            "keys": ["CTRL", "SHIFT", "t"]
        }))
        .expect("parse keypress");
        assert_eq!(keys, Action::key("ctrl+shift+t"));

        let drag = Action::from_openai_computer_call(&json!({
            "type": "drag",
            "path": [{"x": 10, "y": 20}, {"x": 100, "y": 200}]
        }))
        .expect("parse drag");
        assert_eq!(drag, Action::drag(10, 20, 100, 200));
    }

    #[test]
    fn scroll_converts_pixels_and_caps_step_size() {
        let openai_px = Action::from_openai_computer_call(&json!({
            "type": "scroll",
            "x": 640,
            "y": 400,
            "scroll_x": 0,
            "scroll_y": 300
        }))
        .expect("parse openai scroll");
        assert_eq!(openai_px, Action::scroll(640, 400, 0, 3));

        let openai_huge = Action::from_openai_computer_call(&json!({
            "type": "scroll",
            "x": 640,
            "y": 400,
            "scroll_y": 2000
        }))
        .expect("parse huge openai scroll");
        assert_eq!(
            openai_huge,
            Action::scroll(640, 400, 0, MAX_SCROLL_TICKS_PER_ACTION)
        );

        let mixed_xy_px = Action::from_anthropic_tool_input(&json!({
            "action": "scroll",
            "x": 700,
            "y": 700,
            "delta_y": 400
        }))
        .expect("parse anthropic scroll with x/y and pixel delta");
        assert_eq!(mixed_xy_px, Action::scroll(700, 700, 0, 4));

        let anthropic_capped = Action::from_anthropic_tool_input(&json!({
            "action": "scroll",
            "coordinate": [500, 300],
            "scroll_direction": "down",
            "scroll_amount": 25
        }))
        .expect("parse capped anthropic scroll");
        assert_eq!(
            anthropic_capped,
            Action::scroll(500, 300, 0, MAX_SCROLL_TICKS_PER_ACTION)
        );
    }
}
