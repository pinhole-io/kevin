use super::*;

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
