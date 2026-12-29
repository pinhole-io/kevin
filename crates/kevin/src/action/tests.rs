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
