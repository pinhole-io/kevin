//! `xdotool`-compatible key chord parser mapping chord expressions to X11 keysyms.

use thiserror::Error;

/// Error returned when a key chord expression is empty or contains an unknown key name.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum KeyParseError {
    /// Chord string was empty.
    #[error("key chord must not be empty")]
    Empty,
    /// Unrecognized key symbol name.
    #[error("unknown key symbol '{0}'")]
    UnknownKey(String),
}

/// Parsed sequence of modifier keysyms followed by a primary keysym.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedChord {
    /// Modifier keysyms to press before and release after the primary key.
    pub modifiers: Vec<u32>,
    /// Primary keysym to tap while modifiers are held.
    pub key: u32,
}

/// Parses an `xdotool`-style chord expression (for example `"ctrl+shift+t"` or `"Return"`).
pub fn parse_chord(expr: &str) -> Result<ParsedChord, KeyParseError> {
    let trimmed = expr.trim();
    if trimmed.is_empty() {
        return Err(KeyParseError::Empty);
    }

    // Handle literal "+" key when passed alone.
    if trimmed == "+" {
        return Ok(ParsedChord {
            modifiers: Vec::new(),
            key: u32::from(b'+'),
        });
    }

    let parts: Vec<&str> = trimmed
        .split('+')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect();
    if parts.is_empty() {
        return Err(KeyParseError::Empty);
    }

    let mut modifiers = Vec::with_capacity(parts.len().saturating_sub(1));
    for part in &parts[..parts.len() - 1] {
        let sym = modifier_keysym(part).or_else(|| named_keysym(part));
        match sym {
            Some(ks) => modifiers.push(ks),
            None => return Err(KeyParseError::UnknownKey((*part).to_owned())),
        }
    }

    let last = parts[parts.len() - 1];
    let key = named_keysym(last)
        .or_else(|| modifier_keysym(last))
        .or_else(|| char_keysym(last))
        .ok_or_else(|| KeyParseError::UnknownKey(last.to_owned()))?;

    Ok(ParsedChord { modifiers, key })
}

/// Maps a single Unicode character to its X11 keysym (ASCII directly, Unicode via `0x0100_0000 | cp`).
#[must_use]
pub fn char_to_keysym(ch: char) -> u32 {
    match ch {
        '\n' | '\r' => 0xFF0D, // XK_Return
        '\t' => 0xFF09,        // XK_Tab
        c if (0x20..=0x7E).contains(&(c as u32)) => c as u32,
        c => 0x0100_0000 | (c as u32),
    }
}

fn modifier_keysym(token: &str) -> Option<u32> {
    match token.to_ascii_lowercase().as_str() {
        "ctrl" | "control" | "control_l" => Some(0xFFE3), // XK_Control_L
        "control_r" => Some(0xFFE4),
        "shift" | "shift_l" => Some(0xFFE1), // XK_Shift_L
        "shift_r" => Some(0xFFE2),
        "alt" | "alt_l" => Some(0xFFE9), // XK_Alt_L
        "alt_r" => Some(0xFFEA),
        "super" | "super_l" | "meta" | "cmd" | "win" => Some(0xFFEB), // XK_Super_L
        "super_r" => Some(0xFFEC),
        _ => None,
    }
}

fn named_keysym(token: &str) -> Option<u32> {
    match token.to_ascii_lowercase().as_str() {
        "return" | "enter" | "kp_enter" => Some(0xFF0D),
        "escape" | "esc" => Some(0xFF1B),
        "tab" => Some(0xFF09),
        "backspace" => Some(0xFF08),
        "delete" | "del" => Some(0xFFFF),
        "insert" => Some(0xFF63),
        "space" => Some(0x0020),
        "plus" => Some(0x002B),
        "minus" => Some(0x002D),
        "slash" => Some(0x002F),
        "period" => Some(0x002E),
        "comma" => Some(0x002C),
        "home" => Some(0xFF50),
        "left" => Some(0xFF51),
        "up" => Some(0xFF52),
        "right" => Some(0xFF53),
        "down" => Some(0xFF54),
        "page_up" | "prior" | "pageup" => Some(0xFF55),
        "page_down" | "next" | "pagedown" => Some(0xFF56),
        "end" => Some(0xFF57),
        "f1" => Some(0xFFBE),
        "f2" => Some(0xFFBF),
        "f3" => Some(0xFFC0),
        "f4" => Some(0xFFC1),
        "f5" => Some(0xFFC2),
        "f6" => Some(0xFFC3),
        "f7" => Some(0xFFC4),
        "f8" => Some(0xFFC5),
        "f9" => Some(0xFFC6),
        "f10" => Some(0xFFC7),
        "f11" => Some(0xFFC8),
        "f12" => Some(0xFFC9),
        _ => None,
    }
}

fn char_keysym(token: &str) -> Option<u32> {
    let mut chars = token.chars();
    let first = chars.next()?;
    if chars.next().is_some() {
        return None;
    }
    Some(char_to_keysym(first))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_multi_modifier_chords() {
        let chord = parse_chord("ctrl+shift+t").expect("parse");
        assert_eq!(chord.modifiers, vec![0xFFE3, 0xFFE1]);
        assert_eq!(chord.key, u32::from(b't'));
    }

    #[test]
    fn parses_special_keys_and_rejects_unknown() {
        let ret = parse_chord("Return").expect("return");
        assert!(ret.modifiers.is_empty());
        assert_eq!(ret.key, 0xFF0D);

        let f4 = parse_chord("alt+F4").expect("alt+f4");
        assert_eq!(f4.modifiers, vec![0xFFE9]);
        assert_eq!(f4.key, 0xFFC1);

        assert!(parse_chord("").is_err());
        assert!(parse_chord("ctrl+nonexistent_key").is_err());
    }
}
