use super::*;

pub(super) fn build_keysym_map(
    conn: &RustConnection,
) -> Result<HashMap<u32, (u8, bool)>, DesktopError> {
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

pub(super) fn send_chord(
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

pub(super) fn send_keysym_char(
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
