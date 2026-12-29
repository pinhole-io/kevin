use super::*;

pub(super) fn host_nameservers() -> Vec<SocketAddr> {
    if let Ok(raw) = std::fs::read_to_string("/etc/resolv.conf") {
        let parsed = parse_resolv_conf(&raw);
        if !parsed.is_empty() {
            return parsed;
        }
    }
    vec![
        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), 53),
        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)), 53),
    ]
}

pub(super) fn parse_resolv_conf(contents: &str) -> Vec<SocketAddr> {
    let mut addrs = Vec::new();
    for line in contents.lines() {
        let trimmed = line.split('#').next().unwrap_or_default().trim();
        let mut parts = trimmed.split_whitespace();
        if parts.next() == Some("nameserver")
            && let Some(raw_ip) = parts.next()
            && let Ok(ip) = raw_ip.parse::<IpAddr>()
            && ip != IpAddr::V4(HOST_TAP_IP)
        {
            addrs.push(SocketAddr::new(ip, 53));
        }
    }
    addrs
}

pub(super) fn validate_compressed_target(packet: &[u8], start: usize) -> Option<()> {
    let mut pos = start;
    for _ in 0..128 {
        let len = *packet.get(pos)?;
        if len == 0 {
            return Some(());
        }
        if (len & 0xC0) == 0xC0 {
            let b1 = *packet.get(pos + 1)?;
            let next = ((usize::from(len & 0x3F)) << 8) | usize::from(b1);
            if next >= pos {
                // Forward or self compression pointers are invalid and create cycles.
                return None;
            }
            pos = next;
            continue;
        }
        if (len & 0xC0) != 0 {
            return None;
        }
        pos = pos.checked_add(1 + usize::from(len))?;
        if pos > packet.len() {
            return None;
        }
    }
    None
}
