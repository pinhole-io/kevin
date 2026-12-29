use super::*;

#[test]
fn proxy_debug_redacts_password() {
    let proxy = ProxyConfig::socks5("proxy.internal:1080").auth("alice", "super-secret-pw");
    let rendered = format!("{proxy:?}");
    assert!(!rendered.contains("super-secret-pw"));
    assert!(!rendered.contains("alice"));
    assert!(rendered.contains("has_auth: true"));
}

#[test]
fn session_spec_rejects_invalid_vcpus_and_profile() {
    let bad_vcpu = SessionSpec::desktop("debian-xfce-chromium:2026.12").vcpus(0);
    assert!(bad_vcpu.to_proto().is_err());

    let bad_profile = SessionSpec::desktop("debian-xfce-chromium:2026.12").profile("../escape");
    assert!(bad_profile.to_proto().is_err());
}
