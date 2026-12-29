use super::*;

#[test]
fn attaches_eth0_only_when_vm_netns_is_configured() {
    let vm_netns = Path::new("/var/run/netns/kevin-vm-test");
    assert!(should_attach_eth0(Some(vm_netns)));
    assert!(!should_attach_eth0(None));
}
