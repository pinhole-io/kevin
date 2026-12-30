# Kevin

Rust computer-use VM SDK and Firecracker host daemon.

Kevin spins up, controls, and tears down microVMs running a full Linux desktop with Chromium so an agent can operate a browser or desktop the way a person does.

Writing: [The guest VM for computer use should hold no secrets](https://blog.nyoung.dev/posts/the-guest-vm-should-hold-no-credentials/)

## Crates

| Crate | Role |
|-------|------|
| `kevin` | Public async SDK (tonic gRPC client over a Unix socket) |
| `kevin-proto` | Protobuf contracts and validated IDs |
| `kevin-vmm` | `Vmm` trait, Firecracker + jailer backend, `FakeVmm` |
| `kevin-agent` | Static musl guest agent (XShm, XTest, exec, files, CDP/VNC bridges) |
| `kevind` | Host daemon (pool, profiles, netns, proxy, gateways, recorder) |
| `kevin-image` | Dockerfile → ext4 rootfs, kernel fetch, golden snapshots |

## Quick start

```bash
# Fast local gates (no KVM / root required)
just check

# Build the static guest agent and a desktop image (needs Docker + mkfs.ext4)
just build-agent
just build-image

# Start the daemon (FakeVmm if /dev/kvm is missing)
just up

# Gate 0 rendering spike / 50-session soak (needs KVM host + image)
just spike sessions=10
just soak sessions=50 duration=3600
```

Default socket: `$XDG_RUNTIME_DIR/kevin/kevin.sock`.
Default data dir: `$HOME/.local/share/kevin` (images land in `…/images/`).

Real VMs need `/dev/kvm` plus `firecracker` (and `jailer` when running as root) on `$PATH` or in `~/.local/bin`. Override with `--firecracker-bin` / `--jailer-bin` or `KEVIN_FIRECRACKER` / `KEVIN_JAILER`. Restart `kevind` after you install them (paths resolve at startup).

Non-root `just up` enables bare Firecracker (`KEVIN_BARE_VMM`, no jailer). Run `kevind` as root with `--bare-vmm=false` for production confinement.

Production hosts can override:

```bash
export KEVIN_SOCKET=/run/kevin/kevin.sock
export KEVIN_DATA_DIR=/var/lib/kevin
just build-image
just up
```

## SDK sketch

```rust
use kevin::{Action, Client, SessionSpec};
use std::time::Duration;

#[tokio::main]
async fn main() -> kevin::Result<()> {
    let client = Client::connect_default().await?;
    let session = client
        .sessions()
        .create(
            SessionSpec::desktop("debian-xfce-chromium:2026.12")
                .warm_pool(true)
                .ttl(Duration::from_secs(30 * 60)),
        )
        .await?;

    let shot = session.screenshot().await?;
    session.act(Action::left_click(shot.width / 2, shot.height / 2)).await?;
    let cdp = session.browser().cdp_ws_url().await?;
    println!("cdp={cdp}");
    session.terminate().await?;
    Ok(())
}
```

## Security

- Every Firecracker VM runs under `jailer` with chroot, cgroup v2, and its own netns.
- Guest egress is forced through a per-session host-side proxy; credentials never enter the guest.
- Profiles are encrypted at rest; live-view tokens are short-lived and session-scoped.
- Do not weaken `jailer`, `nftables`, or SSRF checks to pass a test. Use `FakeVmm` instead.

## Examples

- `computer_use_loop` — screenshot / click / type loop
- `hybrid_cdp` — CDP URL plus pixel fallback
- `human_takeover` — interactive live-view handoff
- `branching_fork` — snapshot and N-way fork
- `boot_timing` — create N sessions concurrently; time until Chromium CDP is ready
- `rendering_spike` — Gate 0 CPU / screenshot latency spike
- `soak_harness` — continuous churn soak
