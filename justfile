# Kevin — Rust Computer-Use VM SDK workspace tasks.

set shell := ["bash", "-euo", "pipefail", "-c"]

# Dev defaults match `just up`. Override with KEVIN_SOCKET / KEVIN_DATA_DIR for production paths.
home_dir := env_var_or_default("HOME", "/tmp")
xdg_runtime := env_var_or_default("XDG_RUNTIME_DIR", "/tmp")
socket := env_var_or_default("KEVIN_SOCKET", xdg_runtime + "/kevin/kevin.sock")
data_dir := env_var_or_default("KEVIN_DATA_DIR", home_dir + "/.local/share/kevin")
image_tag := env_var_or_default("KEVIN_IMAGE", "debian-xfce-chromium:2026.12")
musl_target := "x86_64-unknown-linux-musl"

# Run fast local verification gates (no KVM or root required).
check:
    cargo fmt --all -- --check
    # Keep expect_used/unwrap_used as workspace warns (not hard errors) so unit tests can assert.
    cargo clippy --workspace --all-targets --all-features -- \
        -D warnings \
        -A clippy::expect_used \
        -A clippy::unwrap_used
    cargo test --workspace
    cargo doc --workspace --no-deps

# Build the static musl guest agent binary for embedding into ext4 images.
build-agent:
    rustup target add {{musl_target}}
    cargo build --release -p kevin-agent --target {{musl_target}}

# Build a versioned desktop rootfs ext4 image and fetch the pinned Firecracker kernel.
# Writes under $KEVIN_DATA_DIR/images (default: ~/.local/share/kevin/images).
build-image tag=image_tag: build-agent
    #!/usr/bin/env bash
    set -euo pipefail
    data="{{data_dir}}"
    mkdir -p "${data}/images"
    cargo run --release -p kevin-image -- build \
        --dockerfile images/debian-xfce-chromium/Dockerfile \
        --tag "{{tag}}" \
        --agent-bin "target/{{musl_target}}/release/kevin-agent" \
        --output-dir "${data}/images"

# Start kevind locally in development mode over XDG_RUNTIME_DIR or KEVIN_SOCKET.
up:
    #!/usr/bin/env bash
    set -euo pipefail
    sock="${KEVIN_SOCKET:-{{socket}}}"
    data="${KEVIN_DATA_DIR:-{{data_dir}}}"
    mkdir -p "$(dirname "${sock}")" "${data}/images"
    chmod 0700 "$(dirname "${sock}")"
    cargo run -p kevind -- --socket "${sock}" --data-dir "${data}"

# Run KVM hardware integration tests (requires /dev/kvm, firecracker, jailer, root).
test-kvm:
    cargo test --workspace -- --ignored --nocapture

# Run Week 1 Gate 0 rendering spike against a running kevind instance.
spike sessions="10":
    KEVIN_SPIKE_SESSIONS="{{sessions}}" KEVIN_SOCKET="{{socket}}" ./scripts/rendering-spike.sh

# Concurrently create N sessions and print create / wall timing.
boot-timing sessions="50" warm_pool="true":
    cargo run --release -p kevin --example boot_timing -- \
        --socket "{{socket}}" \
        --image "{{image_tag}}" \
        --sessions "{{sessions}}" \
        --warm-pool "{{warm_pool}}"

# Run the 50-session soak harness against a running kevind instance.
soak sessions="50" duration="86400":
    cargo run --release -p kevin --example soak_harness -- \
        --socket "{{socket}}" \
        --image "{{image_tag}}" \
        --sessions "{{sessions}}" \
        --duration-secs "{{duration}}"
