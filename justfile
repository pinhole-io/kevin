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
    cargo clippy --locked --workspace --all-targets --all-features -- \
        -D warnings \
        -A clippy::expect_used \
        -A clippy::unwrap_used
    cargo test --locked --workspace
    cargo doc --locked --workspace --no-deps

# Build the static musl guest agent binary for embedding into ext4 images.
build-agent:
    rustup target add {{musl_target}}
    cargo build --locked --release -p kevin-agent --target {{musl_target}}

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

# Start kevind locally in development mode over XDG_RUNTIME_DIR or KEVIN_SOCKET (offline VMs, no sudo).
up:
    #!/usr/bin/env bash
    set -euo pipefail
    sock="${KEVIN_SOCKET:-{{socket}}}"
    data="${KEVIN_DATA_DIR:-{{data_dir}}}"
    mkdir -p "$(dirname "${sock}")" "${data}/images"
    chmod 0700 "$(dirname "${sock}")"
    cargo run -p kevind -- --socket "${sock}" --data-dir "${data}"

# Start kevind with isolated per-VM netns + TAP + fail-closed nftables egress (requires sudo).
up-net:
    #!/usr/bin/env bash
    set -euo pipefail
    sock="${KEVIN_SOCKET:-{{socket}}}"
    data="${KEVIN_DATA_DIR:-{{data_dir}}}"
    mkdir -p "$(dirname "${sock}")" "${data}/images"
    chmod 0700 "$(dirname "${sock}")"
    cargo build --locked -p kevind
    if [[ -n "${CARGO_TARGET_DIR:-}" ]]; then
        kevind_bin="${CARGO_TARGET_DIR}/debug/kevind"
    else
        kevind_bin="${PWD}/target/debug/kevind"
    fi
    sudo "${kevind_bin}" --bare-vmm=true --real-netns=true --socket "${sock}" --data-dir "${data}"

# Run KVM hardware integration tests (requires /dev/kvm, firecracker, jailer, root).
test-kvm:
    cargo test --locked --workspace -- --ignored --nocapture

# Run Week 1 Gate 0 rendering spike against a running kevind instance.
spike sessions="10":
    KEVIN_SPIKE_SESSIONS="{{sessions}}" KEVIN_SOCKET="{{socket}}" ./scripts/rendering-spike.sh

# Build the headless coding rootfs (git, Python, Node, Go, Rust).
# Reuses the desktop kernel when that image is already on disk.
build-coding-image tag="debian-coding:2026.12": build-agent
    #!/usr/bin/env bash
    set -euo pipefail
    data="{{data_dir}}"
    mkdir -p "${data}/images"
    browser_kernel="${data}/images/debian-xfce-chromium__2026.12/vmlinux"
    args=(
        cargo run --release -p kevin-image -- build
        --dockerfile images/debian-coding/Dockerfile
        --tag "{{tag}}"
        --variant coding
        --agent-bin "target/{{musl_target}}/release/kevin-agent"
        --output-dir "${data}/images"
        --rootfs-size-mib 6144
        --overlay-size-mib 16384
    )
    if [[ -f "${browser_kernel}" ]]; then
        args+=(--existing-kernel "${browser_kernel}")
    fi
    "${args[@]}"

# Build the unified workstation rootfs (Xvnc + Xfce + Chromium + git/Python/Node/Go/Rust).
# Reuses the desktop kernel when that image is already on disk.
build-workstation-image tag="debian-workstation:2026.12": build-agent
    #!/usr/bin/env bash
    set -euo pipefail
    data="{{data_dir}}"
    mkdir -p "${data}/images"
    browser_kernel="${data}/images/debian-xfce-chromium__2026.12/vmlinux"
    args=(
        cargo run --release -p kevin-image -- build
        --dockerfile images/debian-workstation/Dockerfile
        --tag "{{tag}}"
        --variant workstation
        --agent-bin "target/{{musl_target}}/release/kevin-agent"
        --output-dir "${data}/images"
        --rootfs-size-mib 8192
        --overlay-size-mib 16384
    )
    if [[ -f "${browser_kernel}" ]]; then
        args+=(--existing-kernel "${browser_kernel}")
    fi
    "${args[@]}"

# Capture a golden snapshot next to an image that is already built.
golden-snapshot tag=image_tag:
    #!/usr/bin/env bash
    set -euo pipefail
    data="{{data_dir}}"
    tag="{{tag}}"
    safe="${tag//:/__}"
    cargo run --release -p kevin-image -- golden-snapshot \
        --manifest "${data}/images/${safe}/manifest.json"

# Time the browser clock, the coding clock, or both one after the other.
# The first argument is the case: browser, coding, or both.
# `just boot-timing both` and `just boot-timing case=both` select the same clock.
boot-timing case="both" sessions="50" warm_pool="true":
    #!/usr/bin/env bash
    set -euo pipefail
    # just 1.58 passes `name=value` as a positional string. Drop that prefix.
    case_name="{{case}}"
    sessions="{{sessions}}"
    warm="{{warm_pool}}"
    case_name="${case_name#case=}"
    sessions="${sessions#sessions=}"
    warm="${warm#warm_pool=}"
    cargo run --release -p kevin --example boot_timing -- \
        --socket "{{socket}}" \
        --case "${case_name}" \
        --sessions "${sessions}" \
        --warm-pool "${warm}"

# Spin up a coding VM, run Python, Node, and Rust, then terminate the VM.
# Extra arguments are passed to the example (`--project-dir`, `--output-dir`, `--prefill-pool`).
code-pipeline:
    KEVIN_SOCKET="{{socket}}" ./scripts/code-pipeline.sh

# Run the feature showcase against a running kevind.
# The first argument is the suite: all, browser, live-view, profiles,
# coding-pipeline, coding-fork, lifecycle, or warm-pool.
# `just showcase coding-fork` and `just showcase only=coding-fork` select the same suite.
showcase only="all":
    #!/usr/bin/env bash
    set -euo pipefail
    only="{{only}}"
    only="${only#only=}"
    cargo run --release -p kevin --example showcase -- \
        --socket "{{socket}}" \
        --only "${only}"

# Run the 50-session soak harness against a running kevind instance.
soak sessions="50" duration="86400":
    cargo run --release -p kevin --example soak_harness -- \
        --socket "{{socket}}" \
        --image "{{image_tag}}" \
        --sessions "{{sessions}}" \
        --duration-secs "{{duration}}"
