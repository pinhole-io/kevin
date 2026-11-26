#!/usr/bin/env bash
# Week 1 Gate 0 Rendering Spike Harness
# Boots N desktop microVMs against a running kevind instance, navigates each to three
# heavy pages (DOM-heavy, Canvas 2D, and WebGL), and records p50/p99 screenshot latency
# plus host CPU/RAM utilization to validate the 50-session software-rendering budget.
set -euo pipefail

SESSIONS="${KEVIN_SPIKE_SESSIONS:-10}"
IMAGE="${KEVIN_SPIKE_IMAGE:-debian-xfce-chromium:2026.12}"
SOCKET="${KEVIN_SOCKET:-/run/kevin/kevin.sock}"
DURATION_SECS="${KEVIN_SPIKE_DURATION_SECS:-120}"

if [[ ! -e /dev/kvm ]]; then
    echo "ERROR: /dev/kvm is not available on this host. Run this spike on the KVM host." >&2
    exit 2
fi

if [[ ! -S "${SOCKET}" ]]; then
    echo "ERROR: kevind socket not found at ${SOCKET}. Start kevind first." >&2
    exit 2
fi

echo "==> Running Gate 0 rendering spike: sessions=${SESSIONS}, image=${IMAGE}, duration=${DURATION_SECS}s"
cargo run --release -p kevin --example rendering_spike -- \
    --socket "${SOCKET}" \
    --image "${IMAGE}" \
    --sessions "${SESSIONS}" \
    --duration-secs "${DURATION_SECS}"
