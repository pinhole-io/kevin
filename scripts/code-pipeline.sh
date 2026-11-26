#!/usr/bin/env bash
# Spin up a coding microVM, run a project, pull artifacts, and terminate the VM.
set -euo pipefail

runtime="${XDG_RUNTIME_DIR:-/tmp}"
SOCKET="${KEVIN_SOCKET:-${runtime}/kevin/kevin.sock}"

if [[ ! -e /dev/kvm ]]; then
    echo "ERROR: /dev/kvm is not available on this host. Run this pipeline on the KVM host." >&2
    exit 2
fi

if [[ ! -S "${SOCKET}" ]]; then
    echo "ERROR: kevind socket not found at ${SOCKET}. Start kevind first." >&2
    exit 2
fi

echo "==> code pipeline socket=${SOCKET}"
cargo run --release -p kevin --example code_pipeline -- \
    --socket "${SOCKET}" \
    "$@"
