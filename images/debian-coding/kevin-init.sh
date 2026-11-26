#!/bin/sh
set -eu

# Guest PID 1 for the headless coding image.
# Rootfs is read-only. Project files and tool caches live on /dev/vdb,
# or on tmpfs when that disk is absent.

mount -t proc proc /proc 2>/dev/null || true
mount -t sysfs sysfs /sys 2>/dev/null || true
mount -t devtmpfs devtmpfs /dev 2>/dev/null || true
mkdir -p /dev/pts /dev/shm /run /tmp /workspace
mount -t devpts devpts /dev/pts 2>/dev/null || true
mount -t tmpfs tmpfs /dev/shm 2>/dev/null || true
mount -t tmpfs tmpfs /run 2>/dev/null || true
mount -t tmpfs tmpfs /tmp 2>/dev/null || true

mkdir -p /run/kevin /run/overlay /tmp/kevin-logs
chmod 1777 /tmp/kevin-logs
hostname kevin-vm

mount_workspace() {
    src_home="$1"
    src_work="$2"
    mkdir -p "${src_home}" "${src_work}"
    if [ ! -e "${src_home}/.seeded" ]; then
        if [ -d /etc/skel ]; then
            cp -a /etc/skel/. "${src_home}/" 2>/dev/null || true
        fi
        touch "${src_home}/.seeded"
    fi
    chown -R 1000:1000 "${src_home}" "${src_work}"
    mount --bind "${src_work}" /workspace
    mount --bind "${src_home}" /home/agent
}

if [ -b /dev/vdb ] && mount /dev/vdb /run/overlay 2>/dev/null; then
    mount_workspace /run/overlay/home /run/overlay/workspace
else
    mkdir -p /run/fallback/home /run/fallback/workspace
    mount_workspace /run/fallback/home /run/fallback/workspace
fi

ip link set lo up
if ip link show eth0 >/dev/null 2>&1; then
    ip addr flush dev eth0 || true
    ip addr add 100.64.0.2/30 dev eth0
    ip link set eth0 up
    ip route replace default via 100.64.0.1 dev eth0
    printf 'nameserver 100.64.0.1\n' > /run/kevin/resolv.conf
    mount --bind /run/kevin/resolv.conf /etc/resolv.conf 2>/dev/null || true
fi

export HOME="/home/agent"
export RUSTUP_HOME="/opt/rust/rustup"
export CARGO_HOME="/home/agent/.cargo"
export GOPATH="/home/agent/go"
export GOCACHE="/home/agent/.cache/go-build"
export GOMODCACHE="/home/agent/go/pkg/mod"
export NPM_CONFIG_CACHE="/home/agent/.npm"
export PATH="/home/agent/.cargo/bin:/opt/rust/cargo/bin:/usr/local/go/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"

mkdir -p "${CARGO_HOME}" "${GOPATH}" "${GOCACHE}" "${NPM_CONFIG_CACHE}"
chown -R 1000:1000 /home/agent /workspace

exec /usr/local/bin/kevin-agent \
  --display ":1" \
  --cdp-addr "127.0.0.1:9222" \
  --vnc-addr "127.0.0.1:5900" \
  --rpc-port 5000 \
  --cdp-port 5001 \
  --vnc-port 5002 \
  --callback-port 5003
