#!/bin/sh
set -eu

# Guest PID 1 bootstrap for Kevin workstation microVMs.
# Rootfs is mounted read-only. Both /home/agent and /workspace are bind-mounted
# onto /dev/vdb (seeded from /opt/agent-skel before Xvnc starts), while Chromium's
# persistent profile disk (/dev/vdc) mounts at /run/profile.

mount -t proc proc /proc 2>/dev/null || true
mount -t sysfs sysfs /sys 2>/dev/null || true
mount -t devtmpfs devtmpfs /dev 2>/dev/null || true
mkdir -p /dev/pts /dev/shm /run /tmp /workspace
mount -t devpts devpts /dev/pts 2>/dev/null || true
mount -t tmpfs tmpfs /dev/shm 2>/dev/null || true
mount -t tmpfs tmpfs /run 2>/dev/null || true
mount -t tmpfs tmpfs /tmp 2>/dev/null || true

mkdir -p /run/kevin /run/overlay /run/profile /tmp/kevin-logs
chmod 1777 /tmp/kevin-logs
hostname kevin-vm

mount_workspace() {
    src_home="$1"
    src_work="$2"
    mkdir -p "${src_home}" "${src_work}"
    if [ ! -e "${src_home}/.seeded" ]; then
        if [ -d /opt/agent-skel ]; then
            cp -a /opt/agent-skel/. "${src_home}/" 2>/dev/null || true
        elif [ -d /etc/skel ]; then
            cp -a /etc/skel/. "${src_home}/" 2>/dev/null || true
        fi
        mkdir -p "${src_home}/Downloads" "${src_home}/.config/autostart" "${src_home}/.vnc"
        touch "${src_home}/.seeded"
    fi
    chown -R 1000:1000 "${src_home}" "${src_work}"
    mount --bind "${src_work}" /workspace
    mount --bind "${src_home}" /home/agent
}

# Seed and bind-mount /home/agent and /workspace BEFORE starting Xvnc or Xfce.
if [ -b /dev/vdb ] && mount /dev/vdb /run/overlay 2>/dev/null; then
    mkdir -p /run/overlay/tmp
    mount_workspace /run/overlay/home /run/overlay/workspace
else
    mkdir -p /run/fallback/home /run/fallback/workspace
    mount_workspace /run/fallback/home /run/fallback/workspace
fi

# Mount persistent Chromium profile disk (/dev/vdc) at /run/profile unless deferred
# for golden snapshot capture (where kevin-agent mounts /dev/vdc on ReseedAndSync).
PROFILE_DIR="/run/profile"
mkdir -p "${PROFILE_DIR}"
chown 1000:1000 "${PROFILE_DIR}"
if [ -b /dev/vdc ] && [ "${KEVIN_DEFER_PROFILE_MOUNT:-0}" != "1" ]; then
    if mount /dev/vdc "${PROFILE_DIR}" 2>/dev/null; then
        chown 1000:1000 "${PROFILE_DIR}"
    fi
fi

# Bring up loopback and isolated point-to-point TAP interface.
ip link set lo up
if ip link show eth0 >/dev/null 2>&1; then
    ip addr flush dev eth0 || true
    ip addr add 100.64.0.2/30 dev eth0
    ip link set eth0 up
    ip route replace default via 100.64.0.1 dev eth0
    printf 'nameserver 100.64.0.1\n' > /run/kevin/resolv.conf
    mount --bind /run/kevin/resolv.conf /etc/resolv.conf 2>/dev/null || true
fi

WIDTH="${KEVIN_WIDTH:-1280}"
HEIGHT="${KEVIN_HEIGHT:-800}"
export DISPLAY=":1"
export LANG="en_US.UTF-8"
export LC_ALL="en_US.UTF-8"
export HOME="/home/agent"
export KEVIN_CHROMIUM_PROFILE="${PROFILE_DIR}"
export KEVIN_DOWNLOAD_DIR="/home/agent/Downloads"
export KEVIN_WIDTH="${WIDTH}"
export KEVIN_HEIGHT="${HEIGHT}"
export RUSTUP_HOME="/opt/rust/rustup"
export CARGO_HOME="/home/agent/.cargo"
export GOPATH="/home/agent/go"
export GOCACHE="/home/agent/.cache/go-build"
export GOMODCACHE="/home/agent/go/pkg/mod"
export NPM_CONFIG_CACHE="/home/agent/.npm"
export PATH="/home/agent/.cargo/bin:/opt/rust/cargo/bin:/usr/local/go/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"

mkdir -p "${CARGO_HOME}" "${GOPATH}" "${GOCACHE}" "${NPM_CONFIG_CACHE}" /home/agent/Downloads
chown -R 1000:1000 /home/agent /workspace

# Launch Xvnc bound strictly to loopback so only kevin-agent over vsock can reach RFB.
su -s /bin/sh agent -c "Xvnc :1 -geometry ${WIDTH}x${HEIGHT} -depth 24 -localhost yes -SecurityTypes None -rfbport 5900 -AlwaysShared -AcceptPointerEvents -AcceptKeyEvents >/tmp/kevin-logs/xvnc.log 2>&1 &" || true

# Wait up to 15 seconds for X11 display socket.
i=0
while [ ! -S /tmp/.X11-unix/X1 ] && [ "$i" -lt 150 ]; do
    sleep 0.1
    i=$((i + 1))
done

su -s /bin/sh agent -c "DISPLAY=:1 KEVIN_CHROMIUM_PROFILE=${PROFILE_DIR} KEVIN_DOWNLOAD_DIR=/home/agent/Downloads KEVIN_WIDTH=${WIDTH} KEVIN_HEIGHT=${HEIGHT} /usr/local/bin/kevin-launch-chromium >/tmp/kevin-logs/chromium.log 2>&1 &" || true
su -s /bin/sh agent -c "DISPLAY=:1 dbus-launch --exit-with-session startxfce4 >/tmp/kevin-logs/xfce.log 2>&1 &" || true

exec /usr/local/bin/kevin-agent \
  --display ":1" \
  --cdp-addr "127.0.0.1:9222" \
  --vnc-addr "127.0.0.1:5900" \
  --rpc-port 5000 \
  --cdp-port 5001 \
  --vnc-port 5002 \
  --callback-port 5003
