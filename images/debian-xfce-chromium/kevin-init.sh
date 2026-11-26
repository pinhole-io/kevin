#!/bin/sh
set -eu

# Guest PID 1 bootstrap for Kevin microVMs.
# Rootfs is mounted read-only. Writable state lives on tmpfs (/run, /tmp) and
# optional virtio disks (/dev/vdb overlay, /dev/vdc profile).

mount -t proc proc /proc 2>/dev/null || true
mount -t sysfs sysfs /sys 2>/dev/null || true
mount -t devtmpfs devtmpfs /dev 2>/dev/null || true
mkdir -p /dev/pts /dev/shm /run /tmp
mount -t devpts devpts /dev/pts 2>/dev/null || true
mount -t tmpfs tmpfs /dev/shm 2>/dev/null || true
mount -t tmpfs tmpfs /run 2>/dev/null || true
mount -t tmpfs tmpfs /tmp 2>/dev/null || true

mkdir -p /run/kevin /run/overlay /run/profile /tmp/kevin-logs
chmod 1777 /tmp/kevin-logs
hostname kevin-vm

# Mount writable per-session overlay if /dev/vdb is attached and formatted.
if [ -b /dev/vdb ]; then
    if mount /dev/vdb /run/overlay 2>/dev/null; then
        mkdir -p /run/overlay/home /run/overlay/tmp
        chown 1000:1000 /run/overlay/home
    fi
fi

# Chromium must have a writable user-data directory.
# /home/agent is on the read-only rootfs. Use the profile disk when it is
# attached. Otherwise use tmpfs at /run/profile.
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
    # Root is read-only; keep resolv.conf on tmpfs and bind-mount it.
    printf 'nameserver 100.64.0.1\n' > /run/kevin/resolv.conf
    mount --bind /run/kevin/resolv.conf /etc/resolv.conf 2>/dev/null || true
fi

WIDTH="${KEVIN_WIDTH:-1280}"
HEIGHT="${KEVIN_HEIGHT:-800}"
export DISPLAY=":1"
export HOME="/home/agent"
export KEVIN_CHROMIUM_PROFILE="${PROFILE_DIR}"
export KEVIN_WIDTH="${WIDTH}"
export KEVIN_HEIGHT="${HEIGHT}"

# Launch Xvnc bound strictly to loopback so only kevin-agent over vsock can reach RFB.
# Logs go under /tmp/kevin-logs (tmpfs, mode 1777) so the agent user can write them.
su -s /bin/sh agent -c "Xvnc :1 -geometry ${WIDTH}x${HEIGHT} -depth 24 -localhost yes -SecurityTypes None -rfbport 5900 -AlwaysShared -AcceptPointerEvents -AcceptKeyEvents >/tmp/kevin-logs/xvnc.log 2>&1 &" || true

# Wait up to 15 seconds for X11 display socket.
i=0
while [ ! -S /tmp/.X11-unix/X1 ] && [ "$i" -lt 150 ]; do
    sleep 0.1
    i=$((i + 1))
done

# Chromium first. CDP does not need a window manager, and Xfce competes for CPU.
su -s /bin/sh agent -c "DISPLAY=:1 KEVIN_CHROMIUM_PROFILE=${PROFILE_DIR} KEVIN_WIDTH=${WIDTH} KEVIN_HEIGHT=${HEIGHT} /usr/local/bin/kevin-launch-chromium >/tmp/kevin-logs/chromium.log 2>&1 &" || true
su -s /bin/sh agent -c "DISPLAY=:1 dbus-launch --exit-with-session startxfce4 >/tmp/kevin-logs/xfce.log 2>&1 &" || true

exec /usr/local/bin/kevin-agent \
  --display ":1" \
  --cdp-addr "127.0.0.1:9222" \
  --vnc-addr "127.0.0.1:5900" \
  --rpc-port 5000 \
  --cdp-port 5001 \
  --vnc-port 5002 \
  --callback-port 5003
