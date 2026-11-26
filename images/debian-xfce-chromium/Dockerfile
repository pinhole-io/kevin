# syntax=docker/dockerfile:1.7
# Pinned Debian Bookworm desktop image for Kevin Firecracker microVMs.
# Builds Xvnc (TigerVNC), Xfce4, Chromium, and xdotool/xclip utilities.
FROM debian:bookworm-slim

ENV DEBIAN_FRONTEND=noninteractive \
    LANG=en_US.UTF-8 \
    LC_ALL=en_US.UTF-8 \
    DISPLAY=:1

RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates \
    chromium \
    dbus-x11 \
    fonts-dejavu-core \
    fonts-liberation \
    fonts-noto-color-emoji \
    iproute2 \
    iptables \
    locales \
    procps \
    psmisc \
    tigervnc-standalone-server \
    tigervnc-common \
    tzdata \
    x11-utils \
    xauth \
    xclip \
    xfce4 \
    xfce4-terminal \
    xfonts-base \
    && sed -i 's/# en_US.UTF-8 UTF-8/en_US.UTF-8 UTF-8/' /etc/locale.gen \
    && locale-gen \
    && apt-get clean \
    && rm -rf /var/lib/apt/lists/* /tmp/* /var/tmp/*

# Create unprivileged desktop user matching Kevin's default guest UID/GID.
RUN groupadd --gid 1000 agent \
    && useradd --uid 1000 --gid 1000 --create-home --shell /bin/bash agent \
    && mkdir -p /home/agent/Downloads /home/agent/.config/chromium /mnt/overlay /mnt/profile /run/kevin \
    && chown -R agent:agent /home/agent /mnt/profile /run/kevin

# Minimal Xfce startup without screen-locker or compositor CPU overhead.
RUN mkdir -p /home/agent/.config/autostart /home/agent/.vnc \
    && printf '#!/bin/sh\nunset SESSION_MANAGER\nunset DBUS_SESSION_BUS_ADDRESS\nexec startxfce4\n' > /home/agent/.vnc/xstartup \
    && chmod 0755 /home/agent/.vnc/xstartup \
    && chown -R agent:agent /home/agent/.config /home/agent/.vnc

COPY launch-chromium.sh /usr/local/bin/kevin-launch-chromium
COPY kevin-init.sh /sbin/kevin-init
RUN chmod 0755 /usr/local/bin/kevin-launch-chromium /sbin/kevin-init
