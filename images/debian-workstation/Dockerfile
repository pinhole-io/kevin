# syntax=docker/dockerfile:1.7
# Unified Debian Bookworm workstation image for Kevin Firecracker microVMs.
# Combines Xvnc + Xfce4 + Chromium desktop with full developer toolchains (Node, Go, Rust, Python).
FROM debian:bookworm-slim

ENV DEBIAN_FRONTEND=noninteractive \
    LANG=en_US.UTF-8 \
    LC_ALL=en_US.UTF-8 \
    DISPLAY=:1 \
    RUSTUP_HOME=/opt/rust/rustup \
    CARGO_HOME=/opt/rust/cargo \
    GOPATH=/home/agent/go \
    PATH=/home/agent/.cargo/bin:/opt/rust/cargo/bin:/usr/local/go/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin

RUN apt-get update && apt-get install -y --no-install-recommends \
    build-essential \
    ca-certificates \
    chromium \
    curl \
    dbus-x11 \
    fd-find \
    fonts-dejavu-core \
    fonts-liberation \
    fonts-noto-color-emoji \
    git \
    iproute2 \
    iptables \
    jq \
    libssl-dev \
    locales \
    openssh-client \
    pkg-config \
    procps \
    psmisc \
    python3 \
    python3-pip \
    python3-venv \
    ripgrep \
    tigervnc-common \
    tigervnc-standalone-server \
    tzdata \
    unzip \
    x11-utils \
    xauth \
    xclip \
    xfce4 \
    xfce4-terminal \
    xfonts-base \
    xz-utils \
    zip \
    && sed -i 's/# en_US.UTF-8 UTF-8/en_US.UTF-8 UTF-8/' /etc/locale.gen \
    && locale-gen \
    && ln -sf /usr/bin/fdfind /usr/local/bin/fd \
    && apt-get clean \
    && rm -rf /var/lib/apt/lists/* /tmp/* /var/tmp/*

ARG NODE_VERSION=22.23.5
RUN curl -fsSL -o /tmp/node.tar.xz \
        "https://nodejs.org/dist/v${NODE_VERSION}/node-v${NODE_VERSION}-linux-x64.tar.xz" \
    && tar -xJf /tmp/node.tar.xz -C /usr/local --strip-components=1 \
    && rm /tmp/node.tar.xz \
    && node --version \
    && npm --version

ARG GO_VERSION=1.27.4
RUN curl -fsSL -A kevin-image -o /tmp/go.tgz \
        "https://go.dev/dl/go${GO_VERSION}.linux-amd64.tar.gz" \
    && tar -xzf /tmp/go.tgz -C /usr/local \
    && rm /tmp/go.tgz \
    && /usr/local/go/bin/go version

RUN curl --proto '=https' --tlsv1.2 -fsSL https://sh.rustup.rs -o /tmp/rustup-init.sh \
    && sh /tmp/rustup-init.sh -y --default-toolchain 1.100.1 --profile minimal --component rustfmt,clippy \
    && rm /tmp/rustup-init.sh \
    && chmod -R a+rX /opt/rust \
    && /opt/rust/cargo/bin/rustc --version \
    && /opt/rust/cargo/bin/cargo --version

# Create unprivileged agent user and populate /opt/agent-skel so bind-mounting
# /dev/vdb onto /home/agent at boot preserves .vnc/xstartup, .config/autostart, and Downloads.
RUN groupadd --gid 1000 agent \
    && useradd --uid 1000 --gid 1000 --create-home --shell /bin/bash agent \
    && mkdir -p /opt/agent-skel /workspace /mnt/overlay /mnt/profile /run/kevin \
    && cp -a /etc/skel/. /opt/agent-skel/ 2>/dev/null || true \
    && mkdir -p \
        /opt/agent-skel/Downloads \
        /opt/agent-skel/.config/autostart \
        /opt/agent-skel/.config/chromium \
        /opt/agent-skel/.vnc \
    && printf '#!/bin/sh\nunset SESSION_MANAGER\nunset DBUS_SESSION_BUS_ADDRESS\nexec startxfce4\n' > /opt/agent-skel/.vnc/xstartup \
    && chmod 0755 /opt/agent-skel/.vnc/xstartup \
    && cp -a /opt/agent-skel/. /home/agent/ \
    && chown -R agent:agent /opt/agent-skel /home/agent /workspace /mnt/profile /run/kevin

COPY launch-chromium.sh /usr/local/bin/kevin-launch-chromium
COPY kevin-init.sh /sbin/kevin-init
RUN chmod 0755 /usr/local/bin/kevin-launch-chromium /sbin/kevin-init
