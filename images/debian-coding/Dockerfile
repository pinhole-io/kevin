# syntax=docker/dockerfile:1.7
# Headless Debian coding image for Kevin Firecracker microVMs.
# Toolchains live on the read-only rootfs. Session writes go to /dev/vdb.
FROM debian:bookworm-slim

ENV DEBIAN_FRONTEND=noninteractive \
    LANG=en_US.UTF-8 \
    LC_ALL=en_US.UTF-8 \
    RUSTUP_HOME=/opt/rust/rustup \
    CARGO_HOME=/opt/rust/cargo

RUN apt-get update && apt-get install -y --no-install-recommends \
    build-essential \
    ca-certificates \
    curl \
    fd-find \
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
    tzdata \
    unzip \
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

RUN groupadd --gid 1000 agent \
    && useradd --uid 1000 --gid 1000 --create-home --shell /bin/sh agent \
    && mkdir -p /workspace /run/kevin \
    && chown -R agent:agent /home/agent /workspace

COPY kevin-init.sh /sbin/kevin-init
RUN chmod 0755 /sbin/kevin-init
