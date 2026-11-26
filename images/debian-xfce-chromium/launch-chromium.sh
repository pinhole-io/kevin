#!/bin/sh
set -eu

# Tuned Chromium launch wrapper for software rendering (SwiftShader) under Firecracker.
# Flags minimize idle CPU while keeping CDP reachable on guest localhost:9222.
USER_DATA_DIR="${KEVIN_CHROMIUM_PROFILE:-/home/agent/.config/chromium}"
DOWNLOAD_DIR="${KEVIN_DOWNLOAD_DIR:-/home/agent/Downloads}"
CDP_PORT="${KEVIN_CDP_PORT:-9222}"
START_URL="${KEVIN_START_URL:-about:blank}"
WIDTH="${KEVIN_WIDTH:-1280}"
HEIGHT="${KEVIN_HEIGHT:-800}"

mkdir -p "${USER_DATA_DIR}" "${DOWNLOAD_DIR}"

exec chromium \
  --no-sandbox \
  --disable-dev-shm-usage \
  --disable-gpu-sandbox \
  --use-gl=angle \
  --use-angle=swiftshader \
  --enable-unsafe-swiftshader \
  --disable-features=VaapiVideoDecoder,Translate,MediaRouter,OptimizationHints \
  --disable-background-networking \
  --disable-background-timer-throttling \
  --disable-renderer-backgrounding \
  --disable-client-side-phishing-detection \
  --disable-default-apps \
  --disable-sync \
  --metrics-recording-only \
  --no-first-run \
  --no-default-browser-check \
  --password-store=basic \
  --use-mock-keychain \
  --window-position=0,0 \
  --window-size="${WIDTH},${HEIGHT}" \
  --user-data-dir="${USER_DATA_DIR}" \
  --remote-debugging-address=127.0.0.1 \
  --remote-debugging-port="${CDP_PORT}" \
  "${START_URL}"
