#!/usr/bin/env bash
# Fail when a Rust source file exceeds MAX_LINES physical lines.
set -euo pipefail

MAX_LINES="${MAX_LINES:-500}"
ROOT="${1:-.}"

if [[ ! -d "$ROOT" ]]; then
  echo "check-max-lines: not a directory: $ROOT" >&2
  exit 2
fi

fail=0
while IFS= read -r -d '' file; do
  lines=$(wc -l < "$file")
  if (( lines > MAX_LINES )); then
    printf '%s: %s lines (max %s)\n' "$file" "$lines" "$MAX_LINES"
    fail=1
  fi
done < <(find "$ROOT" -type f -name '*.rs' \
  ! -path '*/target/*' \
  ! -path '*/.git/*' \
  ! -path '*/vendor/*' \
  -print0)

if (( fail )); then
  echo "check-max-lines: one or more files exceed ${MAX_LINES} lines" >&2
  exit 1
fi
