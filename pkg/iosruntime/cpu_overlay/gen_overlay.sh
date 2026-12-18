#!/usr/bin/env bash
# Generates a `go build -overlay=<out.json>` file enabling ARMv8 hardware crypto
# (AES-GCM, PMULL, SHA-1, SHA-256, SHA-512, SHA-3, CRC32, ATOMICS) on GOOS=ios GOARCH=arm64
# in Go stdlib internal/cpu. (Note: Go forbids -overlay targets beneath GOMODCACHE;
# module-level cpu packages such as github.com/metacubex/cpu must use go.mod replace.)
set -euo pipefail

OUT="${1:?usage: gen_overlay.sh <output-overlay.json> [module-dir]}"
MOD_DIR="${2:-$(cd "$(dirname "$0")/../../.." && pwd)}"
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
OVERLAY_SRC="$SCRIPT_DIR/cpu_arm64_ios.go"

GOROOT="$(cd "$MOD_DIR" && go env GOROOT)"
STD_TARGET="$GOROOT/src/internal/cpu/cpu_arm64_other.go"

if [[ ! -f "$STD_TARGET" ]]; then
  echo "error: missing $STD_TARGET" >&2
  exit 1
fi

mkdir -p "$(dirname "$OUT")"

python3 - "$OUT" "$OVERLAY_SRC" "$STD_TARGET" <<'PY'
import json, sys

out_path, src, std_target = sys.argv[1:4]
with open(out_path, "w", encoding="utf-8") as f:
    json.dump({"Replace": {std_target: src}}, f, indent=2)
    f.write("\n")
PY
