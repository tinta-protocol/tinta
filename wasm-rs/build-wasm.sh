#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")"

TARGET="wasm32-unknown-unknown"
WASM="target/${TARGET}/release/aegis_pq_wasm.wasm"

REPO_ROOT="$(cd .. && pwd)"
RUSTFLAGS="--remap-path-prefix=${REPO_ROOT}=/src" cargo build --release --target "${TARGET}"

if ! command -v wasm-opt >/dev/null 2>&1; then
  SIZE=$(wc -c < "${WASM}" | tr -d '[:space:]')
  echo "wasm-opt not installed; skipping optional size optimization."
else
  echo "wasm-opt detected; running -Oz --strip-debug..."
  if wasm-opt -Oz --strip-debug "${WASM}" -o "${WASM}.opt" 2>/dev/null; then
    mv "${WASM}.opt" "${WASM}"
  else
    rm -f "${WASM}.opt"
    echo "wasm-opt failed on this artifact; keeping unoptimized build." >&2
  fi
  SIZE=$(wc -c < "${WASM}" | tr -d '[:space:]')
fi

KB=$(awk -v b="${SIZE}" 'BEGIN { printf "%.1f", b / 1024.0 }')
echo "Built ${WASM}"
echo "WASM size: ${SIZE} bytes (${KB} KB)"
