#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

moon update
moon build --target wasm-gc --release
RAW_WASM="_build/wasm-gc/release/build/cmd/wasm/wasm.wasm"

mkdir -p web

WASM_OPT_FLAGS=(
  -Oz
  --enable-gc
  --enable-reference-types
  --enable-bulk-memory
  --enable-bulk-memory-opt
  --enable-sign-ext
  --enable-nontrapping-float-to-int
  --enable-multivalue
  --enable-mutable-globals
  --enable-tail-call
)

if command -v wasm-opt >/dev/null 2>&1; then
  wasm-opt "${WASM_OPT_FLAGS[@]}" "$RAW_WASM" -o web/moon_minisign.wasm
else
  cp "$RAW_WASM" web/moon_minisign.wasm
fi

ls -lh web/moon_minisign.wasm
