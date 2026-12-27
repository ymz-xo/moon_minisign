# `ymz-xo/moon_minisign/cmd/wasm`

Zero-import WebAssembly GC (`wasm-gc`) foreign library bridge for `ymz-xo/moon_minisign`.

Compiling with `moon build --target wasm-gc --release` produces a standalone ~50 KiB `wasm.wasm` binary with **zero host imports** (`WebAssembly.instantiate(bytes, {})`), exposing streaming Minisign signing, verification, multi-maintainer keyring lookup, key generation, public key recovery, and scrypt passphrase rotation directly to browsers and Node.js.

## Build & Verify

```bash
bash scripts/build-web.sh
node scripts/verify-web-wasm.mjs
```
