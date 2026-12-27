# Changelog

All notable changes to `ymz-xo/moon_minisign` are documented in this file.

## [0.3.0] - 2026-12-27

### Added
- **Zero-Import Browser `wasm-gc` Library (`cmd/wasm`)**: Compiles the full Minisign stack (`Ed25519` + `BLAKE2b` + `scrypt` + streaming keyring) into a **~50 KiB** `wasm-gc` binary with **0 host imports** (`WebAssembly.instantiate(bytes, {})`), verified automatically in Node.js (`scripts/verify-web-wasm.mjs`).
- **Interactive Browser `wasm-gc` Studio (`web/`)**: 100% client-side Web UI for streaming file verification, tamper simulation, file signing, Web Crypto CSPRNG keypair generation, public key recovery (`-R`), passphrase rotation (`-C`), and wire format inspection, deployed via `.github/workflows/pages.yml`.
- **Coverage & Packaging Hardening**: Added `coverage_test.mbt` covering error branches and accessors (100% coverage on `keyring.mbt`; near-100% on core protocol files) and `.moonignore` to keep published `mooncakes.io` archives lean and clean.

### Removed
- Removed untouched `moon new` boilerplate `AGENTS.md` template.

## [0.2.1] - 2026-12-26

### Added
- Package-level documentation (`cmd/main/README.md` and `examples/release_workflow/README.md`) so `mooncakes.io` renders complete package summaries for all executable subpackages.
- `ARCHITECTURE.md` documenting layered design, technical trade-offs, protocol quirks caught by live `minisign 0.12` differential testing, and explicit scope boundaries.

### Changed
- Verified compatibility against the latest December 2026 MoonBit toolchain (`moon check --deny-warn`, `moon fmt`, `moon test` across `wasm`, `wasm-gc`, `js`, and `native` via CI).

## [0.2.0] - 2026-12-06

### Added
- **Streaming Keyring Verification**: `PrehashVerifier::verify_with_keyring` finalizes the BLAKE2b-512 digest once and verifies a prehashed (`ED`) signature against a multi-maintainer public key ring, handling key-ID collisions cleanly.
- **Keyring File Parser**: `PublicKey::from_keyring_text` parses multi-key text files containing interleaved 2-line `.pub` boxes, standalone single-line Base64 public keys, blank lines, and `#` comments.
- **Full `minisign 0.12` CLI Compatibility**:
  - New subcommands `recreate-pub` (`-R`) and `change-password` (`-C`).
  - Multi-key verification via `--keyring <file>`.
  - Official short-flag mode (`-G`, `-S`, `-V`, `-R`, `-C`, `-H`, `-Q`, `-q`, `-v` / `--version`).
  - End-to-end whitebox CLI test suite (`cmd/main/main_wbtest.mbt` & `cmd/main/main_e2e_wbtest.mbt`).
- **Runnable Cross-Target Example**: Added `examples/release_workflow` demonstrating streaming release verification, multi-maintainer keyring + passphrase rotation, and zero-dependency Wasm/JS verification.
- **Performance Benchmark Suite**: Added `moon_minisign_bench_test.mbt` (`moon bench`) covering BLAKE2b-512, Ed25519 sign/verify, streaming verification, and scrypt key encryption/decryption.
- **Executable README Doctests**: Enabled compiler-verified doctests in `README.mbt.md`.

### Changed
- Upgraded GitHub Actions CI (`stable_check.yml`) to execute `examples/release_workflow` across targets and validate `moon package --list`.

## [0.1.0] - 2026-12-03

### Added
- Pure MoonBit cryptographic primitives (`internal/base64`, `internal/blake2b`, `internal/ed25519`, `internal/scrypt`) with zero C FFI dependencies.
- Full Minisign `.pub`, `.key` (scrypt-encrypted `Sc`+`B2` and unencrypted `-W`), and `.minisig` (`ED` prehashed and `Ed` legacy) codec, signing, and verification.
- Streaming `PrehashSigner` / `PrehashVerifier`, multi-key `verify_with_keyring`, and `SecretKey::reencrypt`.
- Cross-target CLI (`generate`, `sign`, `verify`, `inspect-sig`, `inspect-pub`).
- Verified bidirectional byte-for-byte interoperability against official `jedisct1/minisign 0.12`.
- Complete third-party copyright and ISC/Public Domain notices (`THIRD_PARTY_NOTICES` and inline attribution headers).
