# Architecture, Engineering Trade-offs & Differential Verification Notes

本文档说明 `ymz-xo/moon_minisign` 的分层架构设计、关键技术取舍、通过差分测试发现并修复的真实协议边界细节，以及明确的工程范围边界。

---

## 1. Layered Module Architecture

`moon_minisign` is structured as a zero-FFI pure MoonBit stack targeting `wasm`, `wasm-gc`, `js`, and `native` uniformly:

```text
ymz-xo/moon_minisign
├── internal/
│   ├── base64/     # Strict RFC 4648 Base64 codec (rejects non-canonical padding & illegal chars)
│   ├── blake2b/    # RFC 7693 BLAKE2b (1–64 byte output, keyed & unkeyed, streaming Hasher)
│   ├── ed25519/    # FIPS 180-4 SHA-512 + RFC 8032 Ed25519 (16-limb GF(2^255-19), canonical S < L)
│   └── scrypt/     # FIPS 180-4 SHA-256 + HMAC-SHA256 + PBKDF2 + RFC 7914 scrypt + libsodium pickparams
├── Root library    # PublicKey, SecretKey, Signature, PrehashSigner, PrehashVerifier, Keyring, reencrypt
├── cmd/main/       # Cross-target CLI (subcommands + official minisign 0.12 -G/-S/-V/-R/-C/-Q flags)
├── cmd/wasm/       # Zero-import wasm-gc foreign library (~50 KiB binary, 0 host imports) for Web Studio
├── examples/       # Pure in-memory cross-target release_workflow demo
└── web/            # Standalone 100% client-side Browser wasm-gc Studio (deployed via GitHub Pages)
```

All cryptographic primitives live under `internal/` so downstream consumers depend only on the small, audited public surface in `pkg.generated.mbti` without coupling to internal field arithmetic or KDF helpers.

---

## 2. Key Technical Choices

1. **Zero C FFI for True Multi-Target Portability**:
   - Instead of wrapping `libsodium` via C FFI (which breaks `wasm`, `wasm-gc`, and browser/Node.js `js` targets), every primitive (`SHA-512`, `Ed25519`, `BLAKE2b`, `SHA-256`, `scrypt`) is implemented directly in MoonBit.
   - As measured in `moon bench --release`, compiling to `wasm-gc` achieves `514.53 µs` for 64 KiB `BLAKE2b-512` (~124 MiB/s) and `11.84 ms` for full prehashed verification without native bindings.
2. **RFC 8032 Canonical Signature Enforcement (`S < L`)**:
   - Ed25519 verification explicitly validates that the signature scalar $S$ is strictly less than the subgroup order $L$ (`RFC 8032 §5.1.7`), preventing signature malleability attacks that naive TweetNaCl ports miss.
3. **Exact `libsodium` `pickparams` Compatibility**:
   - Official `minisign` stores `(opslimit, memlimit)` in `.key` files rather than `(N, r, p)`. `internal/scrypt` ports `libsodium`'s `pickparams` mapping (with full Frank Denis copyright and ISC license attribution in source and `THIRD_PARTY_NOTICES`), ensuring `.key` files encrypted by `moon_minisign` can be decrypted directly by official `minisign 0.12 -S`.
4. **Constant-Time Equality & Target-Scoped I/O**:
   - Checksum (`BLAKE2b-256`) and Key ID comparisons use `constant_time_eq`.
   - Core library APIs (`from_seed`, `PrehashSigner`, `PrehashVerifier`, `verify_with_keyring`) are 100% pure in-memory and pass across `wasm`, `wasm-gc`, `js`, and `native`. Target-dependent OS RNG + filesystem CLI end-to-end tests are isolated into `cmd/main/main_e2e_wbtest.mbt` (`options(targets: ["js", "native"])`) because WASI `wasm-gc` sandboxes `@env.rand` and host filesystem writes.

---

## 3. Real Protocol Quirks Caught by Differential Verification

During live bidirectional interoperability testing against official `jedisct1/minisign 0.12`, our differential harness (`differential_test.mbt`) caught and locked down three non-obvious protocol behaviors:

1. **Unencrypted (`-W`) `.key` Checksum Slot Is All-Zero in `minisign 0.12`**:
   - Although the encrypted `.key` layout computes `BLAKE2b-256("Ed" || key_id || seed || public_key)` into bytes `72..104`, official `minisign 0.12 -G -W` writes 32 zero bytes in that slot.
   - `SecretKey::from_box` accepts either 32 zero bytes or a valid BLAKE2b-256 checksum on unencrypted keys (while always enforcing the checksum on `Sc`-encrypted keys), and `SecretKey::to_box_unencrypted()` emits 32 zero bytes to match official `minisign 0.12` byte-for-byte.
2. **Little-Endian Key ID Display vs. Raw Wire Order**:
   - The 8-byte Key ID is stored in raw byte order in `.pub`, `.key`, and `.minisig` payloads, whereas Minisign displays `key_id_hex()` as a 64-bit little-endian uppercase hex integer (verified against `jedisct1`'s published public key `RWQf6LRCGA9i53mlYecO4IzT51TGPpvWucNSCh1CBM0QTaLn73Y7GFO3` → `E7620F1842B4E81F`).
3. **Global Signature Binding & Wildcard Key IDs**:
   - The global signature covers raw `signature[64] || utf8(trusted_comment)` (excluding the `"trusted comment: "` prefix), and an all-zero 8-byte Key ID on a public key acts as a wildcard key ID.

---

## 4. Scope & Known Boundaries

- **Delivered Scope**: Full Minisign `0.12` `.pub` / `.key` (`Sc`+`B2` & `-W`) / `.minisig` (`ED` & `Ed`) compatibility, streaming prehash signing/verification, multi-maintainer keyring parsing & verification, passphrase rotation, cross-target CLI, RFC test vectors, differential tests, benchmarks, and `mooncakes.io` publication.
- **Explicit Non-Goals / Boundaries**:
  - **Interactive TTY password echo suppression**: MoonBit's cross-target standard library does not expose POSIX `termios` / Windows console echo-off uniformly across `js`/`wasm`/`native`, so the CLI accepts `--password` / `--new-password` explicitly for deterministic cross-target automation.
  - **Hardware side-channel hardening**: Pure high-level runtimes (`js` V8 JIT / `wasm` engines) cannot guarantee hardware-level constant-time instruction scheduling or memory zeroization after GC; for high-security HSM/key-custody environments, pair with OS-level isolation.
