# moon_minisign

[![CI](https://github.com/ymz-xo/moon_minisign/actions/workflows/stable_check.yml/badge.svg)](https://github.com/ymz-xo/moon_minisign/actions/workflows/stable_check.yml)

A pure MoonBit implementation of **[Minisign](https://jedisct1.github.io/minisign/)** (`Ed25519` + `BLAKE2b` + `scrypt`) digital signature library, CLI tool, and **zero-import WebAssembly (`wasm-gc`) Browser Studio** — **100% byte-for-byte interoperable** with official `jedisct1/minisign 0.12`, with zero external C runtime dependencies.

- **Live Browser `wasm-gc` Studio**: [https://ymz-xo.github.io/moon_minisign/](https://ymz-xo.github.io/moon_minisign/) (~50 KiB `wasm-gc` binary, 0 host imports, 100% client-side)
- **Package Registry**: [ymz-xo/moon_minisign on mooncakes.io](https://mooncakes.io/docs/ymz-xo/moon_minisign)

[中文说明](#中文说明) | [Browser Studio](#browser-wasm-gc-studio) | [Quick Start](#quick-start) | [CLI Usage](#cli-usage) | [Runnable Example](#runnable-example) | [Benchmarks](#benchmarks) | [Architecture](./ARCHITECTURE.md) | [Verification Report](#verification--differential-testing)

---

## Features

- **100% Pure MoonBit Cryptographic Core** (`internal/*`, zero C FFI):
  - `internal/base64`: Strict RFC 4648 Base64 codec (rejects malformed & non-canonical padding)
  - `internal/blake2b`: RFC 7693 BLAKE2b streaming & one-shot hash (1–64 bytes, keyed & unkeyed)
  - `internal/ed25519`: FIPS 180-4 SHA-512 + RFC 8032 Ed25519 with strict canonical `S < L` and point-encoding checks
  - `internal/scrypt`: FIPS 180-4 SHA-256 + HMAC-SHA256 + PBKDF2 + RFC 7914 scrypt + exact libsodium `pickparams` mapping
- **Full Minisign Format Compatibility**:
  - `.pub` public key box, single-line Base64 (`Ed`), and multi-maintainer keyring text parsing (`PublicKey::from_keyring_text`)
  - `.key` secret key encrypted (`Sc` + `B2` with BLAKE2b-256 checksum), unencrypted (`-W`), and in-place passphrase rotation (`SecretKey::reencrypt`)
  - `.minisig` prehashed (`ED`, BLAKE2b-512) and legacy (`Ed`) signing & verification with trusted comment protection
  - Streaming chunked `PrehashSigner`, `PrehashVerifier`, and `PrehashVerifier::verify_with_keyring`
  - Wildcard zero key ID, CRLF/LF line endings, and UTF-8 trusted comments
- **Cross-Target**: Verified on `wasm`, `wasm-gc`, `js`, and `native` (via CI).

---

## Browser `wasm-gc` Studio

Try `moon_minisign` directly in your browser at **[https://ymz-xo.github.io/moon_minisign/](https://ymz-xo.github.io/moon_minisign/)** — no installation and zero server uploads.

The `web/` playground loads the compiled MoonBit `wasm-gc` foreign library (`cmd/wasm` -> `web/moon_minisign.wasm`, **~50 KiB**, **0 host imports**, instantiated via `WebAssembly.instantiate(bytes, {})`) and supports:

- **Verify Signature**: Preloaded with an official `jedisct1/minisign 0.12` vector, chunked 64 KiB streaming verification of dropped local files, multi-maintainer keyring mode, and one-click payload/comment tamper simulation.
- **Sign File / Text**: Streamed `ED` prehashed or `Ed` legacy signing with encrypted (`Sc+B2`) or unencrypted (`-W`) `.key` files and one-click `.minisig` export.
- **Generate Keypair & Key Tools**: Web Crypto CSPRNG key generation (`libsodium` interactive scrypt compatible with `minisign 0.12 -S`), public key recovery (`-R`), passphrase rotation (`-C`), and wire inspector.

```bash
# Rebuild and verify the zero-import wasm-gc binary locally
bash scripts/build-web.sh
node scripts/verify-web-wasm.mjs

# Serve locally at http://localhost:8765
python3 -m http.server 8765 -d web
```

---

## Quick Start

Add the module to your MoonBit project:

```bash
moon add ymz-xo/moon_minisign
```

### Library Example (Sign, Verify & Streaming Keyring)

```moonbit
fn verify_release() -> Unit raise @moon_minisign.MinisignError {
  let sk = @moon_minisign.SecretKey::generate()
  let pk = sk.public_key()
  let data = b"release artifact payload"

  let sig = sk.sign(
    data,
    prehashed=true,
    trusted_comment="timestamp:1764720000\tfile:app.tar.gz",
  )

  let verified_comment = @moon_minisign.verify_with_base64_pk(
    pk.to_base64(),
    sig.to_box(),
    data,
    allow_legacy=false,
  )
  println("Verified: \{verified_comment}")

  // Streaming chunked verification against a multi-maintainer keyring
  let ring = @moon_minisign.PublicKey::from_keyring_text(pk.to_box())
  let verifier = @moon_minisign.PrehashVerifier::new()
  verifier.update(b"release artifact ")
  verifier.update(b"payload")
  let (matched_pk, stream_tc) = verifier.verify_with_keyring(ring, sig)
  println("Matched key \{matched_pk.key_id_hex()}: \{stream_tc}")
}
```

---

## Runnable Example

Run the bundled cross-target example (`examples/release_workflow`) demonstrating all three production scenarios (streaming release verification, multi-maintainer keyring & passphrase rotation, and zero-dependency Base64 verification):

```bash
moon run --target wasm-gc examples/release_workflow
moon run --target js examples/release_workflow
```

---

## CLI Usage

Run directly from the repository with `moon run`:

```bash
# 1. Generate a password-encrypted keypair (or pass -W for unencrypted)
moon run --target js cmd/main -- generate -p minisign.pub -s minisign.key --password "your-passphrase"

# 2. Sign a file (prehashed ED mode by default; pass -l for legacy Ed mode)
moon run --target js cmd/main -- sign -m release.tar.gz -s minisign.key --password "your-passphrase" -t "file:release.tar.gz"

# 3. Verify using a .pub file, single-line Base64 public key (-P), or multi-maintainer --keyring
moon run --target js cmd/main -- verify -m release.tar.gz -p minisign.pub
moon run --target js cmd/main -- verify -m release.tar.gz -P RWRy34ci4h0xbRCGEeQs6GjIMTrSVR8Lp/IwY8Kyk0H3AdJeo7ukkMVc
moon run --target js cmd/main -- verify -m release.tar.gz --keyring maintainers.pub -Q

# 4. Recreate .pub from .key or rotate secret key passphrase
moon run --target js cmd/main -- recreate-pub -s minisign.key -p recovered.pub --password "your-passphrase"
moon run --target js cmd/main -- change-password -s minisign.key --password "your-passphrase" --new-password "new-passphrase"

# 5. Official minisign short-flag mode (-G, -S, -V, -R, -C, -H, -Q, -q)
moon run --target js cmd/main -- -V -H -Q -m release.tar.gz -p minisign.pub

# 6. Inspect a signature or public key file
moon run --target js cmd/main -- inspect-sig release.tar.gz.minisig
moon run --target js cmd/main -- inspect-pub minisign.pub
```

---

## Benchmarks

Measured locally with `moon bench --release` (`moon 0.1.20261126`, pure MoonBit with zero C FFI):

| Benchmark | `wasm-gc --release` (mean) | `js --release` (mean) |
| :--- | ---: | ---: |
| `BLAKE2b-512 (64 KiB)` | `514.53 µs` | `21.01 ms` |
| `Minisign prehashed sign (4 KiB)` | `12.12 ms` | `164.88 ms` |
| `Minisign prehashed verify (4 KiB)` | `11.84 ms` | `157.60 ms` |
| `Streaming PrehashVerifier (64 KiB, 4 KiB chunks)` | `14.82 ms` | `167.90 ms` |
| `SecretKey scrypt encrypt + decrypt (opslimit=32768, 1 MiB)` | `21.41 ms` | `104.53 ms` |

Reproduce on your machine:

```bash
moon bench --target wasm-gc --release
moon bench --target js --release
```

---

## Verification & Differential Testing

Every cryptographic primitive and protocol layer is verified against official standards and live `jedisct1/minisign 0.12` binaries:

| Component | Standard / Reference | Verified Coverage |
| :--- | :--- | :--- |
| `internal/base64` | RFC 4648 | All standard vectors + non-canonical padding rejection |
| `internal/blake2b` | RFC 7693 | BLAKE2b-512 / BLAKE2b-256 vectors + streaming + multi-block + keyed |
| `internal/ed25519` | FIPS 180-4 & RFC 8032 §7.1 | SHA-512 NIST vectors + Ed25519 Vectors 1–3 + malleability (`S >= L`) rejection |
| `internal/scrypt` | RFC 7914 §12 & libsodium | SHA-256, HMAC-SHA256, scrypt Vectors 1–3 + `pickparams` interactive/sensitive presets |
| `moon_minisign` | `jedisct1/minisign 0.12` | Bidirectional byte-for-byte interop, streaming keyring, passphrase rotation, boundary & bit-flip regression tests, and CLI E2E tests |

Run all checks locally:

```bash
moon check --deny-warn
moon fmt
moon test --target wasm
moon test --target wasm-gc
moon test --target js
moon run --target wasm-gc examples/release_workflow
```

---

## 中文说明

`moon_minisign` 是使用纯 MoonBit 实现的 [Minisign](https://jedisct1.github.io/minisign/) 数字签名与验证基础库及 CLI 工具，零外部 C 运行时依赖，支持 `wasm` / `wasm-gc` / `js` / `native` 多后端：

- **纯 MoonBit 密码学底层**：完整实现了严格 Base64（RFC 4648）、BLAKE2b（RFC 7693）、SHA-512 与 Ed25519（RFC 8032，强制校验规范标量 `S < L` 防延展攻击）、SHA-256 / HMAC / scrypt（RFC 7914 及 libsodium `pickparams` 兼容映射）。
- **与官方 `minisign 0.12` 双向字节级兼容**：
  - 官方 `minisign 0.12` 生成的 `.pub`、`.key` 与 `.minisig`（Prehashed `ED` 与 Legacy `Ed`）均可被本库直接解析和验证，重新签名输出逐字节完全一致；
  - 本库使用 `scrypt` 加密生成的 `.key` 可直接被官方 `minisign 0.12 -S` 输入口令解密并完成签名。
- **生产级特性与 CLI**：支持大文件分块流式签名/验签（`PrehashSigner` / `PrehashVerifier`）、多维护者公钥环解析与流式验签（`PublicKey::from_keyring_text` / `verify_with_keyring`）、私钥口令轮换（`SecretKey::reencrypt`），以及完整 CLI 子命令与官方短参数兼容（`-G` / `-S` / `-V` / `-R` / `-C` / `-H` / `-Q` / `-q` / `--keyring`）。
- **可运行示例与性能基准**：内置跨目标示例 `examples/release_workflow` 与 `moon bench` 性能基准测试套件，详见 [CHANGELOG.md](./CHANGELOG.md)。

## Attribution & License

- Original MoonBit source code in this repository is licensed under the **Apache-2.0 License**. See [LICENSE](./LICENSE).
- `libsodium_pickparams` in `internal/scrypt/scrypt.mbt` is ported from [jedisct1/libsodium](https://github.com/jedisct1/libsodium) (`src/libsodium/crypto_pwhash/scryptsalsa208sha256/pwhash_scryptsalsa208sha256.c`, Copyright (c) 2013-2026 Frank Denis, **ISC License**).
- Minisign file format specification and differential test compatibility reference [jedisct1/minisign](https://github.com/jedisct1/minisign) (Copyright (c) 2015-2026 Frank Denis, **ISC License**).
- 16-limb `GF(2^255-19)` field arithmetic and scalar reduction in `internal/ed25519/ed25519.mbt` are adapted from [TweetNaCl](https://tweetnacl.cr.yp.to/) (**Public Domain**).
- Full third-party copyright and license notices are distributed in [THIRD_PARTY_NOTICES](./THIRD_PARTY_NOTICES).
