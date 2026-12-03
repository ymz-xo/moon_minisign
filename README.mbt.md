# moon_minisign

Pure MoonBit implementation of [Minisign](https://jedisct1.github.io/minisign/) (`Ed25519` + `BLAKE2b` + `scrypt`) digital signature library and CLI tool with zero external C runtime dependencies.

## Features (In Progress)

- **Pure MoonBit Cryptographic Primitives**
  - `BLAKE2b` (RFC 7693, 1–64 byte digest, keyed & unkeyed)
  - `Ed25519` (RFC 8032, sign, verify, keypair derivation)
  - `scrypt` (RFC 7914, libsodium `pickparams` compatible secret key encryption/decryption)
  - Strict `Base64` (RFC 4648)
- **Full Minisign Format Compatibility**
  - Public key (`.pub`) parsing & encoding (`Ed`)
  - Secret key (`.key`) encrypted (`Sc` + `B2`) and unencrypted parsing & generation
  - Signature (`.minisig`) legacy (`Ed`) and prehashed (`ED`) signing & verification with trusted comment protection
- **Multi-Target & CLI**
  - Works across `wasm`, `wasm-gc`, `js`, and `native` targets
  - CLI subcommands (`generate`, `sign`, `verify`)

## Development

```bash
moon check --deny-warn
moon test --target all
```

## Attribution & License

- Specification & reference compatibility: [jedisct1/minisign](https://github.com/jedisct1/minisign) (ISC License)
- This project is licensed under the Apache-2.0 License. See [LICENSE](./LICENSE).
