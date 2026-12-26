# `ymz-xo/moon_minisign/examples/release_workflow`

Self-contained, pure in-memory runnable example demonstrating all three end-to-end production scenarios of `moon_minisign` across `wasm`, `wasm-gc`, `js`, and `native` targets without requiring filesystem permissions or external C libraries.

## Demonstrated Scenarios

1. **Streaming Release Tarball Signing & Verification**: Signs a multi-chunk release archive incrementally with `PrehashSigner` (BLAKE2b-512 `ED` mode + trusted comment), verifies it via `PrehashVerifier`, and confirms modified mirror chunks are rejected with `InvalidSignature`.
2. **Multi-Maintainer Keyring Verification & Key Passphrase Rotation**: Parses a multi-maintainer keyring text containing both 2-line `.pub` boxes and bare Base64 keys (`PublicKey::from_keyring_text`), verifies a streamed archive against the keyring (`PrehashVerifier::verify_with_keyring`), and rotates a maintainer's scrypt passphrase via `SecretKey::reencrypt` while preserving the Key ID.
3. **Zero-Dependency Wasm/JS Single-Line Base64 Verification**: Verifies a signed manifest in memory using an embedded Base64 public key (`verify_with_base64_pk(..., allow_legacy=false)`).

## Running the Example

```bash
moon run --target wasm-gc examples/release_workflow
moon run --target wasm examples/release_workflow
moon run --target js examples/release_workflow
```
