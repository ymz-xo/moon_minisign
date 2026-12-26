# `ymz-xo/moon_minisign/cmd/main`

Cross-target **Minisign 0.12-compatible CLI** implemented in pure MoonBit (zero external C runtime dependencies).

## Supported Subcommands

- `generate`: Generate an Ed25519 keypair (`.pub` + scrypt-encrypted or `-W` unencrypted `.key`).
- `sign`: Sign a file in prehashed (`ED`, BLAKE2b-512, default) or legacy (`Ed`, `-l`) mode with trusted and untrusted comments.
- `verify`: Verify a `.minisig` signature using a `.pub` file (`-p`), a single-line Base64 public key (`-P`), or a multi-maintainer keyring file (`--keyring`).
- `recreate-pub`: Recover a `.pub` public key box from an encrypted or unencrypted `.key` secret key.
- `change-password`: Rotate, add, or strip (`-W`) the scrypt passphrase of an existing `.key` file without changing the underlying Ed25519 keypair.
- `inspect-sig` / `inspect-pub`: Inspect algorithm, Key ID, and comments of `.minisig` or `.pub` files.

## Official `minisign 0.12` Short-Flag Compatibility

In addition to subcommands, this CLI supports standard `minisign` short action flags:

- `-G`: Generate keypair (defaults: `-p minisign.pub -s minisign.key`)
- `-S`: Sign file (`-m <file> -s <sec> [-x <sig>] [-H | -l]`)
- `-V`: Verify signature (`-m <file> (-p <pub> | -P <b64> | --keyring <file>) [-H] [-Q] [-q]`)
- `-R`: Recreate `.pub` from `.key`
- `-C`: Change or remove secret key passphrase
- `-H`: Require prehashed (`ED`) signature on verify / emit prehashed on sign
- `-Q`: Print only the verified trusted comment on stdout
- `-q`: Quiet mode (no stdout on success)
- `-v` / `--version`: Print version information

## Quick Usage

```bash
# Generate a password-encrypted keypair
moon run --target js cmd/main -- -G -p minisign.pub -s minisign.key --password "your-passphrase"

# Sign a release artifact
moon run --target js cmd/main -- -S -H -m release.tar.gz -s minisign.key --password "your-passphrase" -t "file:release.tar.gz"

# Verify and print only the trusted comment (-Q)
moon run --target js cmd/main -- -V -H -Q -m release.tar.gz -p minisign.pub

# Verify against a multi-maintainer keyring file
moon run --target js cmd/main -- verify -m release.tar.gz --keyring maintainers.pub -Q
```
