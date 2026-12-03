# moon_minisign

Pure MoonBit implementation of [Minisign](https://jedisct1.github.io/minisign/) (`Ed25519` + `BLAKE2b` + `scrypt`) digital signature library and CLI tool with zero external C runtime dependencies.

See [PROPOSAL.md](./PROPOSAL.md) for the full project proposal and milestone plan.

## Development

```bash
moon check --deny-warn
moon test --target all
```

## Attribution & License

- Specification & reference compatibility: [jedisct1/minisign](https://github.com/jedisct1/minisign) (ISC License)
- This project is licensed under the Apache-2.0 License. See [LICENSE](./LICENSE).
