# Contributing to `signal-turn`

Contributions, bug reports, and pull requests are welcome.

## Development Setup

```sh
cargo fmt -- --check
cargo clippy --all-targets -- -D warnings
cargo test
```

## Guidelines
- Keep changes focused and include integration tests in `tests/` for protocol or security behavior.
- Do not introduce heavy dependencies without discussing the trade-offs first.
- All contributions are licensed under **Apache-2.0** (see [LICENSE](LICENSE) and [NOTICE](NOTICE)).
