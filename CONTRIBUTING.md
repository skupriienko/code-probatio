# Contributing

Thank you for contributing to `code-probatio`.

## Development Setup

```bash
pip install -e ".[dev]"
cargo build --release --manifest-path rust/Cargo.toml
cp rust/target/release/code-probatio-worker src/code_probatio/_bin/code-probatio-worker
chmod +x src/code_probatio/_bin/code-probatio-worker
cargo test --manifest-path rust/Cargo.toml
pytest -W error -q
```

## Engineering Standards

- Keep `[project].dependencies` empty (`dependencies = []`).
- Enforce `#![forbid(unsafe_code)]` and zero external crates in `rust/Cargo.toml`.
- Preserve 1:1 canonical SHA-256 parity between the Rust worker and `--no-rust` Python execution.
- Pass `ruff check src tests`, `mypy --strict src`, `cargo clippy --all-targets -- -D warnings`, and all five test tiers.
