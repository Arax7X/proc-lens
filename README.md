# ProcLens

![Rust CI](https://github.com/Arax7X/proc-lens/actions/workflows/rust.yml/badge.svg)

ProcLens is a read-only Linux process provenance inspector.

## Checks

- Process PID and name
- Effective UID
- Executable path
- Working directory
- Executable SHA-256 for readable binaries
- Deleted executable path markers

## Usage

```bash
cargo run
cargo run -- --deleted-only
cargo run -- --json
```

ProcLens is Linux-focused and read-only. It does not terminate, inject, trace, or modify processes.

## Development

```bash
cargo test
cargo fmt --check
cargo clippy -- -D warnings
```
