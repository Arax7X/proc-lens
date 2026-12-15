# ProcLens

![Rust CI](https://github.com/Arax7X/proc-lens/actions/workflows/rust.yml/badge.svg)
![Release](https://img.shields.io/github/v/release/Arax7X/proc-lens)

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

## Linux support targets

ProcLens reads `/proc/<pid>/comm`, `/proc/<pid>/status`, `/proc/<pid>/exe`, and `/proc/<pid>/cwd`. Kernel and distribution differences may affect executable and metadata availability.

## Development

```bash
cargo test
cargo fmt --check
cargo clippy -- -D warnings
```
