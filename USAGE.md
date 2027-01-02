# ProcLens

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

## Filtering

```sh
proc-lens --name nginx
proc-lens --pid 1234
```

Each process shows its command line. Programs running from `/tmp`, `/var/tmp` or `/dev/shm`, and shells or interpreters running a script from there, are flagged, as is Java running a jar or an
agent from there. So are programs started with
`LD_PRELOAD` or `LD_AUDIT`, which load extra code into them. Command lines can contain secrets, so take care when sharing the output.

## Only what needs a look

`proc-lens --flagged` lists processes whose program was deleted or runs from a temporary folder.

Without `sudo`, other users' programs cannot be read. ProcLens says how many it could not check.

## Spreadsheet export

`proc-lens --flagged --csv > processes.csv` opens in Excel. Command lines can contain secrets, so take care when sharing the file.

## Listening processes

Each process shows the TCP addresses it accepts connections on. `proc-lens --listening` lists only
those, and it combines with `--flagged` to find a program from a temporary folder that waits for
connections. Other users' processes need `sudo`.
