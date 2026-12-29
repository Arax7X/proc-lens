# Changelog

## Unreleased

- `--csv` exports the process list for spreadsheets.
- Says how many processes it was not allowed to check, so an empty `--flagged` list is not mistaken for a clean one.
- `--name` finds programs whose name is longer than the 15 characters the kernel keeps.
- Each process now shows its parent (`ppid`), in text and JSON.
- `--pid` and `--name` only read and hash the processes asked for, so they answer much faster.
- Control characters in process names and paths are escaped in the text report.
- Piping into `head` no longer ends in a crash message.
- The checksum is of the running program, even if its file was replaced or deleted

## 0.1.0

- Initial Linux `/proc` process inspector
- UID, executable, working-directory, and deleted-binary reporting
- Optional SHA-256 executable hashes
