# Changelog

## Unreleased

- Java running a jar or a Java agent from a temporary folder is flagged.
- Programs started with `LD_AUDIT` are flagged, and the CSV has a new last column for it.
- A script reached through `..`, as in `bash ../tmp/x.sh`, is flagged.
- The value of an option, as in `bash -o pipefail` or `python3 -W ignore`, is no longer taken for the script, and `python3 -um module` is not mistaken for one.
- Programs that use a kernel thread name are flagged.
- A shell or interpreter running a script from `/tmp`, `/var/tmp` or `/dev/shm` is flagged.
- Invisible characters that reorder or hide text are escaped in names, paths and command lines.
- The user shown, and matched by `--user`, is the effective one, so a setuid program counts as the user whose rights it has.
- A program started with LD_PRELOAD is flagged.
- --user shows one user's processes.
- Each process shows the TCP addresses it listens on, and `--listening` lists only those processes.
- A command line with several lines, such as a `sh -c` script, is shown with `\n` between them instead of the words running together.
- Programs with names that are not valid text, or cut in the middle of a letter, show their parent and user again and are found by `--name`.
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
