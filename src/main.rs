use clap::Parser;
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::fs;
use std::io::{Read, Write};
use std::net::{IpAddr, SocketAddr};
use std::path::Path;

#[derive(Parser)]
#[command(name = "proc-lens")]
#[command(about = "Inspect Linux process provenance and deleted executable paths")]
struct Cli {
    #[arg(long)]
    json: bool,
    /// Print comma-separated values for a spreadsheet
    #[arg(long, conflicts_with = "json")]
    csv: bool,
    #[arg(long)]
    deleted_only: bool,
    /// Only processes with a warning.
    #[arg(long)]
    flagged: bool,
    /// Only processes that accept TCP connections.
    #[arg(long)]
    listening: bool,
    /// Only processes whose name contains this text.
    #[arg(long)]
    name: Option<String>,
    /// Only processes run by this user number, such as 0 for root.
    #[arg(long)]
    user: Option<u32>,
    /// Only this process.
    #[arg(long)]
    pid: Option<u32>,
}

#[derive(Clone, Debug, Serialize)]
struct ProcessInfo {
    pid: u32,
    ppid: Option<u32>,
    name: String,
    uid: Option<u32>,
    executable: Option<String>,
    cwd: Option<String>,
    command_line: Option<String>,
    deleted_executable: bool,
    temporary_executable: bool,
    /// The script in a temporary folder that an interpreter was started with.
    temporary_script: Option<String>,
    sha256: Option<String>,
    /// Libraries forced into the program with LD_PRELOAD.
    preload: Option<String>,
    /// Libraries forced into the program with LD_AUDIT.
    audit: Option<String>,
    /// TCP addresses this process accepts connections on.
    listening: Vec<SocketAddr>,
    /// The program could not be looked at, so no warning can be given for it.
    unchecked: bool,
}

fn flagged(process: &ProcessInfo) -> bool {
    process.deleted_executable
        || process.temporary_executable
        || process.temporary_script.is_some()
        || process.preload.is_some()
        || process.audit.is_some()
        || posing_as_kernel(
            process.executable.as_deref(),
            process.command_line.as_deref(),
        )
}

/// Real kernel threads have no program file. One that has, and still calls itself
/// something like `[kworker/0:1]`, is hiding in the process list.
fn posing_as_kernel(executable: Option<&str>, command_line: Option<&str>) -> bool {
    const NAMES: [&str; 6] = [
        "[kworker",
        "[ksoftirqd",
        "[kthreadd",
        "[kswapd",
        "[migration/",
        "[rcu_",
    ];
    executable.is_some()
        && command_line.is_some_and(|line| NAMES.iter().any(|name| line.starts_with(name)))
}

/// Programs started from world-writable folders are a common sign of intrusion.
fn in_temporary_folder(path: &str) -> bool {
    ["/tmp/", "/var/tmp/", "/dev/shm/"]
        .iter()
        .any(|folder| path.starts_with(folder))
}

/// What an interpreter's option says about the arguments after it.
enum Follows {
    /// They may still name the script.
    Script,
    /// The next one belongs to the option, as in `bash -o pipefail`.
    Value,
    /// There is no script file.
    Code,
}

/// `option` is the argument without its first "-".
fn what_follows(program: &str, option: &str) -> Follows {
    let letters = option.bytes().all(|b| b.is_ascii_alphabetic());
    let (code, value) = match program {
        "sh" | "bash" | "dash" | "zsh" | "ksh" | "ash" => (
            letters && option.contains(['c', 's']),
            matches!(option, "-rcfile" | "-init-file") || letters && option.ends_with(['o', 'O']),
        ),
        p if p.starts_with("python") => {
            // Switches without a value may be written together before the last one.
            let last = option.trim_start_matches(|c| "bBdEiIOPqsSuv".contains(c));
            (
                option.is_empty() || last.starts_with(['c', 'm']),
                matches!(last, "W" | "X"),
            )
        }
        "node" => (
            matches!(option, "" | "e" | "p" | "pe" | "-eval" | "-print"),
            matches!(option, "r" | "-require" | "-import"),
        ),
        "php" => (matches!(option, "" | "r"), matches!(option, "c" | "d")),
        "lua" => (matches!(option, "" | "e"), option == "l"),
        _ => (
            option.is_empty() || letters && option.ends_with(['e', 'E']),
            option == "I",
        ),
    };
    if code {
        Follows::Code
    } else if value {
        Follows::Value
    } else {
        Follows::Script
    }
}

/// The script an interpreter such as `bash` or `python3` was given, when it is in
/// a temporary folder. The program itself is then in its usual place.
fn temporary_script(executable: &str, cmdline: &[u8], cwd: Option<&str>) -> Option<String> {
    let program = executable
        .trim_end_matches(" (deleted)")
        .rsplit('/')
        .next()?;
    if program == "java" {
        return temporary_java(cmdline, cwd);
    }
    let shell = matches!(program, "sh" | "bash" | "dash" | "zsh" | "ksh" | "ash");
    let python = program.starts_with("python");
    if !(shell || python || matches!(program, "perl" | "ruby" | "node" | "php" | "lua")) {
        return None;
    }
    let mut arguments = cmdline.split(|byte| *byte == 0).skip(1);
    let script = loop {
        let argument = String::from_utf8_lossy(arguments.next()?);
        // A shell also takes "+o name" to switch an option off.
        let plus = shell && argument.starts_with('+');
        let Some(option) = argument.strip_prefix(if plus { '+' } else { '-' }) else {
            break argument.into_owned();
        };
        match what_follows(program, option) {
            // The code comes from the command line or a module, not a file.
            Follows::Code => return None,
            Follows::Value => {
                arguments.next()?;
            }
            Follows::Script => {}
        }
    };
    if script.is_empty() {
        return None;
    }
    let path = if script.starts_with('/') {
        script
    } else {
        format!("{}/{script}", cwd?)
    };
    let path = without_dots(&path);
    in_temporary_folder(&path).then_some(path)
}

/// The jar or Java agent in a temporary folder that Java was started with.
fn temporary_java(cmdline: &[u8], cwd: Option<&str>) -> Option<String> {
    let temporary = |file: &str| {
        let path = if file.starts_with('/') {
            file.to_string()
        } else {
            format!("{}/{file}", cwd?)
        };
        let path = without_dots(&path);
        in_temporary_folder(&path).then_some(path)
    };
    let mut arguments = cmdline
        .split(|byte| *byte == 0)
        .skip(1)
        .map(String::from_utf8_lossy);
    while let Some(argument) = arguments.next() {
        if argument == "-jar" {
            return temporary(&arguments.next()?);
        }
        if matches!(
            argument.as_ref(),
            "-cp" | "-classpath" | "--class-path" | "-p" | "--module-path"
        ) {
            arguments.next()?;
        } else if let Some(agent) = argument
            .strip_prefix("-javaagent:")
            .or_else(|| argument.strip_prefix("-agentpath:"))
        {
            // Options for the agent follow a "=".
            if let Some(found) = temporary(agent.split('=').next().unwrap_or_default()) {
                return Some(found);
            }
        } else if !argument.starts_with('-') {
            // The class to run; what follows is for that program.
            return None;
        }
    }
    None
}

/// `/root/../tmp/x` is in `/tmp`: drops "." and doubled slashes, and lets ".."
/// take back the folder before it.
fn without_dots(path: &str) -> String {
    let mut parts = Vec::new();
    for part in path.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            part => parts.push(part),
        }
    }
    format!("/{}", parts.join("/"))
}

fn sha256_file(path: &Path) -> Option<String> {
    let mut file = fs::File::open(path).ok()?;
    let mut hasher = Sha256::new();
    let mut buffer = [0u8; 8192];
    loop {
        let count = file.read(&mut buffer).ok()?;
        if count == 0 {
            break;
        }
        hasher.update(&buffer[..count]);
    }
    Some(hex::encode(hasher.finalize()))
}

/// Process names and paths are chosen by whoever starts the program. Control
/// characters are shown escaped so they cannot fake lines or drive the terminal.
fn printable(text: &str) -> String {
    text.chars()
        .map(|c| {
            // Besides control characters, some invisible ones reorder or hide
            // the text around them.
            let disguises = matches!(c,
                '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{2069}' | '\u{feff}');
            if c.is_control() || disguises {
                c.escape_default().to_string()
            } else {
                c.to_string()
            }
        })
        .collect()
}

fn read_link(path: &Path) -> Option<String> {
    fs::read_link(path)
        .ok()
        .map(|value| value.to_string_lossy().into_owned())
}

fn inspect_process(root: &Path, pid: u32) -> Option<ProcessInfo> {
    let proc = root.join(pid.to_string());
    let comm = read_comm_from(&proc);
    let uid = read_status_number(&proc, "Uid:");
    let ppid = read_status_number(&proc, "PPid:");
    let executable = read_link(&proc.join("exe"));
    // Kernel threads have no program to check.
    let unchecked = fs::read_link(proc.join("exe"))
        .is_err_and(|e| e.kind() == std::io::ErrorKind::PermissionDenied)
        && !kernel_thread(&proc);
    let cwd = read_link(&proc.join("cwd"));
    // Arguments are separated by NUL bytes.
    let command_line = fs::read(proc.join("cmdline")).ok().and_then(|bytes| {
        let text = String::from_utf8_lossy(&bytes).replace('\0', " ");
        let text = text.trim().to_string();
        (!text.is_empty()).then_some(text)
    });
    let deleted_executable = executable
        .as_deref()
        .is_some_and(|path| path.ends_with(" (deleted)"));

    let temporary_executable = executable.as_deref().is_some_and(in_temporary_folder);
    let temporary_script = executable.as_deref().and_then(|program| {
        let arguments = fs::read(proc.join("cmdline")).ok()?;
        temporary_script(program, &arguments, cwd.as_deref())
    });

    // Opening the link itself reaches the running file, even after it was deleted.
    let sha256 = sha256_file(&proc.join("exe"));

    Some(ProcessInfo {
        pid,
        ppid,
        name: comm,
        uid,
        executable,
        cwd,
        command_line,
        deleted_executable,
        temporary_executable,
        temporary_script,
        sha256,
        preload: environment_value(&proc, b"LD_PRELOAD="),
        audit: environment_value(&proc, b"LD_AUDIT="),
        listening: listening_on(&proc),
        unchecked,
    })
}

/// The value of an environment variable the program was started with, where `name`
/// ends in "=".
fn environment_value(proc: &Path, name: &[u8]) -> Option<String> {
    let environment = fs::read(proc.join("environ")).ok()?;
    environment
        .split(|byte| *byte == 0)
        .find_map(|pair| pair.strip_prefix(name))
        .map(|value| String::from_utf8_lossy(value).trim().to_string())
        .filter(|value| !value.is_empty())
}

/// An address as /proc/net/tcp writes it: hexadecimal words in the machine's byte order.
fn socket_address(text: &str) -> Option<SocketAddr> {
    let (address, port) = text.split_once(':')?;
    let mut bytes = Vec::new();
    for word in address.as_bytes().chunks(8) {
        let word = std::str::from_utf8(word).ok()?;
        bytes.extend(u32::from_str_radix(word, 16).ok()?.to_ne_bytes());
    }
    let ip = match bytes.len() {
        4 => IpAddr::from(<[u8; 4]>::try_from(bytes).ok()?),
        16 => IpAddr::from(<[u8; 16]>::try_from(bytes).ok()?),
        _ => return None,
    };
    Some(SocketAddr::new(ip, u16::from_str_radix(port, 16).ok()?))
}

/// The process's listening sockets: the sockets it holds open that its own network
/// (which differs inside a container) lists as listening.
fn listening_on(proc: &Path) -> Vec<SocketAddr> {
    let held: HashSet<String> = fs::read_dir(proc.join("fd"))
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|entry| {
            let target = read_link(&entry.path())?;
            let inode = target.strip_prefix("socket:[")?.strip_suffix(']')?;
            Some(inode.to_string())
        })
        .collect();
    let mut found = Vec::new();
    if held.is_empty() {
        return found;
    }
    for table in ["net/tcp", "net/tcp6"] {
        for line in read_text(&proc.join(table))
            .unwrap_or_default()
            .lines()
            .skip(1)
        {
            let fields: Vec<&str> = line.split_whitespace().collect();
            // State 0A is listening; the tenth field is the socket's number.
            if fields.len() > 9 && fields[3] == "0A" && held.contains(fields[9]) {
                found.extend(socket_address(fields[1]));
            }
        }
    }
    found.sort_by_key(|a| (a.port(), a.ip()));
    found.dedup();
    found
}

fn address_list(addresses: &[SocketAddr]) -> String {
    let shown: Vec<String> = addresses.iter().map(SocketAddr::to_string).collect();
    shown.join(", ")
}

fn kernel_thread(proc: &Path) -> bool {
    const PF_KTHREAD: u64 = 0x0020_0000;
    let stat = read_text(&proc.join("stat")).unwrap_or_default();
    // The name before the last ")" may contain spaces; flags are the 7th field after it.
    stat.rsplit_once(')')
        .and_then(|(_, rest)| rest.split_whitespace().nth(6)?.parse::<u64>().ok())
        .is_some_and(|flags| flags & PF_KTHREAD != 0)
}

/// The effective user of the process is the one asked for.
fn run_by(proc: &Path, user: u32) -> bool {
    read_status_number(proc, "Uid:") == Some(user)
}

/// Said when some programs were hidden from us, so an empty list is not taken as clean.
fn unchecked_note(processes: &[ProcessInfo]) -> Option<String> {
    let count = processes.iter().filter(|p| p.unchecked).count();
    (count > 0).then(|| {
        format!("proc-lens: {count} process(es) could not be checked (permission denied; try sudo)")
    })
}

/// The files in /proc hold names as raw bytes. A name that is not valid UTF-8, or
/// that the kernel cut in the middle of a letter, must not make the file unreadable.
fn read_text(path: &Path) -> Option<String> {
    let bytes = fs::read(path).ok()?;
    Some(String::from_utf8_lossy(&bytes).into_owned())
}

fn read_comm_from(proc: &Path) -> String {
    read_text(&proc.join("comm"))
        .unwrap_or_default()
        .trim()
        .to_string()
}

/// The first number of a field, except for `Uid:`, where the second is the one
/// that counts: it lists the real user, then the effective one.
fn read_status_number(proc: &Path, field: &str) -> Option<u32> {
    let status = read_text(&proc.join("status"))?;
    for line in status.lines() {
        if let Some(value) = line.strip_prefix(field) {
            let mut numbers = value.split_whitespace();
            let first = numbers.next();
            let wanted = if field == "Uid:" {
                numbers.next().or(first)
            } else {
                first
            };
            return wanted.and_then(|number| number.parse().ok());
        }
    }
    None
}

/// The kernel keeps only 15 bytes of a name, so a longer one is completed from the
/// program's path or its first argument.
fn name_matches(proc: &Path, wanted: &str) -> bool {
    let comm = read_comm_from(proc);
    if comm.contains(wanted) {
        return true;
    }
    // A letter cut in half by the kernel is not part of the name.
    let kept = comm.trim_end_matches(char::REPLACEMENT_CHARACTER);
    if fs::read(proc.join("comm")).map_or(0, |bytes| bytes.trim_ascii_end().len()) < 15 {
        return false;
    }
    let exe = read_link(&proc.join("exe"));
    let argv = fs::read(proc.join("cmdline")).unwrap_or_default();
    let first = String::from_utf8_lossy(argv.split(|&b| b == 0).next().unwrap_or_default());
    let found = [exe.as_deref(), Some(first.as_ref())]
        .into_iter()
        .flatten()
        .filter_map(|path| path.rsplit('/').next())
        .any(|full| full.starts_with(kept) && full.contains(wanted));
    found
}

/// `wanted` is asked before a process is inspected, so programs that are filtered
/// out are never read and hashed.
fn inspect_root(root: &Path, wanted: impl Fn(u32, &Path) -> bool) -> Vec<ProcessInfo> {
    if !root.is_dir() {
        return Vec::new();
    }
    let mut processes = Vec::new();
    let entries = fs::read_dir(root).ok();
    if let Some(entries) = entries {
        for entry in entries.flatten() {
            let pid = entry.file_name().to_string_lossy().parse::<u32>().ok();
            if let Some(pid) = pid.filter(|pid| wanted(*pid, &root.join(pid.to_string()))) {
                if let Some(process) = inspect_process(root, pid) {
                    processes.push(process);
                }
            }
        }
    }
    processes.sort_by_key(|process| process.pid);
    processes
}

fn main() {
    let cli = Cli::parse();
    let root = Path::new("/proc");
    let mut processes = inspect_root(root, |pid, proc| {
        cli.pid.is_none_or(|only| pid == only)
            && cli
                .name
                .as_deref()
                .is_none_or(|name| name_matches(proc, name))
            && cli.user.is_none_or(|user| run_by(proc, user))
    });
    let note = unchecked_note(&processes);
    processes.retain(|process| {
        (!cli.flagged || flagged(process))
            && (!cli.deleted_only || process.deleted_executable)
            && (!cli.listening || !process.listening.is_empty())
    });
    // A reader such as `head` may close the pipe early; that is not an error.
    let out = &mut std::io::stdout().lock();
    let _ = if cli.csv {
        write_csv(out, &processes)
    } else {
        write_report(out, &processes, cli.json)
    };
    if let Some(note) = note {
        eprintln!("{note}");
    }
}

/// Any program can choose its own name and arguments, so a cell must not be able
/// to start a formula when the file is opened in Excel.
fn csv_cell(value: &str) -> String {
    let mut text = printable(value);
    if text.starts_with(['=', '+', '-', '@']) {
        text.insert(0, '\'');
    }
    format!("\"{}\"", text.replace('"', "\"\""))
}

fn write_csv(out: &mut impl Write, processes: &[ProcessInfo]) -> std::io::Result<()> {
    writeln!(
        out,
        "pid,ppid,uid,name,executable,flagged,sha256,command_line,listening,cwd,unchecked,preload,script,audit"
    )?;
    for p in processes {
        let number = |n: Option<u32>| n.map(|n| n.to_string()).unwrap_or_default();
        writeln!(
            out,
            "{},{},{},{},{},{},{},{},{},{},{},{},{},{}",
            p.pid,
            number(p.ppid),
            number(p.uid),
            csv_cell(&p.name),
            csv_cell(p.executable.as_deref().unwrap_or_default()),
            flagged(p),
            p.sha256.as_deref().unwrap_or_default(),
            csv_cell(p.command_line.as_deref().unwrap_or_default()),
            csv_cell(&address_list(&p.listening)),
            csv_cell(p.cwd.as_deref().unwrap_or_default()),
            p.unchecked,
            csv_cell(p.preload.as_deref().unwrap_or_default()),
            csv_cell(p.temporary_script.as_deref().unwrap_or_default()),
            csv_cell(p.audit.as_deref().unwrap_or_default()),
        )?;
    }
    Ok(())
}

fn write_report(
    out: &mut impl Write,
    processes: &[ProcessInfo],
    json: bool,
) -> std::io::Result<()> {
    if json {
        writeln!(
            out,
            "{}",
            serde_json::to_string_pretty(&processes).unwrap_or_default()
        )?;
    } else if processes.is_empty() {
        writeln!(out, "No matching processes found")?;
    } else {
        for process in processes {
            let uid = process
                .uid
                .map(|uid| uid.to_string())
                .unwrap_or_else(|| "?".into());
            let executable = printable(process.executable.as_deref().unwrap_or("?"));
            writeln!(
                out,
                "{:>6} ppid={} uid={} {} {}",
                process.pid,
                process
                    .ppid
                    .map_or_else(|| "?".into(), |ppid| ppid.to_string()),
                uid,
                printable(&process.name),
                executable
            )?;
            if let Some(command_line) = &process.command_line {
                writeln!(out, "       command: {}", printable(command_line))?;
            }
            if !process.listening.is_empty() {
                writeln!(
                    out,
                    "       listening: {}",
                    address_list(&process.listening)
                )?;
            }
            if let Some(cwd) = &process.cwd {
                writeln!(out, "       cwd: {}", printable(cwd))?;
            }
            if let Some(hash) = &process.sha256 {
                writeln!(out, "       sha256: {hash}")?;
            }
            if process.deleted_executable {
                writeln!(out, "       WARNING: executable path is deleted")?;
            }
            if let Some(libraries) = &process.preload {
                writeln!(
                    out,
                    "       WARNING: LD_PRELOAD is set: {}",
                    printable(libraries)
                )?;
            }
            if let Some(libraries) = &process.audit {
                writeln!(
                    out,
                    "       WARNING: LD_AUDIT is set: {}",
                    printable(libraries)
                )?;
            }
            if posing_as_kernel(
                process.executable.as_deref(),
                process.command_line.as_deref(),
            ) {
                writeln!(out, "       WARNING: program is posing as a kernel thread")?;
            }
            if process.temporary_executable {
                writeln!(out, "       WARNING: running from a temporary folder")?;
            }
            if let Some(script) = &process.temporary_script {
                writeln!(
                    out,
                    "       WARNING: script in a temporary folder: {}",
                    printable(script)
                )?;
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn missing_proc_root_is_empty() {
        assert!(inspect_root(Path::new("/path/that/does/not/exist"), |_, _| true).is_empty());
    }

    #[cfg(unix)]
    #[test]
    fn hash_follows_the_exe_link() {
        let root = std::env::temp_dir().join(format!("proc-lens-{}", std::process::id()));
        let proc = root.join("1");
        fs::create_dir_all(&proc).unwrap();
        fs::write(root.join("program"), b"abc").unwrap();
        std::os::unix::fs::symlink(root.join("program"), proc.join("exe")).unwrap();
        let hash = inspect_process(&root, 1).unwrap().sha256;
        assert_eq!(hash, sha256_file(&root.join("program")));
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn deleted_marker_is_detected() {
        let value = "/usr/bin/example (deleted)";
        assert!(value.ends_with(" (deleted)"));
    }
}

#[cfg(test)]
mod temporary {
    use super::*;

    #[cfg(unix)]
    #[test]
    fn tmp_is_flagged() {
        let root = std::env::temp_dir().join(format!("pl-tmp-{}", std::process::id()));
        fs::create_dir_all(root.join("7")).unwrap();
        std::os::unix::fs::symlink("/dev/shm/x", root.join("7/exe")).unwrap();
        assert!(inspect_process(&root, 7).unwrap().temporary_executable);
        fs::remove_dir_all(&root).unwrap();
    }
}

#[cfg(test)]
mod command {
    use super::*;

    #[test]
    fn arguments_are_joined() {
        let root = std::env::temp_dir().join(format!("pl-cmd-{}", std::process::id()));
        fs::create_dir_all(root.join("8")).unwrap();
        fs::write(root.join("8/cmdline"), b"nc\0-l\x004444\0").unwrap();
        let found = inspect_process(&root, 8).unwrap().command_line;
        assert_eq!(found.as_deref(), Some("nc -l 4444"));
        fs::remove_dir_all(&root).unwrap();
    }
}

#[cfg(test)]
mod flag_filter {
    use super::*;

    #[cfg(unix)]
    #[test]
    fn a_program_in_tmp_is_flagged() {
        let root = std::env::temp_dir().join(format!("pl-flag-{}", std::process::id()));
        fs::create_dir_all(root.join("9")).unwrap();
        std::os::unix::fs::symlink("/tmp/x", root.join("9/exe")).unwrap();
        assert!(flagged(&inspect_process(&root, 9).unwrap()));
        fs::remove_dir_all(&root).unwrap();
    }
}

#[cfg(test)]
mod closed_pipe {
    use super::*;

    struct Closed;

    impl Write for Closed {
        fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
            Err(std::io::ErrorKind::BrokenPipe.into())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn a_closed_pipe_is_an_error_value_not_a_panic() {
        assert!(write_report(&mut Closed, &[], false).is_err());
    }
}

#[cfg(test)]
mod hostile_name {
    use super::*;

    #[test]
    fn newlines_and_escapes_are_shown_not_obeyed() {
        assert_eq!(printable("a\nWARNING\u{1b}[2J"), "a\\nWARNING\\u{1b}[2J");
    }
}

#[cfg(test)]
mod early_filter {
    use super::*;

    #[test]
    fn unwanted_processes_are_not_inspected() {
        let root = std::env::temp_dir().join(format!("pl-early-{}", std::process::id()));
        fs::create_dir_all(root.join("3")).unwrap();
        fs::create_dir_all(root.join("4")).unwrap();
        let found = inspect_root(&root, |pid, _| pid == 4);
        assert_eq!(found.iter().map(|p| p.pid).collect::<Vec<_>>(), [4]);
        fs::remove_dir_all(&root).unwrap();
    }
}

#[cfg(test)]
mod parent {
    use super::*;

    #[test]
    fn parent_and_user_are_read() {
        let root = std::env::temp_dir().join(format!("pl-ppid-{}", std::process::id()));
        fs::create_dir_all(root.join("5")).unwrap();
        fs::write(
            root.join("5/status"),
            "Name:\tx\nPPid:\t42\nUid:\t1000\t1000\n",
        )
        .unwrap();
        let found = inspect_process(&root, 5).unwrap();
        assert_eq!((found.ppid, found.uid), (Some(42), Some(1000)));
        fs::remove_dir_all(&root).unwrap();
    }
}

#[cfg(test)]
mod long_name {
    use super::*;

    #[test]
    fn a_name_longer_than_the_kernel_keeps_is_found() {
        let root = std::env::temp_dir().join(format!("pl-long-{}", std::process::id()));
        fs::create_dir_all(&root).unwrap();
        fs::write(root.join("comm"), "systemd-journal\n").unwrap();
        fs::write(root.join("cmdline"), b"/lib/systemd/systemd-journald\0").unwrap();
        assert!(name_matches(&root, "systemd-journald"));
        assert!(!name_matches(&root, "systemd-journaldx"));
        assert!(!name_matches(&root, "lib"));
        fs::remove_dir_all(&root).unwrap();
    }
}

#[cfg(test)]
mod hidden_programs {
    use super::*;

    #[test]
    fn they_are_counted_and_kernel_threads_are_not() {
        let root = std::env::temp_dir().join(format!("pl-hidden-{}", std::process::id()));
        fs::create_dir_all(root.join("6")).unwrap();
        fs::write(root.join("6/stat"), "6 (a ) b) S 2 0 0 0 -1 69238880 0\n").unwrap();
        assert!(kernel_thread(&root.join("6")));
        let mut process = inspect_process(&root, 6).unwrap();
        assert!(unchecked_note(std::slice::from_ref(&process)).is_none());
        process.unchecked = true;
        assert!(unchecked_note(&[process])
            .unwrap()
            .contains("1 process(es)"));
        fs::remove_dir_all(&root).unwrap();
    }
}

#[cfg(test)]
mod csv_export {
    use super::*;

    #[test]
    fn cells_are_quoted_and_cannot_be_formulas() {
        assert_eq!(csv_cell("a,\"b\""), "\"a,\"\"b\"\"\"");
        assert_eq!(csv_cell("=cmd()"), "\"'=cmd()\"");
        let mut out = Vec::new();
        write_csv(&mut out, &[]).unwrap();
        assert!(String::from_utf8(out).unwrap().starts_with("pid,ppid,uid,"));
    }
}

#[cfg(test)]
mod odd_bytes {
    use super::*;

    #[test]
    fn a_name_that_is_not_utf8_keeps_its_details() {
        let root = std::env::temp_dir().join(format!("pl-bytes-{}", std::process::id()));
        let proc = root.join("2");
        fs::create_dir_all(&proc).unwrap();
        // The kernel cut the last letter of this name after its first byte.
        fs::write(proc.join("comm"), b"abcdefghijklmn\xc3\n").unwrap();
        fs::write(
            proc.join("status"),
            b"Name:\tabcdefghijklmn\xc3\nPPid:\t42\nUid:\t1000\n",
        )
        .unwrap();
        fs::write(proc.join("cmdline"), "/opt/abcdefghijklmn\u{e9}\0").unwrap();
        let found = inspect_process(&root, 2).unwrap();
        assert_eq!((found.ppid, found.uid), (Some(42), Some(1000)));
        assert!(found.name.starts_with("abcdefghijklmn"));
        assert!(name_matches(&proc, "abcdefghijklmn\u{e9}"));
        fs::remove_dir_all(&root).unwrap();
    }
}

#[cfg(test)]
mod multiline_command {
    use super::*;

    #[test]
    fn lines_of_a_script_are_not_glued_together() {
        let root = std::env::temp_dir().join(format!("pl-lines-{}", std::process::id()));
        fs::create_dir_all(root.join("8")).unwrap();
        fs::write(root.join("8/cmdline"), b"sh\0-c\0cd /opt\n./run\0").unwrap();
        let process = inspect_process(&root, 8).unwrap();
        fs::remove_dir_all(&root).unwrap();
        let mut out = Vec::new();
        write_report(&mut out, std::slice::from_ref(&process), false).unwrap();
        let text = String::from_utf8(out).unwrap();
        assert!(text.contains("command: sh -c cd /opt\\n./run\n"), "{text}");
    }
}

#[cfg(test)]
mod listening_sockets {
    use super::*;

    #[cfg(all(unix, target_endian = "little"))]
    #[test]
    fn only_the_sockets_the_process_holds_are_listed() {
        let root = std::env::temp_dir().join(format!("pl-listen-{}", std::process::id()));
        fs::create_dir_all(root.join("fd")).unwrap();
        fs::create_dir_all(root.join("net")).unwrap();
        for (fd, inode) in [("3", 111), ("4", 222), ("5", 333)] {
            std::os::unix::fs::symlink(format!("socket:[{inode}]"), root.join("fd").join(fd))
                .unwrap();
        }
        let line = |local: &str, state: &str, inode: u32| {
            format!("0: {local} 00000000:0000 {state} 0:0 0:0 0 0 0 {inode} 1\n")
        };
        let v4 = [
            "header\n".to_string(),
            line("0100007F:1538", "0A", 111),
            line("0100007F:1539", "01", 222),
            line("00000000:0016", "0A", 999),
        ]
        .concat();
        let v6 = "header\n".to_string() + &line(&format!("{:032}:0050", 0), "0A", 333);
        fs::write(root.join("net/tcp"), v4).unwrap();
        fs::write(root.join("net/tcp6"), v6).unwrap();
        let found = address_list(&listening_on(&root));
        fs::remove_dir_all(&root).unwrap();
        assert_eq!(found, "[::]:80, 127.0.0.1:5432");
    }
}

#[cfg(test)]
mod csv_folder {
    use super::*;

    #[test]
    fn the_working_folder_is_exported() {
        let root = std::env::temp_dir().join(format!("pl-csvcwd-{}", std::process::id()));
        fs::create_dir_all(root.join("8")).unwrap();
        let mut process = inspect_process(&root, 8).unwrap();
        fs::remove_dir_all(&root).unwrap();
        process.cwd = Some("/srv/app".into());
        let mut out = Vec::new();
        write_csv(&mut out, &[process]).unwrap();
        let text = String::from_utf8(out).unwrap();
        assert!(
            text.ends_with(",\"/srv/app\",false,\"\",\"\",\"\"\n"),
            "{text}"
        );
    }
}

#[cfg(all(test, unix))]
mod backslash {
    use super::*;

    #[test]
    fn a_backslash_in_a_path_is_part_of_the_name() {
        let root = std::env::temp_dir().join(format!("pl-slash-{}", std::process::id()));
        fs::create_dir_all(root.join("4")).unwrap();
        std::os::unix::fs::symlink(r"/opt/a\b/run", root.join("4/exe")).unwrap();
        let found = inspect_process(&root, 4).unwrap().executable;
        fs::remove_dir_all(&root).unwrap();
        assert_eq!(found.as_deref(), Some(r"/opt/a\b/run"));
    }
}

#[cfg(test)]
mod user_filter {
    use super::*;

    #[test]
    fn the_effective_user_is_compared() {
        let root = std::env::temp_dir().join(format!("pl-user-{}", std::process::id()));
        fs::create_dir_all(root.join("3")).unwrap();
        fs::write(root.join("3/status"), "Uid:\t1000\t0\t0\t0\n").unwrap();
        let effective = read_status_number(&root.join("3"), "Uid:").unwrap();
        assert!(run_by(&root.join("3"), effective));
        assert!(!run_by(&root.join("3"), 4242));
        assert!(!run_by(&root.join("missing"), effective));
        fs::remove_dir_all(&root).unwrap();
    }
}

#[cfg(test)]
mod preload {
    use super::*;

    #[test]
    fn a_forced_library_is_flagged() {
        let root = std::env::temp_dir().join(format!("pl-preload-{}", std::process::id()));
        fs::create_dir_all(root.join("4")).unwrap();
        fs::write(
            root.join("4/environ"),
            b"HOME=/root\0LD_PRELOAD=/tmp/x.so\0",
        )
        .unwrap();
        let found = inspect_process(&root, 4).unwrap();
        assert_eq!(found.preload.as_deref(), Some("/tmp/x.so"));
        assert!(flagged(&found));
        fs::write(root.join("4/environ"), b"LD_PRELOAD=\0").unwrap();
        assert!(!flagged(&inspect_process(&root, 4).unwrap()));
        fs::remove_dir_all(&root).unwrap();
    }
}

#[cfg(test)]
mod effective_user {
    use super::*;

    #[test]
    fn a_setuid_program_counts_as_the_user_it_acts_as() {
        let root = std::env::temp_dir().join(format!("pl-euid-{}", std::process::id()));
        fs::create_dir_all(root.join("3")).unwrap();
        fs::write(root.join("3/status"), "Uid:\t1000\t0\t0\t0\n").unwrap();
        assert_eq!(inspect_process(&root, 3).unwrap().uid, Some(0));
        assert!(run_by(&root.join("3"), 0));
        assert!(!run_by(&root.join("3"), 1000));
        fs::remove_dir_all(&root).unwrap();
    }
}

#[cfg(test)]
mod disguised_name {
    use super::*;

    #[test]
    fn reordering_and_invisible_characters_are_shown() {
        assert_eq!(printable("gpj.\u{202e}exe"), "gpj.\\u{202e}exe");
        assert_eq!(printable("ss\u{200b}hd"), "ss\\u{200b}hd");
        assert_eq!(printable("żółć 漢字"), "żółć 漢字");
    }
}

#[cfg(test)]
mod script_in_tmp {
    use super::*;

    #[test]
    fn the_script_an_interpreter_runs_is_looked_at() {
        let found = |program: &str, arguments: &str, cwd: &str| {
            let cmdline = arguments.replace(' ', "\0") + "\0";
            temporary_script(program, cmdline.as_bytes(), Some(cwd))
        };
        let script = Some("/tmp/x.sh".to_string());
        assert_eq!(found("/usr/bin/bash", "bash /tmp/x.sh", "/"), script);
        assert_eq!(found("/usr/bin/dash", "sh -e ./x.sh", "/tmp"), script);
        assert_eq!(
            found("/usr/bin/python3.13", "python3 -u x.sh", "/tmp"),
            script
        );
        for (program, arguments) in [
            ("/usr/bin/bash", "bash -c make"),
            ("/usr/bin/bash", "bash"),
            ("/usr/bin/python3.13", "python3 -m http.server"),
            ("/usr/bin/perl", "perl -e print"),
            ("/usr/bin/vim", "vim notes"),
        ] {
            assert_eq!(found(program, arguments, "/tmp"), None, "{arguments}");
        }
        assert_eq!(
            found("/usr/bin/bash", "bash /opt/x.sh /tmp/y", "/tmp"),
            None
        );
    }
}

#[cfg(test)]
mod posing {
    use super::*;

    #[test]
    fn a_program_with_a_kernel_name_is_caught() {
        assert!(posing_as_kernel(Some("/usr/bin/x"), Some("[kworker/0:1]")));
        assert!(!posing_as_kernel(None, Some("[kworker/0:1]")));
        assert!(!posing_as_kernel(
            Some("/usr/bin/x"),
            Some("[celery] worker")
        ));
    }
}

#[cfg(test)]
mod option_values {
    use super::*;

    #[test]
    fn the_value_of_an_option_is_not_the_script() {
        let found = |program: &str, arguments: &[&str]| {
            let cmdline = arguments.join("\0") + "\0";
            temporary_script(program, cmdline.as_bytes(), Some("/tmp"))
        };
        for (program, arguments) in [
            (
                "/bin/bash",
                &["bash", "-euo", "pipefail", "/opt/run.sh"][..],
            ),
            ("/bin/bash", &["bash", "+o", "posix", "/opt/run.sh"]),
            ("/bin/python3", &["python3", "-W", "ignore", "/opt/a.py"]),
            ("/bin/python3", &["python3", "-um", "http.server"]),
            ("/bin/perl", &["perl", "-ne", "print"]),
            ("/bin/node", &["node", "-r", "dotenv", "/opt/a.js"]),
        ] {
            assert_eq!(found(program, arguments), None, "{arguments:?}");
        }
        let script = Some("/tmp/run.sh".to_string());
        assert_eq!(
            found("/bin/bash", &["bash", "-o", "pipefail", "run.sh"]),
            script
        );
        assert_eq!(
            found("/bin/python3", &["python3", "-X", "dev", "run.sh"]),
            script
        );
    }
}

#[cfg(test)]
mod dotted_script_paths {
    use super::*;

    #[test]
    fn dots_in_a_script_path_are_followed() {
        let found = |script: &str, cwd: &str| {
            let cmdline = format!("bash\0{script}\0");
            temporary_script("/usr/bin/bash", cmdline.as_bytes(), Some(cwd))
        };
        let tmp = Some("/tmp/x.sh".to_string());
        assert_eq!(found("../tmp/x.sh", "/root"), tmp);
        assert_eq!(found("/usr/../tmp/x.sh", "/"), tmp);
        assert_eq!(found("//tmp/./x.sh", "/"), tmp);
        assert_eq!(found("/tmp/../opt/x.sh", "/"), None);
        assert_eq!(found("../opt/x.sh", "/tmp"), None);
    }
}

#[cfg(test)]
mod audit_library {
    use super::*;

    #[test]
    fn ld_audit_is_flagged() {
        let root = std::env::temp_dir().join(format!("pl-audit-{}", std::process::id()));
        fs::create_dir_all(root.join("11")).unwrap();
        fs::write(root.join("11/environ"), b"HOME=/\0LD_AUDIT=/opt/x.so\0").unwrap();
        let process = inspect_process(&root, 11).unwrap();
        assert_eq!(process.audit.as_deref(), Some("/opt/x.so"));
        assert!(process.preload.is_none());
        assert!(flagged(&process));
        fs::remove_dir_all(&root).unwrap();
    }
}

#[cfg(test)]
mod java {
    use super::*;

    fn script(arguments: &[u8]) -> Option<String> {
        temporary_script("/usr/lib/jvm/bin/java", arguments, Some("/tmp/w"))
    }

    #[test]
    fn jars_and_agents_in_temporary_folders_are_found() {
        assert_eq!(
            script(b"java\0-Xmx1g\0-jar\0/dev/shm/a.jar\0").as_deref(),
            Some("/dev/shm/a.jar")
        );
        assert_eq!(
            script(b"java\0-cp\0lib\0-javaagent:a.jar=port=1\0Main\0").as_deref(),
            Some("/tmp/w/a.jar")
        );
        assert!(script(b"java\0-jar\0/opt/app.jar\0/tmp/in.jar\0").is_none());
        assert!(script(b"java\0-cp\0/opt/lib\0Main\0-jar\0/tmp/x.jar\0").is_none());
    }
}
