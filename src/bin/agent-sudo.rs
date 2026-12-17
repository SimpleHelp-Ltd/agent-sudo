// Copyright 2026 SimpleHelp
// SPDX-License-Identifier: Apache-2.0

use agent_sudo::{HELPER, Result, fail, protocol as p, security as s};
use std::{
    fs::{File, OpenOptions},
    io::{IsTerminal, Read, Write},
    os::{
        fd::{AsRawFd, FromRawFd},
        unix::fs::OpenOptionsExt,
    },
    process::{Command, Stdio},
    sync::{
        Arc, Mutex,
        atomic::{AtomicI32, Ordering},
    },
};
use zeroize::{Zeroize, Zeroizing};
static INPUT_ERROR: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
static RESULT_FD: AtomicI32 = AtomicI32::new(-1);
static FINAL: Mutex<Option<serde_json::Value>> = Mutex::new(None);
static SIGNAL: AtomicI32 = AtomicI32::new(0);
static SUDO_PID: AtomicI32 = AtomicI32::new(0);
extern "C" fn signal(sig: i32) {
    SIGNAL.store(sig, Ordering::SeqCst);
    let pid = SUDO_PID.load(Ordering::SeqCst);
    if pid > 0 {
        unsafe {
            libc::kill(pid, sig);
        }
    }
}
struct Echo {
    fd: i32,
    old: libc::termios,
}
impl Drop for Echo {
    fn drop(&mut self) {
        unsafe {
            libc::tcsetattr(self.fd, libc::TCSANOW, &self.old);
        }
    }
}
fn tty_line(prompt: &str, hidden: bool) -> Result<Zeroizing<String>> {
    let mut tty = OpenOptions::new()
        .read(true)
        .write(true)
        .custom_flags(libc::O_CLOEXEC | libc::O_NOCTTY)
        .open("/dev/tty")?;
    tty.write_all(prompt.as_bytes())?;
    tty.flush()?;
    let mut old = std::mem::MaybeUninit::<libc::termios>::uninit();
    if unsafe { libc::tcgetattr(tty.as_raw_fd(), old.as_mut_ptr()) } != 0 {
        return fail("terminal unavailable");
    }
    let old = unsafe { old.assume_init() };
    let _guard = Echo {
        fd: tty.as_raw_fd(),
        old,
    };
    if hidden {
        let mut new = old;
        new.c_lflag &= !libc::ECHO;
        if unsafe { libc::tcsetattr(tty.as_raw_fd(), libc::TCSANOW, &new) } != 0 {
            return fail("cannot disable echo");
        }
    }
    let result = read_line(&mut tty, if hidden { 110 } else { 128 });
    if hidden {
        let _ = tty.write_all(b"\n");
    }
    result
}
fn read_line(file: &mut impl Read, limit: usize) -> Result<Zeroizing<String>> {
    let mut b = Zeroizing::new(Vec::new());
    loop {
        let mut c = [0];
        let n = file.read(&mut c)?;
        if n == 0 || c[0] == b'\n' {
            break;
        }
        if b.len() >= limit {
            return fail("input too long");
        }
        b.push(c[0]);
    }
    if b.last() == Some(&b'\r') {
        b.pop();
    }
    Ok(Zeroizing::new(
        std::str::from_utf8(&b)
            .map_err(|_| "input must be UTF-8")?
            .to_owned(),
    ))
}
// Use the real calling UID, never USER/LOGNAME or sudo environment metadata.
fn current_username() -> Result<String> {
    let mut pw = std::mem::MaybeUninit::<libc::passwd>::uninit();
    let mut found = std::ptr::null_mut();
    let mut buffer = vec![0u8; 65536];
    if unsafe {
        libc::getpwuid_r(
            libc::getuid(),
            pw.as_mut_ptr(),
            buffer.as_mut_ptr().cast(),
            buffer.len(),
            &mut found,
        )
    } != 0
        || found.is_null()
    {
        return fail("Cannot find your account. Specify a recipient username explicitly.");
    }
    let name = unsafe { std::ffi::CStr::from_ptr(pw.assume_init().pw_name) }
        .to_str()?
        .to_owned();
    s::valid_user(&name)?;
    Ok(name)
}
fn local_expiry(utc: &str) -> String {
    // The helper sends canonical UTC; retain it if parsing/local formatting fails.
    let formatted = (|| -> Option<String> {
        if utc.len() != 20 || !utc.is_ascii() {
            return None;
        }
        let mut tm: libc::tm = unsafe { std::mem::zeroed() };
        tm.tm_year = utc[0..4].parse::<i32>().ok()? - 1900;
        tm.tm_mon = utc[5..7].parse::<i32>().ok()? - 1;
        tm.tm_mday = utc[8..10].parse().ok()?;
        tm.tm_hour = utc[11..13].parse().ok()?;
        tm.tm_min = utc[14..16].parse().ok()?;
        tm.tm_sec = utc[17..19].parse().ok()?;
        let timestamp = unsafe { libc::timegm(&mut tm) };
        if timestamp < 0 || agent_sudo::store::utc(timestamp as u64) != utc {
            return None;
        }
        let mut local = std::mem::MaybeUninit::<libc::tm>::uninit();
        if unsafe { libc::localtime_r(&timestamp, local.as_mut_ptr()) }.is_null() {
            return None;
        }
        let mut output = [0u8; 128];
        let n = unsafe {
            libc::strftime(
                output.as_mut_ptr().cast(),
                output.len(),
                c"%Y-%m-%d %H:%M %Z (%z)".as_ptr(),
                local.as_ptr(),
            )
        };
        if n == 0 {
            return None;
        }
        Some(std::str::from_utf8(&output[..n]).ok()?.to_owned())
    })();
    formatted.unwrap_or_else(|| utc.to_owned())
}
fn help() {
    println!(
        r#"agent-sudo {}

Run commands as root using a temporary grant from an administrator.

FOR AGENTS
  1. Receive a token privately from an administrator for your Linux account.
     You do not need the administrator's password.
  2. Run a command using its absolute path, for example:

       agent-sudo run -- /usr/bin/id </dev/null

     Enter the token at the hidden prompt. Command stdin must be redirected
     or piped; interactive terminal programs are not supported.
  3. For automation, supply the token through an already-open private file
     descriptor: --key-fd FD (FD must be at least 3). It reads one token
     line and keeps command stdin separate. Never put tokens in command
     arguments, environment variables, shell history or logs.

  agent-sudo status                 Show your grants (JSON, no tokens)
  agent-sudo revoke GRANT-ID        Revoke one grant received by you
  agent-sudo revoke --all           Revoke all grants received by you

  If a grant expires or is revoked, ask an administrator for a new token.
  Expiry and revocation stop new commands; admitted root work can continue.

FOR ADMINISTRATORS
  agent-sudo [USERNAME [MINUTES]]   Issue a grant; missing values prompt
  agent-sudo grant --user USER --minutes MINUTES
  agent-sudo admin list             List grants
  agent-sudo admin revoke GRANT-ID  Revoke a grant
  agent-sudo revoke all             Revoke grants you issued
  agent-sudo update                 Install the latest release, if newer
  agent-sudo update --check         Only report whether a newer release exists

  Updating reinstalls agent-sudo through sudo and invalidates every
  existing grant. agent-sudo never updates itself automatically.

  Prompt defaults are the current account and 10 minutes; the recipient must
  be an existing non-root account and duration must be 1-1440 minutes. Sudo
  handles administrator authentication. Give the token to the agent privately.

RUN OPTIONS
  agent-sudo run [--key-fd FD] [--result-fd FD] [--json-result] -- /absolute/program [args...]
  --result-fd FD   Write a final JSON result to a separate descriptor >= 3;
                   distinguishes command exit 125 from an agent-sudo error.
  --json-result    Write a convenience JSON result to stderr (mixed with
                   command stderr). Key and result descriptors must differ.

  agent-sudo --help, -h            Show this help
  agent-sudo --version             Show version

Full guide: https://simple-help.com/tools/agent-sudo"#,
        agent_sudo::VERSION
    );
}
/// Reason sent by the helper for administrative operations, bounded and without control characters.
fn helper_reason(b: &[u8]) -> Option<String> {
    let v: serde_json::Value = serde_json::from_slice(b).ok()?;
    let m = v["message"].as_str()?;
    Some(m.chars().filter(|c| !c.is_control()).take(300).collect())
}
fn call(op: &str, mut request: p::Request, key_fd: Option<i32>, json_result: bool) -> Result<i32> {
    // Preflight policy before reading token; actual run rechecks READY before transmission.

    if op == "run" {
        call("preflight", p::Request::empty(), None, false)?;
        let mut t = if let Some(fd) = key_fd {
            let mut f = unsafe { File::from_raw_fd(fd) };
            read_line(&mut f, 110)?
        } else {
            tty_line("Access token (hidden): ", true)?
        };
        agent_sudo::store::token(&t)?;
        request.token = Some(std::mem::take(&mut *t));
    }
    let administrative = matches!(
        op,
        "grant" | "admin-list" | "admin-revoke" | "admin-revoke-created"
    );
    let mut child = Command::new("/usr/bin/sudo")
        .args([
            if administrative { "-k" } else { "-n" },
            "--",
            HELPER,
            if op == "preflight" { "status" } else { op },
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()?;
    SUDO_PID.store(child.id() as i32, Ordering::SeqCst);
    let mut w = child.stdin.take().ok_or("missing transport")?;
    let mut r = child.stdout.take().ok_or("missing response")?;
    let ready = p::read_frame(&mut r);
    if !matches!(&ready,Ok((b'R',b))if b.is_empty()) {
        SUDO_PID.store(0, Ordering::SeqCst);
        let status = child.wait();
        if administrative {
            let reason = match &ready {
                Ok((b'X', b)) => helper_reason(b),
                _ => None,
            };
            return match reason {
                Some(m) => fail(&format!("Administrative operation failed: {m}")),
                None if status.is_ok_and(|s| s.code() == Some(1)) => fail(
                    "Administrative operation failed: sudo did not authorize this account to run the agent-sudo helper.",
                ),
                None => fail(
                    "Administrative operation failed before the helper responded. Check `journalctl -t agent-sudo-helper` and rerun the installer if agent-sudo is not installed.",
                ),
            };
        }
        return fail(
            "Access is unavailable. Your grant may have expired or been revoked. Ask an administrator to check your grant and the installation policy.",
        );
    }
    p::write_request(&mut w, &request)?;
    request.token.zeroize();
    let transport = Arc::new(Mutex::new(w));
    if op == "run" {
        let (k, b) = p::read_frame(&mut r)?;
        if k != b'A' || !b.is_empty() {
            SUDO_PID.store(0, Ordering::SeqCst);
            let _ = child.wait();
            return fail(
                "Access was not authorized. Check your token or ask an administrator for a new grant.",
            );
        }
        let wt = transport.clone();
        std::thread::spawn(move || {
            let mut input = std::io::stdin();
            let mut b = [0; p::CHUNK];
            loop {
                match input.read(&mut b) {
                    Ok(0) => {
                        let _ = p::frame(&mut *wt.lock().unwrap(), 1, b"");
                        break;
                    }
                    Ok(n) => {
                        if p::frame(&mut *wt.lock().unwrap(), 0, &b[..n]).is_err() {
                            break;
                        }
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                    Err(_) => {
                        INPUT_ERROR.store(true, Ordering::SeqCst);
                        let _ = p::frame(&mut *wt.lock().unwrap(), 1, b"");
                        break;
                    }
                }
            }
        });
    }
    let mut stdout = std::io::stdout();
    let mut stderr = std::io::stderr();
    let result = (|| -> Result<i32> {
        loop {
            let (kind, bytes) = p::read_frame(&mut r)?;
            let mut data = Zeroizing::new(bytes);
            match kind {
                b'O' => stdout.write_all(&data)?,
                b'E' => stderr.write_all(&data)?,
                b'J' => {
                    if op == "grant" {
                        let mut v: serde_json::Value = serde_json::from_slice(&data)?;
                        let id = v["id"].as_str().ok_or("missing grant ID")?.to_owned();
                        let token =
                            Zeroizing::new(v["token"].as_str().ok_or("missing token")?.to_owned());
                        if let Some(serde_json::Value::String(t)) = v.get_mut("token") {
                            t.zeroize();
                        }
                        let recipient = v["recipient"].as_str().ok_or("missing recipient")?;
                        let expires = v["expires_utc"].as_str().ok_or("missing expiry")?;
                        let minutes = request.minutes.ok_or("missing duration")?;
                        eprintln!(
                            "\nAccess granted\n  Account: {recipient}\n  Expires: {} (in {minutes} minutes)\n",
                            local_expiry(expires)
                        );
                        if stdout.is_terminal() {
                            eprintln!("Copy and paste this line to your agent:");
                            writeln!(
                                stdout,
                                "see: https://simple-help.com/tools/agent-sudo | {}",
                                *token
                            )?;
                        } else {
                            eprintln!("Give this token privately to the agent:");
                            writeln!(stdout, "{}", *token)?;
                        }
                        stdout.flush()?;
                        eprintln!(
                            "\nRevoke this grant:\n  agent-sudo admin revoke {id}\n\nExpiry stops new commands. Already running commands can continue."
                        );
                        data.zeroize();
                        transport
                            .lock()
                            .map_err(|_| "transport lock failed")?
                            .write_all(&[6])?;
                    } else if op == "admin-revoke-created" {
                        let v: serde_json::Value = serde_json::from_slice(&data)?;
                        let count = v["revoked"].as_u64().ok_or("missing revocation count")?;
                        writeln!(
                            stdout,
                            "Revoked {count} grant(s) issued by your account.\nAlready running commands can continue."
                        )?;
                    } else if op != "preflight" {
                        stdout.write_all(&data)?;
                        stdout.write_all(b"\n")?;
                    }
                }
                b'X' => {
                    let v: serde_json::Value = serde_json::from_slice(&data)?;
                    if op != "preflight" {
                        *FINAL.lock().map_err(|_| "result lock")? = Some(v.clone());
                    }
                    if json_result && v["kind"] == "exit" {
                        stderr.write_all(&data)?;
                        stderr.write_all(b"\n")?;
                    }
                    if v["kind"] == "error" {
                        if administrative && let Some(m) = helper_reason(&data) {
                            return fail(&format!("Administrative operation failed: {m}"));
                        }
                        return fail("helper rejected operation");
                    }
                    if v["kind"] != "exit" {
                        return fail("invalid final response");
                    }
                    let code = if let Some(s) = v["signal"].as_i64() {
                        128 + s
                    } else {
                        v["code"].as_i64().ok_or("missing exit status")?
                    };
                    return Ok(code.min(255) as i32);
                }
                _ => return fail("unexpected helper response"),
            }
        }
    })();
    drop(transport);
    if result.is_err() {
        let _ = child.kill();
    }
    SUDO_PID.store(0, Ordering::SeqCst);
    let status = child.wait()?;
    if INPUT_ERROR.load(Ordering::SeqCst) {
        return fail("command input read failed");
    }
    if !status.success() {
        return fail("sudo/helper failed or stream incomplete");
    }
    result
}
const BOOTSTRAP_URL: &str = "https://tools.simplehelp.io/agent-sudo/install.sh";
fn version_parts(v: &str) -> Option<[u64; 3]> {
    let mut it = v.split('.').map(|x| {
        (!x.is_empty() && x.bytes().all(|c| c.is_ascii_digit()))
            .then(|| x.parse().ok())
            .flatten()
    });
    let r = [it.next()??, it.next()??, it.next()??];
    it.next().is_none().then_some(r)
}
/// Version pinned by the published bootstrap: its `agent_sudo_version=X.Y.Z` line.
fn bootstrap_version(script: &str) -> Option<&str> {
    let mut found = script
        .lines()
        .filter_map(|l| l.strip_prefix("agent_sudo_version="));
    let v = found.next()?;
    (found.next().is_none() && version_parts(v).is_some()).then_some(v)
}
struct TempDir(std::path::PathBuf);
impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}
/// Download the published bootstrap once, then run exactly that file if it pins a newer
/// version. The bootstrap verifies the package hash and invokes the offline installer
/// through sudo, as the documented one-line installation does.
fn update(check_only: bool) -> Result<i32> {
    let base = std::env::temp_dir().join("agent-sudo-update.XXXXXX");
    let template = std::ffi::CString::new(base.into_os_string().into_encoded_bytes())
        .map_err(|_| "invalid temporary directory")?;
    let raw = template.into_raw();
    let made = unsafe { libc::mkdtemp(raw) };
    let template = unsafe { std::ffi::CString::from_raw(raw) };
    if made.is_null() {
        return fail("cannot create temporary directory");
    }
    let dir = TempDir(std::path::PathBuf::from(
        <std::ffi::OsString as std::os::unix::ffi::OsStringExt>::from_vec(template.into_bytes()),
    ));
    let script = dir.0.join("install.sh");
    let fetched = Command::new("curl")
        .args([
            "--proto",
            "=https",
            "--proto-redir",
            "=https",
            "--tlsv1.2",
            "-fsSL",
            "--connect-timeout",
            "15",
            "--max-time",
            "60",
            "--max-filesize",
            "1048576",
            "-o",
        ])
        .arg(&script)
        .arg(BOOTSTRAP_URL)
        .stdin(Stdio::null())
        .status();
    match fetched {
        Ok(s) if s.success() => {}
        Ok(_) => {
            return fail(&format!(
                "cannot download {BOOTSTRAP_URL}; nothing was changed"
            ));
        }
        Err(_) => return fail("curl is required for agent-sudo update"),
    }
    let text = std::fs::read_to_string(&script).map_err(|_| "downloaded installer is not text")?;
    let latest =
        bootstrap_version(&text).ok_or("cannot read the published version; nothing was changed")?;
    let current = agent_sudo::VERSION;
    let (Some(l), Some(c)) = (version_parts(latest), version_parts(current)) else {
        return fail("cannot compare versions");
    };
    if l <= c {
        if l < c {
            println!(
                "agent-sudo {current} is newer than the published release {latest}. Nothing to do."
            );
        } else {
            println!("agent-sudo {current} is up to date.");
        }
        return Ok(0);
    }
    if check_only {
        println!("agent-sudo {latest} is available (installed: {current}). Run: agent-sudo update");
        return Ok(0);
    }
    println!("Updating agent-sudo {current} to {latest}. All existing grants will be invalidated.");
    let status = Command::new("sh")
        .arg(&script)
        .status()
        .map_err(|_| "cannot run sh")?;
    Ok(status.code().unwrap_or(1))
}
fn real() -> Result<i32> {
    s::harden()?;
    for sig in [libc::SIGINT, libc::SIGTERM, libc::SIGHUP] {
        unsafe {
            let mut sa: libc::sigaction = std::mem::zeroed();
            sa.sa_sigaction = signal as *const () as usize;
            libc::sigemptyset(&mut sa.sa_mask);
            libc::sigaction(sig, &sa, std::ptr::null_mut());
        }
    }
    let args: Vec<String> = std::env::args_os()
        .skip(1)
        .map(|x| {
            x.into_string()
                .map_err(|_| "non-UTF-8 arguments unsupported")
        })
        .collect::<std::result::Result<_, _>>()?;
    if args == ["--version"] {
        println!("agent-sudo {}", agent_sudo::VERSION);
        return Ok(0);
    }
    if args == ["--help"] || args == ["-h"] {
        help();
        return Ok(0);
    }
    if args.first().map(String::as_str) == Some("update") {
        return match &args[1..] {
            [] => update(false),
            [c] if c == "--check" => update(true),
            _ => fail("usage: agent-sudo update [--check]"),
        };
    }
    let mut r = p::Request::empty();
    let mut key = None;
    let mut json = false;
    let reserved = ["grant", "run", "status", "revoke", "admin", "update"];
    let op = if args.is_empty()
        || (!reserved.contains(&args[0].as_str()) && !args[0].starts_with('-') && args.len() <= 2)
    {
        eprintln!("\nGrant temporary root access\n");
        let user = if let Some(u) = args.first() {
            u.clone()
        } else {
            let current = current_username()?;
            let entered = tty_line(&format!("Username [{current}]: "), false)?;
            if entered.is_empty() {
                current
            } else {
                entered.to_string()
            }
        };
        let a = s::account(&user)?;
        if a.uid == 0 {
            return fail("recipient must be non-root");
        }
        r.user = Some(user);
        r.minutes = Some(if let Some(m) = args.get(1) {
            m.parse()?
        } else {
            let m = tty_line("Minutes [10]: ", false)?;
            if m.is_empty() { 10 } else { m.parse()? }
        });
        "grant"
    } else {
        match args[0].as_str() {
            "grant" => {
                let mut i = 1;
                while i < args.len() {
                    let v = args.get(i + 1).ok_or("missing grant value")?;
                    match args[i].as_str() {
                        "--user" if r.user.is_none() => r.user = Some(v.clone()),
                        "--minutes" if r.minutes.is_none() => r.minutes = Some(v.parse()?),
                        _ => return fail("invalid grant option"),
                    };
                    i += 2;
                }
                "grant"
            }
            "run" => {
                let mut i = 1;
                while i < args.len() && args[i] != "--" {
                    match args[i].as_str() {
                        "--key-fd" if key.is_none() => {
                            i += 1;
                            let fd: i32 = args.get(i).ok_or("missing key descriptor")?.parse()?;
                            if fd < 3 {
                                return fail("key fd must be >=3 and separate from command stdin");
                            }
                            let flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
                            if flags < 0
                                || unsafe {
                                    libc::fcntl(fd, libc::F_SETFD, flags | libc::FD_CLOEXEC)
                                } < 0
                            {
                                return fail("invalid key descriptor");
                            }
                            key = Some(fd);
                        }
                        "--result-fd" if RESULT_FD.load(Ordering::SeqCst) < 0 => {
                            i += 1;
                            let fd: i32 =
                                args.get(i).ok_or("missing result descriptor")?.parse()?;
                            if fd < 3 {
                                return fail("result fd must be >=3");
                            }
                            let flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
                            if flags < 0
                                || unsafe {
                                    libc::fcntl(fd, libc::F_SETFD, flags | libc::FD_CLOEXEC)
                                } < 0
                            {
                                return fail("invalid result descriptor");
                            }
                            RESULT_FD.store(fd, Ordering::SeqCst);
                        }
                        "--json-result" if !json => json = true,
                        _ => return fail("invalid run option"),
                    };
                    i += 1;
                }
                if args.get(i).map(String::as_str) != Some("--") {
                    return fail("run requires -- before executable");
                }
                r.argv = Some(args[i + 1..].to_vec());
                r.token = Some(String::new());
                if std::io::stdin().is_terminal() {
                    return fail(
                        "PTY execution unsupported; redirect command stdin, e.g. </dev/null",
                    );
                }
                "run"
            }
            "status" if args.len() == 1 => "status",
            "revoke" if args.len() == 2 => {
                if args[1] == "all" {
                    "admin-revoke-created"
                } else if args[1] == "--all" {
                    "revoke-all"
                } else {
                    r.id = Some(args[1].clone());
                    "revoke"
                }
            }
            "admin" if args.len() == 2 && args[1] == "list" => "admin-list",
            "admin" if args.len() == 3 && args[1] == "revoke" => {
                r.id = Some(args[2].clone());
                "admin-revoke"
            }
            _ => return fail("invalid command; use --help"),
        }
    };
    if key == Some(RESULT_FD.load(Ordering::SeqCst)) {
        return fail("key and result descriptors must differ");
    }
    r.validate(op)?;
    if op == "grant" {
        let a = s::account(r.user.as_deref().ok_or("missing recipient")?)?;
        if a.uid == 0 {
            return fail("recipient must be non-root");
        }
        eprintln!(
            "\nGrant {} full root access for {} minutes.\nSudo handles administrator authentication; passwordless policy may not prompt.",
            a.name,
            r.minutes.ok_or("missing duration")?
        );
    }
    call(op, r, key, json)
}
fn main() {
    let result = real();
    let value = match &result {
        Ok(_) => FINAL.lock().ok().and_then(|v| v.clone()),
        Err(e) => Some(serde_json::json!({"kind":"error","message":e.to_string()})),
    };
    let fd = RESULT_FD.swap(-1, Ordering::SeqCst);
    if fd >= 3 {
        let mut f = unsafe { File::from_raw_fd(fd) };
        if let Some(v) = &value
            && writeln!(f, "{v}").is_err()
        {
            eprintln!("agent-sudo: result delivery failed");
            std::process::exit(125);
        }
    }
    match result {
        Ok(n) => std::process::exit(n),
        Err(e) => {
            if std::env::args_os().any(|a| a == "--json-result") {
                eprintln!(
                    "{}",
                    serde_json::json!({"kind":"error","message":e.to_string()})
                );
            }
            eprintln!("agent-sudo: {e}");
            std::process::exit(125);
        }
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn versions() {
        assert_eq!(version_parts("1.0.10"), Some([1, 0, 10]));
        assert!(version_parts("1.0.10") > version_parts("1.0.9"));
        for bad in ["", "1.0", "1.0.0.0", "1.0.x", "v1.0.0", "1..0", "1.0.+1"] {
            assert_eq!(version_parts(bad), None, "{bad}");
        }
        let s = "#!/bin/sh\n{\nset -eu\nagent_sudo_version=1.0.6\nagent_sudo_archive=x\n}";
        assert_eq!(bootstrap_version(s), Some("1.0.6"));
        assert_eq!(
            bootstrap_version("agent_sudo_version=1.0.6\nagent_sudo_version=1.0.7"),
            None
        );
        assert_eq!(bootstrap_version("agent_sudo_version=$(evil)"), None);
        assert_eq!(bootstrap_version("<html>not found</html>"), None);
    }
}
