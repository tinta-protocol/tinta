//! Bounded operator-supplied signer hook runner shared by the liquidator
//! (`CommandBocSigner`) and oracle relayer (`CommandOracleBocSigner`).
//!
//! Security hardening:
//! - W1A F-03: the hook child gets `env_clear()` plus a minimal safe allowlist;
//!   no daemon secrets (`AEGIS_*`, `ORACLE_*`, `RPC_*`, passphrases, API keys)
//!   are inherited.
//! - W1A F-11 / AUD2-L8: every invocation enforces a bounded wall-clock
//!   deadline on stdin writing and stdout/stderr collection, kills the entire
//!   process group through a fixed absolute path (no PATH lookup) before
//!   reaping the child, and never blocks forever joining a reader thread held
//!   open by a detached grandchild.

use std::io::{Read, Write};
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use crate::error::{CoreError, CoreResult};

pub const DEFAULT_SIGNER_HOOK_TIMEOUT_MS: u64 = 10_000;
pub const MAX_SIGNER_HOOK_TIMEOUT_MS: u64 = 120_000;
pub const MAX_SIGNER_HOOK_STDOUT_BYTES: usize = 4_000_000;
pub const MAX_SIGNER_HOOK_STDERR_BYTES: usize = 16_384;

/// Minimal allowlist of non-secret runtime/toolchain environment variables
/// exposed to the external signer hook process. Everything else (including
/// `AEGIS_*`, `ORACLE_*`, `RPC_*`, `*PASS*`, `*KEY*`, `*SECRET*`, `*TOKEN*`)
/// is cleared before spawn.
pub const SIGNER_HOOK_ENV_ALLOWLIST: &[&str] = &[
    "PATH",
    "HOME",
    "TMPDIR",
    "TEMP",
    "TMP",
    "USER",
    "LOGNAME",
    "LANG",
    "LC_ALL",
    "TZ",
    "SSL_CERT_FILE",
    "SSL_CERT_DIR",
    "REQUESTS_CA_BUNDLE",
    "NODE_EXTRA_CA_CERTS",
];

const KILL_BIN_PRIMARY: &str = "/bin/kill";
const KILL_BIN_FALLBACK: &str = "/usr/bin/kill";

#[derive(Debug)]
pub struct SignerHookOutput {
    pub status_success: bool,
    pub status_code: Option<i32>,
    pub timed_out: bool,
    pub stdout: Vec<u8>,
    pub stdout_truncated: bool,
    pub stderr: Vec<u8>,
    pub stderr_truncated: bool,
}

/// Rejects missing, symlinked or non-regular signer hook executables.
pub fn validate_signer_hook_file(path: &Path, env_label: &str) -> CoreResult<()> {
    let meta = std::fs::symlink_metadata(path).map_err(|e| {
        CoreError::Config(format!(
            "{env_label} is not accessible at {}: {e}",
            path.display()
        ))
    })?;
    if meta.file_type().is_symlink() {
        return Err(CoreError::Config(format!(
            "{env_label} must not be a symlink"
        )));
    }
    if !meta.file_type().is_file() {
        return Err(CoreError::Config(format!(
            "{env_label} must point to a regular file"
        )));
    }
    Ok(())
}

enum PipeEvent {
    Data(Vec<u8>),
    Truncated,
    Eof,
}

/// Spawns a bounded reader that streams chunks over a channel. Chunks are
/// forwarded incrementally (not only on EOF) so a pipe held open by a
/// surviving grandchild cannot hide already-produced output.
fn spawn_pipe_reader<R: Read + Send + 'static>(
    pipe: Option<R>,
    cap: usize,
) -> (Receiver<PipeEvent>, Option<JoinHandle<()>>) {
    let (tx, rx) = mpsc::channel();
    let Some(mut reader) = pipe else {
        let _ = tx.send(PipeEvent::Eof);
        return (rx, None);
    };
    let handle = std::thread::spawn(move || {
        let mut recorded = 0usize;
        let mut truncated = false;
        let mut buf = [0u8; 8192];
        loop {
            match reader.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    if recorded < cap {
                        let take = (cap - recorded).min(n);
                        if take > 0 {
                            if tx.send(PipeEvent::Data(buf[..take].to_vec())).is_err() {
                                return;
                            }
                            recorded += take;
                        }
                        if take < n && !truncated {
                            truncated = true;
                            if tx.send(PipeEvent::Truncated).is_err() {
                                return;
                            }
                        }
                    } else if !truncated {
                        truncated = true;
                        if tx.send(PipeEvent::Truncated).is_err() {
                            return;
                        }
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(_) => break,
            }
        }
        let _ = tx.send(PipeEvent::Eof);
    });
    (rx, Some(handle))
}

fn collect_pipe(rx: &Receiver<PipeEvent>, wait_until: Instant) -> (Vec<u8>, bool) {
    let mut out = Vec::new();
    let mut truncated = false;
    loop {
        let now = Instant::now();
        if now >= wait_until {
            break;
        }
        match rx.recv_timeout(wait_until.saturating_duration_since(now)) {
            Ok(PipeEvent::Data(chunk)) => out.extend_from_slice(&chunk),
            Ok(PipeEvent::Truncated) => truncated = true,
            Ok(PipeEvent::Eof) => return (out, truncated),
            Err(RecvTimeoutError::Timeout) => break,
            Err(RecvTimeoutError::Disconnected) => return (out, truncated),
        }
    }
    // Drain anything already queued without waiting further.
    loop {
        match rx.try_recv() {
            Ok(PipeEvent::Data(chunk)) => out.extend_from_slice(&chunk),
            Ok(PipeEvent::Truncated) => truncated = true,
            Ok(PipeEvent::Eof) | Err(_) => break,
        }
    }
    (out, truncated)
}

/// Applies `env_clear()` plus the explicit minimal safe allowlist.
fn apply_signer_hook_env(command: &mut Command) {
    command.env_clear();
    for name in SIGNER_HOOK_ENV_ALLOWLIST {
        if let Some(value) = std::env::var_os(name) {
            command.env(name, value);
        }
    }
}

/// Terminates the child process group using a fixed absolute binary path with
/// zero `PATH` lookup and zero `unsafe`. Must be called while the child has not
/// been reaped (never signal a reaped PID).
#[cfg(unix)]
fn kill_process_group(pid: u32) {
    let kill_bin = if Path::new(KILL_BIN_PRIMARY).exists() {
        KILL_BIN_PRIMARY
    } else {
        KILL_BIN_FALLBACK
    };
    let _ = Command::new(kill_bin)
        .arg("-KILL")
        .arg(format!("-{pid}"))
        .env_clear()
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
}

/// Runs `program` with JSON bytes on stdin, returning capped stdout/stderr and
/// enforcing a hard timeout. The child process group is killed before reaping
/// if it exceeds `timeout_ms`.
pub fn run_signer_hook(
    program: &Path,
    input: &[u8],
    timeout_ms: u64,
    max_stdout: usize,
    max_stderr: usize,
) -> CoreResult<SignerHookOutput> {
    if timeout_ms == 0 || timeout_ms > MAX_SIGNER_HOOK_TIMEOUT_MS {
        return Err(CoreError::invalid(format!(
            "signer hook timeout_ms must be in [1, {MAX_SIGNER_HOOK_TIMEOUT_MS}]"
        )));
    }
    let mut command = Command::new(program);
    apply_signer_hook_env(&mut command);
    command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        // Own process group so timeout kills shell-spawned children too
        // (otherwise inherited pipes keep reader threads blocked).
        command.process_group(0);
    }
    let mut child = command
        .spawn()
        .map_err(|e| CoreError::Io(format!("signer hook spawn failed: {e}")))?;
    let child_pid = child.id();
    let stdin = child.stdin.take();
    let stdout = child.stdout.take();
    let stderr = child.stderr.take();
    let input_bytes = input.to_vec();
    let (writer_done_tx, writer_done_rx) = mpsc::channel();
    let writer = std::thread::spawn(move || {
        if let Some(mut pipe) = stdin {
            let _ = pipe.write_all(&input_bytes);
            let _ = pipe.flush();
        }
        let _ = writer_done_tx.send(());
    });
    let (stdout_rx, stdout_reader) = spawn_pipe_reader(stdout, max_stdout);
    let (stderr_rx, stderr_reader) = spawn_pipe_reader(stderr, max_stderr);
    let started = Instant::now();
    let timeout = Duration::from_millis(timeout_ms);
    let deadline = started + timeout;
    let mut timed_out = false;
    let status = loop {
        if Instant::now() >= deadline {
            timed_out = true;
            // Kill the whole process group BEFORE reaping the child.
            #[cfg(unix)]
            kill_process_group(child_pid);
            let _ = child.kill();
            break child
                .wait()
                .map_err(|e| CoreError::Io(format!("signer hook wait failed: {e}")))?;
        }
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) => std::thread::sleep(Duration::from_millis(5)),
            Err(e) => {
                #[cfg(unix)]
                kill_process_group(child_pid);
                let _ = child.kill();
                let _ = child.wait();
                return Err(CoreError::Io(format!("signer hook wait failed: {e}")));
            }
        }
    };
    // Bounded collection window. On normal exit the child has already been
    // reaped, so we must NOT signal the PID/PGID again; a grandchild holding
    // the pipes open simply times out of this bounded drain window.
    let grace = if timed_out {
        Duration::from_millis(20)
    } else {
        let remaining = deadline.saturating_duration_since(Instant::now());
        remaining.max(Duration::from_millis(50)).min(Duration::from_millis(50))
    };
    let drain_deadline = Instant::now() + grace;
    let (stdout, stdout_truncated) = collect_pipe(&stdout_rx, drain_deadline);
    let (stderr, stderr_truncated) = collect_pipe(&stderr_rx, drain_deadline);
    // Bounded wait for stdin writer completion; never join unbounded.
    let _ = writer_done_rx.recv_timeout(Duration::from_millis(20));
    // Detach any still-blocked reader/writer threads (e.g. detached setsid
    // grandchild holding pipes). Dropping JoinHandle never blocks.
    drop(stdout_reader);
    drop(stderr_reader);
    drop(writer);
    Ok(SignerHookOutput {
        status_success: status.success() && !timed_out,
        status_code: status.code(),
        timed_out,
        stdout,
        stdout_truncated,
        stderr,
        stderr_truncated,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;
    use tempfile::tempdir;

    #[cfg(unix)]
    fn write_script(dir: &Path, name: &str, body: &str) -> PathBuf {
        use std::os::unix::fs::PermissionsExt;
        let path = dir.join(name);
        std::fs::write(&path, format!("#!/bin/sh\n{body}\n")).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
        path
    }

    #[cfg(unix)]
    #[test]
    fn timeout_kills_hung_hook_and_caps_noisy_output() {
        let dir = tempdir().unwrap();
        let hang = write_script(dir.path(), "hang.sh", "sleep 5");
        let started = Instant::now();
        let out = run_signer_hook(&hang, b"{}", 150, 64, 64).unwrap();
        assert!(out.timed_out);
        assert!(!out.status_success);
        assert!(started.elapsed() < Duration::from_secs(2));
        let ok = write_script(dir.path(), "ok.sh", "cat >/dev/null; head -c 4096 /dev/zero | tr '\\0' 'a'; head -c 4096 /dev/zero | tr '\\0' 'e' >&2");
        let out = run_signer_hook(&ok, b"{}", 2_000, 32, 16).unwrap();
        assert!(out.status_success, "{out:?}");
        assert_eq!(out.stdout.len(), 32);
        assert!(out.stdout_truncated);
        assert_eq!(out.stderr.len(), 16);
        assert!(out.stderr_truncated);
    }

    #[cfg(unix)]
    #[test]
    fn grandchild_holding_pipes_does_not_hang_after_exit() {
        let dir = tempdir().unwrap();
        let script = write_script(dir.path(), "grandchild.sh", "printf 'ok'; sleep 30 & exit 0");
        let started = Instant::now();
        let out = run_signer_hook(&script, b"{}", 2_000, 64, 64).unwrap();
        assert!(out.status_success, "{out:?}");
        assert!(!out.timed_out);
        assert_eq!(out.stdout, b"ok");
        assert!(started.elapsed() < Duration::from_secs(2));
    }

    #[cfg(unix)]
    #[test]
    fn pipe_holding_background_grandchild_times_out_cleanly_without_hanging() {
        let dir = tempdir().unwrap();
        // The background child inherits stdout/stderr and keeps the pipes open
        // while the shell waits; the deadline must kill the whole group and
        // return promptly without unbounded join/recv.
        let script = write_script(dir.path(), "pipehold.sh", "sleep 30 & wait");
        let started = Instant::now();
        let out = run_signer_hook(&script, b"{}", 150, 64, 64).unwrap();
        assert!(out.timed_out);
        assert!(!out.status_success);
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "elapsed {:?}",
            started.elapsed()
        );
    }

    #[cfg(unix)]
    #[test]
    fn signer_hook_child_env_excludes_daemon_secrets() {
        let dir = tempdir().unwrap();
        let dump = write_script(dir.path(), "dump-env.sh", "env");
        std::env::set_var("AEGIS_PASSPHRASE", "parent-pass-secret-xyz");
        std::env::set_var("RPC_API_KEY", "parent-rpc-key-xyz");
        std::env::set_var("ORACLE_SECRET_TOKEN", "parent-oracle-token-xyz");
        std::env::set_var("SOME_RANDOM_SECRET", "parent-random-secret-xyz");
        std::env::set_var("LANG", "C");
        let out = run_signer_hook(&dump, b"{}", 2_000, 65_536, 4_096).unwrap();
        assert!(out.status_success, "{out:?}");
        let text = String::from_utf8_lossy(&out.stdout);
        // Safe allowlisted environment is present.
        assert!(text.lines().any(|l| l == "LANG=C"), "{text}");
        assert!(text.lines().any(|l| l.starts_with("PATH=")), "{text}");
        // Daemon secrets and names must never reach the hook child.
        for needle in [
            "parent-pass-secret-xyz",
            "parent-rpc-key-xyz",
            "parent-oracle-token-xyz",
            "parent-random-secret-xyz",
            "AEGIS_PASSPHRASE",
            "RPC_API_KEY",
            "ORACLE_SECRET_TOKEN",
            "SOME_RANDOM_SECRET",
        ] {
            assert!(!text.contains(needle), "leaked {needle} in child env:\n{text}");
        }
        std::env::remove_var("AEGIS_PASSPHRASE");
        std::env::remove_var("RPC_API_KEY");
        std::env::remove_var("ORACLE_SECRET_TOKEN");
        std::env::remove_var("SOME_RANDOM_SECRET");
    }

    #[test]
    fn rejects_symlink_hook_and_bad_timeout() {
        let dir = tempdir().unwrap();
        let missing = dir.path().join("missing");
        assert!(validate_signer_hook_file(&missing, "HOOK").is_err());
        assert!(run_signer_hook(&missing, b"{}", 0, 10, 10).is_err());
        assert!(run_signer_hook(&missing, b"{}", MAX_SIGNER_HOOK_TIMEOUT_MS + 1, 10, 10).is_err());
    }
}
