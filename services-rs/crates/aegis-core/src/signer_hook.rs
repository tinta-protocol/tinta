//! Bounded operator-supplied signer hook runner shared by the liquidator
//! (`CommandBocSigner`) and oracle relayer (`CommandOracleBocSigner`).
//!
//! Security hardening (AUD2-L8): every invocation enforces a wall-clock timeout
//! (killing the child on expiry) and caps captured stdout/stderr bytes so a
//! hung or noisy hook can never stall the daemon or exhaust memory.

use std::io::{Read, Write};
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use crate::error::{CoreError, CoreResult};

pub const DEFAULT_SIGNER_HOOK_TIMEOUT_MS: u64 = 10_000;
pub const MAX_SIGNER_HOOK_TIMEOUT_MS: u64 = 120_000;
pub const MAX_SIGNER_HOOK_STDOUT_BYTES: usize = 4_000_000;
pub const MAX_SIGNER_HOOK_STDERR_BYTES: usize = 16_384;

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

fn read_capped<R: Read + Send + 'static>(pipe: Option<R>, cap: usize) -> (Vec<u8>, bool) {
    let Some(mut reader) = pipe else {
        return (Vec::new(), false);
    };
    let mut out = Vec::new();
    let mut truncated = false;
    let mut buf = [0u8; 8192];
    loop {
        match reader.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                if out.len() < cap {
                    let take = (cap - out.len()).min(n);
                    out.extend_from_slice(&buf[..take]);
                    if take < n {
                        truncated = true;
                    }
                } else {
                    truncated = true;
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => break,
        }
    }
    (out, truncated)
}

/// Runs `program` with JSON bytes on stdin, returning capped stdout/stderr and
/// enforcing a hard timeout. The child is killed if it exceeds `timeout_ms`.
#[cfg(unix)]
fn kill_process_group(pid: u32) {
    let _ = Command::new("kill")
        .arg("-KILL")
        .arg(format!("-{pid}"))
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
}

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
    let writer = std::thread::spawn(move || {
        if let Some(mut pipe) = stdin {
            let _ = pipe.write_all(&input_bytes);
        }
    });
    let (stdout_tx, stdout_rx) = std::sync::mpsc::channel();
    let (stderr_tx, stderr_rx) = std::sync::mpsc::channel();
    let stdout_reader = std::thread::spawn(move || {
        let _ = stdout_tx.send(read_capped(stdout, max_stdout));
    });
    let stderr_reader = std::thread::spawn(move || {
        let _ = stderr_tx.send(read_capped(stderr, max_stderr));
    });
    let started = Instant::now();
    let timeout = Duration::from_millis(timeout_ms);
    let mut timed_out = false;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) => {
                if started.elapsed() >= timeout {
                    timed_out = true;
                    #[cfg(unix)]
                    kill_process_group(child_pid);
                    let _ = child.kill();
                    break child
                        .wait()
                        .map_err(|e| CoreError::Io(format!("signer hook wait failed: {e}")))?;
                }
                std::thread::sleep(Duration::from_millis(5));
            }
            Err(e) => {
                #[cfg(unix)]
                kill_process_group(child_pid);
                let _ = child.kill();
                let _ = child.wait();
                return Err(CoreError::Io(format!(
                    "signer hook wait failed: {e}"
                )));
            }
        }
    };
    let _ = writer.join();
    // On normal exit, let pipes drain naturally first so we do not spawn `kill`
    // or risk PID reuse; only signal the process group if a grandchild is still
    // holding stdout/stderr open after the grace window (guaranteeing PGID is live).
    let mut stdout_out = None;
    let mut stderr_out = None;
    if !timed_out {
        let drain_deadline = Instant::now() + Duration::from_millis(50);
        if let Ok(res) = stdout_rx.recv_timeout(drain_deadline.saturating_duration_since(Instant::now())) {
            stdout_out = Some(res);
        }
        if let Ok(res) = stderr_rx.recv_timeout(drain_deadline.saturating_duration_since(Instant::now())) {
            stderr_out = Some(res);
        }
        if stdout_out.is_none() || stderr_out.is_none() {
            #[cfg(unix)]
            kill_process_group(child_pid);
        }
    }
    let (stdout, stdout_truncated) = stdout_out
        .or_else(|| stdout_rx.recv().ok())
        .unwrap_or((Vec::new(), false));
    let (stderr, stderr_truncated) = stderr_out
        .or_else(|| stderr_rx.recv().ok())
        .unwrap_or((Vec::new(), false));
    let _ = stdout_reader.join();
    let _ = stderr_reader.join();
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

    #[test]
    fn rejects_symlink_hook_and_bad_timeout() {
        let dir = tempdir().unwrap();
        let missing = dir.path().join("missing");
        assert!(validate_signer_hook_file(&missing, "HOOK").is_err());
        assert!(run_signer_hook(&missing, b"{}", 0, 10, 10).is_err());
        assert!(run_signer_hook(&missing, b"{}", MAX_SIGNER_HOOK_TIMEOUT_MS + 1, 10, 10).is_err());
    }
}
