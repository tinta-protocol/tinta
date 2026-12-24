//! Shared daemon lifecycle helpers: heartbeat file, graceful SIGINT/SIGTERM
//! shutdown and consecutive-error circuit breaking.

use std::future::Future;
use std::path::{Path, PathBuf};
use std::time::Duration;

use crate::error::{CoreError, CoreResult};
use crate::oracle::sources::system_now_sec;

pub fn log_info(prefix: &str, message: &str) {
    println!("[{prefix}] {message}");
}

pub fn log_warn(prefix: &str, message: &str) {
    eprintln!("[{prefix}] WARN {message}");
}

pub fn log_error(prefix: &str, message: &str) {
    eprintln!("[{prefix}] ERROR {message}");
}

pub async fn write_heartbeat(path: Option<&Path>) -> CoreResult<()> {
    let Some(path) = path else {
        return Ok(());
    };
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        tokio::fs::create_dir_all(parent)
            .await
            .map_err(|e| CoreError::Io(format!("heartbeat mkdir failed: {e}")))?;
    }
    let content = format!("{}\n", system_now_sec());
    tokio::fs::write(path, content)
        .await
        .map_err(|e| CoreError::Io(format!("heartbeat write failed: {e}")))?;
    Ok(())
}

/// Resolves on SIGINT or SIGTERM (Unix).
pub async fn shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        match signal(SignalKind::terminate()) {
            Ok(mut term) => {
                tokio::select! {
                    _ = tokio::signal::ctrl_c() => {}
                    _ = term.recv() => {}
                }
            }
            Err(_) => {
                let _ = tokio::signal::ctrl_c().await;
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}

/// Polling loop with graceful shutdown, heartbeat and max-consecutive-errors.
pub async fn run_daemon_loop<F, Fut>(
    name: &str,
    poll_interval_ms: u64,
    max_consecutive_errors: u32,
    healthcheck_path: Option<PathBuf>,
    tick: F,
) -> CoreResult<()>
where
    F: FnMut() -> Fut,
    Fut: Future<Output = CoreResult<()>>,
{
    run_daemon_loop_with_shutdown(
        name,
        poll_interval_ms,
        max_consecutive_errors,
        healthcheck_path,
        tick,
        shutdown_signal(),
    )
    .await
}

/// Testable variant of [`run_daemon_loop`] with an injected shutdown future.
pub async fn run_daemon_loop_with_shutdown<F, Fut, S>(
    name: &str,
    poll_interval_ms: u64,
    max_consecutive_errors: u32,
    healthcheck_path: Option<PathBuf>,
    mut tick: F,
    shutdown_signal: S,
) -> CoreResult<()>
where
    F: FnMut() -> Fut,
    Fut: Future<Output = CoreResult<()>>,
    S: Future<Output = ()>,
{
    if poll_interval_ms == 0 || poll_interval_ms > 86_400_000 {
        return Err(CoreError::config("pollIntervalMs must be in (0, 86400000]"));
    }
    if max_consecutive_errors == 0 {
        return Err(CoreError::config(
            "maxConsecutiveErrors must be a positive integer",
        ));
    }
    log_info(
        name,
        &format!("starting (pollIntervalMs={poll_interval_ms})"),
    );
    let _ = write_heartbeat(healthcheck_path.as_deref()).await;
    let mut shutdown = Box::pin(shutdown_signal);
    let mut consecutive_errors: u32 = 0;
    let mut tick_count: u64 = 0;
    loop {
        tick_count += 1;
        match tick().await {
            Ok(()) => {
                consecutive_errors = 0;
            }
            Err(err) => {
                consecutive_errors += 1;
                log_error(
                    name,
                    &format!(
                        "tick {tick_count} failed ({consecutive_errors}/{max_consecutive_errors}): {err}"
                    ),
                );
                if consecutive_errors >= max_consecutive_errors {
                    log_error(name, "stopping after max consecutive errors");
                    return Err(err);
                }
            }
        }
        if let Err(err) = write_heartbeat(healthcheck_path.as_deref()).await {
            log_warn(name, &err.to_string());
        }
        tokio::select! {
            _ = &mut shutdown => {
                log_info(name, &format!("stopped (reason=SIGNAL, ticks={tick_count})"));
                return Ok(());
            }
            _ = tokio::time::sleep(Duration::from_millis(poll_interval_ms)) => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::Arc;

    #[tokio::test]
    async fn daemon_loop_runs_ticks_and_stops_gracefully_on_shutdown() {
        let counter = Arc::new(AtomicU64::new(0));
        let c = counter.clone();
        let res = run_daemon_loop_with_shutdown(
            "test-daemon",
            5,
            3,
            None,
            move || {
                let c = c.clone();
                async move {
                    c.fetch_add(1, Ordering::SeqCst);
                    Ok(())
                }
            },
            async {
                tokio::time::sleep(Duration::from_millis(30)).await;
            },
        )
        .await;
        assert!(res.is_ok());
        assert!(counter.load(Ordering::SeqCst) >= 1);
    }

    #[tokio::test]
    async fn daemon_loop_stops_after_max_consecutive_errors() {
        let res = run_daemon_loop_with_shutdown(
            "failing-daemon",
            5,
            2,
            None,
            || async { Err(CoreError::Http("boom".to_string())) },
            async {
                tokio::time::sleep(Duration::from_secs(5)).await;
            },
        )
        .await;
        assert!(res.is_err());
    }
}
