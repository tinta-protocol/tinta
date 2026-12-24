use aegis_core::env::env_from_process;
use aegis_sentinel::run_daemon_from_env;

#[tokio::main]
async fn main() {
    let env = env_from_process();
    if let Err(err) = run_daemon_from_env(&env).await {
        eprintln!("[aegis-sentinel] fatal: {err}");
        std::process::exit(1);
    }
}
