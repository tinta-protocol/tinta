use aegis_core::env::env_from_process;
use aegis_liquidator::run_from_env;

#[tokio::main]
async fn main() {
    let env = env_from_process();
    if let Err(err) = run_from_env(&env).await {
        eprintln!("[aegis-liquidator] fatal: {err}");
        std::process::exit(1);
    }
}
