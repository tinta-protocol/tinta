use aegis_core::env::env_from_process;
use aegis_sentinel::run_daemon_from_env;

const USAGE: &str = "\
aegis-sentinel — read-only 24/7 security invariant & anomaly watchdog for Aegis TON-PQ

USAGE:
    aegis-sentinel [OPTIONS]

OPTIONS:
    -h, --help       Print this help message and exit
    -V, --version    Print version information and exit

ENVIRONMENT:
    Configure monitored targets (POOL_ADDRESS_MARKET_0..2 or legacy POOL_ADDRESS,
    PROTOCOL_REGISTRY_ADDRESS, GUARDIAN_TIMELOCK_ADDRESS, WTON_MASTER_ADDRESS) plus
    an alert sink (TELEGRAM_BOT_TOKEN+TELEGRAM_CHAT_ID or ALERT_WEBHOOK_URL) or set
    SENTINEL_ALLOW_LOG_ONLY_ALERTS=true. Startup fails closed with no targets.
";

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.iter().any(|a| a == "-h" || a == "--help") {
        print!("{USAGE}");
        return;
    }
    if args.iter().any(|a| a == "-V" || a == "--version") {
        println!("aegis-sentinel {}", env!("CARGO_PKG_VERSION"));
        return;
    }
    if !args.is_empty() {
        eprintln!(
            "[aegis-sentinel] fatal: unknown argument(s): {}",
            args.join(" ")
        );
        eprintln!("Try 'aegis-sentinel --help' for usage.");
        std::process::exit(1);
    }

    let runtime = match tokio::runtime::Runtime::new() {
        Ok(rt) => rt,
        Err(err) => {
            eprintln!("[aegis-sentinel] fatal: runtime init failed: {err}");
            std::process::exit(1);
        }
    };
    let result = runtime.block_on(async {
        let env = env_from_process();
        run_daemon_from_env(&env).await
    });
    if let Err(err) = result {
        eprintln!("[aegis-sentinel] fatal: {err}");
        std::process::exit(1);
    }
}
