use aegis_core::env::env_from_process;
use aegis_oracle_relayer::run_from_env;

const USAGE: &str = "\
aegis-oracle-relayer — multi-source TON price oracle epoch relayer for Aegis TON-PQ

USAGE:
    aegis-oracle-relayer [OPTIONS]

OPTIONS:
    -h, --help       Print this help message and exit
    -V, --version    Print version information and exit

ENVIRONMENT:
    Live mode is enabled automatically when ORACLE_EPOCH_ADDRESS is configured
    (requires RPC_ENDPOINT or TON_RPC_SOURCE=adnl, an oracle keystore/quorum,
    and either ORACLE_WALLET_SEED_FILE / ORACLE_WALLET_SEED_ENV or
    ORACLE_SIGNER_HOOK_PATH). Set ORACLE_DRY_RUN=true explicitly for dry-run
    (NoopBroadcaster), or ORACLE_BUNDLE_OUT_PATH for unsigned bundle output.
    Startup fails closed when no operating mode is configured.
";

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.iter().any(|a| a == "-h" || a == "--help") {
        print!("{USAGE}");
        return;
    }
    if args.iter().any(|a| a == "-V" || a == "--version") {
        println!("aegis-oracle-relayer {}", env!("CARGO_PKG_VERSION"));
        return;
    }
    if !args.is_empty() {
        eprintln!(
            "[aegis-oracle] fatal: unknown argument(s): {}",
            args.join(" ")
        );
        eprintln!("Try 'aegis-oracle-relayer --help' for usage.");
        std::process::exit(1);
    }

    let runtime = match tokio::runtime::Runtime::new() {
        Ok(rt) => rt,
        Err(err) => {
            eprintln!("[aegis-oracle] fatal: runtime init failed: {err}");
            std::process::exit(1);
        }
    };
    let result = runtime.block_on(async {
        let env = env_from_process();
        run_from_env(&env).await
    });
    if let Err(err) = result {
        eprintln!("[aegis-oracle] fatal: {err}");
        std::process::exit(1);
    }
}
