use aegis_core::env::env_from_process;
use aegis_liquidator::run_from_env;

const USAGE: &str = "\
aegis-liquidator — H-8 parity liquidation daemon for Aegis TON-PQ

USAGE:
    aegis-liquidator [OPTIONS]

OPTIONS:
    -h, --help       Print this help message and exit
    -V, --version    Print version information and exit

ENVIRONMENT:
    Requires at least one configured market pool (POOL_ADDRESS_MARKET_0..2 or
    legacy POOL_ADDRESS) or PROTOCOL_REGISTRY_ADDRESS, plus RPC_ENDPOINT (or
    TON_RPC_SOURCE=adnl). Live mode (LIQUIDATOR_DRY_RUN=false) additionally
    requires LIQUIDATOR_WALLET_ADDRESS (or a built-in WalletV4R2 seed via
    LIQUIDATOR_WALLET_SEED_FILE / LIQUIDATOR_WALLET_SEED_ENV), per-market
    LIQUIDATOR_JETTON_WALLET_ADDRESS, either LIQUIDATOR_SIGNER_HOOK_PATH or a
    built-in wallet seed, and a readable ORACLE_BUNDLE_PATH /
    ORACLE_CHECKPOINT_PATH.
";

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.iter().any(|a| a == "-h" || a == "--help") {
        print!("{USAGE}");
        return;
    }
    if args.iter().any(|a| a == "-V" || a == "--version") {
        println!("aegis-liquidator {}", env!("CARGO_PKG_VERSION"));
        return;
    }
    if !args.is_empty() {
        eprintln!(
            "[aegis-liquidator] fatal: unknown argument(s): {}",
            args.join(" ")
        );
        eprintln!("Try 'aegis-liquidator --help' for usage.");
        std::process::exit(1);
    }

    let runtime = match tokio::runtime::Runtime::new() {
        Ok(rt) => rt,
        Err(err) => {
            eprintln!("[aegis-liquidator] fatal: runtime init failed: {err}");
            std::process::exit(1);
        }
    };
    let result = runtime.block_on(async {
        let env = env_from_process();
        run_from_env(&env).await
    });
    if let Err(err) = result {
        eprintln!("[aegis-liquidator] fatal: {err}");
        std::process::exit(1);
    }
}
