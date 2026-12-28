//! Live TON mainnet & testnet ADNL verification tests for the unified
//! `AdnlTonRpcTransport` / `LiteClientPool` primitives (`runSmcMethod`,
//! `VmStack` TL-B codec, `get_address_balance`, `get_latest_transactions`,
//! and testnet `zero_state` quorum pinning).
//!
//! Marked `#[ignore]` so offline `cargo test` never hits the network. Run via:
//! ```sh
//! RUSTFLAGS="-D warnings" cargo test --release \
//!   --manifest-path /Users/immtes/Documents/aegis-ton-pq/services-rs/Cargo.toml \
//!   -p aegis-core --test adnl_rpc_live -- --ignored --nocapture
//! ```

use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use aegis_core::ton::cell::{Cell, CellBuilder};
use aegis_core::ton::lite::{GlobalConfig, LiteClientPool, LiteClientPoolConfig, TonNetwork};
use aegis_core::ton::registry::decode_jetton_data;
use aegis_core::ton::rpc::{AdnlTonRpcTransport, TonRpcTransport};
use aegis_core::ton::stack::StackValue;
use aegis_core::TonAddress;

/// Official TON mainnet USDT jetton master.
const MAINNET_USDT_MASTER: &str = "EQCxE6mUtQJKFnGfaROTKOt1lZbDiiX1kCixRv7Nw2Id_sDs";
/// Active TON mainnet STON.fi GRAM/USDT v2 pool (holds live USDT balance).
const MAINNET_STONFI_GRAM_USDT_POOL: &str = "EQCGScrZe1xbyWqWDvdI6mzP-GAcAWFv6ZXuaJOuSqemxku4";

fn unix_now_sec() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn pool_config() -> LiteClientPoolConfig {
    let mut cfg = LiteClientPoolConfig::default();
    cfg.max_active_connections = 6;
    cfg.query_timeout_ms = 10_000;
    cfg.connect_timeout_ms = 5_000;
    cfg.handshake_timeout_ms = 5_000;
    cfg.mc_info_quorum = 2;
    cfg
}

#[tokio::test]
#[ignore = "live TON mainnet ADNL test"]
async fn live_mainnet_adnl_rpc_run_get_method_balance_and_txs() {
    let global = GlobalConfig::default_for_network(TonNetwork::Mainnet)
        .expect("default mainnet global config");
    assert_eq!(global.liteservers.len(), 18);
    let expected_zero_state = global.zero_state.clone().expect("pinned mainnet zero_state");

    let pool = Arc::new(LiteClientPool::new(global, pool_config()).expect("build mainnet pool"));
    let transport = AdnlTonRpcTransport::new(pool.clone());

    let mc = pool
        .get_masterchain_info()
        .await
        .expect("mainnet get_masterchain_info quorum");
    assert_eq!(mc.init, expected_zero_state, "mainnet zero_state mismatch");
    println!(
        "LIVE mainnet mc_info: seqno={} root_hash={}",
        mc.last.seqno,
        hex::encode(mc.last.root_hash)
    );

    let usdt_master = TonAddress::parse_basechain(MAINNET_USDT_MASTER).expect("USDT master addr");
    let pool_addr =
        TonAddress::parse_basechain(MAINNET_STONFI_GRAM_USDT_POOL).expect("STON.fi pool addr");

    // 1. get_jetton_data() on mainnet USDT master (verifies StackValue Int/Bool/Slice/Cell).
    let jetton_res = transport
        .run_get_method(&usdt_master, "get_jetton_data", Vec::new())
        .await
        .expect("run_get_method get_jetton_data");
    assert_eq!(jetton_res.exit_code, 0, "get_jetton_data exit_code must be 0");
    let jetton_data = decode_jetton_data(&jetton_res.stack).expect("decode JettonData");
    assert!(jetton_data.total_supply > 0, "USDT total_supply must be > 0");
    assert!(!jetton_data.content.data().is_empty() || !jetton_data.content.refs().is_empty());
    assert!(!jetton_data.wallet_code_boc.is_empty());
    assert_ne!(jetton_data.wallet_code_hash, [0u8; 32]);
    println!(
        "LIVE mainnet USDT get_jetton_data: total_supply={} mintable={} admin={:?} wallet_code_is_library={} wallet_code_hash={}",
        jetton_data.total_supply,
        jetton_data.mintable,
        jetton_data.admin_addr.map(|a| a.to_raw_string()),
        jetton_data.wallet_code_is_library,
        hex::encode(jetton_data.wallet_code_hash)
    );

    // 2. get_wallet_address(owner_slice) with StackValue::Slice input.
    let owner_slice_boc = CellBuilder::new()
        .store_address(&pool_addr)
        .expect("store pool address")
        .build()
        .expect("build owner slice cell")
        .to_boc();
    let jw_res = transport
        .run_get_method(
            &usdt_master,
            "get_wallet_address",
            vec![StackValue::Slice(owner_slice_boc)],
        )
        .await
        .expect("run_get_method get_wallet_address");
    assert_eq!(jw_res.exit_code, 0, "get_wallet_address exit_code must be 0");
    let jw_boc = match jw_res.stack.first() {
        Some(StackValue::Slice(b)) | Some(StackValue::Cell(b)) => b,
        other => panic!("expected slice/cell from get_wallet_address, got {other:?}"),
    };
    let jw_roots = Cell::from_boc(jw_boc).expect("parse jetton wallet address BOC");
    let jw_addr = jw_roots[0]
        .parse_basechain_address_slice()
        .expect("parse jetton wallet basechain address");
    println!("LIVE mainnet USDT jetton_wallet for STON.fi pool: {}", jw_addr.to_raw_string());

    // 3. get_wallet_data() on the derived USDT jetton wallet.
    let wd_res = transport
        .run_get_method(&jw_addr, "get_wallet_data", Vec::new())
        .await
        .expect("run_get_method get_wallet_data");
    assert_eq!(wd_res.exit_code, 0, "get_wallet_data exit_code must be 0");
    assert!(wd_res.stack.len() >= 3, "get_wallet_data stack len >= 3");
    let usdt_balance = match &wd_res.stack[0] {
        StackValue::Int(n) => n.to_u128().expect("balance fits u128"),
        other => panic!("expected int balance in get_wallet_data, got {other:?}"),
    };
    let owner_boc = match &wd_res.stack[1] {
        StackValue::Slice(b) | StackValue::Cell(b) => b,
        other => panic!("expected owner slice in get_wallet_data, got {other:?}"),
    };
    let master_boc = match &wd_res.stack[2] {
        StackValue::Slice(b) | StackValue::Cell(b) => b,
        other => panic!("expected master slice in get_wallet_data, got {other:?}"),
    };
    let parsed_owner = Cell::from_boc(owner_boc).expect("owner boc")[0]
        .parse_basechain_address_slice()
        .expect("owner addr");
    let parsed_master = Cell::from_boc(master_boc).expect("master boc")[0]
        .parse_basechain_address_slice()
        .expect("master addr");
    assert_eq!(parsed_owner, pool_addr, "jetton wallet owner mismatch");
    assert_eq!(parsed_master, usdt_master, "jetton wallet master mismatch");
    assert!(usdt_balance > 0, "STON.fi GRAM/USDT pool USDT balance should be > 0");
    println!("LIVE mainnet STON.fi pool USDT balance_raw={usdt_balance}");

    // 4. get_address_balance() on the STON.fi pool.
    let ton_balance = transport
        .get_address_balance(&pool_addr)
        .await
        .expect("get_address_balance")
        .expect("ADNL balance must be Some");
    assert!(ton_balance > 0, "pool TON balance should be > 0");
    println!("LIVE mainnet STON.fi pool TON balance_nano={ton_balance}");

    // 5. get_latest_transactions() on the STON.fi pool.
    let txs = transport
        .get_latest_transactions(&pool_addr, 5)
        .await
        .expect("get_latest_transactions");
    assert!(!txs.is_empty(), "expected non-empty recent pool transactions");
    assert!(txs.len() <= 5);
    for w in txs.windows(2) {
        assert!(w[0].lt <= w[1].lt, "transactions must be sorted ascending by lt");
    }
    println!(
        "LIVE mainnet STON.fi pool latest txs count={} oldest_lt={} newest_lt={}",
        txs.len(),
        txs.first().map(|t| t.lt).unwrap_or(0),
        txs.last().map(|t| t.lt).unwrap_or(0)
    );

    pool.close_all();
}

#[tokio::test]
#[ignore = "live TON testnet ADNL test"]
async fn live_testnet_adnl_time_and_masterchain_quorum() {
    let global = GlobalConfig::default_for_network(TonNetwork::Testnet)
        .expect("default testnet global config");
    assert_eq!(global.liteservers.len(), 8);
    let expected_zero_state = global.zero_state.clone().expect("pinned testnet zero_state");

    let pool = Arc::new(LiteClientPool::new(global, pool_config()).expect("build testnet pool"));

    let server_time = pool.get_time().await.expect("testnet get_time");
    let local_time = unix_now_sec();
    let delta = (i64::from(server_time) - local_time as i64).abs();
    println!("LIVE testnet get_time: server={server_time} local={local_time} abs_delta_s={delta}");

    let mc = pool
        .get_masterchain_info()
        .await
        .expect("testnet get_masterchain_info quorum");
    assert_eq!(mc.init, expected_zero_state, "testnet zero_state mismatch");
    assert!(mc.last.seqno > 0, "testnet seqno must be positive");
    let health = pool.health_snapshot();
    println!(
        "LIVE testnet mc_info: seqno={} root_hash={} pool_health=total:{} connected:{} healthy:{} cooldown:{}",
        mc.last.seqno,
        hex::encode(mc.last.root_hash),
        health.total_nodes,
        health.connected_nodes,
        health.healthy_nodes,
        health.cooldown_nodes
    );

    pool.close_all();
}
