//! Deterministic, offline crash-recovery and chaos integration tests for the
//! Aegis oracle relayer daemon.
//!
//! Coverage:
//! - checkpoint corruption/truncation recovery via `.bak` and fail-closed
//!   behavior when both primary and backup are damaged;
//! - strict WOTS+C leaf monotonicity across gas/quorum/broadcast failures
//!   (zero leaf burn before signing, never reusing a burned leaf);
//! - oracle source chaos (2-of-3 collusion rejection, stale/future skew,
//!   failing/Byzantine source failover);
//! - `signer_hook` timeout enforcement, pipe-holding grandchild cleanup and
//!   daemon-secret environment isolation.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use aegis_core::checkpoint::CheckpointStore;
use aegis_core::http::{HttpRequest, HttpResponse, HttpTransport};
use aegis_core::keystore::{
    create_keystore_from_seeds, load_keystore, write_keystore_atomic, SecretVec,
};
use aegis_core::oracle::aggregator::{PriceQuote, FEED_ID_TON, FEED_ID_TSTON, FEED_ID_USDT};
use aegis_core::oracle::sources::{
    AdapterOptions, BinanceAdapter, BinancePriceField, OkxAdapter, PriceSourceAdapter,
    PythHermesAdapter, StonFiSpotAdapter, DEFAULT_PYTH_TON_PRICE_ID,
};
use aegis_core::signer_hook::{run_signer_hook, DEFAULT_SIGNER_HOOK_TIMEOUT_MS};
use aegis_core::ton::cell::CellBuilder;
use aegis_core::ton::rpc::TonRpcSource;
use aegis_core::{Cell, CoreError, CoreResult, TonAddress, TonNetwork, WAD};
use aegis_oracle_relayer::{
    oracle_forward_required_nano_with_pools, CommandOracleBocSigner, EpochBroadcaster,
    EpochSubmission, OracleBocSigner, OracleCheckpointV1, OracleDaemon, OracleEpochTxRequest,
    OracleRelayerConfig, OracleSigner, DEFAULT_ORACLE_FORWARD_TON_AMOUNT_NANO,
    DEFAULT_ORACLE_REGISTERED_POOL_SCAN_LIMIT, DEFAULT_TON_ASSET, DEFAULT_TSTON_ASSET,
    DEFAULT_USDT_ASSET,
};
use async_trait::async_trait;
use tempfile::tempdir;

const TEST_NOW: u64 = 1_700_000_000;

fn bak_path(path: &Path) -> PathBuf {
    let mut os = path.as_os_str().to_os_string();
    os.push(".bak");
    PathBuf::from(os)
}

fn base_config(dir: &Path) -> OracleRelayerConfig {
    OracleRelayerConfig {
        checkpoint_path: dir.join("oracle-state.json"),
        poll_interval_ms: 1000,
        max_consecutive_errors: 10,
        healthcheck_path: None,
        max_source_age_sec: 60,
        future_skew_sec: 5,
        source_timeout_ms: 500,
        min_sources: 3,
        registered_pool_scan_limit: DEFAULT_ORACLE_REGISTERED_POOL_SCAN_LIMIT,
        extra_feed_ids: Vec::new(),
        start_epoch_id: 1,
        pyth_base_url: "https://hermes.pyth.network".to_string(),
        pyth_api_key: None,
        pyth_ton_price_id: DEFAULT_PYTH_TON_PRICE_ID.to_string(),
        pyth_usdt_price_id:
            "0x2b89b9dc8fdf9f34709a5b106b472f0f39bb6ca9ce04b0fd7f2e971688e2e53b".to_string(),
        binance_base_url: "https://api.binance.com".to_string(),
        binance_ton_symbol: "TONUSDT".to_string(),
        binance_usdt_symbol: "USDCUSDT".to_string(),
        okx_base_url: "https://www.okx.com".to_string(),
        okx_ton_inst_id: "TON-USDT".to_string(),
        okx_usdt_inst_id: "USDT-USDC".to_string(),
        kraken_base_url: "https://api.kraken.com".to_string(),
        kraken_usdt_pair: "USDTUSD".to_string(),
        kraken_ton_pair: "TONUSD".to_string(),
        coinbase_base_url: "https://api.exchange.coinbase.com".to_string(),
        coinbase_usdt_product_id: "USDT-USD".to_string(),
        coinbase_ton_product_id: "TON-USD".to_string(),
        defillama_base_url: "https://coins.llama.fi".to_string(),
        stonfi_base_url: "https://api.ston.fi".to_string(),
        stonfi_ton_asset: DEFAULT_TON_ASSET.to_string(),
        stonfi_usdt_asset: DEFAULT_USDT_ASSET.to_string(),
        stonfi_tston_asset: DEFAULT_TSTON_ASSET.to_string(),
        dedust_base_url: "https://api.dedust.io".to_string(),
        dedust_ton_usdt_pool: None,
        dedust_tston_ton_pool: None,
        tonstakers_base_url: "https://api.tonstakers.com".to_string(),
        keystore_path: None,
        keystore_slot: 0,
        passphrase_file: None,
        signer_id: 1,
        oracle_epoch_address: None,
        network_id: -239,
        valid_until_sec: 300,
        rpc_endpoint: None,
        rpc_api_key: None,
        ton_rpc_source: TonRpcSource::default(),
        ton_network: TonNetwork::Mainnet,
        rpc_fallback_endpoints: Vec::new(),
        ton_liteserver_config_path: None,
        ton_adnl_max_connections: aegis_core::DEFAULT_TON_ADNL_MAX_CONNECTIONS,
        ton_adnl_timeout_ms: aegis_core::DEFAULT_TON_ADNL_TIMEOUT_MS,
        inline_pools: Vec::new(),
        protocol_registry_address: None,
        oracle_signer_hook_path: None,
        oracle_signer_hook_timeout_ms: DEFAULT_SIGNER_HOOK_TIMEOUT_MS,
        wallet_seed_file: None,
        wallet_seed_env: None,
        wallet_subwallet_id: aegis_core::WALLET_V4R2_DEFAULT_SUBWALLET_ID,
        forward_ton_amount: DEFAULT_ORACLE_FORWARD_TON_AMOUNT_NANO,
        dry_run: false,
        dry_run_sign: false,
        confirm_timeout_ms: aegis_oracle_relayer::DEFAULT_ORACLE_CONFIRM_TIMEOUT_MS,
        confirm_poll_ms: aegis_oracle_relayer::DEFAULT_ORACLE_CONFIRM_POLL_MS,
        max_cycle_jump_bps: aegis_oracle_relayer::DEFAULT_MAX_CYCLE_JUMP_BPS,
        leaf_warning_threshold: aegis_oracle_relayer::DEFAULT_LEAF_WARNING_THRESHOLD,
        quorum_signers: Vec::new(),
        cosigner_signatures_dir: None,
        cosigner_allowed_roots: Vec::new(),
        cosigner_allowed_pk_seeds: Vec::new(),
        min_quorum_signatures: 2,
        bundle_out_path: None,
    }
}

struct FixedAdapter {
    id: String,
    price: u128,
    sigma: u128,
    ts: u32,
}

#[async_trait]
impl PriceSourceAdapter for FixedAdapter {
    fn source_id(&self) -> &str {
        &self.id
    }

    async fn fetch_quote(&self) -> CoreResult<PriceQuote> {
        Ok(PriceQuote {
            source_id: self.id.clone(),
            price_wad: self.price,
            sigma_wad: self.sigma,
            sample_ts: self.ts,
        })
    }
}

struct FailingAdapter {
    id: String,
}

#[async_trait]
impl PriceSourceAdapter for FailingAdapter {
    fn source_id(&self) -> &str {
        &self.id
    }

    async fn fetch_quote(&self) -> CoreResult<PriceQuote> {
        Err(CoreError::Http(format!(
            "{}: simulated transport failure",
            self.id
        )))
    }
}

fn fixed(id: &str, price: u128, ts: u32) -> Arc<dyn PriceSourceAdapter> {
    Arc::new(FixedAdapter {
        id: id.to_string(),
        price,
        sigma: WAD / 100,
        ts,
    })
}

fn three_equal(prefix: &str, price: u128, ts: u32) -> Vec<Arc<dyn PriceSourceAdapter>> {
    vec![
        fixed(&format!("{prefix}-a"), price, ts),
        fixed(&format!("{prefix}-b"), price, ts),
        fixed(&format!("{prefix}-c"), price, ts),
    ]
}

fn healthy_adapters(ts: u32) -> HashMap<u16, Vec<Arc<dyn PriceSourceAdapter>>> {
    let mut map: HashMap<u16, Vec<Arc<dyn PriceSourceAdapter>>> = HashMap::new();
    map.insert(FEED_ID_TON, three_equal("ton", 2 * WAD, ts));
    map.insert(FEED_ID_USDT, three_equal("usdt", WAD, ts));
    map.insert(FEED_ID_TSTON, three_equal("tston", 2_600_000_000_000_000_000, ts));
    map
}

struct RecordingBroadcaster {
    attempts: AtomicUsize,
    submissions: Mutex<Vec<EpochSubmission>>,
    fail: AtomicBool,
    chain: Arc<Mutex<(u64, [u8; 32])>>,
}

impl Default for RecordingBroadcaster {
    fn default() -> Self {
        Self {
            attempts: AtomicUsize::new(0),
            submissions: Mutex::new(Vec::new()),
            fail: AtomicBool::new(false),
            chain: Arc::new(Mutex::new((0u64, [0u8; 32]))),
        }
    }
}

#[async_trait]
impl EpochBroadcaster for RecordingBroadcaster {
    async fn broadcast(&self, submission: &EpochSubmission) -> CoreResult<()> {
        self.attempts.fetch_add(1, Ordering::SeqCst);
        if self.fail.load(Ordering::SeqCst) {
            return Err(CoreError::Http("simulated broadcast failure".to_string()));
        }
        *self.chain.lock().unwrap() = (submission.epoch_id, submission.epoch_price_root);
        self.submissions.lock().unwrap().push(EpochSubmission {
            epoch_id: submission.epoch_id,
            epoch_ts: submission.epoch_ts,
            epoch_price_root: submission.epoch_price_root,
            payload_hash: submission.payload_hash,
            sigs: submission.sigs.clone(),
            inline_pools: submission.inline_pools.clone(),
            unsigned_bundle: submission.unsigned_bundle.clone(),
        });
        Ok(())
    }
}

struct MockEpochTransport {
    chain: Arc<Mutex<(u64, [u8; 32])>>,
}

#[async_trait]
impl aegis_core::ton::rpc::TonRpcTransport for MockEpochTransport {
    async fn run_get_method(
        &self,
        _address: &TonAddress,
        method: &str,
        _stack: Vec<aegis_core::ton::stack::StackValue>,
    ) -> CoreResult<aegis_core::ton::stack::GetMethodResult> {
        use aegis_core::ton::stack::{GetMethodResult, StackValue, TonInt};
        match method {
            "getEpochState" => {
                let (epoch_id, root) = *self.chain.lock().unwrap();
                Ok(GetMethodResult {
                    exit_code: 0,
                    stack: vec![
                        StackValue::int_u64(epoch_id),
                        StackValue::int(1_700_000_000),
                        StackValue::Int(TonInt::from_u256(aegis_core::U256::from_be_bytes(root))),
                        StackValue::int(1),
                        StackValue::int(1),
                    ],
                    gas_used: None,
                })
            }
            "getRegisteredPool" => Ok(GetMethodResult {
                exit_code: 0,
                stack: vec![StackValue::Null],
                gas_used: None,
            }),
            other => Err(CoreError::Protocol(format!("unexpected getter {other}"))),
        }
    }

    async fn send_boc(
        &self,
        _boc: &[u8],
    ) -> CoreResult<aegis_core::ton::stack::SendBocResult> {
        Ok(aegis_core::ton::stack::SendBocResult {
            accepted: true,
            hash: Some("ok".to_string()),
        })
    }
}

fn write_keystore(dir: &Path, name: &str, seed_byte: u8, passphrase: &[u8]) -> PathBuf {
    let path = dir.join(name);
    let mut master = [0u8; 32];
    master[0] = seed_byte;
    let mut pk = [0u8; 32];
    pk[0] = seed_byte.wrapping_add(0x40);
    let ks = create_keystore_from_seeds(&master, &pk, 4, passphrase).unwrap();
    write_keystore_atomic(&path, &ks).unwrap();
    path
}

fn next_leaf(path: &Path, slot: u8) -> u32 {
    load_keystore(path).unwrap().public.slots[slot as usize].next_leaf
}

fn oracle_signer(path: &Path, slot: u8, signer_id: u8, passphrase: &str) -> Arc<OracleSigner> {
    Arc::new(
        OracleSigner::new(
            path.to_path_buf(),
            slot,
            SecretVec::new(passphrase.as_bytes().to_vec()),
            signer_id,
            [0x33u8; 32],
            -239,
            300,
        )
        .unwrap(),
    )
}

fn empty_body() -> Cell {
    CellBuilder::new().build().unwrap()
}

#[tokio::test]
async fn checkpoint_recovers_truncated_primary_from_valid_bak() {
    let dir = tempdir().unwrap();
    let config = base_config(dir.path());
    let broadcaster = Arc::new(RecordingBroadcaster::default());
    let t1 = TEST_NOW;
    let t2 = t1 + 30;
    let t3 = t1 + 60;

    let mut d1 = OracleDaemon::new(
        config.clone(),
        healthy_adapters(t1 as u32),
        None,
        broadcaster.clone(),
    );
    let cp1 = d1.run_cycle(Some(t1)).await.unwrap();
    assert_eq!(cp1.cycle_count, 1);
    assert_eq!(cp1.last_epoch_id, 1);
    drop(d1);

    let mut d2 = OracleDaemon::new(
        config.clone(),
        healthy_adapters(t2 as u32),
        None,
        broadcaster.clone(),
    );
    let cp2 = d2.run_cycle(Some(t2)).await.unwrap();
    assert_eq!(cp2.cycle_count, 2);
    assert_eq!(cp2.last_epoch_id, 2);
    drop(d2);

    // The previous-good `.bak` now holds the cycle-1 checkpoint.
    let primary_bytes = std::fs::read(&config.checkpoint_path).unwrap();
    let truncated = &primary_bytes[..primary_bytes.len() / 2];
    std::fs::write(&config.checkpoint_path, truncated).unwrap();
    let bak = bak_path(&config.checkpoint_path);
    assert!(bak.exists(), "second save must rotate a valid .bak");

    let mut d3 = OracleDaemon::new(
        config.clone(),
        healthy_adapters(t3 as u32),
        None,
        broadcaster.clone(),
    );
    let cp3 = d3.run_cycle(Some(t3)).await.unwrap();
    // Recovery loaded cycle 1 from .bak, then produced epoch/cycle 2.
    assert_eq!(cp3.cycle_count, 2);
    assert_eq!(cp3.last_epoch_id, 2);
    assert_eq!(cp3.last_epoch_ts, t3 as u32);
    // Primary was rewritten atomically and round-trips.
    let saved = CheckpointStore::<OracleCheckpointV1>::new(&config.checkpoint_path)
        .load()
        .unwrap()
        .unwrap();
    assert_eq!(saved, cp3);
    assert_eq!(broadcaster.attempts.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn checkpoint_fails_closed_when_primary_and_backup_both_corrupt() {
    let dir = tempdir().unwrap();
    let config = base_config(dir.path());
    let broadcaster = Arc::new(RecordingBroadcaster::default());
    let t1 = TEST_NOW;
    let t2 = t1 + 30;
    let t3 = t1 + 60;

    let mut d1 = OracleDaemon::new(
        config.clone(),
        healthy_adapters(t1 as u32),
        None,
        broadcaster.clone(),
    );
    d1.run_cycle(Some(t1)).await.unwrap();
    d1.run_cycle(Some(t2)).await.unwrap();
    drop(d1);
    assert_eq!(broadcaster.attempts.load(Ordering::SeqCst), 0);

    let bak = bak_path(&config.checkpoint_path);
    let corrupt_primary = b"{\"version\":1,\"cycle_count\":";
    let corrupt_backup = b"{\"version\":1,\"last_epoch_id\":";
    std::fs::write(&config.checkpoint_path, corrupt_primary).unwrap();
    std::fs::write(&bak, corrupt_backup).unwrap();
    let primary_before = std::fs::read(&config.checkpoint_path).unwrap();
    let backup_before = std::fs::read(&bak).unwrap();

    let mut d2 = OracleDaemon::new(
        config.clone(),
        healthy_adapters(t3 as u32),
        None,
        broadcaster.clone(),
    );
    let err = d2.run_cycle(Some(t3)).await.unwrap_err();
    let msg = err.to_string();
    assert!(msg.contains("Malformed checkpoint JSON"), "{msg}");
    assert!(msg.contains("also corrupt"), "{msg}");

    // Fail-closed: neither file overwritten, no silent reset to default state.
    assert_eq!(std::fs::read(&config.checkpoint_path).unwrap(), primary_before);
    assert_eq!(std::fs::read(&bak).unwrap(), backup_before);
    assert!(d2.state().is_none(), "corrupt checkpoint must not reset state");
    assert_eq!(broadcaster.attempts.load(Ordering::SeqCst), 0);

    let leftovers = std::fs::read_dir(dir.path())
        .unwrap()
        .filter_map(|e| e.ok())
        .filter(|e| e.file_name().to_string_lossy().ends_with(".tmp"))
        .count();
    assert_eq!(leftovers, 0, "no temp files may be left behind");
}

#[tokio::test]
async fn wots_gas_preflight_failure_never_burns_leaf_and_retry_is_monotonic() {
    let dir = tempdir().unwrap();
    let passphrase = "oracle-gas-chaos-pass";
    let ks = write_keystore(dir.path(), "ks.json", 0x11, passphrase.as_bytes());
    let t1 = TEST_NOW;
    let t2 = t1 + 30;
    let t3 = t1 + 60;

    let mut config = base_config(dir.path());
    config.keystore_path = Some(ks.clone());
    config.oracle_epoch_address = Some(TonAddress::new(0, [0x33u8; 32]));
    config.dry_run = true;
    config.signer_id = 7;
    let required = oracle_forward_required_nano_with_pools(1, 3);
    config.forward_ton_amount = required - 1;

    let signer = oracle_signer(&ks, 0, 7, passphrase);
    let broadcaster = Arc::new(RecordingBroadcaster::default());
    let mut daemon = OracleDaemon::new(
        config.clone(),
        healthy_adapters(t1 as u32),
        Some(signer.clone()),
        broadcaster.clone(),
    );
    let err = daemon.run_cycle(Some(t1)).await.unwrap_err();
    assert!(err.to_string().contains("below gas floor"), "{err}");
    assert_eq!(next_leaf(&ks, 0), 0, "gas preflight failure must not burn a leaf");
    assert!(!config.checkpoint_path.exists());
    assert_eq!(broadcaster.attempts.load(Ordering::SeqCst), 0);
    assert!(broadcaster.submissions.lock().unwrap().is_empty());

    // Retry with the exact gas floor signs leaf 0 exactly once.
    config.forward_ton_amount = required;
    let mut daemon2 = OracleDaemon::new(
        config.clone(),
        healthy_adapters(t1 as u32),
        Some(signer.clone()),
        broadcaster.clone(),
    );
    let cp1 = daemon2.run_cycle(Some(t1)).await.unwrap();
    assert_eq!(cp1.last_epoch_id, 1);
    assert_eq!(
        cp1.last_signed_bundle.as_ref().unwrap().signature.leaf_idx,
        0
    );
    assert_eq!(next_leaf(&ks, 0), 1);
    assert_eq!(broadcaster.submissions.lock().unwrap().len(), 1);

    // Post-success gas preflight failure must preserve leaf 1 and epoch 1.
    let mut broke = config.clone();
    broke.forward_ton_amount = required - 1;
    let mut daemon3 = OracleDaemon::new(
        broke,
        healthy_adapters(t2 as u32),
        Some(signer.clone()),
        broadcaster.clone(),
    );
    let err = daemon3.run_cycle(Some(t2)).await.unwrap_err();
    assert!(err.to_string().contains("below gas floor"), "{err}");
    assert_eq!(next_leaf(&ks, 0), 1);
    let after_fail = CheckpointStore::<OracleCheckpointV1>::new(&config.checkpoint_path)
        .load()
        .unwrap()
        .unwrap();
    assert_eq!(after_fail.last_epoch_id, 1);
    assert_eq!(broadcaster.submissions.lock().unwrap().len(), 1);

    // Retry succeeds with leaf 1 / epoch 2; leaf 0 is never reused.
    let mut daemon4 = OracleDaemon::new(
        config.clone(),
        healthy_adapters(t3 as u32),
        Some(signer),
        broadcaster.clone(),
    );
    let cp2 = daemon4.run_cycle(Some(t3)).await.unwrap();
    assert_eq!(cp2.last_epoch_id, 2);
    assert_eq!(
        cp2.last_signed_bundle.as_ref().unwrap().signature.leaf_idx,
        1
    );
    assert_eq!(next_leaf(&ks, 0), 2);
    let submissions = broadcaster.submissions.lock().unwrap();
    assert_eq!(submissions.len(), 2);
    assert_eq!(submissions[0].sigs[0].signature.leaf_idx, 0);
    assert_eq!(submissions[1].sigs[0].signature.leaf_idx, 1);
}

#[tokio::test]
async fn wots_quorum_and_signer_preflight_failures_never_burn_leaves() {
    let dir = tempdir().unwrap();
    let passphrase = "oracle-quorum-chaos-pass";
    let ks1 = write_keystore(dir.path(), "ks1.json", 0x21, passphrase.as_bytes());
    let ks2 = write_keystore(dir.path(), "ks2.json", 0x31, passphrase.as_bytes());
    let s1 = oracle_signer(&ks1, 0, 1, passphrase);
    let s2 = oracle_signer(&ks2, 0, 2, passphrase);
    let t = TEST_NOW;

    let mut config = base_config(dir.path());
    config.oracle_epoch_address = Some(TonAddress::new(0, [0x33u8; 32]));
    config.rpc_endpoint = Some("https://toncenter.example.com/api/v2/jsonRPC".to_string());
    config.min_quorum_signatures = 2;
    config.forward_ton_amount = oracle_forward_required_nano_with_pools(2, 3);
    let chain = Arc::new(Mutex::new((0u64, [0u8; 32])));
    let broadcaster = Arc::new(RecordingBroadcaster {
        chain: chain.clone(),
        ..RecordingBroadcaster::default()
    });
    let transport = Arc::new(MockEpochTransport {
        chain: chain.clone(),
    });

    // One local signer cannot satisfy a 2-of-N live quorum: fail before signing.
    let mut d1 = OracleDaemon::new(
        config.clone(),
        healthy_adapters(t as u32),
        None,
        broadcaster.clone(),
    )
    .with_signers(vec![s1.clone()])
    .with_rpc_transport(transport.clone());
    let err = d1.run_cycle(Some(t)).await.unwrap_err();
    assert!(err.to_string().contains("quorum insufficient"), "{err}");
    assert_eq!(next_leaf(&ks1, 0), 0);
    assert_eq!(next_leaf(&ks2, 0), 0);
    assert_eq!(broadcaster.attempts.load(Ordering::SeqCst), 0);
    assert!(!config.checkpoint_path.exists());

    // Duplicate signer id is rejected before any leaf burn.
    let s2_dup_id = oracle_signer(&ks2, 0, 1, passphrase);
    let mut d_dup_id = OracleDaemon::new(
        config.clone(),
        healthy_adapters(t as u32),
        None,
        broadcaster.clone(),
    )
    .with_signers(vec![s1.clone(), s2_dup_id])
    .with_rpc_transport(transport.clone());
    let err = d_dup_id.run_cycle(Some(t)).await.unwrap_err();
    assert!(err.to_string().contains("duplicate oracle signer_id"), "{err}");
    assert_eq!(next_leaf(&ks1, 0), 0);
    assert_eq!(next_leaf(&ks2, 0), 0);

    // Duplicate keystorePath+slot capacity is rejected before any leaf burn.
    let s1_same_slot = oracle_signer(&ks1, 0, 3, passphrase);
    let mut d_dup_slot = OracleDaemon::new(
        config.clone(),
        healthy_adapters(t as u32),
        None,
        broadcaster.clone(),
    )
    .with_signers(vec![s1.clone(), s1_same_slot])
    .with_rpc_transport(transport.clone());
    let err = d_dup_slot.run_cycle(Some(t)).await.unwrap_err();
    assert!(
        err.to_string()
            .contains("duplicate local oracle signer keystorePath/slot"),
        "{err}"
    );
    assert_eq!(next_leaf(&ks1, 0), 0);

    // Duplicate XMSS root across slots of one keystore is rejected pre-signing.
    let s1_other_slot = oracle_signer(&ks1, 1, 3, passphrase);
    let mut d_dup_root = OracleDaemon::new(
        config.clone(),
        healthy_adapters(t as u32),
        None,
        broadcaster.clone(),
    )
    .with_signers(vec![s1.clone(), s1_other_slot])
    .with_rpc_transport(transport.clone());
    let err = d_dup_root.run_cycle(Some(t)).await.unwrap_err();
    assert!(
        err.to_string()
            .contains("duplicate local oracle signer root_hex"),
        "{err}"
    );
    assert_eq!(next_leaf(&ks1, 0), 0);
    assert_eq!(next_leaf(&ks1, 1), 0);

    // Two distinct signers satisfy quorum and burn exactly leaf 0 each.
    let mut d_ok = OracleDaemon::new(
        config.clone(),
        healthy_adapters(t as u32),
        None,
        broadcaster.clone(),
    )
    .with_signers(vec![s1, s2])
    .with_rpc_transport(transport);
    let cp = d_ok.run_cycle(Some(t)).await.unwrap();
    assert_eq!(cp.last_epoch_id, 1);
    assert_eq!(next_leaf(&ks1, 0), 1);
    assert_eq!(next_leaf(&ks2, 0), 1);
    let subs = broadcaster.submissions.lock().unwrap();
    assert_eq!(subs.len(), 1);
    assert_eq!(subs[0].sigs.len(), 2);
    assert!(subs[0].sigs.iter().all(|s| s.signature.leaf_idx == 0));
}

#[tokio::test]
async fn wots_broadcast_failure_burns_leaf_once_and_retry_never_reuses_it() {
    let dir = tempdir().unwrap();
    let passphrase = "oracle-broadcast-chaos-pass";
    let ks1 = write_keystore(dir.path(), "ks1.json", 0x41, passphrase.as_bytes());
    let ks2 = write_keystore(dir.path(), "ks2.json", 0x52, passphrase.as_bytes());
    let s1 = oracle_signer(&ks1, 0, 1, passphrase);
    let s2 = oracle_signer(&ks2, 0, 2, passphrase);
    let t1 = TEST_NOW;
    let t2 = t1 + 30;

    let mut config = base_config(dir.path());
    config.oracle_epoch_address = Some(TonAddress::new(0, [0x33u8; 32]));
    config.dry_run = true;
    config.forward_ton_amount = oracle_forward_required_nano_with_pools(2, 3);
    let broadcaster = Arc::new(RecordingBroadcaster::default());
    broadcaster.fail.store(true, Ordering::SeqCst);

    let mut d1 = OracleDaemon::new(
        config.clone(),
        healthy_adapters(t1 as u32),
        None,
        broadcaster.clone(),
    )
    .with_signers(vec![s1.clone(), s2.clone()]);
    let err = d1.run_cycle(Some(t1)).await.unwrap_err();
    assert!(
        err.to_string().contains("simulated broadcast failure"),
        "{err}"
    );

    // Commit-before-sign: leaf 0 is burned and the reserved epoch is durable.
    assert_eq!(next_leaf(&ks1, 0), 1);
    assert_eq!(next_leaf(&ks2, 0), 1);
    assert_eq!(broadcaster.attempts.load(Ordering::SeqCst), 1);
    assert!(broadcaster.submissions.lock().unwrap().is_empty());
    let reserved = CheckpointStore::<OracleCheckpointV1>::new(&config.checkpoint_path)
        .load()
        .unwrap()
        .unwrap();
    assert_eq!(reserved.last_epoch_id, 1);
    assert_eq!(reserved.cycle_count, 1);
    let pending = reserved
        .pending_broadcast
        .as_ref()
        .expect("reserved epoch intent must persist before broadcast");
    assert_eq!(pending.epoch_id, 1);
    assert_eq!(pending.payload_hash_hex, reserved.last_payload_hash_hex);
    assert_eq!(
        reserved
            .last_signed_bundle
            .as_ref()
            .unwrap()
            .signature
            .leaf_idx,
        0
    );

    // Retry after restart uses epoch 2 and leaf 1 for every signer.
    broadcaster.fail.store(false, Ordering::SeqCst);
    let mut d2 = OracleDaemon::new(
        config.clone(),
        healthy_adapters(t2 as u32),
        None,
        broadcaster.clone(),
    )
    .with_signers(vec![s1, s2]);
    let cp2 = d2.run_cycle(Some(t2)).await.unwrap();
    assert_eq!(cp2.last_epoch_id, 2);
    assert_eq!(cp2.cycle_count, 2);
    assert!(cp2.pending_broadcast.is_none());
    assert_eq!(next_leaf(&ks1, 0), 2);
    assert_eq!(next_leaf(&ks2, 0), 2);
    let subs = broadcaster.submissions.lock().unwrap();
    assert_eq!(subs.len(), 1);
    assert_eq!(subs[0].epoch_id, 2);
    assert_eq!(subs[0].sigs.len(), 2);
    assert!(subs[0].sigs.iter().all(|s| s.signature.leaf_idx == 1));
    assert_eq!(
        cp2.last_signed_bundle.as_ref().unwrap().signature.leaf_idx,
        1
    );
    assert_eq!(broadcaster.attempts.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn oracle_source_2_of_3_collusion_rejected_and_four_source_quorum_recovers() {
    let t = TEST_NOW;
    let ts = t as u32;

    // W1A F-01: two colluding sources + one outlier must fail closed because
    // outlier rejection leaves only 2 inliers (< minSources = 3).
    let dir = tempdir().unwrap();
    let config = base_config(dir.path());
    let broadcaster = Arc::new(RecordingBroadcaster::default());
    let mut adapters = healthy_adapters(ts);
    adapters.insert(
        FEED_ID_TON,
        vec![
            fixed("ton-collude-a", 2 * WAD, ts),
            fixed("ton-collude-b", 2 * WAD, ts),
            fixed("ton-outlier-c", 2_100_000_000_000_000_000, ts),
        ],
    );
    let mut daemon = OracleDaemon::new(config.clone(), adapters, None, broadcaster.clone());
    let err = daemon.run_cycle(Some(t)).await.unwrap_err();
    let msg = err.to_string();
    assert!(
        msg.contains("insufficient inlier quotes") && msg.contains("(2 < 3)"),
        "expected 2-of-3 collusion rejection, got {msg}"
    );
    assert_eq!(broadcaster.attempts.load(Ordering::SeqCst), 0);
    assert!(!config.checkpoint_path.exists());

    // Four independent sources with one outlier still leave 3 inliers.
    let dir2 = tempdir().unwrap();
    let config2 = base_config(dir2.path());
    let broadcaster2 = Arc::new(RecordingBroadcaster::default());
    let mut adapters2 = healthy_adapters(ts);
    adapters2.insert(
        FEED_ID_TON,
        vec![
            fixed("ton-a", 2 * WAD, ts),
            fixed("ton-b", 2 * WAD, ts),
            fixed("ton-c", 2 * WAD, ts),
            fixed("ton-outlier", 2_100_000_000_000_000_000, ts),
        ],
    );
    let mut daemon2 = OracleDaemon::new(config2, adapters2, None, broadcaster2);
    let cp = daemon2.run_cycle(Some(t)).await.unwrap();
    let ton = cp.feeds.iter().find(|f| f.feed_id == FEED_ID_TON).unwrap();
    assert_eq!(ton.used_sources, 3);
    assert_eq!(ton.rejected_sources, vec!["ton-outlier".to_string()]);
    assert_eq!(ton.median_price_wad, 2 * WAD);
}

#[tokio::test]
async fn oracle_source_stale_and_future_skew_rejected_with_boundary_checks() {
    let t = TEST_NOW + 100;
    let ts = t as u32;

    // Stale and future-skewed sources are dropped, leaving fewer than quorum.
    let dir = tempdir().unwrap();
    let config = base_config(dir.path());
    let broadcaster = Arc::new(RecordingBroadcaster::default());
    let mut adapters = healthy_adapters(ts);
    adapters.insert(
        FEED_ID_TON,
        vec![
            fixed("ton-fresh-a", 2 * WAD, ts),
            fixed("ton-fresh-b", 2 * WAD, ts),
            fixed("ton-stale", 2 * WAD, ts - 61),
            fixed("ton-future", 2 * WAD, ts + 6),
        ],
    );
    let mut daemon = OracleDaemon::new(config.clone(), adapters, None, broadcaster.clone());
    let err = daemon.run_cycle(Some(t)).await.unwrap_err();
    let msg = err.to_string();
    assert!(
        msg.contains("insufficient fresh quotes") && msg.contains("(2 < 3)"),
        "expected stale/future rejection, got {msg}"
    );
    assert_eq!(broadcaster.attempts.load(Ordering::SeqCst), 0);
    assert!(!config.checkpoint_path.exists());

    // Exact boundaries (age == max, skew == max) are accepted; only real
    // violations are rejected and the remaining 3 sources form quorum.
    let dir2 = tempdir().unwrap();
    let config2 = base_config(dir2.path());
    let broadcaster2 = Arc::new(RecordingBroadcaster::default());
    let mut adapters2 = healthy_adapters(ts);
    adapters2.insert(
        FEED_ID_TON,
        vec![
            fixed("ton-age-boundary", 2 * WAD, ts - 60),
            fixed("ton-now", 2 * WAD, ts),
            fixed("ton-future-boundary", 2 * WAD, ts + 5),
            fixed("ton-stale", 2 * WAD, ts - 61),
            fixed("ton-future", 2 * WAD, ts + 6),
        ],
    );
    let mut daemon2 = OracleDaemon::new(config2, adapters2, None, broadcaster2);
    let cp = daemon2.run_cycle(Some(t)).await.unwrap();
    let ton = cp.feeds.iter().find(|f| f.feed_id == FEED_ID_TON).unwrap();
    assert_eq!(ton.used_sources, 3);
    assert!(ton.rejected_sources.contains(&"ton-stale".to_string()));
    assert!(ton.rejected_sources.contains(&"ton-future".to_string()));
    assert_eq!(ton.median_price_wad, 2 * WAD);
    assert_eq!(ton.sample_ts, ts - 60);
}

struct ChaosHttp {
    now_ts: u32,
    requests: Mutex<Vec<String>>,
}

#[async_trait]
impl HttpTransport for ChaosHttp {
    async fn send(&self, request: HttpRequest) -> CoreResult<HttpResponse> {
        self.requests.lock().unwrap().push(request.url.clone());
        let body = if request.url.contains("hermes.pyth.network") {
            return Err(CoreError::Http("simulated pyth transport outage".to_string()));
        } else if request.url.contains("api.binance.com") {
            serde_json::json!({
                "symbol": "TONUSDT",
                "lastPrice": "2.5",
                "closeTime": (self.now_ts as u64) * 1000
            })
            .to_string()
        } else if request.url.contains("www.okx.com") {
            serde_json::json!({
                "code": "0",
                "data": [{
                    "instId": "TON-USDT",
                    "last": "2.5",
                    "ts": format!("{}000", self.now_ts)
                }]
            })
            .to_string()
        } else if request.url.contains("api.ston.fi") {
            serde_json::json!({
                "pool_list": [{
                    "address": "ston-pool",
                    "token0_address": DEFAULT_TON_ASSET,
                    "token1_address": DEFAULT_USDT_ASSET,
                    "reserve0": "1000000000000",
                    "reserve1": "2500000000",
                    "timestamp": self.now_ts
                }]
            })
            .to_string()
        } else {
            return Err(CoreError::Http(format!("unexpected url {}", request.url)));
        };
        Ok(HttpResponse {
            status: 200,
            body: body.into_bytes(),
            headers: Vec::new(),
        })
    }
}

#[tokio::test]
async fn oracle_source_failing_transport_and_byzantine_quote_failover() {
    let t = TEST_NOW;
    let ts = t as u32;

    // Real adapters + a failing HTTP transport for Pyth; the remaining three
    // sources still satisfy quorum and produce a valid aggregate.
    let http = Arc::new(ChaosHttp {
        now_ts: ts,
        requests: Mutex::new(Vec::new()),
    });
    let opts = |id: &str| {
        AdapterOptions::new(id)
            .with_now_ts(t)
            .with_max_age_sec(60)
            .with_future_skew_sec(5)
            .with_timeout_ms(500)
    };
    let pyth: Arc<dyn PriceSourceAdapter> = Arc::new(
        PythHermesAdapter::new(
            http.clone(),
            opts("pyth-ton-usd"),
            DEFAULT_PYTH_TON_PRICE_ID,
            Some("https://hermes.pyth.network"),
            None,
        )
        .unwrap(),
    );
    let binance: Arc<dyn PriceSourceAdapter> = Arc::new(
        BinanceAdapter::new(
            http.clone(),
            opts("binance-ton-usd"),
            "TONUSDT",
            Some("https://api.binance.com"),
            BinancePriceField::LastPrice,
        )
        .unwrap(),
    );
    let okx: Arc<dyn PriceSourceAdapter> = Arc::new(
        OkxAdapter::new(
            http.clone(),
            opts("okx-ton-usd"),
            "TON-USDT",
            Some("https://www.okx.com"),
        )
        .unwrap(),
    );
    let stonfi: Arc<dyn PriceSourceAdapter> = Arc::new(
        StonFiSpotAdapter::new(
            http.clone(),
            opts("stonfi-ton-usd"),
            DEFAULT_TON_ASSET,
            DEFAULT_USDT_ASSET,
            9,
            6,
            None,
            Some("https://api.ston.fi"),
        )
        .unwrap(),
    );
    let dir = tempdir().unwrap();
    let config = base_config(dir.path());
    let broadcaster = Arc::new(RecordingBroadcaster::default());
    let mut map = healthy_adapters(ts);
    map.insert(FEED_ID_TON, vec![pyth, binance, okx, stonfi]);
    let mut daemon = OracleDaemon::new(config, map, None, broadcaster.clone());
    let cp = daemon.run_cycle(Some(t)).await.unwrap();
    let ton = cp.feeds.iter().find(|f| f.feed_id == FEED_ID_TON).unwrap();
    assert_eq!(ton.used_sources, 3);
    assert_eq!(ton.median_price_wad, 2_500_000_000_000_000_000);
    assert_eq!(broadcaster.attempts.load(Ordering::SeqCst), 0);
    {
        let requests = http.requests.lock().unwrap();
        assert!(requests.iter().any(|u| u.contains("hermes.pyth.network")));
        assert!(requests.iter().any(|u| u.contains("api.binance.com")));
        assert!(requests.iter().any(|u| u.contains("www.okx.com")));
        assert!(requests.iter().any(|u| u.contains("api.ston.fi")));
    }

    // Byzantine zero-price quote is rejected explicitly, and a failing adapter
    // on another feed is ignored while 3 healthy sources remain.
    let dir2 = tempdir().unwrap();
    let config2 = base_config(dir2.path());
    let broadcaster2 = Arc::new(RecordingBroadcaster::default());
    let mut adapters2 = healthy_adapters(ts);
    adapters2.insert(
        FEED_ID_USDT,
        vec![
            fixed("usdt-a", WAD, ts),
            fixed("usdt-b", WAD, ts),
            fixed("usdt-c", WAD, ts),
            Arc::new(FailingAdapter {
                id: "usdt-outage".to_string(),
            }),
        ],
    );
    adapters2.insert(
        FEED_ID_TON,
        vec![
            fixed("ton-a", 2 * WAD, ts),
            fixed("ton-b", 2 * WAD, ts),
            fixed("ton-c", 2 * WAD, ts),
            fixed("ton-byzantine-zero", 0, ts),
        ],
    );
    let mut daemon2 = OracleDaemon::new(config2, adapters2, None, broadcaster2);
    let cp2 = daemon2.run_cycle(Some(t)).await.unwrap();
    let usdt = cp2.feeds.iter().find(|f| f.feed_id == FEED_ID_USDT).unwrap();
    assert_eq!(usdt.used_sources, 3);
    let ton2 = cp2.feeds.iter().find(|f| f.feed_id == FEED_ID_TON).unwrap();
    assert_eq!(ton2.used_sources, 3);
    assert!(ton2
        .rejected_sources
        .contains(&"ton-byzantine-zero".to_string()));
    assert_eq!(ton2.median_price_wad, 2 * WAD);
}

static ENV_MUTEX: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

struct EnvGuard {
    previous: Vec<(String, Option<std::ffi::OsString>)>,
}

impl EnvGuard {
    fn set(pairs: &[(&str, &str)]) -> Self {
        let mut previous = Vec::with_capacity(pairs.len());
        for (key, value) in pairs {
            previous.push(((*key).to_string(), std::env::var_os(key)));
            std::env::set_var(key, value);
        }
        Self { previous }
    }
}

impl Drop for EnvGuard {
    fn drop(&mut self) {
        for (key, value) in &self.previous {
            match value {
                Some(v) => std::env::set_var(key, v),
                None => std::env::remove_var(key),
            }
        }
    }
}

#[cfg(unix)]
fn write_hook(dir: &Path, name: &str, body: &str) -> PathBuf {
    use std::os::unix::fs::PermissionsExt;
    let path = dir.join(name);
    std::fs::write(&path, format!("#!/bin/sh\n{body}\n")).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
    path
}

#[cfg(unix)]
#[tokio::test]
async fn signer_hook_timeout_and_pipe_holding_grandchild_never_hang() {
    let dir = tempdir().unwrap();
    let request = OracleEpochTxRequest {
        epoch_id: 1,
        epoch_ts: TEST_NOW as u32,
        destination: TonAddress::new(0, [0x33u8; 32]),
        payload_hash: [0x55u8; 32],
        value_nano: DEFAULT_ORACLE_FORWARD_TON_AMOUNT_NANO,
        body: empty_body(),
    };

    let hang = write_hook(dir.path(), "hang.sh", "cat >/dev/null\nsleep 5");
    let signer = CommandOracleBocSigner::new(hang)
        .unwrap()
        .with_timeout_ms(350)
        .unwrap();
    let started = Instant::now();
    let err = signer.sign_epoch(&request).await.unwrap_err();
    assert!(err.to_string().contains("timed out"), "{err}");
    assert!(
        started.elapsed() < Duration::from_secs(2),
        "timeout took {:?}",
        started.elapsed()
    );

    let pipe_hold = write_hook(
        dir.path(),
        "pipehold.sh",
        "cat >/dev/null\nsleep 5 &\nwait",
    );
    let signer = CommandOracleBocSigner::new(pipe_hold)
        .unwrap()
        .with_timeout_ms(350)
        .unwrap();
    let started = Instant::now();
    let err = signer.sign_epoch(&request).await.unwrap_err();
    assert!(err.to_string().contains("timed out"), "{err}");
    assert!(
        started.elapsed() < Duration::from_secs(2),
        "pipe-holder timeout took {:?}",
        started.elapsed()
    );

    // A hook that exits successfully while a detached grandchild keeps pipes
    // open must still complete within a bounded drain window.
    let exit_holder = write_hook(
        dir.path(),
        "exithold.sh",
        "printf 'ok'\nsleep 5 &\nexit 0",
    );
    let started = Instant::now();
    let out = run_signer_hook(&exit_holder, b"{}", 2_000, 64, 64).unwrap();
    assert!(out.status_success, "{out:?}");
    assert!(!out.timed_out);
    assert_eq!(out.stdout, b"ok");
    assert!(
        started.elapsed() < Duration::from_secs(1),
        "grandchild pipe drain took {:?}",
        started.elapsed()
    );
}

#[cfg(unix)]
#[tokio::test]
async fn signer_hook_child_env_excludes_daemon_secrets() {
    use base64::Engine;

    let dir = tempdir().unwrap();
    let env_file = dir.path().join("hook-env.txt");
    let boc = [0xb5u8, 0xee, 0x9c, 0x72, 0, 0, 0, 1];
    let boc_b64 = base64::engine::general_purpose::STANDARD.encode(boc);
    let script = format!(
        "cat >/dev/null\nenv > \"{}\"\nprintf '%s' '{{\"boc\":\"{}\"}}'",
        env_file.display(),
        boc_b64
    );
    let hook = write_hook(dir.path(), "dump-env.sh", &script);

    let _lock = ENV_MUTEX.lock().await;
    let _env = EnvGuard::set(&[
        ("RPC_API_KEY", "oracle-rpc-secret-xyz"),
        ("KYT_API_KEY", "oracle-kyt-secret-xyz"),
        ("AEGIS_PASSPHRASE", "oracle-pass-secret-xyz"),
        (
            "ORACLE_KEYSTORE_PASSPHRASE_FILE",
            "/tmp/oracle-pass-file-secret",
        ),
        ("PYTH_HERMES_API_KEY", "oracle-pyth-secret-xyz"),
        ("LANG", "C"),
    ]);

    let request = OracleEpochTxRequest {
        epoch_id: 1,
        epoch_ts: TEST_NOW as u32,
        destination: TonAddress::new(0, [0x33u8; 32]),
        payload_hash: [0x55u8; 32],
        value_nano: DEFAULT_ORACLE_FORWARD_TON_AMOUNT_NANO,
        body: empty_body(),
    };
    let signer = CommandOracleBocSigner::new(hook)
        .unwrap()
        .with_timeout_ms(2_000)
        .unwrap();
    let signed = signer.sign_epoch(&request).await.unwrap();
    assert_eq!(signed.as_slice(), &boc);

    let dumped = std::fs::read_to_string(&env_file).unwrap();
    assert!(dumped.lines().any(|l| l == "LANG=C"), "{dumped}");
    assert!(dumped.lines().any(|l| l.starts_with("PATH=")), "{dumped}");
    for forbidden in [
        "oracle-rpc-secret-xyz",
        "oracle-kyt-secret-xyz",
        "oracle-pass-secret-xyz",
        "oracle-pass-file-secret",
        "oracle-pyth-secret-xyz",
        "RPC_API_KEY",
        "KYT_API_KEY",
        "AEGIS_PASSPHRASE",
        "ORACLE_KEYSTORE_PASSPHRASE_FILE",
        "PYTH_HERMES_API_KEY",
    ] {
        assert!(
            !dumped.contains(forbidden),
            "hook child env leaked {forbidden}:\n{dumped}"
        );
    }
}
