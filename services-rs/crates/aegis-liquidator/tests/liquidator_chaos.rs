//! Deterministic, offline crash-recovery and chaos integration tests for the
//! Aegis liquidator daemon.
//!
//! Coverage:
//! - checkpoint corruption/truncation recovery via `.bak` and fail-closed
//!   behavior when both primary and backup are damaged;
//! - KYT fail-closed chaos (outage/timeout, malformed JSON, sanctioned/high-risk
//!   and denylist responses) blocking signing/broadcast;
//! - `signer_hook` timeout, pipe-holding grandchild cleanup and daemon-secret
//!   environment isolation;
//! - discovery `CursorTooOld` reseed recovery, duplicate/in-flight/cooldown
//!   suppression, and unprofitable/dust/min-seize guardrails.

use std::collections::{BTreeSet, HashMap, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use aegis_core::checkpoint::CheckpointStore;
use aegis_core::http::{HttpRequest, HttpResponse, HttpTransport};
use aegis_core::kyt::{
    KytBlockSeverity, KytConfig, KytFailMode, KytGateway, KytProviderKind, KytRiskLevel,
    KYT_PROVIDER_UNAVAILABLE_CLOSED_REASON,
};
use aegis_core::liquidation::FeedSnapshot;
use aegis_core::signer_hook::{run_signer_hook, DEFAULT_SIGNER_HOOK_TIMEOUT_MS};
use aegis_core::ton::cell::CellBuilder;
use aegis_core::ton::discovery::{DiscoveryConfig, OP_CREDIT_SUP, PoolSubscription, PositionDiscovery};
use aegis_core::ton::rpc::{TonMessage, TonRpcTransport, TonTransaction};
use aegis_core::ton::stack::{GetMethodResult, SendBocResult, StackValue, TonInt};
use aegis_core::{CoreError, CoreResult, TonAddress, TonNetwork, U256, WAD};
use aegis_liquidator::policy::{
    LiquidationCandidate, PolicyConfig, PolicyDecision, PolicyEngine,
};
use aegis_liquidator::{
    BocSigner, CommandBocSigner, LiquidationBroadcaster, LiquidationOpportunityProvider,
    LiquidationTxRequest, LiquidatorCheckpointV1, LiquidatorConfig, LiquidatorDaemon,
    LiveTonBroadcaster, MultiMarketScanningProvider, StaticFeedProvider,
    DEFAULT_GAS_COST_USD_WAD, DEFAULT_LIQUIDATOR_FORWARD_TON_NANO,
    DEFAULT_MAX_RELATIVE_SPREAD_WAD, MAX_MARKET_COUNT, MIN_LIQUIDATOR_FORWARD_TON_NANO,
};
use async_trait::async_trait;
use tempfile::tempdir;

const TEST_NOW: u64 = 1_700_000_000;

fn bak_path(path: &Path) -> PathBuf {
    let mut os = path.as_os_str().to_os_string();
    os.push(".bak");
    PathBuf::from(os)
}

fn test_config(dir: &Path) -> LiquidatorConfig {
    LiquidatorConfig {
        checkpoint_path: dir.join("liquidator-state.json"),
        poll_interval_ms: 1000,
        max_consecutive_errors: 10,
        healthcheck_path: None,
        cooldown_sec: 30,
        min_margin_usd_wad: WAD,
        max_global_tx_per_minute: 20,
        in_flight_ttl_sec: 180,
        last_attempt_ttl_sec: 3600,
        max_entries: 64,
        max_oracle_age_sec: 120,
        max_relative_spread_wad: DEFAULT_MAX_RELATIVE_SPREAD_WAD,
        gas_cost_usd_wad: DEFAULT_GAS_COST_USD_WAD,
        min_gas_reserve_nano: 500_000_000,
        rpc_endpoint: None,
        rpc_api_key: None,
        ton_rpc_source: aegis_core::TonRpcSource::default(),
        ton_network: TonNetwork::Mainnet,
        rpc_fallback_endpoints: Vec::new(),
        ton_liteserver_config_path: None,
        ton_adnl_max_connections: aegis_core::DEFAULT_TON_ADNL_MAX_CONNECTIONS,
        ton_adnl_timeout_ms: aegis_core::DEFAULT_TON_ADNL_TIMEOUT_MS,
        pool_address: None,
        market_pool_addresses: vec![None; MAX_MARKET_COUNT],
        watchlist_path: None,
        oracle_bundle_path: None,
        dry_run: true,
        allow_zombie_cleanup: false,
        wallet_address: None,
        jetton_wallet_addresses: vec![None; MAX_MARKET_COUNT],
        explicit_jetton_wallet_markets: BTreeSet::new(),
        signer_hook_path: None,
        signer_hook_timeout_ms: DEFAULT_SIGNER_HOOK_TIMEOUT_MS,
        wallet_seed_file: None,
        wallet_seed_env: None,
        wallet_subwallet_id: aegis_core::WALLET_V4R2_DEFAULT_SUBWALLET_ID,
        forward_ton_amount: DEFAULT_LIQUIDATOR_FORWARD_TON_NANO,
        min_refund_sweep_units: aegis_liquidator::DEFAULT_MIN_REFUND_SWEEP_UNITS,
        protocol_registry_address: None,
        discovery_config: DiscoveryConfig::default(),
    }
}

fn owner_raw(i: u32) -> String {
    format!("0:{:064x}", i + 1)
}

fn good_candidate(now: u64, owner: &str) -> LiquidationCandidate {
    LiquidationCandidate {
        market_id: 0,
        owner: owner.to_string(),
        health_factor_wad: 900_000_000_000_000_000,
        oracle_age_sec: 10,
        max_oracle_age_sec: 120,
        relative_spread_wad: 10_000_000_000_000_000,
        max_relative_spread_wad: DEFAULT_MAX_RELATIVE_SPREAD_WAD,
        debt_amt: 1_000_000,
        repay_amount: 1_000_000,
        max_debt_repay: 1_000_000,
        min_seize: 0,
        seize_amt: 1_100_000,
        seize_shares: Some(1_090_000),
        actual_col_shares: Some(1_100_000),
        expected_profit_usd_wad: 5_000_000_000_000_000_000,
        gas_cost_usd_wad: DEFAULT_GAS_COST_USD_WAD,
        market_halted_insolvent: false,
        is_zombie: false,
        now_ts: now,
        pool_address: None,
        position_address: None,
    }
}

fn liquidator_feed(id: u16, price: u128, ts: u32) -> FeedSnapshot {
    FeedSnapshot {
        feed_id: id,
        price_wad: price,
        sigma0_wad: 0,
        sample_ts: ts,
    }
}

fn liquidator_feeds(now_ts: u64) -> Vec<FeedSnapshot> {
    let ts = now_ts as u32;
    vec![
        liquidator_feed(0, WAD, ts),
        liquidator_feed(1, WAD, ts),
        liquidator_feed(2, WAD, ts),
    ]
}

struct MockProvider {
    candidates: Mutex<Vec<LiquidationCandidate>>,
    list_calls: AtomicUsize,
}

#[async_trait]
impl LiquidationOpportunityProvider for MockProvider {
    async fn list_candidates(&self, now_ts: u64) -> CoreResult<Vec<LiquidationCandidate>> {
        self.list_calls.fetch_add(1, Ordering::SeqCst);
        let mut out = self.candidates.lock().unwrap().clone();
        for candidate in &mut out {
            candidate.now_ts = now_ts;
        }
        Ok(out)
    }
}

struct MockBroadcaster {
    calls: Mutex<Vec<String>>,
    fail_first: AtomicUsize,
    pre_broadcast: AtomicBool,
}

impl MockBroadcaster {
    fn new() -> Self {
        Self {
            calls: Mutex::new(Vec::new()),
            fail_first: AtomicUsize::new(0),
            pre_broadcast: AtomicBool::new(false),
        }
    }
}

#[async_trait]
impl LiquidationBroadcaster for MockBroadcaster {
    async fn broadcast(
        &self,
        candidate: &LiquidationCandidate,
        _decision: &PolicyDecision,
    ) -> CoreResult<()> {
        if self.fail_first.load(Ordering::SeqCst) > 0 {
            self.fail_first.fetch_sub(1, Ordering::SeqCst);
            return Err(CoreError::Http("simulated broadcast failure".to_string()));
        }
        self.calls.lock().unwrap().push(candidate.owner.clone());
        Ok(())
    }

    fn last_broadcast_error_pre_broadcast(&self) -> bool {
        self.pre_broadcast.load(Ordering::SeqCst)
    }
}

struct RecordingSigner {
    requests: Mutex<Vec<LiquidationTxRequest>>,
    wallet_signer: aegis_core::WalletV4R2Signer,
}

impl RecordingSigner {
    fn new() -> Self {
        Self {
            requests: Mutex::new(Vec::new()),
            wallet_signer: test_wallet_signer(),
        }
    }
}

fn test_wallet_signer() -> aegis_core::WalletV4R2Signer {
    aegis_core::WalletV4R2Signer::from_seed([0x42u8; 32]).unwrap()
}

fn test_wallet_address() -> TonAddress {
    test_wallet_signer().address()
}

#[async_trait]
impl BocSigner for RecordingSigner {
    async fn sign_transfer(&self, request: &LiquidationTxRequest) -> CoreResult<Vec<u8>> {
        self.requests.lock().unwrap().push(request.clone());
        self.wallet_signer.build_signed_v4r2_transfer_boc(
            &request.jetton_wallet,
            request.outer_ton_amount_nano,
            request.body.clone(),
            1,
            1_700_000_060,
            3,
            false,
        )
    }
}

struct SpyTransport {
    sends: Mutex<Vec<Vec<u8>>>,
}

#[async_trait]
impl TonRpcTransport for SpyTransport {
    async fn run_get_method(
        &self,
        _address: &TonAddress,
        method: &str,
        _stack: Vec<StackValue>,
    ) -> CoreResult<GetMethodResult> {
        if method == "get_wallet_data" {
            return Ok(GetMethodResult {
                exit_code: 0,
                gas_used: None,
                stack: vec![
                    StackValue::int(1_000_000_000_000_000_000),
                    StackValue::Null,
                    StackValue::Null,
                    StackValue::Cell(CellBuilder::new().build().unwrap().to_boc()),
                ],
            });
        }
        Err(CoreError::RpcTransport(
            "unexpected get-method call in spy transport".to_string(),
        ))
    }

    async fn send_boc(&self, boc: &[u8]) -> CoreResult<SendBocResult> {
        self.sends.lock().unwrap().push(boc.to_vec());
        Ok(SendBocResult {
            accepted: true,
            hash: Some("spy-hash".to_string()),
        })
    }

    async fn get_address_balance(&self, _address: &TonAddress) -> CoreResult<Option<u128>> {
        Ok(Some(1_000_000_000))
    }
}

#[tokio::test]
async fn liquidator_checkpoint_recovers_truncated_primary_from_valid_bak() {
    let now = TEST_NOW;
    let dir = tempdir().unwrap();
    let config = test_config(dir.path());
    let provider = Arc::new(MockProvider {
        candidates: Mutex::new(vec![good_candidate(now, &owner_raw(0))]),
        list_calls: AtomicUsize::new(0),
    });
    let broadcaster = Arc::new(MockBroadcaster::new());
    let mut d1 = LiquidatorDaemon::new(
        config.clone(),
        provider.clone(),
        broadcaster.clone(),
        None,
    )
    .unwrap();
    let cp1 = d1.run_cycle(Some(now)).await.unwrap();
    let cp2 = d1.run_cycle(Some(now + 1)).await.unwrap();
    assert_eq!(cp1.broadcasts, 1);
    assert_eq!(cp2.broadcasts, 1);
    assert_eq!(broadcaster.calls.lock().unwrap().len(), 1);
    drop(d1);

    let bytes = std::fs::read(&config.checkpoint_path).unwrap();
    std::fs::write(&config.checkpoint_path, &bytes[..bytes.len() / 2]).unwrap();
    let bak = bak_path(&config.checkpoint_path);
    assert!(bak.exists(), "second save must retain a valid .bak");

    let mut d2 = LiquidatorDaemon::new(config.clone(), provider, broadcaster.clone(), None).unwrap();
    let cp3 = d2.run_cycle(Some(now + 2)).await.unwrap();
    // .bak holds cycle 1 (cycle_count=1, broadcast=1, owner in-flight/cooldown).
    assert_eq!(cp3.cycle_count, 2);
    assert_eq!(cp3.broadcasts, 1);
    assert_eq!(
        broadcaster.calls.lock().unwrap().len(),
        1,
        "recovered policy state must still suppress the repeated liquidation"
    );
    let saved = CheckpointStore::<LiquidatorCheckpointV1>::new(&config.checkpoint_path)
        .load()
        .unwrap()
        .unwrap();
    assert_eq!(saved.cycle_count, 2);
    assert_eq!(saved.broadcasts, 1);
}

#[tokio::test]
async fn liquidator_checkpoint_fails_closed_when_primary_and_backup_both_corrupt() {
    let now = TEST_NOW;
    let dir = tempdir().unwrap();
    let config = test_config(dir.path());
    let provider = Arc::new(MockProvider {
        candidates: Mutex::new(vec![good_candidate(now, &owner_raw(0))]),
        list_calls: AtomicUsize::new(0),
    });
    let broadcaster = Arc::new(MockBroadcaster::new());
    let mut d1 = LiquidatorDaemon::new(
        config.clone(),
        provider,
        broadcaster.clone(),
        None,
    )
    .unwrap();
    d1.run_cycle(Some(now)).await.unwrap();
    d1.run_cycle(Some(now + 1)).await.unwrap();
    drop(d1);

    let bak = bak_path(&config.checkpoint_path);
    std::fs::write(&config.checkpoint_path, b"{\"version\":1,\"cycle_count\":").unwrap();
    std::fs::write(&bak, b"{\"version\":1,").unwrap();
    let primary_before = std::fs::read(&config.checkpoint_path).unwrap();
    let backup_before = std::fs::read(&bak).unwrap();

    let provider2 = Arc::new(MockProvider {
        candidates: Mutex::new(vec![good_candidate(now + 2, &owner_raw(0))]),
        list_calls: AtomicUsize::new(0),
    });
    let broadcaster2 = Arc::new(MockBroadcaster::new());
    let mut d2 = LiquidatorDaemon::new(
        config.clone(),
        provider2.clone(),
        broadcaster2.clone(),
        None,
    )
    .unwrap();
    let err = d2.run_cycle(Some(now + 2)).await.unwrap_err();
    let msg = err.to_string();
    assert!(msg.contains("Malformed checkpoint JSON"), "{msg}");
    assert!(msg.contains("also corrupt"), "{msg}");
    assert_eq!(std::fs::read(&config.checkpoint_path).unwrap(), primary_before);
    assert_eq!(std::fs::read(&bak).unwrap(), backup_before);
    assert!(d2.state().is_none(), "corrupt checkpoint must not reset state");
    assert_eq!(provider2.list_calls.load(Ordering::SeqCst), 0);
    assert_eq!(broadcaster2.calls.lock().unwrap().len(), 0);
    let leftovers = std::fs::read_dir(dir.path())
        .unwrap()
        .filter_map(|e| e.ok())
        .filter(|e| e.file_name().to_string_lossy().ends_with(".tmp"))
        .count();
    assert_eq!(leftovers, 0);
}

struct MockHttp {
    responses: Mutex<VecDeque<CoreResult<HttpResponse>>>,
    requests: AtomicUsize,
}

impl MockHttp {
    fn new(responses: Vec<CoreResult<HttpResponse>>) -> Self {
        Self {
            responses: Mutex::new(responses.into()),
            requests: AtomicUsize::new(0),
        }
    }
}

#[async_trait]
impl HttpTransport for MockHttp {
    async fn send(&self, _request: HttpRequest) -> CoreResult<HttpResponse> {
        self.requests.fetch_add(1, Ordering::SeqCst);
        self.responses.lock().unwrap().pop_front().unwrap_or_else(|| {
            Err(CoreError::Http("no mock KYT response queued".to_string()))
        })
    }
}

fn json_response(status: u16, value: serde_json::Value) -> CoreResult<HttpResponse> {
    Ok(HttpResponse {
        status,
        body: serde_json::to_vec(&value).unwrap(),
        headers: Vec::new(),
    })
}

fn raw_response(status: u16, body: &[u8]) -> CoreResult<HttpResponse> {
    Ok(HttpResponse {
        status,
        body: body.to_vec(),
        headers: Vec::new(),
    })
}

fn remote_kyt_config(
    provider: KytProviderKind,
    fail_mode: KytFailMode,
    block_severity: KytBlockSeverity,
) -> KytConfig {
    KytConfig {
        provider,
        api_key: "kyt-test-secret-key".to_string(),
        endpoint_url: if provider == KytProviderKind::Custom {
            Some("https://kyt.example.com/screen".to_string())
        } else {
            None
        },
        fail_mode,
        block_severity,
        ..KytConfig::default()
    }
}

fn disabled_kyt_gateway() -> Arc<KytGateway> {
    Arc::new(
        KytGateway::new(
            KytConfig {
                enabled: false,
                ..KytConfig::default()
            },
            Arc::new(MockHttp::new(vec![])),
        )
        .unwrap(),
    )
}

async fn run_kyt_gated_liquidation(
    gateway: Arc<KytGateway>,
    config: &LiquidatorConfig,
    owner: &str,
    now: u64,
) -> (LiquidatorCheckpointV1, Arc<RecordingSigner>, Arc<SpyTransport>) {
    let feeds = Arc::new(StaticFeedProvider::new(liquidator_feeds(now)));
    let pool = TonAddress::new(0, [0x11u8; 32]);
    let wallet = test_wallet_address();
    let jetton_wallet = TonAddress::new(0, [0x61u8; 32]);
    let transport = Arc::new(SpyTransport {
        sends: Mutex::new(Vec::new()),
    });
    let signer = Arc::new(RecordingSigner::new());
    let broadcaster = Arc::new(
        LiveTonBroadcaster::new(
            transport.clone(),
            signer.clone(),
            wallet,
            vec![(0, pool)],
            vec![(0, jetton_wallet)],
            feeds,
            MIN_LIQUIDATOR_FORWARD_TON_NANO,
        )
        .unwrap()
        .with_kyt_gateway(gateway),
    );
    let provider = Arc::new(MockProvider {
        candidates: Mutex::new(vec![good_candidate(now, owner)]),
        list_calls: AtomicUsize::new(0),
    });
    let mut daemon = LiquidatorDaemon::new(config.clone(), provider, broadcaster, None).unwrap();
    let cp = daemon.run_cycle(Some(now)).await.unwrap();
    (cp, signer, transport)
}

fn assert_blocked_kyt_flow(
    cp: &LiquidatorCheckpointV1,
    signer: &Arc<RecordingSigner>,
    transport: &Arc<SpyTransport>,
    config: &LiquidatorConfig,
) {
    assert_eq!(cp.broadcasts, 0, "KYT block must not count as broadcast");
    assert_eq!(
        signer.requests.lock().unwrap().len(),
        0,
        "blocked KYT flow must not invoke the signer"
    );
    assert_eq!(
        transport.sends.lock().unwrap().len(),
        0,
        "blocked KYT flow must not send a BOC"
    );
    let saved = CheckpointStore::<LiquidatorCheckpointV1>::new(&config.checkpoint_path)
        .load()
        .unwrap()
        .unwrap();
    assert!(saved.pending_broadcasts.is_empty());
    assert!(saved.policy_state.in_flight_keys.is_empty());
}

#[tokio::test]
async fn kyt_fail_closed_outage_timeout_and_malformed_json_block_signing_and_broadcast() {
    let now = TEST_NOW;
    let responses: Vec<(&str, CoreResult<HttpResponse>)> = vec![
        (
            "timeout",
            Err(CoreError::Timeout("provider timeout".to_string())),
        ),
        (
            "network",
            Err(CoreError::Http("connection refused".to_string())),
        ),
        (
            "http_503",
            raw_response(503, br#"{"error":"unavailable"}"#),
        ),
        ("malformed_json", raw_response(200, b"<html>not-json")),
        ("missing_risk", raw_response(200, br#"{"unexpected":true}"#)),
    ];

    for (i, (label, response)) in responses.into_iter().enumerate() {
        let owner = format!("0:{:064x}", 0x100u64 + i as u64);
        let http = Arc::new(MockHttp::new(vec![response]));
        let gateway = Arc::new(
            KytGateway::new(
                remote_kyt_config(
                    KytProviderKind::Chainalysis,
                    KytFailMode::Closed,
                    KytBlockSeverity::Severe,
                ),
                http.clone(),
            )
            .unwrap(),
        );
        let dir = tempdir().unwrap();
        let config = test_config(dir.path());
        let (cp, signer, transport) =
            run_kyt_gated_liquidation(gateway.clone(), &config, &owner, now).await;
        assert_blocked_kyt_flow(&cp, &signer, &transport, &config);
        assert_eq!(
            http.requests.load(Ordering::SeqCst),
            1,
            "{label}: exactly one provider request"
        );
        let screen = gateway.screen_at(&owner, now).await.unwrap();
        assert!(!screen.allowed, "{label}: must fail closed");
        assert_eq!(screen.risk_level, KytRiskLevel::Unavailable, "{label}");
        assert_eq!(
            screen.reason, KYT_PROVIDER_UNAVAILABLE_CLOSED_REASON,
            "{label}"
        );
        assert!(!screen.cached, "{label}: outage result must not be cached");
        assert_eq!(
            http.requests.load(Ordering::SeqCst),
            2,
            "{label}: provider must be re-queried on repeated outage"
        );
        assert_eq!(
            gateway.cache_len(),
            0,
            "{label}: outage results must never enter the cache"
        );
        assert_eq!(cp.broadcasts, 0, "{label}: repeated outage must not broadcast");
        assert_eq!(
            signer.requests.lock().unwrap().len(),
            0,
            "{label}: repeated outage must not invoke the signer"
        );
        assert_eq!(
            transport.sends.lock().unwrap().len(),
            0,
            "{label}: repeated outage must not send a BOC"
        );
        assert!(
            !screen.reason.contains("timeout")
                && !screen.reason.contains("refused")
                && !screen.reason.contains("html"),
            "{label}: internal diagnostics leaked: {}",
            screen.reason
        );
    }
}

#[tokio::test]
async fn kyt_sanctioned_high_risk_and_denylist_block_while_clean_allows() {
    let now = TEST_NOW;

    // Positive control: a clean response passes the KYT gate and reaches the
    // signer + broadcaster exactly once.
    let clean_owner = format!("0:{:064x}", 0x201u64);
    let clean_http = Arc::new(MockHttp::new(vec![json_response(
        200,
        serde_json::json!({"address": clean_owner, "risk": "Low"}),
    )]));
    let clean_gateway = Arc::new(
        KytGateway::new(
            remote_kyt_config(
                KytProviderKind::Chainalysis,
                KytFailMode::Closed,
                KytBlockSeverity::Severe,
            ),
            clean_http,
        )
        .unwrap(),
    );
    let clean_dir = tempdir().unwrap();
    let clean_config = test_config(clean_dir.path());
    let (cp_clean, signer_clean, transport_clean) =
        run_kyt_gated_liquidation(clean_gateway, &clean_config, &clean_owner, now).await;
    assert_eq!(cp_clean.broadcasts, 1);
    assert_eq!(signer_clean.requests.lock().unwrap().len(), 1);
    assert_eq!(transport_clean.sends.lock().unwrap().len(), 1);

    // Sanctioned response (explicit sanctioned flag) blocks before signing.
    let sanctioned_owner = format!("0:{:064x}", 0x202u64);
    let http = Arc::new(MockHttp::new(vec![json_response(
        200,
        serde_json::json!({
            "address": sanctioned_owner,
            "risk": "Low",
            "sanctioned": true,
            "riskReason": "OFAC SDN match"
        }),
    )]));
    let gateway = Arc::new(
        KytGateway::new(
            remote_kyt_config(
                KytProviderKind::Chainalysis,
                KytFailMode::Closed,
                KytBlockSeverity::Severe,
            ),
            http,
        )
        .unwrap(),
    );
    let dir = tempdir().unwrap();
    let config = test_config(dir.path());
    let (cp, signer, transport) =
        run_kyt_gated_liquidation(gateway.clone(), &config, &sanctioned_owner, now).await;
    assert_blocked_kyt_flow(&cp, &signer, &transport, &config);
    let screen = gateway.screen_at(&sanctioned_owner, now).await.unwrap();
    assert!(!screen.allowed);
    assert_eq!(screen.risk_level, KytRiskLevel::Severe);
    assert!(screen.categories.iter().any(|c| c == "sanctions"));

    // High-risk response blocks when KYT_BLOCK_SEVERITY=high.
    let high_owner = format!("0:{:064x}", 0x203u64);
    let http = Arc::new(MockHttp::new(vec![json_response(
        200,
        serde_json::json!({"address": high_owner, "riskLevel": "High"}),
    )]));
    let gateway = Arc::new(
        KytGateway::new(
            remote_kyt_config(
                KytProviderKind::Custom,
                KytFailMode::Closed,
                KytBlockSeverity::High,
            ),
            http,
        )
        .unwrap(),
    );
    let dir = tempdir().unwrap();
    let config = test_config(dir.path());
    let (cp, signer, transport) =
        run_kyt_gated_liquidation(gateway.clone(), &config, &high_owner, now).await;
    assert_blocked_kyt_flow(&cp, &signer, &transport, &config);
    let screen = gateway.screen_at(&high_owner, now).await.unwrap();
    assert!(!screen.allowed);
    assert_eq!(screen.risk_level, KytRiskLevel::High);

    // Low risk with a blocking sanctions category still blocks.
    let category_owner = format!("0:{:064x}", 0x204u64);
    let http = Arc::new(MockHttp::new(vec![json_response(
        200,
        serde_json::json!({
            "address": category_owner,
            "riskLevel": "Low",
            "categories": ["OFAC SDN"]
        }),
    )]));
    let gateway = Arc::new(
        KytGateway::new(
            remote_kyt_config(
                KytProviderKind::Custom,
                KytFailMode::Closed,
                KytBlockSeverity::Severe,
            ),
            http,
        )
        .unwrap(),
    );
    let dir = tempdir().unwrap();
    let config = test_config(dir.path());
    let (cp, signer, transport) =
        run_kyt_gated_liquidation(gateway.clone(), &config, &category_owner, now).await;
    assert_blocked_kyt_flow(&cp, &signer, &transport, &config);
    let screen = gateway.screen_at(&category_owner, now).await.unwrap();
    assert!(!screen.allowed);
    assert_eq!(screen.risk_level, KytRiskLevel::Low);

    // Local denylist hit blocks explicitly and never signs/broadcasts.
    let deny_owner = format!("0:{:064x}", 0x205u64);
    let deny_dir = tempdir().unwrap();
    let deny_path = deny_dir.path().join("denylist.json");
    std::fs::write(
        &deny_path,
        serde_json::json!({
            "entries": [{
                "address": deny_owner,
                "categories": ["sanctions"],
                "riskLevel": "severe",
                "reason": "vetted test denylist hit"
            }]
        })
        .to_string(),
    )
    .unwrap();
    let gateway = Arc::new(
        KytGateway::new(
            KytConfig {
                denylist_path: Some(deny_path),
                ..KytConfig::default()
            },
            Arc::new(MockHttp::new(vec![])),
        )
        .unwrap(),
    );
    let dir = tempdir().unwrap();
    let config = test_config(dir.path());
    let (cp, signer, transport) =
        run_kyt_gated_liquidation(gateway.clone(), &config, &deny_owner, now).await;
    assert_blocked_kyt_flow(&cp, &signer, &transport, &config);
    let screen = gateway.screen_at(&deny_owner, now).await.unwrap();
    assert!(!screen.allowed);
    assert_eq!(screen.risk_level, KytRiskLevel::Severe);
    assert!(screen.categories.iter().any(|c| c == "sanctions"));
}

fn tx_request() -> LiquidationTxRequest {
    LiquidationTxRequest {
        market_id: 0,
        owner: owner_raw(0),
        target_owner: TonAddress::new(0, [0x11u8; 32]),
        pool_address: TonAddress::new(0, [0x21u8; 32]),
        jetton_wallet: TonAddress::new(0, [0x31u8; 32]),
        response_destination: TonAddress::new(0, [0x41u8; 32]),
        op_id: 1,
        amount: 1,
        forward_ton_amount: DEFAULT_LIQUIDATOR_FORWARD_TON_NANO,
        outer_ton_amount_nano: DEFAULT_LIQUIDATOR_FORWARD_TON_NANO
            + aegis_liquidator::JETTON_TRANSFER_OUTER_GAS_OVERHEAD_NANO,
        min_seize: 0,
        body: CellBuilder::new().build().unwrap(),
    }
}

static ENV_MUTEX: Mutex<()> = Mutex::new(());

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
async fn liquidator_signer_hook_timeout_and_pipe_holding_grandchild_never_hang() {
    let dir = tempdir().unwrap();
    let request = tx_request();

    let hang = write_hook(dir.path(), "hang.sh", "cat >/dev/null\nsleep 5");
    let signer = CommandBocSigner::new(hang)
        .unwrap()
        .with_timeout_ms(350)
        .unwrap();
    let started = Instant::now();
    let err = signer.sign_transfer(&request).await.unwrap_err();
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
    let signer = CommandBocSigner::new(pipe_hold)
        .unwrap()
        .with_timeout_ms(350)
        .unwrap();
    let started = Instant::now();
    let err = signer.sign_transfer(&request).await.unwrap_err();
    assert!(err.to_string().contains("timed out"), "{err}");
    assert!(
        started.elapsed() < Duration::from_secs(2),
        "pipe-holder timeout took {:?}",
        started.elapsed()
    );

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
#[allow(clippy::await_holding_lock)]
#[tokio::test]
async fn liquidator_signer_hook_child_env_excludes_daemon_secrets() {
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

    let _lock = ENV_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
    let _env = EnvGuard::set(&[
        ("RPC_API_KEY", "liquidator-rpc-secret-xyz"),
        ("KYT_API_KEY", "liquidator-kyt-secret-xyz"),
        ("AEGIS_PASSPHRASE", "liquidator-pass-secret-xyz"),
        (
            "LIQUIDATOR_SIGNER_PASSPHRASE",
            "liquidator-signer-pass-secret-xyz",
        ),
        ("LANG", "C"),
    ]);

    let signer = CommandBocSigner::new(hook)
        .unwrap()
        .with_timeout_ms(2_000)
        .unwrap();
    let signed = signer.sign_transfer(&tx_request()).await.unwrap();
    assert_eq!(signed.as_slice(), &boc);

    let dumped = std::fs::read_to_string(&env_file).unwrap();
    assert!(dumped.lines().any(|l| l == "LANG=C"), "{dumped}");
    assert!(dumped.lines().any(|l| l.starts_with("PATH=")), "{dumped}");
    for forbidden in [
        "liquidator-rpc-secret-xyz",
        "liquidator-kyt-secret-xyz",
        "liquidator-pass-secret-xyz",
        "liquidator-signer-pass-secret-xyz",
        "RPC_API_KEY",
        "KYT_API_KEY",
        "AEGIS_PASSPHRASE",
        "LIQUIDATOR_SIGNER_PASSPHRASE",
    ] {
        assert!(
            !dumped.contains(forbidden),
            "hook child env leaked {forbidden}:\n{dumped}"
        );
    }
}

fn address_slice_boc(address: &TonAddress) -> Vec<u8> {
    CellBuilder::new()
        .store_address(address)
        .unwrap()
        .build()
        .unwrap()
        .to_boc()
}

fn pool_state_stack(market_id: u16) -> Vec<StackValue> {
    vec![
        StackValue::int(market_id as u128),
        StackValue::bool(false),
        StackValue::bool(false),
        StackValue::int(1_000_000_000_000_000_000),
        StackValue::int(1_000_000_000_000_000_000),
        StackValue::int(1_000_000_000_000_000_000),
        StackValue::int(1_000_000_000_000_000_000),
        StackValue::int(0),
        StackValue::int(0),
        StackValue::int(1_000_000_000_000_000_000),
        StackValue::int(1_000_000_000_000_000_000),
        StackValue::int(0),
        StackValue::int(0),
    ]
}

fn position_stack(
    pool: &TonAddress,
    owner_hash: [u8; 32],
    col_shares: u128,
    debt_shares: u128,
) -> Vec<StackValue> {
    vec![
        StackValue::bool(true),
        StackValue::Slice(address_slice_boc(pool)),
        StackValue::Int(TonInt::from_u256(U256::from_be_bytes(owner_hash))),
        StackValue::int(0),
        StackValue::int(col_shares),
        StackValue::int(debt_shares),
        StackValue::int(0),
        StackValue::int(0),
        StackValue::int_u64(0),
        StackValue::int(0),
        StackValue::int(0),
    ]
}

fn discovery_transaction(
    pool: &TonAddress,
    position: &TonAddress,
    owner_hash: [u8; 32],
    lt: u64,
) -> TonTransaction {
    let mut body = CellBuilder::new();
    body.store_uint_u64(OP_CREDIT_SUP as u64, 32).unwrap();
    body.store_uint_u64(1, 64).unwrap();
    body.store_uint_u64(100, 128).unwrap();
    body.store_bytes(&owner_hash).unwrap();
    let msg = TonMessage {
        source: Some(*pool),
        destination: Some(*position),
        body_boc: body.build().unwrap().to_boc(),
        created_lt: 1,
    };
    TonTransaction {
        account: *pool,
        lt,
        hash: format!("hash-{lt}"),
        now: TEST_NOW as u32,
        in_msg: None,
        out_msgs: vec![msg],
        success: true,
        aborted: false,
    }
}

struct DiscoveryChaosTransport {
    now_ts: u32,
    latest_responses: Mutex<VecDeque<Vec<TonTransaction>>>,
    latest_calls: AtomicUsize,
    tx_calls: Mutex<Vec<(Option<u64>, Option<String>)>>,
    positions: HashMap<String, Vec<StackValue>>,
}

#[async_trait]
impl TonRpcTransport for DiscoveryChaosTransport {
    async fn run_get_method(
        &self,
        address: &TonAddress,
        method: &str,
        _stack: Vec<StackValue>,
    ) -> CoreResult<GetMethodResult> {
        let ok = |stack: Vec<StackValue>| {
            Ok(GetMethodResult {
                exit_code: 0,
                stack,
                gas_used: None,
            })
        };
        match method {
            "getPoolState" => ok(pool_state_stack(0)),
            "getOracleState" => {
                let feeds = liquidator_feeds(u64::from(self.now_ts));
                let bundle =
                    aegis_core::OracleBundle::from_feed_snapshots(&feeds).unwrap();
                let root = U256::from_be_bytes(bundle.root());
                ok(vec![
                    StackValue::int(1042),
                    StackValue::int(self.now_ts as u128),
                    StackValue::Int(TonInt::from_u256(root)),
                ])
            }
            "getRiskParams" => {
                let market = aegis_core::liquidation::market_config(0).unwrap();
                ok(vec![
                    StackValue::int(u128::from(market.col_decimals)),
                    StackValue::int(u128::from(market.loan_decimals)),
                    StackValue::int(u128::from(market.col_feed_id)),
                    StackValue::int(u128::from(market.loan_feed_id)),
                    StackValue::int(market.lltv_wad),
                    StackValue::int(market.hf_target_wad),
                    StackValue::int(market.hf_crit_wad),
                    StackValue::int(market.lif_min_wad),
                    StackValue::int(market.lif_max_wad),
                    StackValue::int(market.epsilon_wad),
                    StackValue::int(market.phi_liq_wad),
                    StackValue::int(market.dust_loan_units),
                    StackValue::int(u128::from(market.t_lock_sec)),
                ])
            }
            "getIrmState" => ok(vec![
                StackValue::int(u128::from(u32::MAX)),
                StackValue::int(0),
                StackValue::int(0),
                StackValue::int(0),
            ]),
            "get_wallet_data" => ok(vec![
                StackValue::int(1_000_000_000_000_000_000),
                StackValue::Null,
                StackValue::Null,
                StackValue::Cell(CellBuilder::new().build().unwrap().to_boc()),
            ]),
            "getPositionState" => {
                let key = address.to_raw_string();
                let stack = self
                    .positions
                    .get(&key)
                    .cloned()
                    .ok_or_else(|| CoreError::NotFound(format!("position {key}")))?;
                ok(stack)
            }
            other => Err(CoreError::Protocol(format!(
                "unexpected get method {other}"
            ))),
        }
    }

    async fn send_boc(&self, _boc: &[u8]) -> CoreResult<SendBocResult> {
        Ok(SendBocResult {
            accepted: true,
            hash: Some("discovery-test".to_string()),
        })
    }

    async fn get_transactions(
        &self,
        _address: &TonAddress,
        _limit: usize,
        after_lt: Option<u64>,
        after_hash: Option<&str>,
    ) -> CoreResult<Vec<TonTransaction>> {
        self.tx_calls
            .lock()
            .unwrap()
            .push((after_lt, after_hash.map(str::to_string)));
        Err(CoreError::CursorTooOld(
            "archive window no longer contains cursor".to_string(),
        ))
    }

    async fn get_latest_transactions(
        &self,
        _address: &TonAddress,
        _limit: usize,
    ) -> CoreResult<Vec<TonTransaction>> {
        self.latest_calls.fetch_add(1, Ordering::SeqCst);
        Ok(self
            .latest_responses
            .lock()
            .unwrap()
            .pop_front()
            .unwrap_or_default())
    }
}

#[tokio::test]
async fn cursor_too_old_reseed_recovers_discovery_and_persists_state() {
    let now = TEST_NOW;
    let pool = TonAddress::new(0, [0x11u8; 32]);
    let pos1 = TonAddress::new(0, [0x21u8; 32]);
    let pos2 = TonAddress::new(0, [0x22u8; 32]);
    let owner1_hash = [0x31u8; 32];
    let owner2_hash = [0x32u8; 32];
    let mut positions = HashMap::new();
    positions.insert(
        pos1.to_raw_string(),
        position_stack(&pool, owner1_hash, 1_000_000_000_000, 900_000_000),
    );
    positions.insert(
        pos2.to_raw_string(),
        position_stack(&pool, owner2_hash, 1_000_000_000_000, 900_000_000),
    );
    let transport = Arc::new(DiscoveryChaosTransport {
        now_ts: now as u32,
        latest_responses: Mutex::new(VecDeque::from(vec![
            vec![discovery_transaction(&pool, &pos1, owner1_hash, 100)],
            vec![discovery_transaction(&pool, &pos2, owner2_hash, 500)],
        ])),
        latest_calls: AtomicUsize::new(0),
        tx_calls: Mutex::new(Vec::new()),
        positions,
    });
    let discovery_config = DiscoveryConfig {
        page_size: 10,
        max_tracked_positions: 10,
        max_pages_per_poll: 2,
    };
    let provider = Arc::new(
        MultiMarketScanningProvider::new(
            transport.clone(),
            vec![(0, pool)],
            discovery_config.clone(),
            Vec::new(),
            Arc::new(StaticFeedProvider::new(liquidator_feeds(now))),
            120,
            DEFAULT_MAX_RELATIVE_SPREAD_WAD,
            DEFAULT_GAS_COST_USD_WAD,
        )
        .unwrap(),
    );
    let dir = tempdir().unwrap();
    let config = test_config(dir.path());
    let broadcaster = Arc::new(MockBroadcaster::new());
    let mut daemon =
        LiquidatorDaemon::new(config.clone(), provider, broadcaster.clone(), None).unwrap();

    let owner1 = TonAddress::new(0, owner1_hash).to_raw_string();
    let owner2 = TonAddress::new(0, owner2_hash).to_raw_string();

    let cp1 = daemon.run_cycle(Some(now)).await.unwrap();
    assert_eq!(cp1.broadcasts, 1);
    assert_eq!(
        broadcaster.calls.lock().unwrap().as_slice(),
        std::slice::from_ref(&owner1)
    );

    // Cursor 100 is pruned: poll_once must reseed via get_latest_transactions,
    // discover position 2 at lt 500 and persist the advanced cursor/positions.
    let cp2 = daemon.run_cycle(Some(now + 30)).await.unwrap();
    assert_eq!(cp2.broadcasts, 2);
    assert_eq!(
        broadcaster.calls.lock().unwrap().as_slice(),
        &[owner1.clone(), owner2.clone()]
    );
    assert_eq!(transport.latest_calls.load(Ordering::SeqCst), 2);
    let tx_calls = transport.tx_calls.lock().unwrap();
    assert_eq!(tx_calls.len(), 1);
    assert_eq!(tx_calls[0].0, Some(100));
    assert_eq!(tx_calls[0].1.as_deref(), Some("hash-100"));
    drop(tx_calls);

    let saved = CheckpointStore::<LiquidatorCheckpointV1>::new(&config.checkpoint_path)
        .load()
        .unwrap()
        .unwrap();
    let cursor = saved
        .discovery_state
        .cursors
        .get(&pool.to_raw_string())
        .expect("reseeded cursor must be checkpointed");
    assert_eq!(cursor.last_lt, 500);
    assert_eq!(cursor.last_hash, "hash-500");
    assert_eq!(saved.discovery_state.positions.len(), 2);

    let mut restored = PositionDiscovery::new(
        transport,
        vec![PoolSubscription {
            market_id: 0,
            pool_address: pool,
        }],
        discovery_config,
    )
    .unwrap();
    restored
        .restore_state(saved.discovery_state.clone())
        .unwrap();
    assert_eq!(restored.positions().len(), 2);
    assert_eq!(restored.cursor_for_pool(&pool).unwrap().last_lt, 500);
}

#[tokio::test]
async fn duplicate_inflight_and_cooldown_suppress_repeated_liquidations() {
    let now = TEST_NOW;
    let address = TonAddress::new(0, [0x42u8; 32]);
    let raw_owner = address.to_raw_string();
    let friendly_owner = address.to_friendly(true, false);

    let dir = tempdir().unwrap();
    let config = test_config(dir.path());
    let provider = Arc::new(MockProvider {
        candidates: Mutex::new(vec![
            good_candidate(now, &friendly_owner),
            good_candidate(now, &raw_owner),
        ]),
        list_calls: AtomicUsize::new(0),
    });
    let broadcaster = Arc::new(MockBroadcaster::new());
    let mut daemon = LiquidatorDaemon::new(
        config.clone(),
        provider,
        broadcaster.clone(),
        None,
    )
    .unwrap();

    // First cycle: one broadcast; raw/friendly duplicate shares the canonical
    // key and is suppressed in-flight in the same cycle.
    let cp1 = daemon.run_cycle(Some(now)).await.unwrap();
    assert_eq!(cp1.broadcasts, 1);
    assert_eq!(broadcaster.calls.lock().unwrap().len(), 1);

    let cp2 = daemon.run_cycle(Some(now + 1)).await.unwrap();
    assert_eq!(cp2.broadcasts, 1);
    assert_eq!(broadcaster.calls.lock().unwrap().len(), 1);

    // Cooldown (30s) has elapsed but the in-flight TTL (180s) still suppresses.
    let cp3 = daemon.run_cycle(Some(now + 30)).await.unwrap();
    assert_eq!(cp3.broadcasts, 1);
    assert_eq!(broadcaster.calls.lock().unwrap().len(), 1);

    // At in-flight expiry the candidate is retryable; duplicates still collapse
    // to exactly one broadcast.
    let cp4 = daemon.run_cycle(Some(now + 180)).await.unwrap();
    assert_eq!(cp4.broadcasts, 2);
    assert_eq!(broadcaster.calls.lock().unwrap().len(), 2);

    // Explicit policy reason coverage for in-flight + cooldown suppression.
    let mut engine = PolicyEngine::new(PolicyConfig {
        min_margin_usd_wad: WAD,
        cooldown_sec: 30,
        max_global_tx_per_minute: 20,
        in_flight_ttl_sec: 180,
        last_attempt_ttl_sec: 3600,
        max_entries: 64,
        allow_zombie_cleanup: false,
    })
    .unwrap();
    assert!(engine.evaluate(&good_candidate(now, &raw_owner), true).allow);
    let later = good_candidate(now + 1, &friendly_owner);
    let decision = engine.evaluate(&later, false);
    assert!(!decision.allow);
    assert!(decision
        .reasons
        .contains(&"ERR_DUPLICATE_IN_FLIGHT".to_string()));
    assert!(decision
        .reasons
        .contains(&"ERR_COOLDOWN_ACTIVE".to_string()));
    engine.mark_settled(0, &raw_owner).unwrap();
    let settled = engine.evaluate(&later, false);
    assert!(!settled.allow);
    assert!(settled
        .reasons
        .contains(&"ERR_COOLDOWN_ACTIVE".to_string()));
    assert!(!settled
        .reasons
        .contains(&"ERR_DUPLICATE_IN_FLIGHT".to_string()));
    let after_cooldown = engine.evaluate(&good_candidate(now + 30, &raw_owner), false);
    assert!(after_cooldown.allow, "{:?}", after_cooldown.reasons);
}

#[tokio::test]
async fn unprofitable_dust_and_min_seize_guardrails_block_liquidation() {
    let now = TEST_NOW;
    let mut unprofitable = good_candidate(now, &owner_raw(1));
    unprofitable.expected_profit_usd_wad = unprofitable.gas_cost_usd_wad.saturating_add(WAD);
    let mut zero_debt = good_candidate(now, &owner_raw(2));
    zero_debt.debt_amt = 0;
    let mut zero_repay = good_candidate(now, &owner_raw(3));
    zero_repay.repay_amount = 0;
    let mut over_repay = good_candidate(now, &owner_raw(4));
    over_repay.repay_amount = over_repay.max_debt_repay + 1;
    let mut bad_min_seize = good_candidate(now, &owner_raw(5));
    bad_min_seize.min_seize = bad_min_seize.seize_amt + 1;
    let mut zero_seize = good_candidate(now, &owner_raw(6));
    zero_seize.seize_amt = 0;
    zero_seize.min_seize = 0;

    let candidates = vec![
        ("unprofitable", unprofitable, "ERR_UNPROFITABLE"),
        ("dust_zero_debt", zero_debt, "ERR_ZERO_DEBT"),
        ("dust_zero_repay", zero_repay, "ERR_INVALID_REPAY_AMOUNT"),
        ("over_repay", over_repay, "ERR_INVALID_REPAY_AMOUNT"),
        (
            "min_seize_exceeds_seize",
            bad_min_seize,
            "ERR_MIN_SEIZE_EXCEEDS_SEIZE",
        ),
        ("dust_zero_seize", zero_seize, "ERR_ZERO_SEIZE_VALUE"),
    ];

    let mut engine = PolicyEngine::new(PolicyConfig {
        min_margin_usd_wad: WAD,
        cooldown_sec: 30,
        max_global_tx_per_minute: 20,
        in_flight_ttl_sec: 180,
        last_attempt_ttl_sec: 3600,
        max_entries: 64,
        allow_zombie_cleanup: false,
    })
    .unwrap();
    for (label, candidate, expected_reason) in &candidates {
        let decision = engine.evaluate(candidate, false);
        assert!(!decision.allow, "{label} must be rejected");
        assert!(
            decision
                .reasons
                .iter()
                .any(|reason| reason.as_str() == *expected_reason),
            "{label}: expected {expected_reason}, got {:?}",
            decision.reasons
        );
    }

    // Daemon path: none of the guardrail candidates reach the broadcaster.
    let dir = tempdir().unwrap();
    let config = test_config(dir.path());
    let provider = Arc::new(MockProvider {
        candidates: Mutex::new(
            candidates
                .iter()
                .map(|(_, candidate, _)| candidate.clone())
                .collect(),
        ),
        list_calls: AtomicUsize::new(0),
    });
    let broadcaster = Arc::new(MockBroadcaster::new());
    let mut daemon =
        LiquidatorDaemon::new(config, provider, broadcaster.clone(), None).unwrap();
    let cp = daemon.run_cycle(Some(now)).await.unwrap();
    assert_eq!(cp.broadcasts, 0);
    assert!(broadcaster.calls.lock().unwrap().is_empty());

    // Live broadcaster preflight also fails closed before signing/sending.
    let pool = TonAddress::new(0, [0x11u8; 32]);
    let wallet = test_wallet_address();
    let jetton_wallet = TonAddress::new(0, [0x61u8; 32]);
    let transport = Arc::new(SpyTransport {
        sends: Mutex::new(Vec::new()),
    });
    let signer = Arc::new(RecordingSigner::new());
    let broadcaster = LiveTonBroadcaster::new(
        transport.clone(),
        signer.clone(),
        wallet,
        vec![(0, pool)],
        vec![(0, jetton_wallet)],
        Arc::new(StaticFeedProvider::new(liquidator_feeds(now))),
        MIN_LIQUIDATOR_FORWARD_TON_NANO,
    )
    .unwrap()
    .with_kyt_gateway(disabled_kyt_gateway());
    let decision = PolicyDecision {
        allow: true,
        reasons: Vec::new(),
        net_profit_usd_wad: 1,
    };
    for (label, candidate, _) in &candidates {
        // validate_candidate_preflight does not inspect debt_amt (policy does),
        // but every other guardrail must reject before any signer/RPC call.
        if *label == "dust_zero_debt" {
            continue;
        }
        let err = broadcaster.validate_candidate_preflight(candidate).unwrap_err();
        assert!(
            err.to_string().contains("pre-flight rejected"),
            "{label}: {err}"
        );
        let err = broadcaster.broadcast(candidate, &decision).await.unwrap_err();
        assert!(
            err.to_string().contains("pre-flight rejected"),
            "{label}: {err}"
        );
    }
    assert!(signer.requests.lock().unwrap().is_empty());
    assert!(transport.sends.lock().unwrap().is_empty());
}
