//! Frozen W4A-HC hill-climb benchmark harness for `aegis-indexer` & `aegis-ohlcv`
//! CPU/allocation hot paths.
//!
//! Single ignored entry point:
//! `hill_climb_indexer_hot_path_bench`.
//!
//! Determinism:
//! - SplitMix64 fixed seed for every synthetic dataset.
//! - Zero network (deterministic in-process mock `TonRpcTransport`).
//! - Zero disk I/O during any timed section. OHLCV runtime fixtures are loaded
//!   once during setup from a temporary directory that is deleted immediately
//!   after loading.
//! - All golden digests are SHA-256 over canonical response bytes / vectors.
//!   Wall-clock fields (`uptimeSec`, `oracleAgeSec`, `fetchedAtSec`) and
//!   fixture-relative history timestamps are normalized deterministically.

use std::collections::{BTreeMap, HashMap};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

use aegis_core::address::TonAddress;
use aegis_core::error::{CoreError, CoreResult};
use aegis_core::kyt::{
    KytConfig, KytGateway, KytProvider, KytProviderKind, KytVerdict,
};
use aegis_core::oracle::sources::system_now_sec;
use aegis_core::ton::cell::{Cell, CellBuilder};
use aegis_core::ton::discovery::{DiscoveredPosition, DiscoveryState};
use aegis_core::ton::lite::TonNetwork;
use aegis_core::ton::rpc::{TonMessage, TonRpcTransport, TonTransaction};
use aegis_core::ton::stack::{GetMethodResult, SendBocResult, StackValue, TonInt};
use aegis_core::u256::U256;
use aegis_indexer::ohlcv::{OhlcvRuntime, OhlcvRuntimeConfig};
use aegis_indexer::state::{create_empty_market_telemetry, market_config_for_offchain};
use aegis_indexer::ton_gateway::{
    TonGatewayMetricsSnapshot, WalletMasterQuery, MAINNET_STON_MASTER,
};
use aegis_indexer::{
    build_router, create_default_indexer_state, CorsConfig, IndexerServerState, IndexerState,
    RateLimiter, TonReadGateway, UserAccountRecord, UserPositionRecord, MAX_URL_LENGTH,
};
use aegis_ohlcv::{pool_by_market_id, DecodedSwap, IngestOutcome, OhlcvAggregator, Timeframe};
use async_trait::async_trait;
use axum::body::{to_bytes, Body};
use axum::http::{Method, Request};
use axum::response::Response;
use axum::Router;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use tower::ServiceExt;

// ============================================================================
// Golden SHA-256 digests (filled from Exp #0 baseline, then frozen)
// ============================================================================

const GOLDEN_A_CORS: &str = "098f085790ed898fa5ad6b950626014fa86c8c7f8fd214013dd81e82ce84cb29";
const GOLDEN_A_POSITIONS: &str = "362fa9c535ff73aeab6f3cc9e451fd2190cf7434810e3a13bdb44f07de0a7012";
const GOLDEN_A_HISTORY: &str = "8504bc714a5df2cdbf466ee74a668faac2798c95aae076c06de680e36a4e0baf";
const GOLDEN_A_OHLCV: &str = "ef77530488b4a804ef01f6c2c0ed9e6b610038e99e2139687cffd17b07a1e0e7";
const GOLDEN_B_RESPONSES: &str = "803993f3f757c0c92d72424eb98f265aabac095426816f154624d73954c54cbc";
const GOLDEN_B_METRICS: &str = "2e6c903193c78f8185eefc93e0e667cfb3517c432e260a7ae7a9eeef0bf9e73e";
const GOLDEN_C_INGEST: &str = "d407fb842b7bc31cd1d96ef00661c3155fe347a0427befc9a0bc99c95992f475";
const GOLDEN_C_ROLLUPS: &str = "043cc3d991820a362abe796b05a34f3f4de0c257bc922b531d515e2d7e85557b";
const GOLDEN_C_HISTORY_SNAPSHOT: &str = "b9e9314ed432f3a41a37de2c0b79dad3bac9a19fd929160a211be46cc0c8bfd2";

fn check_golden(label: &str, actual: &str, expected: &str) {
    println!("GOLDEN_{label}={actual}");
    if expected == "UNSET" {
        return;
    }
    assert_eq!(
        actual, expected,
        "GOLDEN_{label} mismatch: expected {expected}, got {actual}"
    );
}

// ============================================================================
// Deterministic RNG + hashing helpers
// ============================================================================

struct SplitMix64 {
    state: u64,
}

impl SplitMix64 {
    fn new(seed: u64) -> Self {
        Self { state: seed }
    }

    fn next_u64(&mut self) -> u64 {
        self.state = self.state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.state;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }
}

struct GoldenAccum {
    hasher: Sha256,
}

impl GoldenAccum {
    fn new() -> Self {
        Self {
            hasher: Sha256::new(),
        }
    }

    fn push(&mut self, bytes: &[u8]) {
        self.hasher.update((bytes.len() as u64).to_be_bytes());
        self.hasher.update(bytes);
    }

    fn finish_hex(self) -> String {
        hex::encode(self.hasher.finalize())
    }
}

fn stats(samples: &[f64]) -> (f64, f64, f64, f64) {
    let mut sorted = samples.to_vec();
    sorted.sort_by(|a, b| a.partial_cmp(b).unwrap());
    let median = sorted[sorted.len() / 2];
    let min = sorted[0];
    let max = sorted[sorted.len() - 1];
    let spread_pct = if median > 0.0 {
        (max - min) / median * 100.0
    } else {
        0.0
    };
    (median, min, max, spread_pct)
}

fn report(name: &str, samples: &[f64]) {
    let (median, min, max, spread_pct) = stats(samples);
    println!(
        "RESULT {name} median_us={median:.1} min_us={min:.1} max_us={max:.1} spread_pct={spread_pct:.2}"
    );
}

fn micros(duration: Duration) -> f64 {
    duration.as_secs_f64() * 1_000_000.0
}

// ============================================================================
// Response capture + normalization
// ============================================================================

#[derive(Clone)]
struct CapturedResponse {
    status: u16,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

async fn capture_response(resp: Response) -> CapturedResponse {
    let status = resp.status().as_u16();
    let mut headers: Vec<(String, String)> = resp
        .headers()
        .iter()
        .map(|(name, value)| {
            (
                name.as_str().to_string(),
                String::from_utf8_lossy(value.as_bytes()).to_string(),
            )
        })
        .collect();
    headers.sort();
    let bytes = to_bytes(resp.into_body(), 16 * 1024 * 1024)
        .await
        .unwrap();
    CapturedResponse {
        status,
        headers,
        body: bytes.to_vec(),
    }
}

impl CapturedResponse {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(key, _)| key.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.as_str())
    }

    fn push_golden(&self, acc: &mut GoldenAccum) {
        acc.push(&self.status.to_be_bytes());
        for (name, value) in &self.headers {
            acc.push(name.as_bytes());
            acc.push(value.as_bytes());
        }
        acc.push(&self.body);
    }
}

fn normalize_health_body(body: &[u8]) -> Vec<u8> {
    let mut value: Value = serde_json::from_slice(body).unwrap();
    if let Some(obj) = value.as_object_mut() {
        obj.insert("uptimeSec".to_string(), json!(0));
        if obj.contains_key("oracleAgeSec") {
            obj.insert("oracleAgeSec".to_string(), json!(0));
        }
    }
    serde_json::to_vec(&value).unwrap()
}

fn normalize_fetched_at_body(body: &[u8]) -> Vec<u8> {
    let mut value: Value = serde_json::from_slice(body).unwrap();
    if let Some(obj) = value.as_object_mut() {
        obj.insert("fetchedAtSec".to_string(), json!(0));
    }
    serde_json::to_vec(&value).unwrap()
}

fn normalize_history_body(body: &[u8], base_ts: u64) -> Vec<u8> {
    let mut value: Value = serde_json::from_slice(body).unwrap();
    if let Some(points) = value.get_mut("points").and_then(|p| p.as_array_mut()) {
        for point in points {
            if let Some(obj) = point.as_object_mut() {
                if let Some(ts) = obj.get("timestampSec").and_then(|v| v.as_u64()) {
                    let relative = ts as i64 - base_ts as i64;
                    obj.insert("timestampSec".to_string(), json!(relative));
                }
            }
        }
    }
    serde_json::to_vec(&value).unwrap()
}

// ============================================================================
// Stage A fixtures: HTTP / server.rs
// ============================================================================

async fn fetch_response(
    app: &Router,
    method: Method,
    uri: &str,
    headers: &[(&str, &str)],
) -> Response {
    let mut builder = Request::builder().method(method).uri(uri);
    for (name, value) in headers {
        builder = builder.header(*name, *value);
    }
    app.clone()
        .oneshot(builder.body(Body::empty()).unwrap())
        .await
        .unwrap()
}

struct BenchKytProvider;

#[async_trait]
impl KytProvider for BenchKytProvider {
    fn kind(&self) -> KytProviderKind {
        KytProviderKind::LocalDenylist
    }

    async fn lookup(&self, _canonical_address: &str) -> CoreResult<KytVerdict> {
        Ok(KytVerdict::clear("bench"))
    }

    fn denylist_entry_count(&self) -> Option<usize> {
        Some(1)
    }
}

fn bench_kyt_gateway() -> Arc<KytGateway> {
    Arc::new(
        KytGateway::from_provider(KytConfig::default(), Arc::new(BenchKytProvider)).unwrap(),
    )
}

struct StageAInputs {
    app: Router,
    base_ts: u64,
    overlong_uri: String,
}

const POSITIONS_URI: &str = "/api/v1/markets/0/positions?limit=50&offset=200";
const HISTORY_24H_URI: &str = "/api/v1/markets/0/history?timeframe=24h";
const HISTORY_1Y_URI: &str = "/api/v1/markets/0/history?timeframe=1y";
const OHLCV_1M_URI: &str = "/api/v1/ohlcv/0?tf=1m&limit=1000";
const OHLCV_1H_URI: &str = "/api/v1/ohlcv/0?tf=1h&limit=256";

fn build_stage_a_inputs() -> StageAInputs {
    let base_ts = system_now_sec();
    let mut state = create_default_indexer_state(1_700_000_000);

    // 10k accounts x 2 positions + 1k discovery rows.
    let mut accounts: BTreeMap<String, UserAccountRecord> = BTreeMap::new();
    for i in 0..10_000u64 {
        let owner_key = format!("0:{:064x}", i + 1);
        let owner_hash = sha256_bytes(&[b"bench-owner", &i.to_le_bytes()]);
        let owner_addr = TonAddress::new(0, owner_hash);
        let pos0_addr = format!("0:{:064x}", 0x10_0000u64 + i * 2);
        let pos1_addr = format!("0:{:064x}", 0x10_0000u64 + i * 2 + 1);
        let account = UserAccountRecord {
            address: owner_addr.to_friendly(false, false),
            xmss_height: (i % 32) as u8,
            xmss_root_hex: format!("{:064x}", i.wrapping_mul(0x9E37_79B9_7F4A_7C15)),
            network_id: Some(-239),
            tep911_backup_hash: None,
            slots: Vec::new(),
            positions: vec![
                bench_position(0, "GRAM / USDT", &pos0_addr, &format!("0:{}", "b0".repeat(32)), i, false),
                bench_position(2, "tsTON / GRAM", &pos1_addr, &format!("0:{}", "b2".repeat(32)), i + 10_000, i % 3 == 0),
            ],
        };
        accounts.insert(owner_key, account);
    }
    state.accounts = accounts;

    let mut discovery = DiscoveryState::default();
    discovery.positions = (0..1_000u64)
        .map(|i| DiscoveredPosition {
            market_id: 0,
            position_address: format!("0:{:064x}", 0x90_0000u64 + i),
            pool_address: format!("0:{:064x}", 0xa0_0000u64 + i),
            owner: Some(format!("0:{:064x}", 0x20_0000u64 + i)),
            last_seen_lt: 1_000_000 + i,
            first_seen_ts: 1_700_000_000 + i,
            last_seen_ts: 1_700_000_100 + i,
        })
        .collect();
    discovery.updated_at = 1_700_000_200;
    state.discovery = discovery;

    // History fixture: 8,760 hourly snapshots => 2,048 high-res ring cap +
    // 8,760 hourly cap, all fixture-relative to `base_ts`.
    let prices = bench_feed_prices();
    let first_hour = base_ts - 300 - 8_759 * 3_600;
    for i in 0..8_760u64 {
        let ts = first_hour + i * 3_600;
        state.record_market_history_snapshot(ts, Some(&prices));
    }

    let shared = Arc::new(RwLock::new(state));
    let cors = Arc::new(
        CorsConfig::new(["https://app.example.com", "http://localhost:5173"], true).unwrap(),
    );
    let limiter = Arc::new(RateLimiter::new(1.0, 1_000_000.0, 100).unwrap());
    let ohlcv = build_ohlcv_runtime();
    let app_state = IndexerServerState::new(shared, cors, limiter, false, 1, MAX_URL_LENGTH)
        .with_kyt(bench_kyt_gateway())
        .with_ohlcv(ohlcv);
    let app = build_router(Arc::new(app_state));

    let overlong_uri = format!("/api/v1/markets/0?pad={}", "x".repeat(2_200));

    StageAInputs {
        app,
        base_ts,
        overlong_uri,
    }
}

fn sha256_bytes(parts: &[&[u8]]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    for part in parts {
        hasher.update(part);
    }
    let digest = hasher.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

fn bench_position(
    market_id: u16,
    market_name: &str,
    position_address: &str,
    pool_address: &str,
    seed: u64,
    is_liquidatable: bool,
) -> UserPositionRecord {
    UserPositionRecord {
        market_id,
        market_name: market_name.to_string(),
        col_amount: format!("{}.0", 1_000 + seed),
        sup_amount: format!("{}.0", 200 + seed % 700),
        debt_amount: format!("{}.0", 300 + seed % 900),
        health_factor: 1.0 + (seed % 250) as f64 / 100.0,
        pending_wd_col: "0".to_string(),
        pending_wd_sup: "0".to_string(),
        health_factor_wad: format!("{}", 1_000_000_000_000_000_000u128 + seed as u128),
        effective_col_shares: format!("{}", 1_000_000 + seed),
        col_shares: format!("{}", 2_000_000 + seed),
        supply_shares: format!("{}", 3_000_000 + seed),
        debt_shares: format!("{}", 4_000_000 + seed),
        is_liquidatable,
        position_address: position_address.to_string(),
        pool_address: pool_address.to_string(),
        is_sunset: seed % 5 == 0,
        refund_l: "0".to_string(),
        refund_c: "0".to_string(),
        pq_initialized: None,
    }
}

fn bench_feed_prices() -> BTreeMap<u16, f64> {
    let mut prices = BTreeMap::new();
    for market_id in 0..3u16 {
        if let Some(cfg) = market_config_for_offchain(market_id) {
            prices.insert(cfg.loan_feed_id, 10.0 + market_id as f64 * 0.5);
        }
    }
    prices
}

fn build_ohlcv_runtime() -> Arc<OhlcvRuntime> {
    let dir = tempfile::tempdir().unwrap();
    let market = pool_by_market_id(0).unwrap();
    let mut aggregator = OhlcvAggregator::new(market.clone());

    let m1_base = 1_700_000_160u64;
    let h1_start = Timeframe::H1.bucket_start(m1_base) - 3_600 * 300;
    let mut lt = 10_000u64;
    for i in 0..300u64 {
        let utime = h1_start + i * 3_600;
        let swap = bench_swap(&market, utime, lt, i, 0);
        assert_eq!(
            aggregator.ingest_swap(&swap).unwrap(),
            IngestOutcome::Inserted
        );
        lt += 1;
    }
    for i in 0..1_200u64 {
        let utime = m1_base + i * 60;
        let swap = bench_swap(&market, utime, lt, i, 1);
        assert_eq!(
            aggregator.ingest_swap(&swap).unwrap(),
            IngestOutcome::Inserted
        );
        lt += 1;
    }
    aggregator
        .save_checkpoint(&dir.path().join("market-0.json"))
        .unwrap();
    let config = OhlcvRuntimeConfig::new(dir.path());
    let runtime = Arc::new(OhlcvRuntime::new(config));
    drop(dir);
    runtime
}

fn bench_swap(
    market: &aegis_ohlcv::OhlcvPoolConfig,
    utime: u64,
    lt: u64,
    seed: u64,
    salt: u64,
) -> DecodedSwap {
    let price = 1.5 + ((seed * 37 + salt * 11) % 100) as f64 / 100.0;
    let base_units = 1_000_000_000u128 + ((seed % 7) as u128) * 100_000;
    let quote_units = ((base_units as f64) * price).round() as u128;
    let tx_hash = format!(
        "{:016x}{:016x}{:016x}{:016x}",
        salt.wrapping_mul(0x9E37_79B9_7F4A_7C15).wrapping_add(seed),
        seed.wrapping_mul(0xBF58_476D_1CE4_E5B9),
        lt,
        salt ^ seed
    );
    DecodedSwap {
        market_id: market.market_id,
        lt,
        tx_hash,
        utime,
        base_units,
        quote_units: quote_units.max(1),
        price,
        volume_quote: market.quote_units_to_f64(quote_units.max(1)),
        is_buy: seed % 2 == 0,
    }
}

async fn stage_a_timed(inputs: &StageAInputs) -> [f64; 4] {
    // 1) CORS exact / normalized / disallowed + overlong URI.
    let start = Instant::now();
    for (uri, headers) in [
        ("/health", vec![("Origin", "https://app.example.com")]),
        ("/health", vec![("Origin", "https://APP.EXAMPLE.COM:443/")]),
        ("/health", vec![("Origin", "https://evil.example.com")]),
        (inputs.overlong_uri.as_str(), Vec::new()),
    ] {
        let resp = fetch_response(&inputs.app, Method::GET, uri, &headers).await;
        let bytes = to_bytes(resp.into_body(), 1024 * 1024).await.unwrap();
        std::hint::black_box(bytes.len());
    }
    let cors_us = micros(start.elapsed());

    // 2) Positions pagination over 10k accounts x 2 positions + 1k discovery.
    let start = Instant::now();
    let resp = fetch_response(&inputs.app, Method::GET, POSITIONS_URI, &[]).await;
    let bytes = to_bytes(resp.into_body(), 1024 * 1024).await.unwrap();
    std::hint::black_box(bytes.len());
    let positions_us = micros(start.elapsed());

    // 3) History 24h + 1y over full rings.
    let start = Instant::now();
    for uri in [HISTORY_24H_URI, HISTORY_1Y_URI] {
        let resp = fetch_response(&inputs.app, Method::GET, uri, &[]).await;
        let bytes = to_bytes(resp.into_body(), 1024 * 1024).await.unwrap();
        std::hint::black_box(bytes.len());
    }
    let history_us = micros(start.elapsed());

    // 4) OHLCV 1m limit=1000, 1h limit=256, and 304 If-None-Match.
    let start = Instant::now();
    let resp = fetch_response(&inputs.app, Method::GET, OHLCV_1M_URI, &[]).await;
    let etag = resp
        .headers()
        .get("etag")
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    let bytes = to_bytes(resp.into_body(), 1024 * 1024).await.unwrap();
    std::hint::black_box(bytes.len());
    let resp = fetch_response(&inputs.app, Method::GET, OHLCV_1H_URI, &[]).await;
    let bytes = to_bytes(resp.into_body(), 1024 * 1024).await.unwrap();
    std::hint::black_box(bytes.len());
    let resp = fetch_response(
        &inputs.app,
        Method::GET,
        OHLCV_1M_URI,
        &[("If-None-Match", etag.as_str())],
    )
    .await;
    let bytes = to_bytes(resp.into_body(), 1024 * 1024).await.unwrap();
    std::hint::black_box(bytes.len());
    let ohlcv_us = micros(start.elapsed());

    [cors_us, positions_us, history_us, ohlcv_us]
}

async fn stage_a_golden(inputs: &StageAInputs) {
    // CORS golden.
    let mut acc = GoldenAccum::new();
    let cors_cases = [
        (
            "/health",
            vec![("Origin", "https://app.example.com")],
            200u16,
            Some("https://app.example.com"),
        ),
        (
            "/health",
            vec![("Origin", "https://APP.EXAMPLE.COM:443/")],
            200u16,
            Some("https://app.example.com"),
        ),
        (
            "/health",
            vec![("Origin", "https://evil.example.com")],
            403u16,
            None,
        ),
        (inputs.overlong_uri.as_str(), Vec::new(), 414u16, None),
    ];
    for (uri, headers, expected_status, expected_acao) in cors_cases {
        let resp =
            capture_response(fetch_response(&inputs.app, Method::GET, uri, &headers).await).await;
        assert_eq!(resp.status, expected_status, "CORS status for {uri}");
        assert_eq!(
            resp.header("access-control-allow-origin"),
            expected_acao,
            "CORS ACAO for {uri}"
        );
        let mut normalized = resp.clone();
        if normalized.status == 200 {
            normalized.body = normalize_health_body(&normalized.body);
        }
        normalized.push_golden(&mut acc);
    }
    check_golden("A_CORS", &acc.finish_hex(), GOLDEN_A_CORS);

    // Positions golden.
    let mut acc = GoldenAccum::new();
    let resp = capture_response(
        fetch_response(&inputs.app, Method::GET, POSITIONS_URI, &[]).await,
    )
    .await;
    assert_eq!(resp.status, 200);
    let body: Value = serde_json::from_slice(&resp.body).unwrap();
    assert_eq!(body["marketId"], 0);
    assert_eq!(body["total"], 11_000);
    assert_eq!(body["positions"].as_array().unwrap().len(), 50);
    assert_eq!(body["hasMore"], true);
    assert_eq!(body["nextOffset"], 250);
    resp.push_golden(&mut acc);
    check_golden("A_POSITIONS", &acc.finish_hex(), GOLDEN_A_POSITIONS);

    // History golden (timestamps normalized relative to fixture base_ts).
    let mut acc = GoldenAccum::new();
    let mut counts = Vec::new();
    for uri in [HISTORY_24H_URI, HISTORY_1Y_URI] {
        let mut resp = capture_response(
            fetch_response(&inputs.app, Method::GET, uri, &[]).await,
        )
        .await;
        assert_eq!(resp.status, 200);
        let body: Value = serde_json::from_slice(&resp.body).unwrap();
        counts.push(body["points"].as_array().unwrap().len());
        resp.body = normalize_history_body(&resp.body, inputs.base_ts);
        resp.push_golden(&mut acc);
    }
    assert_eq!(counts, vec![24, 256]);
    check_golden("A_HISTORY", &acc.finish_hex(), GOLDEN_A_HISTORY);

    // OHLCV golden.
    let mut acc = GoldenAccum::new();
    let resp_1m = capture_response(
        fetch_response(&inputs.app, Method::GET, OHLCV_1M_URI, &[]).await,
    )
    .await;
    assert_eq!(resp_1m.status, 200);
    let etag = resp_1m.header("etag").unwrap().to_string();
    assert!(etag.starts_with('"') && etag.ends_with('"'));
    let body_1m: Value = serde_json::from_slice(&resp_1m.body).unwrap();
    assert_eq!(body_1m["points"].as_array().unwrap().len(), 1_000);
    resp_1m.push_golden(&mut acc);

    let resp_1h = capture_response(
        fetch_response(&inputs.app, Method::GET, OHLCV_1H_URI, &[]).await,
    )
    .await;
    assert_eq!(resp_1h.status, 200);
    let body_1h: Value = serde_json::from_slice(&resp_1h.body).unwrap();
    assert_eq!(body_1h["points"].as_array().unwrap().len(), 256);
    resp_1h.push_golden(&mut acc);

    let resp_304 = capture_response(
        fetch_response(
            &inputs.app,
            Method::GET,
            OHLCV_1M_URI,
            &[("If-None-Match", etag.as_str())],
        )
        .await,
    )
    .await;
    assert_eq!(resp_304.status, 304);
    assert_eq!(resp_304.header("etag"), Some(etag.as_str()));
    assert!(resp_304.body.is_empty());
    resp_304.push_golden(&mut acc);

    check_golden("A_OHLCV", &acc.finish_hex(), GOLDEN_A_OHLCV);
}

// ============================================================================
// Stage B fixtures: TonReadGateway
// ============================================================================

#[derive(Clone, Copy, Debug, Default)]
struct TransportCounts {
    pq_calls: usize,
    jw_addr_calls: usize,
    jw_data_calls: usize,
    balance_calls: usize,
    tx_calls: usize,
}

impl TransportCounts {
    fn total(self) -> usize {
        self.pq_calls
            + self.jw_addr_calls
            + self.jw_data_calls
            + self.balance_calls
            + self.tx_calls
    }

    fn delta(self, before: Self) -> Self {
        Self {
            pq_calls: self.pq_calls - before.pq_calls,
            jw_addr_calls: self.jw_addr_calls - before.jw_addr_calls,
            jw_data_calls: self.jw_data_calls - before.jw_data_calls,
            balance_calls: self.balance_calls - before.balance_calls,
            tx_calls: self.tx_calls - before.tx_calls,
        }
    }
}

struct BenchTransport {
    pq_calls: AtomicUsize,
    jw_addr_calls: AtomicUsize,
    jw_data_calls: AtomicUsize,
    balance_calls: AtomicUsize,
    tx_calls: AtomicUsize,
    jw_map: Mutex<HashMap<TonAddress, (TonAddress, TonAddress)>>,
}

impl BenchTransport {
    fn new() -> Self {
        Self {
            pq_calls: AtomicUsize::new(0),
            jw_addr_calls: AtomicUsize::new(0),
            jw_data_calls: AtomicUsize::new(0),
            balance_calls: AtomicUsize::new(0),
            tx_calls: AtomicUsize::new(0),
            jw_map: Mutex::new(HashMap::new()),
        }
    }

    fn snapshot(&self) -> TransportCounts {
        TransportCounts {
            pq_calls: self.pq_calls.load(Ordering::SeqCst),
            jw_addr_calls: self.jw_addr_calls.load(Ordering::SeqCst),
            jw_data_calls: self.jw_data_calls.load(Ordering::SeqCst),
            balance_calls: self.balance_calls.load(Ordering::SeqCst),
            tx_calls: self.tx_calls.load(Ordering::SeqCst),
        }
    }
}

fn decode_owner_stack(stack: &[StackValue]) -> Option<TonAddress> {
    match stack.first()? {
        StackValue::Slice(bytes) | StackValue::Cell(bytes) => {
            let roots = Cell::from_boc(bytes).ok()?;
            roots.first()?.parse_basechain_address_slice().ok()
        }
        _ => None,
    }
}

fn addr_slice(addr: &TonAddress) -> StackValue {
    let boc = CellBuilder::new()
        .store_address(addr)
        .unwrap()
        .build()
        .unwrap()
        .to_boc();
    StackValue::Slice(boc)
}

fn derive_jw(master: &TonAddress, owner: &TonAddress) -> TonAddress {
    let digest = sha256_bytes(&[b"aegis-bench-jw", &master.hash, &owner.hash]);
    TonAddress::new(0, digest)
}

fn derive_actor(pool: &TonAddress, index: u64) -> TonAddress {
    let digest = sha256_bytes(&[b"aegis-bench-actor", &pool.hash, &index.to_le_bytes()]);
    TonAddress::new(0, digest)
}

fn bench_pq_stack() -> Vec<StackValue> {
    vec![
        StackValue::Int(TonInt::from_u256(U256::from_u64(0x1234_abcd))),
        StackValue::Int(TonInt::from_u256(U256::from_u64(0x5678))),
        StackValue::int_u64(12),
        StackValue::int_i64(-239),
        StackValue::Int(TonInt::from_u256(U256::ZERO)),
        StackValue::int_u64(3),
        StackValue::int_u64(0b111),
        StackValue::int_u64(0),
        StackValue::int_u64(0),
        StackValue::int_u64(1),
        StackValue::int_u64(0xdead_beef),
        StackValue::int_u64(0),
        StackValue::int_u64(0),
    ]
}

#[async_trait]
impl TonRpcTransport for BenchTransport {
    async fn run_get_method(
        &self,
        address: &TonAddress,
        method: &str,
        stack: Vec<StackValue>,
    ) -> CoreResult<GetMethodResult> {
        match method {
            "getPqState" => {
                self.pq_calls.fetch_add(1, Ordering::SeqCst);
                Ok(GetMethodResult {
                    exit_code: 0,
                    stack: bench_pq_stack(),
                    gas_used: Some(1_200),
                })
            }
            "get_wallet_address" => {
                self.jw_addr_calls.fetch_add(1, Ordering::SeqCst);
                let owner = decode_owner_stack(&stack)
                    .ok_or_else(|| CoreError::RpcTransport("invalid owner slice".to_string()))?;
                let jw = derive_jw(address, &owner);
                self.jw_map
                    .lock()
                    .unwrap()
                    .insert(jw, (*address, owner));
                Ok(GetMethodResult {
                    exit_code: 0,
                    stack: vec![addr_slice(&jw)],
                    gas_used: None,
                })
            }
            "get_wallet_data" => {
                self.jw_data_calls.fetch_add(1, Ordering::SeqCst);
                let pair = self.jw_map.lock().unwrap().get(address).copied();
                match pair {
                    Some((master, owner)) => {
                        let balance = 1_000_000_000u128
                            + (owner.hash[0] as u128) * 1_000_000
                            + master.hash[0] as u128;
                        Ok(GetMethodResult {
                            exit_code: 0,
                            stack: vec![
                                StackValue::int(balance),
                                addr_slice(&owner),
                                addr_slice(&master),
                            ],
                            gas_used: None,
                        })
                    }
                    None => Ok(GetMethodResult {
                        exit_code: -13,
                        stack: Vec::new(),
                        gas_used: None,
                    }),
                }
            }
            other => Err(CoreError::RpcTransport(format!(
                "unexpected method {other}"
            ))),
        }
    }

    async fn send_boc(&self, _boc: &[u8]) -> CoreResult<SendBocResult> {
        Err(CoreError::RpcTransport("read-only".to_string()))
    }

    async fn get_address_balance(&self, address: &TonAddress) -> CoreResult<Option<u128>> {
        self.balance_calls.fetch_add(1, Ordering::SeqCst);
        Ok(Some(3_000_000_000u128 + address.hash[0] as u128))
    }

    async fn get_latest_transactions(
        &self,
        address: &TonAddress,
        _limit: usize,
    ) -> CoreResult<Vec<TonTransaction>> {
        self.tx_calls.fetch_add(1, Ordering::SeqCst);
        let mut txs = Vec::with_capacity(20);
        for i in 0..20u64 {
            let lt = 1_000_000 + i * 100 + address.hash[0] as u64;
            let now = 1_700_000_000u32
                + (i * 60) as u32
                + (address.hash[1] as u32) * 10;
            let actor = derive_actor(address, i);
            let body = CellBuilder::new()
                .store_uint_u64(0xae20_0020, 32)
                .unwrap()
                .store_uint_u64(i + 1, 64)
                .unwrap()
                .store_bytes(&actor.hash)
                .unwrap()
                .build()
                .unwrap()
                .to_boc();
            let hash = format!(
                "{:016x}{:016x}{:016x}{:016x}",
                address.hash[0],
                address.hash[1],
                i,
                lt
            );
            txs.push(TonTransaction {
                account: *address,
                lt,
                hash,
                now,
                in_msg: Some(TonMessage {
                    source: Some(actor),
                    destination: Some(*address),
                    body_boc: body,
                    created_lt: lt.saturating_sub(1),
                }),
                out_msgs: Vec::new(),
                success: true,
                aborted: false,
            });
        }
        Ok(txs)
    }
}

struct StageBFixture {
    state: Arc<RwLock<IndexerState>>,
    pools: BTreeMap<u16, TonAddress>,
    owners: Arc<Vec<String>>,
}

fn build_stage_b_fixture() -> StageBFixture {
    let mut state = create_default_indexer_state(1_700_000_000);
    for market_id in 3..32u16 {
        state
            .markets
            .push(create_empty_market_telemetry(market_id));
    }
    let mut pools = BTreeMap::new();
    for market_id in 0..32u16 {
        let mut hash = [0u8; 32];
        hash[0] = 0x80;
        hash[1] = market_id as u8;
        hash[31] = 0x55;
        pools.insert(market_id, TonAddress::new(0, hash));
    }
    let owners: Vec<String> = (0..128u64)
        .map(|i| {
            let digest = sha256_bytes(&[b"aegis-bench-owner", &i.to_le_bytes()]);
            TonAddress::new(0, digest).to_raw_string()
        })
        .collect();
    StageBFixture {
        state: Arc::new(RwLock::new(state)),
        pools,
        owners: Arc::new(owners),
    }
}

fn make_gateway(
    fixture: &StageBFixture,
    transport: Arc<BenchTransport>,
) -> Arc<TonReadGateway> {
    Arc::new(
        TonReadGateway::new(transport, TonNetwork::Mainnet, Arc::clone(&fixture.state))
            .with_pool_addresses(fixture.pools.clone()),
    )
}

async fn populate_stage_b(gw: &Arc<TonReadGateway>, fixture: &StageBFixture) {
    for owner in fixture.owners.iter() {
        let value = gw.get_pq_state(owner, false).await.unwrap();
        std::hint::black_box(&value);
    }
    for owner in fixture.owners.iter() {
        let value = gw
            .get_wallet_balances(owner, WalletMasterQuery::default())
            .await
            .unwrap();
        std::hint::black_box(&value);
    }
    for market_id in 0..32u16 {
        let value = gw.get_market_activity(market_id, 12).await.unwrap();
        std::hint::black_box(&value);
    }
}

async fn timed_pq_serial(gw: &Arc<TonReadGateway>, owners: &[String]) {
    for owner in owners {
        let value = gw.get_pq_state(owner, false).await.unwrap();
        std::hint::black_box(&value);
    }
}

async fn timed_pq_concurrent(gw: &Arc<TonReadGateway>, owners: Arc<Vec<String>>) {
    let mut handles = Vec::with_capacity(16);
    for task in 0..16usize {
        let gw = Arc::clone(gw);
        let owners = Arc::clone(&owners);
        handles.push(tokio::spawn(async move {
            for j in 0..8usize {
                let idx = task + 16 * j;
                let value = gw.get_pq_state(&owners[idx], false).await.unwrap();
                std::hint::black_box(&value);
            }
        }));
    }
    for handle in handles {
        handle.await.unwrap();
    }
}

async fn timed_wallet_serial(gw: &Arc<TonReadGateway>, owners: &[String]) {
    for owner in owners {
        let value = gw
            .get_wallet_balances(owner, WalletMasterQuery::default())
            .await
            .unwrap();
        std::hint::black_box(&value);
    }
}

async fn timed_wallet_concurrent(gw: &Arc<TonReadGateway>, owners: Arc<Vec<String>>) {
    let mut handles = Vec::with_capacity(16);
    for task in 0..16usize {
        let gw = Arc::clone(gw);
        let owners = Arc::clone(&owners);
        handles.push(tokio::spawn(async move {
            for j in 0..8usize {
                let idx = task + 16 * j;
                let value = gw
                    .get_wallet_balances(&owners[idx], WalletMasterQuery::default())
                    .await
                    .unwrap();
                std::hint::black_box(&value);
            }
        }));
    }
    for handle in handles {
        handle.await.unwrap();
    }
}

async fn timed_address_serial(gw: &Arc<TonReadGateway>, owners: &[String]) {
    for owner in owners {
        let query = WalletMasterQuery {
            fresh: true,
            ..Default::default()
        };
        let value = gw.get_wallet_balances(owner, query).await.unwrap();
        std::hint::black_box(&value);
    }
}

async fn timed_address_concurrent(gw: &Arc<TonReadGateway>, owners: Arc<Vec<String>>) {
    let mut handles = Vec::with_capacity(16);
    for task in 0..16usize {
        let gw = Arc::clone(gw);
        let owners = Arc::clone(&owners);
        handles.push(tokio::spawn(async move {
            for j in 0..8usize {
                let idx = task + 16 * j;
                let query = WalletMasterQuery {
                    fresh: true,
                    ston_master: Some(MAINNET_STON_MASTER.to_string()),
                    ..Default::default()
                };
                let value = gw.get_wallet_balances(&owners[idx], query).await.unwrap();
                std::hint::black_box(&value);
            }
        }));
    }
    for handle in handles {
        handle.await.unwrap();
    }
}

async fn timed_activity_serial(gw: &Arc<TonReadGateway>) {
    for _ in 0..4 {
        for market_id in 0..32u16 {
            let value = gw.get_market_activity(market_id, 12).await.unwrap();
            std::hint::black_box(&value);
        }
    }
}

async fn timed_activity_concurrent(gw: &Arc<TonReadGateway>) {
    let mut handles = Vec::with_capacity(16);
    for task in 0..16usize {
        let gw = Arc::clone(gw);
        handles.push(tokio::spawn(async move {
            for j in 0..8usize {
                let market_id = ((task + 16 * j) % 32) as u16;
                let value = gw.get_market_activity(market_id, 12).await.unwrap();
                std::hint::black_box(&value);
            }
        }));
    }
    for handle in handles {
        handle.await.unwrap();
    }
}

fn assert_expected_gateway_metrics(snapshot: &TonGatewayMetricsSnapshot) {
    assert_eq!(snapshot.cache_hits, 1_536);
    assert_eq!(snapshot.cache_misses, 928);
    assert_eq!(snapshot.coalesced_waits, 0);
    assert_eq!(snapshot.upstream_errors, 0);
    assert_eq!(snapshot.pq_state.cache_hits, 256);
    assert_eq!(snapshot.pq_state.cache_misses, 128);
    assert_eq!(snapshot.wallet_balances.cache_hits, 256);
    assert_eq!(snapshot.wallet_balances.cache_misses, 384);
    assert_eq!(snapshot.jetton_wallet_addr.cache_hits, 768);
    assert_eq!(snapshot.jetton_wallet_addr.cache_misses, 384);
    assert_eq!(snapshot.market_activity.cache_hits, 256);
    assert_eq!(snapshot.market_activity.cache_misses, 32);
}

fn assert_expected_transport_counts(counts: TransportCounts) {
    assert_eq!(counts.pq_calls, 128);
    assert_eq!(counts.jw_addr_calls, 384);
    assert_eq!(counts.jw_data_calls, 1_152);
    assert_eq!(counts.balance_calls, 384);
    assert_eq!(counts.tx_calls, 32);
}

trait JsonNodeBytes {
    fn json_node_bytes(&self) -> Vec<u8>;
}

impl JsonNodeBytes for Value {
    fn json_node_bytes(&self) -> Vec<u8> {
        serde_json::to_vec(self).unwrap()
    }
}

impl JsonNodeBytes for Arc<Value> {
    fn json_node_bytes(&self) -> Vec<u8> {
        serde_json::to_vec(&**self).unwrap()
    }
}

async fn stage_b_round(fixture: &StageBFixture) -> [f64; 8] {
    let transport = Arc::new(BenchTransport::new());
    let gw = make_gateway(fixture, Arc::clone(&transport));
    populate_stage_b(&gw, fixture).await;
    // Age wallet-balance entries past WALLET_BALANCES_MIN_FRESH_AGE (1s) so
    // `fresh=true` bypasses the outer cache and exercises jetton_wallet_addr
    // cache hits.
    tokio::time::sleep(Duration::from_millis(1_050)).await;

    let counts = transport.snapshot();
    let metrics = gw.metrics_snapshot();

    let start = Instant::now();
    timed_pq_serial(&gw, &fixture.owners).await;
    let pq_serial = micros(start.elapsed());

    let start = Instant::now();
    timed_pq_concurrent(&gw, Arc::clone(&fixture.owners)).await;
    let pq_concurrent = micros(start.elapsed());

    let after_pq_counts = transport.snapshot();
    assert_eq!(
        after_pq_counts.delta(counts).total(),
        0,
        "pq-state warm hits must make zero upstream calls"
    );
    let after_pq_metrics = gw.metrics_snapshot();
    assert_eq!(
        after_pq_metrics.pq_state.cache_hits - metrics.pq_state.cache_hits,
        256
    );

    let start = Instant::now();
    timed_wallet_serial(&gw, &fixture.owners).await;
    let wallet_serial = micros(start.elapsed());

    let start = Instant::now();
    timed_wallet_concurrent(&gw, Arc::clone(&fixture.owners)).await;
    let wallet_concurrent = micros(start.elapsed());

    let after_wallet_counts = transport.snapshot();
    assert_eq!(
        after_wallet_counts.delta(after_pq_counts).total(),
        0,
        "wallet-balances warm hits must make zero upstream calls"
    );
    let after_wallet_metrics = gw.metrics_snapshot();
    assert_eq!(
        after_wallet_metrics.wallet_balances.cache_hits
            - after_pq_metrics.wallet_balances.cache_hits,
        256
    );

    let start = Instant::now();
    timed_address_serial(&gw, &fixture.owners).await;
    let address_serial = micros(start.elapsed());

    let start = Instant::now();
    timed_address_concurrent(&gw, Arc::clone(&fixture.owners)).await;
    let address_concurrent = micros(start.elapsed());

    let after_address_counts = transport.snapshot();
    let address_delta = after_address_counts.delta(after_wallet_counts);
    assert_eq!(
        address_delta.jw_addr_calls, 0,
        "jetton_wallet_addr warm hits must make zero get_wallet_address calls"
    );
    assert_eq!(address_delta.balance_calls, 256);
    assert_eq!(address_delta.jw_data_calls, 768);
    assert_eq!(address_delta.pq_calls, 0);
    assert_eq!(address_delta.tx_calls, 0);
    let after_address_metrics = gw.metrics_snapshot();
    assert_eq!(
        after_address_metrics.jetton_wallet_addr.cache_hits
            - after_wallet_metrics.jetton_wallet_addr.cache_hits,
        768
    );
    assert_eq!(
        after_address_metrics.wallet_balances.cache_misses
            - after_wallet_metrics.wallet_balances.cache_misses,
        256
    );

    let start = Instant::now();
    timed_activity_serial(&gw).await;
    let activity_serial = micros(start.elapsed());

    let start = Instant::now();
    timed_activity_concurrent(&gw).await;
    let activity_concurrent = micros(start.elapsed());

    let after_activity_counts = transport.snapshot();
    assert_eq!(
        after_activity_counts.delta(after_address_counts).total(),
        0,
        "market-activity warm hits must make zero upstream calls"
    );
    let after_activity_metrics = gw.metrics_snapshot();
    assert_eq!(
        after_activity_metrics.market_activity.cache_hits
            - after_address_metrics.market_activity.cache_hits,
        256
    );

    assert_expected_gateway_metrics(&after_activity_metrics);
    assert_expected_transport_counts(after_activity_counts);

    [
        pq_serial,
        pq_concurrent,
        wallet_serial,
        wallet_concurrent,
        address_serial,
        address_concurrent,
        activity_serial,
        activity_concurrent,
    ]
}

async fn stage_b_golden(fixture: &StageBFixture) {
    let transport = Arc::new(BenchTransport::new());
    let gw = make_gateway(fixture, Arc::clone(&transport));
    let mut responses = GoldenAccum::new();

    // Population outputs.
    for owner in fixture.owners.iter() {
        let value = gw.get_pq_state(owner, false).await.unwrap();
        responses.push(&value.json_node_bytes());
    }
    for owner in fixture.owners.iter() {
        let value = gw
            .get_wallet_balances(owner, WalletMasterQuery::default())
            .await
            .unwrap();
        let bytes = value.json_node_bytes();
        responses.push(&normalize_fetched_at_body(&bytes));
    }
    for market_id in 0..32u16 {
        let value = gw.get_market_activity(market_id, 12).await.unwrap();
        responses.push(&value.json_node_bytes());
    }

    tokio::time::sleep(Duration::from_millis(1_050)).await;

    // Serial warm hits.
    for owner in fixture.owners.iter() {
        let value = gw.get_pq_state(owner, false).await.unwrap();
        responses.push(&value.json_node_bytes());
    }
    for owner in fixture.owners.iter() {
        let value = gw
            .get_wallet_balances(owner, WalletMasterQuery::default())
            .await
            .unwrap();
        let bytes = value.json_node_bytes();
        responses.push(&normalize_fetched_at_body(&bytes));
    }
    for owner in fixture.owners.iter() {
        let query = WalletMasterQuery {
            fresh: true,
            ..Default::default()
        };
        let value = gw.get_wallet_balances(owner, query).await.unwrap();
        let bytes = value.json_node_bytes();
        responses.push(&normalize_fetched_at_body(&bytes));
    }
    for _ in 0..4 {
        for market_id in 0..32u16 {
            let value = gw.get_market_activity(market_id, 12).await.unwrap();
            responses.push(&value.json_node_bytes());
        }
    }

    // Concurrent warm hits (16 tasks x 8 calls each).
    let mut pq_handles = Vec::new();
    for task in 0..16usize {
        let gw = Arc::clone(&gw);
        let owners = Arc::clone(&fixture.owners);
        pq_handles.push(tokio::spawn(async move {
            let mut out = Vec::new();
            for j in 0..8usize {
                let idx = task + 16 * j;
                let value = gw.get_pq_state(&owners[idx], false).await.unwrap();
                out.push((idx, value.json_node_bytes()));
            }
            out
        }));
    }
    let mut pq_concurrent = Vec::new();
    for handle in pq_handles {
        pq_concurrent.extend(handle.await.unwrap());
    }
    pq_concurrent.sort_by_key(|(idx, _)| *idx);
    for (_, bytes) in pq_concurrent {
        responses.push(&bytes);
    }

    let mut wallet_handles = Vec::new();
    for task in 0..16usize {
        let gw = Arc::clone(&gw);
        let owners = Arc::clone(&fixture.owners);
        wallet_handles.push(tokio::spawn(async move {
            let mut out = Vec::new();
            for j in 0..8usize {
                let idx = task + 16 * j;
                let value = gw
                    .get_wallet_balances(&owners[idx], WalletMasterQuery::default())
                    .await
                    .unwrap();
                out.push((idx, normalize_fetched_at_body(&value.json_node_bytes())));
            }
            out
        }));
    }
    let mut wallet_concurrent = Vec::new();
    for handle in wallet_handles {
        wallet_concurrent.extend(handle.await.unwrap());
    }
    wallet_concurrent.sort_by_key(|(idx, _)| *idx);
    for (_, bytes) in wallet_concurrent {
        responses.push(&bytes);
    }

    let mut address_handles = Vec::new();
    for task in 0..16usize {
        let gw = Arc::clone(&gw);
        let owners = Arc::clone(&fixture.owners);
        address_handles.push(tokio::spawn(async move {
            let mut out = Vec::new();
            for j in 0..8usize {
                let idx = task + 16 * j;
                let query = WalletMasterQuery {
                    fresh: true,
                    ston_master: Some(MAINNET_STON_MASTER.to_string()),
                    ..Default::default()
                };
                let value = gw.get_wallet_balances(&owners[idx], query).await.unwrap();
                out.push((idx, normalize_fetched_at_body(&value.json_node_bytes())));
            }
            out
        }));
    }
    let mut address_concurrent = Vec::new();
    for handle in address_handles {
        address_concurrent.extend(handle.await.unwrap());
    }
    address_concurrent.sort_by_key(|(idx, _)| *idx);
    for (_, bytes) in address_concurrent {
        responses.push(&bytes);
    }

    let mut activity_handles = Vec::new();
    for task in 0..16usize {
        let gw = Arc::clone(&gw);
        activity_handles.push(tokio::spawn(async move {
            let mut out = Vec::new();
            for j in 0..8usize {
                let market_id = ((task + 16 * j) % 32) as u16;
                let value = gw.get_market_activity(market_id, 12).await.unwrap();
                out.push((
                    task * 8 + j,
                    value.json_node_bytes(),
                ));
            }
            out
        }));
    }
    let mut activity_concurrent = Vec::new();
    for handle in activity_handles {
        activity_concurrent.extend(handle.await.unwrap());
    }
    activity_concurrent.sort_by_key(|(idx, _)| *idx);
    for (_, bytes) in activity_concurrent {
        responses.push(&bytes);
    }

    let metrics = gw.metrics_snapshot();
    let counts = transport.snapshot();
    assert_expected_gateway_metrics(&metrics);
    assert_expected_transport_counts(counts);

    let mut metrics_acc = GoldenAccum::new();
    metrics_acc.push(&serde_json::to_vec(&metrics).unwrap());
    metrics_acc.push(
        format!(
            "{}:{}:{}:{}:{}",
            counts.pq_calls,
            counts.jw_addr_calls,
            counts.jw_data_calls,
            counts.balance_calls,
            counts.tx_calls
        )
        .as_bytes(),
    );

    check_golden("B_RESPONSES", &responses.finish_hex(), GOLDEN_B_RESPONSES);
    check_golden("B_METRICS", &metrics_acc.finish_hex(), GOLDEN_B_METRICS);
}

// ============================================================================
// Stage C fixtures: OhlcvAggregator & IndexerState
// ============================================================================

fn build_stage_c_swaps() -> Vec<DecodedSwap> {
    let market = pool_by_market_id(0).unwrap();
    let mut rng = SplitMix64::new(0xA63E_5EED_C0FF_EE42);
    let mut swaps = Vec::with_capacity(20_000);
    let base_utime = 1_700_000_000u64;
    let span = 30u64 * 86_400;
    for i in 0..18_000u64 {
        let utime = base_utime + 1 + (rng.next_u64() % span);
        let lt = 100_000 + i * 17 + (rng.next_u64() % 5);
        let a = rng.next_u64();
        let b = rng.next_u64();
        let c = rng.next_u64();
        let d = rng.next_u64();
        let tx_hash = format!("{a:016x}{b:016x}{c:016x}{d:016x}");
        let price = 0.5 + ((rng.next_u64() >> 11) as f64 / (1u64 << 53) as f64) * 99.5;
        let base_units = 1_000_000_000u128 + (rng.next_u64() % 9_000_000_000) as u128;
        let quote_units = (((base_units as f64) * price).round() as u128).max(1);
        let is_buy = rng.next_u64() & 1 == 0;
        swaps.push(DecodedSwap {
            market_id: market.market_id,
            lt,
            tx_hash,
            utime,
            base_units,
            quote_units,
            price,
            volume_quote: market.quote_units_to_f64(quote_units),
            is_buy,
        });
    }
    // 10% duplicate attempts (2,000 of 20,000 total) mixed into the stream.
    let mut entries = swaps.clone();
    for i in 0..2_000usize {
        entries.push(swaps[i].clone());
    }
    // Fisher-Yates shuffle with the same deterministic RNG.
    for i in (1..entries.len()).rev() {
        let j = (rng.next_u64() as usize) % (i + 1);
        entries.swap(i, j);
    }
    entries
}

fn ingest_stage_c(swaps: &[DecodedSwap], aggregator: &mut OhlcvAggregator) -> (usize, usize) {
    let mut inserted = 0usize;
    let mut duplicates = 0usize;
    for swap in swaps {
        match aggregator.ingest_swap(swap).unwrap() {
            IngestOutcome::Inserted => inserted += 1,
            IngestOutcome::Duplicate => duplicates += 1,
        }
    }
    (inserted, duplicates)
}

fn hash_rollup_candles(aggregator: &OhlcvAggregator) -> String {
    let mut acc = GoldenAccum::new();
    for tf in Timeframe::ALL {
        acc.push(tf.as_str().as_bytes());
        let candles = aggregator.candles(tf);
        acc.push(&serde_json::to_vec(&candles).unwrap());
    }
    acc.finish_hex()
}

fn hash_ingest_state(
    aggregator: &OhlcvAggregator,
    inserted: usize,
    duplicates: usize,
) -> String {
    let mut acc = GoldenAccum::new();
    acc.push(&(inserted as u64).to_be_bytes());
    acc.push(&(duplicates as u64).to_be_bytes());
    acc.push(&(aggregator.candle_count() as u64).to_be_bytes());
    acc.push(&(aggregator.hourly_horizon_count() as u64).to_be_bytes());
    acc.push(&(aggregator.daily_horizon_count() as u64).to_be_bytes());
    acc.push(&(aggregator.seen_count() as u64).to_be_bytes());
    acc.push(&aggregator.earliest_open_time().unwrap_or(0).to_be_bytes());
    acc.push(&aggregator.latest_open_time().unwrap_or(0).to_be_bytes());
    for tf in Timeframe::ALL {
        acc.push(tf.as_str().as_bytes());
        let candles = aggregator.candles(tf);
        acc.push(&serde_json::to_vec(&candles).unwrap());
    }
    acc.finish_hex()
}

struct HistoryRingFixture {
    prepared: IndexerState,
    prices: BTreeMap<u16, f64>,
    snapshot_ts: u64,
}

fn build_history_ring_fixture() -> HistoryRingFixture {
    let mut state = create_default_indexer_state(1_700_000_000);
    let prices = bench_feed_prices();
    let base = 1_600_000_000u64 - (1_600_000_000u64 % 3_600);
    for i in 0..8_760u64 {
        let ts = base + i * 3_600;
        assert!(state.record_market_history_snapshot(ts, Some(&prices)));
    }
    let snapshot_ts = base + 8_760 * 3_600;
    HistoryRingFixture {
        prepared: state,
        prices,
        snapshot_ts,
    }
}

fn history_ring_lengths(state: &IndexerState) -> Vec<(usize, usize)> {
    let mut out = Vec::new();
    for market_id in 0..3u16 {
        let high = state
            .market_history
            .get(&market_id)
            .map(|points| points.len())
            .unwrap_or(0);
        let hourly = state
            .market_history_hourly
            .get(&market_id)
            .map(|points| points.len())
            .unwrap_or(0);
        out.push((high, hourly));
    }
    out
}

fn hash_history_ring_state(state: &IndexerState) -> String {
    let mut acc = GoldenAccum::new();
    acc.push(&serde_json::to_vec(&state.market_history).unwrap());
    acc.push(&serde_json::to_vec(&state.market_history_hourly).unwrap());
    acc.finish_hex()
}

struct StageCState {
    swaps: Vec<DecodedSwap>,
    rollup_aggregator: OhlcvAggregator,
    history: HistoryRingFixture,
}

fn build_stage_c_state() -> StageCState {
    let swaps = build_stage_c_swaps();
    let market = pool_by_market_id(0).unwrap();
    let mut aggregator = OhlcvAggregator::new(market);
    let (inserted, duplicates) = ingest_stage_c(&swaps, &mut aggregator);
    assert_eq!((inserted, duplicates), (18_000, 2_000));
    assert_eq!(aggregator.candle_count(), 10_080);
    assert_eq!(aggregator.hourly_horizon_count(), 720);
    assert_eq!(aggregator.daily_horizon_count(), 31);
    assert_eq!(aggregator.seen_count(), 18_000);
    check_golden(
        "C_INGEST",
        &hash_ingest_state(&aggregator, inserted, duplicates),
        GOLDEN_C_INGEST,
    );
    check_golden(
        "C_ROLLUPS",
        &hash_rollup_candles(&aggregator),
        GOLDEN_C_ROLLUPS,
    );

    let history = build_history_ring_fixture();
    let mut ring_state = history.prepared.clone();
    let changed = ring_state.record_market_history_snapshot(history.snapshot_ts, Some(&history.prices));
    assert!(changed);
    assert_eq!(
        history_ring_lengths(&ring_state),
        vec![(2_048, 8_760), (2_048, 8_760), (2_048, 8_760)]
    );
    check_golden(
        "C_HISTORY_SNAPSHOT",
        &hash_history_ring_state(&ring_state),
        GOLDEN_C_HISTORY_SNAPSHOT,
    );

    StageCState {
        swaps,
        rollup_aggregator: aggregator,
        history,
    }
}

fn stage_c_timed(fixture: &StageCState) -> [f64; 3] {
    let start = Instant::now();
    let market = pool_by_market_id(0).unwrap();
    let mut aggregator = OhlcvAggregator::new(market);
    let (inserted, duplicates) = ingest_stage_c(&fixture.swaps, &mut aggregator);
    assert_eq!((inserted, duplicates), (18_000, 2_000));
    std::hint::black_box(aggregator.seen_count());
    let ingest_us = micros(start.elapsed());

    let start = Instant::now();
    for tf in Timeframe::ALL {
        let candles = fixture.rollup_aggregator.candles(tf);
        std::hint::black_box(candles.len());
    }
    let rollups_us = micros(start.elapsed());

    let mut state = fixture.history.prepared.clone();
    let start = Instant::now();
    let changed =
        state.record_market_history_snapshot(fixture.history.snapshot_ts, Some(&fixture.history.prices));
    let history_us = micros(start.elapsed());
    assert!(changed);
    std::hint::black_box(state.market_history.len());

    [ingest_us, rollups_us, history_us]
}

// ============================================================================
// Single ignored entry point
// ============================================================================

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore]
async fn hill_climb_indexer_hot_path_bench() {
    let stage_a = build_stage_a_inputs();
    let stage_b = build_stage_b_fixture();
    let stage_c = build_stage_c_state();

    // Golden guardrails (deterministic byte-exact assertions).
    stage_a_golden(&stage_a).await;
    stage_b_golden(&stage_b).await;
    stage_c_timed(&stage_c);

    // Warmup round.
    let _ = stage_a_timed(&stage_a).await;
    let _ = stage_b_round(&stage_b).await;
    let _ = stage_c_timed(&stage_c);

    let mut a_cors = Vec::new();
    let mut a_positions = Vec::new();
    let mut a_history = Vec::new();
    let mut a_ohlcv = Vec::new();
    let mut a_stage = Vec::new();
    let mut b_pq_serial = Vec::new();
    let mut b_pq_concurrent = Vec::new();
    let mut b_wallet_serial = Vec::new();
    let mut b_wallet_concurrent = Vec::new();
    let mut b_address_serial = Vec::new();
    let mut b_address_concurrent = Vec::new();
    let mut b_activity_serial = Vec::new();
    let mut b_activity_concurrent = Vec::new();
    let mut b_stage = Vec::new();
    let mut c_ingest = Vec::new();
    let mut c_rollups = Vec::new();
    let mut c_history = Vec::new();
    let mut c_stage = Vec::new();
    let mut total = Vec::new();

    for _ in 0..5 {
        let a = stage_a_timed(&stage_a).await;
        let a_total = a.iter().sum::<f64>();
        a_cors.push(a[0]);
        a_positions.push(a[1]);
        a_history.push(a[2]);
        a_ohlcv.push(a[3]);
        a_stage.push(a_total);

        let b = stage_b_round(&stage_b).await;
        let b_total = b.iter().sum::<f64>();
        b_pq_serial.push(b[0]);
        b_pq_concurrent.push(b[1]);
        b_wallet_serial.push(b[2]);
        b_wallet_concurrent.push(b[3]);
        b_address_serial.push(b[4]);
        b_address_concurrent.push(b[5]);
        b_activity_serial.push(b[6]);
        b_activity_concurrent.push(b[7]);
        b_stage.push(b_total);

        let c = stage_c_timed(&stage_c);
        let c_total = c.iter().sum::<f64>();
        c_ingest.push(c[0]);
        c_rollups.push(c[1]);
        c_history.push(c[2]);
        c_stage.push(c_total);

        total.push(a_total + b_total + c_total);
    }

    report("total", &total);
    report("stage_a", &a_stage);
    report("stage_a_cors", &a_cors);
    report("stage_a_positions", &a_positions);
    report("stage_a_history", &a_history);
    report("stage_a_ohlcv", &a_ohlcv);
    report("stage_b", &b_stage);
    report("stage_b_pq_serial", &b_pq_serial);
    report("stage_b_pq_concurrent", &b_pq_concurrent);
    report("stage_b_wallet_serial", &b_wallet_serial);
    report("stage_b_wallet_concurrent", &b_wallet_concurrent);
    report("stage_b_address_serial", &b_address_serial);
    report("stage_b_address_concurrent", &b_address_concurrent);
    report("stage_b_activity_serial", &b_activity_serial);
    report("stage_b_activity_concurrent", &b_activity_concurrent);
    report("stage_c", &c_stage);
    report("stage_c_ingest", &c_ingest);
    report("stage_c_rollups", &c_rollups);
    report("stage_c_history_snapshot", &c_history);
}
