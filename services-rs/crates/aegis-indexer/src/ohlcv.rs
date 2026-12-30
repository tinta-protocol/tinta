//! Clean-room on-chain STON.fi OHLCV runtime for `aegis-indexer`.
//!
//! Holds one [`OhlcvAggregator`] per canonical market (`0..4`, GRAM/USDT,
//! tsTON/USDT, tsTON/GRAM, STON/USDT, STON/GRAM), persists each market's state
//! to `${ohlcv_data_dir}/market-{market_id}.json` with the 64 MiB atomic
//! checkpoint writer, and serves sparse camelCase candle responses with a
//! strong SHA-256 `ETag`.
//!
//! The background sync loop uses a single serialized [`TonApiClient`] shared
//! across all five markets for incremental `last_seen_lt` sync and bounded
//! `before_lt` historical backfill (at most
//! [`MAX_BACKFILL_PAGES_PER_MINUTE`] pages per minute across all markets).
//!
//! # Mainnet pinning / testnet isolation (ARCH-13)
//!
//! The canonical STON.fi pools `0..=4` are hardcoded TON Mainnet contracts:
//! their pool addresses, jetton masters (USDT, tsTON, STON, GRAM), router
//! versions, and historical data sources (TonAPI/Binance/OKX/DeFiLlama) all
//! refer to Mainnet state. They intentionally stay pinned to TON Mainnet even
//! when the indexer daemon is configured for TON Testnet, and this OHLCV
//! runtime is intentionally isolated from testnet protocol pools. Testnet
//! deployments use different pool/jetton addresses and protocol state, so
//! mixing them into these five market series would corrupt prices and history
//! (and Mainnet candles must never leak into testnet views). Do not
//! parameterize `canonical_pools()` by the daemon's `TON_NETWORK`; the mainnet
//! OHLCV runtime keeps its own mainnet-only history/adnl pool lifecycle.

use std::collections::{BTreeMap, HashMap};
use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex as StdMutex, RwLock};
use std::time::{Duration, Instant};

use aegis_core::address::TonAddress;
use aegis_core::daemon::{log_error, log_info, log_warn};
use aegis_core::error::{CoreError, CoreResult};
use aegis_core::http::{HttpRequest, HttpTransport, UreqHttpTransport};
use aegis_core::oracle::sources::system_now_sec;
use aegis_core::ton::boc_proof::VerifiedAccountState;
use aegis_core::ton::lite::{
    GlobalConfig, LiteClientPool, LiteClientPoolConfig, LiteClientTrait, LiteTxResult,
};
use aegis_core::ton::stack::GetMethodResult;
use aegis_core::ton::tl::{BlockIdExt, MasterchainInfo};
use aegis_ohlcv::aggregator::OhlcvCheckpointSnapshot;
use aegis_ohlcv::{
    base_token_master, canonical_pools, AdnlBackfillOutcome, AdnlPoolFetcher, BackfillOutcome,
    Candle, IngestOutcome, IncrementalOutcome, OhlcvAggregator, OhlcvPoolConfig, Timeframe,
    TonApiClient, TonApiFetcherConfig, CANONICAL_MARKET_COUNT, DEFAULT_PAGE_LIMIT,
    DEFAULT_RETRY_ATTEMPTS, DEFAULT_RETRY_BASE_DELAY_MS, DEFAULT_TIMEOUT_MS, TONAPI_BASE_URL,
};
pub use aegis_ohlcv::TONCENTER_BASE_URL;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// Default sync cadence for the OHLCV background loop.
pub const DEFAULT_SYNC_INTERVAL_SEC: u64 = 60;
/// Default dirty-checkpoint flush cadence.
pub const DEFAULT_CHECKPOINT_INTERVAL_SEC: u64 = 300;
/// Default bounded historical backfill horizon.
pub const DEFAULT_BACKFILL_DAYS: u32 = 7;
/// Minimum accepted backfill horizon.
pub const MIN_BACKFILL_DAYS: u32 = 1;
/// Maximum accepted backfill horizon.
pub const MAX_BACKFILL_DAYS: u32 = 365;
/// Default polite TonAPI request spacing without an API key.
pub const DEFAULT_ANONYMOUS_MIN_SPACING_MS: u64 = 1_000;
/// Default polite TonAPI request spacing with a `TONAPI_API_KEY`.
pub const DEFAULT_API_KEY_MIN_SPACING_MS: u64 = 350;
/// Hard cap on historical backfill pages fetched per minute across all markets.
pub const MAX_BACKFILL_PAGES_PER_MINUTE: usize = 30;
/// Bound on pages walked per market during one incremental sync pass.
pub const INCREMENTAL_SYNC_MAX_PAGES: usize = 5;
/// Seed historical `1h`/`1d` horizons only when a pool has fewer than this many
/// daily buckets (covers the 1M chart window; 3M/1Y are seeded at the same time).
pub const SEED_SPARSE_DAILY_THRESHOLD: usize = 30;
/// Minimum daily buckets desired for Market 0 (`GRAM/USDT`) full-year history.
/// Binance currently lists fewer than 300 daily klines, so DeFiLlama is used to
/// top up the missing older days without overwriting any Binance candle.
pub const SEED_FULL_YEAR_DAILY_THRESHOLD: usize = 300;
/// Minimum hourly buckets before the `1h` long-horizon tier is considered
/// dense. OKX H1 requests `limit=300` but `apply_seeded_candles` skips the
/// current incomplete bucket, so at most 299 candles are stored per response
/// (DeFiLlama = 500; Binance/TonAPI = 720). Using 299 ensures a successful
/// OKX H1 seed terminates instead of retrying forever every 30 minutes.
/// Checked independently from the daily sparse threshold so a checkpoint
/// with >=30 daily candles but a sparse/empty `1h` tier still seeds `H1`.
pub const SEED_SPARSE_HOURLY_THRESHOLD: usize = 299;
/// Binance public klines endpoint used for GRAM/USDT (market 0) history.
pub const BINANCE_KLINES_URL: &str = "https://api.binance.com/api/v3/klines";
/// TonAPI public rate-chart endpoint used for tsTON/STON history (markets 1..4).
pub const TONAPI_RATES_CHART_URL: &str = "https://tonapi.io/v2/rates/chart";
/// OKX public candles endpoint used as fallback #1 for market 0 history.
pub const OKX_CANDLES_URL: &str = "https://www.okx.com/api/v5/market/candles";
/// DeFiLlama coins chart endpoint used as fallback #2 for market 0 and as
/// fallback for markets 1..4.
pub const DEFILLAMA_CHART_BASE_URL: &str = "https://coins.llama.fi/chart";
/// Canonical GRAM master (TON zero-address jetton) for cross-rate fallback.
pub const GRAM_MASTER: &str = "EQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAM9c";
/// Periodic non-blocking re-attempt interval for sparse historical seeding.
pub const SEED_RETRY_INTERVAL_SEC: u64 = 1800;
/// Default maximum concurrent direct ADNL liteserver connections.
pub const DEFAULT_ADNL_MAX_CONNECTIONS: usize = 6;
/// Minimum accepted direct ADNL liteserver connections.
pub const MIN_ADNL_MAX_CONNECTIONS: usize = 1;
/// Maximum accepted direct ADNL liteserver connections.
pub const MAX_ADNL_MAX_CONNECTIONS: usize = 20;
/// Default per-query direct ADNL liteserver timeout in milliseconds.
pub const DEFAULT_ADNL_TIMEOUT_MS: u64 = 10_000;
/// Minimum accepted direct ADNL liteserver query timeout in milliseconds.
pub const MIN_ADNL_TIMEOUT_MS: u64 = 1_000;
/// Maximum accepted direct ADNL liteserver query timeout in milliseconds.
pub const MAX_ADNL_TIMEOUT_MS: u64 = 60_000;
/// Hard cap on ADNL historical backfill pages fetched per minute across all markets.
pub const MAX_ADNL_BACKFILL_PAGES_PER_MINUTE: usize = 120;
/// Bound on pages walked per market during one ADNL incremental sync pass.
pub const ADNL_INCREMENTAL_SYNC_MAX_PAGES: usize = 32;

/// Live-sync transport selected for the OHLCV background loop.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum OhlcvSyncSource {
    /// Direct ADNL to the official TON Foundation public liteservers only.
    #[default]
    Adnl,
    /// Direct ADNL first; HTTP TonAPI/Toncenter fallback only when every
    /// market's incremental ADNL sync fails.
    AdnlWithHttpFallback,
    /// TonAPI/Toncenter HTTP only.
    Http,
}

impl OhlcvSyncSource {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Adnl => "adnl",
            Self::AdnlWithHttpFallback => "adnl_with_http_fallback",
            Self::Http => "http",
        }
    }

    pub fn parse(raw: &str) -> CoreResult<Self> {
        let normalized = raw.trim().to_ascii_lowercase();
        match normalized.as_str() {
            "adnl" => Ok(Self::Adnl),
            "adnl_with_http_fallback" => Ok(Self::AdnlWithHttpFallback),
            "http" => Ok(Self::Http),
            _ => Err(CoreError::Config(format!(
                "INDEXER_OHLCV_SOURCE must be one of adnl, adnl_with_http_fallback or http, got {normalized:?}"
            ))),
        }
    }
}

/// Runtime configuration for [`OhlcvRuntime`].
#[derive(Clone)]
pub struct OhlcvRuntimeConfig {
    pub data_dir: PathBuf,
    pub sync_interval_sec: u64,
    pub checkpoint_interval_sec: u64,
    pub backfill_days: u32,
    pub api_key: Option<String>,
    pub min_spacing_ms: u64,
    pub seed_history: bool,
    /// Toncenter v3 base URL for live sync failover.
    pub toncenter_base_url: String,
    /// Optional Toncenter v3 mainnet API key (redacted in `Debug`).
    pub toncenter_api_key: Option<String>,
    /// Live-sync source (`adnl`, `adnl_with_http_fallback`, or `http`).
    pub sync_source: OhlcvSyncSource,
    /// Optional bounded TON global config JSON path for public liteservers.
    pub liteserver_config_path: Option<PathBuf>,
    /// Maximum concurrent direct ADNL liteserver connections.
    pub adnl_max_connections: usize,
    /// Per-query direct ADNL liteserver timeout in milliseconds.
    pub adnl_timeout_ms: u64,
}

impl OhlcvRuntimeConfig {
    pub fn new(data_dir: impl Into<PathBuf>) -> Self {
        Self {
            data_dir: data_dir.into(),
            sync_interval_sec: DEFAULT_SYNC_INTERVAL_SEC,
            checkpoint_interval_sec: DEFAULT_CHECKPOINT_INTERVAL_SEC,
            backfill_days: DEFAULT_BACKFILL_DAYS,
            api_key: None,
            min_spacing_ms: DEFAULT_ANONYMOUS_MIN_SPACING_MS,
            seed_history: false,
            toncenter_base_url: TONCENTER_BASE_URL.to_string(),
            toncenter_api_key: None,
            sync_source: OhlcvSyncSource::Adnl,
            liteserver_config_path: None,
            adnl_max_connections: DEFAULT_ADNL_MAX_CONNECTIONS,
            adnl_timeout_ms: DEFAULT_ADNL_TIMEOUT_MS,
        }
    }

    /// Installs the optional TonAPI key and switches the default spacing from
    /// anonymous (`1000ms`) to keyed (`350ms`) unless a custom spacing was set.
    pub fn with_api_key(mut self, api_key: Option<String>) -> Self {
        self.api_key = api_key
            .map(|key| key.trim().to_string())
            .filter(|key| !key.is_empty());
        if self.api_key.is_some() && self.min_spacing_ms == DEFAULT_ANONYMOUS_MIN_SPACING_MS {
            self.min_spacing_ms = DEFAULT_API_KEY_MIN_SPACING_MS;
        }
        self
    }

    /// Configures Toncenter v3 failover for the live sync client.
    pub fn with_toncenter_failover(
        mut self,
        base_url: impl Into<String>,
        api_key: Option<String>,
    ) -> Self {
        let base = base_url.into().trim().to_string();
        if !base.is_empty() {
            self.toncenter_base_url = base;
        }
        self.toncenter_api_key = api_key
            .map(|key| key.trim().to_string())
            .filter(|key| !key.is_empty());
        self
    }
}

impl fmt::Debug for OhlcvRuntimeConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OhlcvRuntimeConfig")
            .field("data_dir", &self.data_dir)
            .field("sync_interval_sec", &self.sync_interval_sec)
            .field("checkpoint_interval_sec", &self.checkpoint_interval_sec)
            .field("backfill_days", &self.backfill_days)
            .field(
                "api_key",
                &self.api_key.as_ref().map(|_| "<redacted>"),
            )
            .field("min_spacing_ms", &self.min_spacing_ms)
            .field("seed_history", &self.seed_history)
            .field("toncenter_base_url", &self.toncenter_base_url)
            .field(
                "toncenter_api_key",
                &self.toncenter_api_key.as_ref().map(|_| "<redacted>"),
            )
            .field("sync_source", &self.sync_source)
            .field("liteserver_config_path", &self.liteserver_config_path)
            .field("adnl_max_connections", &self.adnl_max_connections)
            .field("adnl_timeout_ms", &self.adnl_timeout_ms)
            .finish()
    }
}

/// One sparse OHLCV candle point serialized in camelCase.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OhlcvPoint {
    pub timestamp_sec: u64,
    pub open: f64,
    pub high: f64,
    pub low: f64,
    pub price: f64,
    pub volume_usd: f64,
}

/// API response body for `GET /api/v1/ohlcv/:market_id`.
///
/// `etag` is excluded from serialization and carries the quoted strong ETag
/// (`"<sha256-hex>"`) computed over the exact serialized body bytes.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OhlcvResponse {
    pub market_id: u16,
    pub timeframe: String,
    pub points: Vec<OhlcvPoint>,
    #[serde(skip)]
    pub etag: String,
    #[serde(skip)]
    body: Vec<u8>,
}

impl OhlcvResponse {
    pub fn etag(&self) -> &str {
        &self.etag
    }

    /// Serializes the response body exactly as served (etag omitted). The
    /// serialized body is computed once alongside the ETag and reused.
    pub fn to_json_bytes(&self) -> CoreResult<Vec<u8>> {
        if !self.body.is_empty() {
            return Ok(self.body.clone());
        }
        serde_json::to_vec(self)
            .map_err(|e| CoreError::Json(format!("failed to serialize ohlcv response: {e}")))
    }

    /// Consumes the response and returns the already-serialized body bytes
    /// without copying them.
    pub fn into_json_bytes(self) -> CoreResult<Vec<u8>> {
        if !self.body.is_empty() {
            return Ok(self.body);
        }
        serde_json::to_vec(&self)
            .map_err(|e| CoreError::Json(format!("failed to serialize ohlcv response: {e}")))
    }
}

const OHLCV_RESPONSE_CACHE_MAX_ENTRIES: usize = 64;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
struct OhlcvResponseCacheKey {
    revision: u64,
    market_id: u16,
    timeframe: Timeframe,
    limit: usize,
}

struct OhlcvResponseCache {
    entries: HashMap<OhlcvResponseCacheKey, Arc<OhlcvResponse>>,
    order: std::collections::VecDeque<OhlcvResponseCacheKey>,
}

impl OhlcvResponseCache {
    fn new() -> Self {
        Self {
            entries: HashMap::new(),
            order: std::collections::VecDeque::new(),
        }
    }
}

fn checkpoint_path_for(data_dir: &Path, market_id: u8) -> PathBuf {
    data_dir.join(format!("market-{market_id}.json"))
}

/// Convert an inclusive ADNL `(before_lt, hash)` cursor (or legacy skip bound)
/// into an exclusive HTTP `before_lt`. Fails closed on overflow instead of
/// silently returning `None`, which would restart backfill from the newest tip.
fn effective_http_before_lt(
    before_lt: Option<u64>,
    has_backfill_hash: bool,
    legacy_skip_lt: Option<u64>,
) -> CoreResult<Option<u64>> {
    if let Some(bound) = legacy_skip_lt {
        return Ok(Some(bound));
    }
    if !has_backfill_hash {
        return Ok(before_lt);
    }
    match before_lt {
        None => Ok(None),
        Some(lt) => match lt.checked_add(1) {
            Some(next) if next <= i64::MAX as u64 => Ok(Some(next)),
            _ => Err(CoreError::invalid(format!(
                "inclusive ADNL backfill cursor {lt} cannot be converted to exclusive HTTP before_lt"
            ))),
        },
    }
}

fn compute_etag_from_bytes(body: &[u8]) -> String {
    let digest = Sha256::digest(body);
    format!("\"{}\"", hex::encode(digest))
}

/// One timestamped historical price observation parsed from a TonAPI
/// `rates/chart` response.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct HistoricalPricePoint {
    pub timestamp_sec: u64,
    pub price: f64,
}

fn json_u64(value: &serde_json::Value) -> Option<u64> {
    match value {
        serde_json::Value::Number(n) => {
            if let Some(v) = n.as_u64() {
                return Some(v);
            }
            let f = n.as_f64()?;
            if f.is_finite() && f >= 0.0 && f.fract() == 0.0 && f <= u64::MAX as f64 {
                Some(f as u64)
            } else {
                None
            }
        }
        serde_json::Value::String(s) => {
            let s = s.trim();
            if let Ok(v) = s.parse::<u64>() {
                return Some(v);
            }
            let f = s.parse::<f64>().ok()?;
            if f.is_finite() && f >= 0.0 && f.fract() == 0.0 && f <= u64::MAX as f64 {
                Some(f as u64)
            } else {
                None
            }
        }
        _ => None,
    }
}

fn json_f64(value: &serde_json::Value) -> Option<f64> {
    match value {
        serde_json::Value::Number(n) => n.as_f64(),
        serde_json::Value::String(s) => s.trim().parse::<f64>().ok(),
        _ => None,
    }
}

/// Parses a Binance public `/api/v3/klines` response (array of arrays) into
/// real OHLCV [`Candle`] values. Each kline row carries millisecond open time,
/// open/high/low/close, base volume, quote volume, and trade count.
pub fn parse_binance_klines(body: impl AsRef<[u8]>) -> CoreResult<Vec<Candle>> {
    let value: serde_json::Value = serde_json::from_slice(body.as_ref())
        .map_err(|e| CoreError::Json(format!("failed to parse Binance klines: {e}")))?;
    let rows = value.as_array().ok_or_else(|| {
        CoreError::Json("Binance klines response must be a JSON array".to_string())
    })?;
    let mut candles = Vec::with_capacity(rows.len());
    for (idx, row) in rows.iter().enumerate() {
        let arr = row.as_array().ok_or_else(|| {
            CoreError::Json(format!("Binance kline row {idx} is not an array"))
        })?;
        if arr.len() < 8 {
            return Err(CoreError::Json(format!(
                "Binance kline row {idx} has fewer than 8 fields"
            )));
        }
        let open_ms = json_u64(&arr[0]).filter(|v| *v > 0).ok_or_else(|| {
            CoreError::Json(format!("Binance kline row {idx} has invalid open time"))
        })?;
        let open_time = open_ms / 1_000;
        if open_time == 0 {
            return Err(CoreError::Json(format!(
                "Binance kline row {idx} open time is not in milliseconds"
            )));
        }
        let parse_price = |field: usize, label: &str| -> CoreResult<f64> {
            json_f64(&arr[field])
                .filter(|v| v.is_finite() && *v > 0.0)
                .ok_or_else(|| {
                    CoreError::Json(format!(
                        "Binance kline row {idx} has invalid {label}"
                    ))
                })
        };
        let open = parse_price(1, "open")?;
        let high = parse_price(2, "high")?;
        let low = parse_price(3, "low")?;
        let close = parse_price(4, "close")?;
        let volume_base = json_f64(&arr[5])
            .filter(|v| v.is_finite() && *v >= 0.0)
            .ok_or_else(|| {
                CoreError::Json(format!("Binance kline row {idx} has invalid base volume"))
            })?;
        let volume_quote = json_f64(&arr[7])
            .filter(|v| v.is_finite() && *v >= 0.0)
            .ok_or_else(|| {
                CoreError::Json(format!("Binance kline row {idx} has invalid quote volume"))
            })?;
        if high < open
            || high < close
            || high < low
            || low > open
            || low > close
            || low <= 0.0
        {
            return Err(CoreError::Json(format!(
                "Binance kline row {idx} has inconsistent OHLC"
            )));
        }
        let trade_count = arr.get(8).and_then(json_u64).unwrap_or(0);
        candles.push(Candle {
            open_time,
            open,
            high,
            low,
            close,
            volume_quote,
            volume_base,
            trade_count,
            buy_count: 0,
            sell_count: 0,
        });
    }
    candles.sort_by_key(|c| c.open_time);
    Ok(candles)
}

/// Parses a TonAPI `/v2/rates/chart` response (`{"points": [[ts, price], ...]}`)
/// into finite, positive price observations sorted by timestamp. Malformed
/// individual points are skipped rather than turned into synthetic prices.
pub fn parse_tonapi_rates_chart(
    body: impl AsRef<[u8]>,
) -> CoreResult<Vec<HistoricalPricePoint>> {
    let value: serde_json::Value = serde_json::from_slice(body.as_ref())
        .map_err(|e| CoreError::Json(format!("failed to parse TonAPI rates chart: {e}")))?;
    let points_value = match &value {
        serde_json::Value::Object(map) => map.get("points").ok_or_else(|| {
            CoreError::Json("TonAPI rates chart response is missing points".to_string())
        })?,
        serde_json::Value::Array(_) => &value,
        _ => {
            return Err(CoreError::Json(
                "TonAPI rates chart response must be an object or array".to_string(),
            ))
        }
    };
    let points = points_value.as_array().ok_or_else(|| {
        CoreError::Json("TonAPI rates chart points must be an array".to_string())
    })?;
    let mut out = Vec::with_capacity(points.len());
    for point in points {
        let serde_json::Value::Array(pair) = point else {
            continue;
        };
        if pair.len() < 2 {
            continue;
        }
        let Some(timestamp_sec) = json_u64(&pair[0]).filter(|ts| *ts > 0) else {
            continue;
        };
        let Some(price) = json_f64(&pair[1]).filter(|p| p.is_finite() && *p > 0.0) else {
            continue;
        };
        out.push(HistoricalPricePoint {
            timestamp_sec,
            price,
        });
    }
    out.sort_by_key(|p| p.timestamp_sec);
    Ok(out)
}

/// Parses an OKX `/api/v5/market/candles` response (`data` rows of
/// `[ts_ms, o, h, l, c, vol, volCcy, volCcyQuote, confirm]`) into real OHLCV
/// [`Candle`] values sorted ascending by open time, validating OHLC strictly.
pub fn parse_okx_candles(body: impl AsRef<[u8]>) -> CoreResult<Vec<Candle>> {
    let value: serde_json::Value = serde_json::from_slice(body.as_ref())
        .map_err(|e| CoreError::Json(format!("failed to parse OKX candles: {e}")))?;
    let obj = value.as_object().ok_or_else(|| {
        CoreError::Json("OKX candles response must be a JSON object".to_string())
    })?;
    if let Some(code) = obj.get("code") {
        let ok = match code {
            serde_json::Value::String(text) => text.trim() == "0",
            serde_json::Value::Number(number) => number.as_u64() == Some(0),
            _ => false,
        };
        if !ok {
            let msg = obj.get("msg").and_then(|v| v.as_str()).unwrap_or("");
            return Err(CoreError::Json(format!(
                "OKX candles response error code {code}: {msg}"
            )));
        }
    }
    let rows = obj
        .get("data")
        .and_then(|value| value.as_array())
        .ok_or_else(|| CoreError::Json("OKX candles response is missing data".to_string()))?;
    let mut candles = Vec::with_capacity(rows.len());
    for (idx, row) in rows.iter().enumerate() {
        let arr = row.as_array().ok_or_else(|| {
            CoreError::Json(format!("OKX candle row {idx} is not an array"))
        })?;
        if arr.len() < 9 {
            return Err(CoreError::Json(format!(
                "OKX candle row {idx} has fewer than 9 fields"
            )));
        }
        let open_ms = json_u64(&arr[0])
            .filter(|value| *value >= 1_000)
            .ok_or_else(|| {
                CoreError::Json(format!("OKX candle row {idx} has invalid open time"))
            })?;
        let open_time = open_ms / 1_000;
        if open_time == 0 {
            return Err(CoreError::Json(format!(
                "OKX candle row {idx} open time is not in milliseconds"
            )));
        }
        let parse_price = |field: usize, label: &str| -> CoreResult<f64> {
            json_f64(&arr[field])
                .filter(|value| value.is_finite() && *value > 0.0)
                .ok_or_else(|| {
                    CoreError::Json(format!("OKX candle row {idx} has invalid {label}"))
                })
        };
        let open = parse_price(1, "open")?;
        let high = parse_price(2, "high")?;
        let low = parse_price(3, "low")?;
        let close = parse_price(4, "close")?;
        if high < open
            || high < close
            || high < low
            || low > open
            || low > close
            || low <= 0.0
        {
            return Err(CoreError::Json(format!(
                "OKX candle row {idx} has inconsistent OHLC"
            )));
        }
        let parse_volume = |field: usize, label: &str| -> CoreResult<f64> {
            json_f64(&arr[field])
                .filter(|value| value.is_finite() && *value >= 0.0)
                .ok_or_else(|| {
                    CoreError::Json(format!("OKX candle row {idx} has invalid {label}"))
                })
        };
        let volume_base = parse_volume(5, "base volume")?;
        let vol_ccy = parse_volume(6, "volCcy")?;
        let vol_ccy_quote = parse_volume(7, "volCcyQuote")?;
        // For spot markets OKX reports quote-currency volume in `volCcy`;
        // `volCcyQuote` is populated for derivatives, so accept either.
        let volume_quote = if vol_ccy > 0.0 { vol_ccy } else { vol_ccy_quote };
        candles.push(Candle {
            open_time,
            open,
            high,
            low,
            close,
            volume_quote,
            volume_base,
            trade_count: 0,
            buy_count: 0,
            sell_count: 0,
        });
    }
    candles.sort_by_key(|candle| candle.open_time);
    Ok(candles)
}

/// Parses a DeFiLlama `/chart/{coin}` response
/// (`{"coins":{"<coin>":{"prices":[{"timestamp":..,"price":..}]}}}`) into
/// finite positive price observations sorted ascending by timestamp.
pub fn parse_defillama_chart(
    body: impl AsRef<[u8]>,
) -> CoreResult<Vec<HistoricalPricePoint>> {
    let value: serde_json::Value = serde_json::from_slice(body.as_ref())
        .map_err(|e| CoreError::Json(format!("failed to parse DeFiLlama chart: {e}")))?;
    let coins = value
        .get("coins")
        .and_then(|value| value.as_object())
        .ok_or_else(|| {
            CoreError::Json("DeFiLlama chart response is missing coins".to_string())
        })?;
    let coin = coins.values().next().ok_or_else(|| {
        CoreError::Json("DeFiLlama chart response has no coin series".to_string())
    })?;
    let prices = coin
        .get("prices")
        .and_then(|value| value.as_array())
        .ok_or_else(|| {
            CoreError::Json("DeFiLlama chart coin is missing prices".to_string())
        })?;
    let mut out = Vec::with_capacity(prices.len());
    for entry in prices {
        let Some(obj) = entry.as_object() else {
            continue;
        };
        let Some(timestamp_sec) = obj
            .get("timestamp")
            .and_then(json_u64)
            .filter(|timestamp| *timestamp > 0)
        else {
            continue;
        };
        let Some(price) = obj
            .get("price")
            .and_then(json_f64)
            .filter(|price| price.is_finite() && *price > 0.0)
        else {
            continue;
        };
        out.push(HistoricalPricePoint {
            timestamp_sec,
            price,
        });
    }
    out.sort_by_key(|point| point.timestamp_sec);
    Ok(out)
}

/// Derives clean sparse `1h` or `1d` OHLC candles from timestamped price
/// observations. Each bucket's open/close are the first/last observed prices
/// and high/low are the observed extremes; no prices are interpolated or
/// fabricated.
pub fn derive_ohlcv_candles(points: &[HistoricalPricePoint], tf: Timeframe) -> Vec<Candle> {
    if tf != Timeframe::H1 && tf != Timeframe::D1 {
        return Vec::new();
    }
    struct Acc {
        open: f64,
        high: f64,
        low: f64,
        close: f64,
    }
    let mut ordered: Vec<&HistoricalPricePoint> = points
        .iter()
        .filter(|p| {
            p.timestamp_sec > 0 && p.price.is_finite() && p.price > 0.0
        })
        .collect();
    ordered.sort_by_key(|p| p.timestamp_sec);
    let mut groups: BTreeMap<u64, Acc> = BTreeMap::new();
    for p in ordered {
        let bucket = tf.bucket_start(p.timestamp_sec);
        if bucket == 0 {
            continue;
        }
        match groups.get_mut(&bucket) {
            Some(acc) => {
                acc.high = acc.high.max(p.price);
                acc.low = acc.low.min(p.price);
                acc.close = p.price;
            }
            None => {
                groups.insert(
                    bucket,
                    Acc {
                        open: p.price,
                        high: p.price,
                        low: p.price,
                        close: p.price,
                    },
                );
            }
        }
    }
    groups
        .into_iter()
        .map(|(open_time, acc)| Candle {
            open_time,
            open: acc.open,
            high: acc.high,
            low: acc.low,
            close: acc.close,
            volume_quote: 0.0,
            volume_base: 0.0,
            trade_count: 0,
            buy_count: 0,
            sell_count: 0,
        })
        .collect()
}

/// Derives sparse OHLC candles for a cross-rate (e.g. `tsTON/GRAM`) from two
/// USD price series. Both series are mapped to UTC buckets with their last
/// observed price per bucket, then intersected strictly by exact bucket key;
/// any bucket missing either leg is skipped (never divided against a
/// misaligned timestamp). Each resulting ratio point is bucketed into a sparse
/// [`Candle`].
pub fn derive_cross_rate_candles(
    base_usd_points: &[HistoricalPricePoint],
    quote_usd_points: &[HistoricalPricePoint],
    tf: Timeframe,
) -> Vec<Candle> {
    if tf != Timeframe::H1 && tf != Timeframe::D1 {
        return Vec::new();
    }
    let base_buckets = last_price_per_bucket(base_usd_points, tf);
    let quote_buckets = last_price_per_bucket(quote_usd_points, tf);
    let mut ratios = Vec::new();
    for (bucket, base_price) in &base_buckets {
        let Some(quote_price) = quote_buckets.get(bucket) else {
            continue;
        };
        if !base_price.is_finite()
            || *base_price <= 0.0
            || !quote_price.is_finite()
            || *quote_price <= 0.0
        {
            continue;
        }
        let ratio = *base_price / *quote_price;
        if ratio.is_finite() && ratio > 0.0 {
            ratios.push(HistoricalPricePoint {
                timestamp_sec: *bucket,
                price: ratio,
            });
        }
    }
    derive_ohlcv_candles(&ratios, tf)
}

fn last_price_per_bucket(points: &[HistoricalPricePoint], tf: Timeframe) -> BTreeMap<u64, f64> {
    let mut ordered: Vec<&HistoricalPricePoint> = points
        .iter()
        .filter(|point| {
            point.timestamp_sec > 0 && point.price.is_finite() && point.price > 0.0
        })
        .collect();
    ordered.sort_by_key(|point| point.timestamp_sec);
    let mut out = BTreeMap::new();
    for point in ordered {
        let bucket = tf.bucket_start(point.timestamp_sec);
        if bucket > 0 {
            out.insert(bucket, point.price);
        }
    }
    out
}

/// Maximum delay between ADNL pool initialization retry attempts.
const MAX_ADNL_INIT_BACKOFF_SECS: u64 = 300;

/// Bounded exponential backoff for repeated ADNL liteserver pool
/// initialization failures: starts at `sync_period`, doubles per consecutive
/// failure, and is capped at [`MAX_ADNL_INIT_BACKOFF_SECS`].
fn adnl_init_backoff_delay(sync_period: Duration, failures: u32) -> Duration {
    let base_secs = sync_period.as_secs().max(1);
    let shift = failures.saturating_sub(1).min(10);
    let delay_secs = base_secs
        .saturating_mul(1u64 << shift)
        .min(MAX_ADNL_INIT_BACKOFF_SECS);
    Duration::from_secs(delay_secs)
}

/// Per-minute backfill page budget shared across all five markets.
struct BackfillBudget {
    window_start: Instant,
    pages_used: usize,
    limit: usize,
}

impl BackfillBudget {
    fn new() -> Self {
        Self::with_limit(MAX_BACKFILL_PAGES_PER_MINUTE)
    }

    fn with_limit(limit: usize) -> Self {
        Self {
            window_start: Instant::now(),
            pages_used: 0,
            limit,
        }
    }

    fn refill(&mut self, now: Instant) {
        if now.saturating_duration_since(self.window_start) >= Duration::from_secs(60) {
            self.window_start = now;
            self.pages_used = 0;
        }
    }

    fn remaining(&mut self) -> usize {
        self.refill(Instant::now());
        self.limit.saturating_sub(self.pages_used)
    }

    fn record(&mut self, pages: usize) {
        self.refill(Instant::now());
        self.pages_used = self.pages_used.saturating_add(pages).min(self.limit);
    }
}

async fn fetch_seed_json<T: HttpTransport + ?Sized>(
    transport: &T,
    url: String,
    tonapi_api_key: Option<&str>,
) -> CoreResult<Vec<u8>> {
    let mut request =
        HttpRequest::get(url, DEFAULT_TIMEOUT_MS).header("accept", "application/json");
    if let Some(key) = tonapi_api_key.map(str::trim).filter(|k| !k.is_empty()) {
        request = request.header("authorization", format!("Bearer {key}"));
    }
    let response = transport.send(request).await?;
    if response.status == 429 {
        return Err(CoreError::RateLimited {
            retry_after_sec: 1,
        });
    }
    if response.status != 200 {
        return Err(CoreError::Http(format!(
            "historical seed request returned HTTP {}",
            response.status
        )));
    }
    Ok(response.body)
}

fn defillama_chart_url(master: &str, tf: Timeframe, now_sec: u64) -> Option<String> {
    let (period, span) = match tf {
        Timeframe::D1 => ("1d", 365u64),
        Timeframe::H1 => ("1h", 500u64),
        _ => return None,
    };
    let start = now_sec.saturating_sub(span.saturating_mul(tf.seconds()));
    Some(format!(
        "{DEFILLAMA_CHART_BASE_URL}/ton:{master}?start={start}&span={span}&period={period}"
    ))
}

async fn fetch_defillama_series<T: HttpTransport + ?Sized>(
    transport: &T,
    master: &str,
    tf: Timeframe,
    now_sec: u64,
) -> CoreResult<Vec<HistoricalPricePoint>> {
    let Some(url) = defillama_chart_url(master, tf, now_sec) else {
        return Err(CoreError::invalid(format!(
            "unsupported DeFiLlama timeframe {tf}"
        )));
    };
    let body = fetch_seed_json(transport, url, None).await?;
    parse_defillama_chart(&body)
}

async fn fetch_gram_series_cached<T: HttpTransport + ?Sized>(
    transport: &T,
    cache: &mut HashMap<Timeframe, Option<Vec<HistoricalPricePoint>>>,
    tf: Timeframe,
    now_sec: u64,
) -> Option<Vec<HistoricalPricePoint>> {
    if let Some(cached) = cache.get(&tf) {
        return cached.clone();
    }
    let fetched = match fetch_defillama_series(transport, GRAM_MASTER, tf, now_sec).await {
        Ok(points) => Some(points),
        Err(err) => {
            log_warn(
                "aegis-indexer",
                &format!(
                    "ohlcv DeFiLlama GRAM/USD {} fallback fetch failed: {err}",
                    tf.as_str()
                ),
            );
            None
        }
    };
    cache.insert(tf, fetched.clone());
    fetched
}

/// Cloneable background-seeding target sharing the runtime's market storage
/// and dirty bitmask (used to spawn a non-blocking seeder task).
#[derive(Clone)]
struct OhlcvSeedContext {
    config: OhlcvRuntimeConfig,
    markets: Arc<RwLock<Vec<OhlcvAggregator>>>,
    dirty: Arc<AtomicU64>,
    revision: Arc<AtomicU64>,
}

impl OhlcvSeedContext {
    fn mark_dirty(&self, market_id: u16) {
        self.revision.fetch_add(1, Ordering::Release);
        if (market_id as usize) < 64 {
            self.dirty.fetch_or(1u64 << market_id, Ordering::SeqCst);
        }
    }

    fn daily_is_sparse(&self, market_id: u16) -> bool {
        let markets = self.markets.read().unwrap_or_else(|e| e.into_inner());
        markets
            .iter()
            .find(|agg| u16::from(agg.market().market_id) == market_id)
            .map(|agg| agg.daily_horizon_count() < SEED_SPARSE_DAILY_THRESHOLD)
            .unwrap_or(false)
    }

    fn hourly_is_sparse(&self, market_id: u16) -> bool {
        let markets = self.markets.read().unwrap_or_else(|e| e.into_inner());
        markets
            .iter()
            .find(|agg| u16::from(agg.market().market_id) == market_id)
            .map(|agg| agg.hourly_horizon_count() < SEED_SPARSE_HOURLY_THRESHOLD)
            .unwrap_or(false)
    }

    #[cfg(test)]
    fn is_sparse(&self, market_id: u16) -> bool {
        self.daily_is_sparse(market_id) || self.hourly_is_sparse(market_id)
    }

    fn history_tier_is_sparse(&self, market_id: u16, tf: Timeframe) -> bool {
        match tf {
            Timeframe::D1 => self.daily_is_sparse(market_id),
            Timeframe::H1 => self.hourly_is_sparse(market_id),
            _ => true,
        }
    }

    fn daily_horizon_count(&self, market_id: u16) -> usize {
        let markets = self.markets.read().unwrap_or_else(|e| e.into_inner());
        markets
            .iter()
            .find(|agg| u16::from(agg.market().market_id) == market_id)
            .map(|agg| agg.daily_horizon_count())
            .unwrap_or(0)
    }

    /// Market 0 (`GRAM/USDT`) needs a full-year DeFiLlama top-up while its
    /// daily horizon count is at or above [`SEED_SPARSE_DAILY_THRESHOLD`] and
    /// still below [`SEED_FULL_YEAR_DAILY_THRESHOLD`] (e.g. Binance's 177-day
    /// listing window), including an existing checkpoint with exactly
    /// [`SEED_SPARSE_DAILY_THRESHOLD`] daily buckets. Once it reaches 300 days
    /// no HTTP is issued.
    fn needs_market_zero_full_year_topup(&self) -> bool {
        self.horizon_needs_full_year_topup(0u16)
    }

    /// True while any pool is sparse or Market 0 still needs its full-year
    /// daily history topped up.
    fn needs_seed_pass(&self) -> bool {
        self.any_sparse() || self.needs_market_zero_full_year_topup()
    }

    fn apply_seeded_candles(
        &self,
        market_id: u16,
        tf: Timeframe,
        candles: Vec<Candle>,
        now_sec: u64,
    ) -> usize {
        let current_bucket = tf.bucket_start(now_sec);
        let mut inserted = 0usize;
        {
            let mut markets = self.markets.write().unwrap_or_else(|e| e.into_inner());
            let Some(aggregator) = markets
                .iter_mut()
                .find(|agg| u16::from(agg.market().market_id) == market_id)
            else {
                return 0;
            };
            for candle in candles {
                // Only strictly older, missing history buckets are seeded so
                // the current/incomplete live bucket and newer L1 data win.
                if tf.bucket_start(candle.open_time) >= current_bucket {
                    continue;
                }
                if aggregator.seed_historical_candle(tf, candle) {
                    inserted += 1;
                }
            }
        }
        if inserted > 0 {
            self.mark_dirty(market_id);
        }
        inserted
    }

    fn any_sparse(&self) -> bool {
        let markets = self.markets.read().unwrap_or_else(|e| e.into_inner());
        markets.iter().any(|agg| {
            agg.daily_horizon_count() < SEED_SPARSE_DAILY_THRESHOLD
                || agg.hourly_horizon_count() < SEED_SPARSE_HOURLY_THRESHOLD
        })
    }

    async fn top_up_market_zero_daily_from_defillama<T: HttpTransport + ?Sized>(
        &self,
        transport: &T,
        now_sec: u64,
    ) -> usize {
        match fetch_defillama_series(transport, GRAM_MASTER, Timeframe::D1, now_sec).await {
            Ok(points) => {
                let candles = derive_ohlcv_candles(&points, Timeframe::D1);
                self.apply_seeded_candles(0u16, Timeframe::D1, candles, now_sec)
            }
            Err(err) => {
                log_warn(
                    "aegis-indexer",
                    &format!(
                        "ohlcv DeFiLlama GRAM/USD full-year top-up failed for market 0 {}: {err}",
                        Timeframe::D1.as_str()
                    ),
                );
                0
            }
        }
    }

    fn horizon_needs_full_year_topup(&self, market_id: u16) -> bool {
        let count = self.daily_horizon_count(market_id);
        (SEED_SPARSE_DAILY_THRESHOLD..SEED_FULL_YEAR_DAILY_THRESHOLD).contains(&count)
    }

    async fn seed_market_zero_timeframe<T: HttpTransport + ?Sized>(
        &self,
        transport: &T,
        tf: Timeframe,
        now_sec: u64,
    ) -> usize {
        let market_id = 0u16;
        let (interval, limit) = match tf {
            Timeframe::D1 => ("1d", "365"),
            Timeframe::H1 => ("1h", "720"),
            _ => return 0,
        };
        let binance_url = format!(
            "{BINANCE_KLINES_URL}?symbol=GRAMUSDT&interval={interval}&limit={limit}"
        );
        let mut inserted = 0usize;
        match fetch_seed_json(transport, binance_url, None).await {
            Ok(body) => match parse_binance_klines(&body) {
                Ok(candles) if !candles.is_empty() => {
                    inserted += self.apply_seeded_candles(market_id, tf, candles, now_sec);
                    if self.history_tier_is_sparse(market_id, tf) {
                        log_warn(
                            "aegis-indexer",
                            &format!(
                                "ohlcv Binance seed remains sparse for market {market_id} {}; trying OKX fallback",
                                tf.as_str()
                            ),
                        );
                    } else {
                        if tf == Timeframe::D1 && self.horizon_needs_full_year_topup(market_id) {
                            inserted += self
                                .top_up_market_zero_daily_from_defillama(transport, now_sec)
                                .await;
                        }
                        return inserted;
                    }
                }
                Ok(_) => log_warn(
                    "aegis-indexer",
                    &format!(
                        "ohlcv Binance kline seed returned no candles for market {market_id} {}; trying OKX fallback",
                        tf.as_str()
                    ),
                ),
                Err(err) => log_warn(
                    "aegis-indexer",
                    &format!(
                        "ohlcv Binance kline seed parse failed for market {market_id} {}: {err}; trying OKX fallback",
                        tf.as_str()
                    ),
                ),
            },
            Err(err) => log_warn(
                "aegis-indexer",
                &format!(
                    "ohlcv Binance kline seed fetch failed for market {market_id} {}: {err}; trying OKX fallback",
                    tf.as_str()
                ),
            ),
        }

        let (bar, okx_limit) = match tf {
            Timeframe::D1 => ("1D", "300"),
            Timeframe::H1 => ("1H", "300"),
            _ => return inserted,
        };
        let okx_url =
            format!("{OKX_CANDLES_URL}?instId=GRAM-USDT&bar={bar}&limit={okx_limit}");
        match fetch_seed_json(transport, okx_url, None).await {
            Ok(body) => match parse_okx_candles(&body) {
                Ok(candles) if !candles.is_empty() => {
                    inserted += self.apply_seeded_candles(market_id, tf, candles, now_sec);
                    if self.history_tier_is_sparse(market_id, tf) {
                        log_warn(
                            "aegis-indexer",
                            &format!(
                                "ohlcv OKX seed remains sparse for market {market_id} {}; trying DeFiLlama fallback",
                                tf.as_str()
                            ),
                        );
                    } else {
                        if tf == Timeframe::D1 && self.horizon_needs_full_year_topup(market_id) {
                            inserted += self
                                .top_up_market_zero_daily_from_defillama(transport, now_sec)
                                .await;
                        }
                        return inserted;
                    }
                }
                Ok(_) => log_warn(
                    "aegis-indexer",
                    &format!(
                        "ohlcv OKX candle seed returned no candles for market {market_id} {}; trying DeFiLlama fallback",
                        tf.as_str()
                    ),
                ),
                Err(err) => log_warn(
                    "aegis-indexer",
                    &format!(
                        "ohlcv OKX candle seed parse failed for market {market_id} {}: {err}; trying DeFiLlama fallback",
                        tf.as_str()
                    ),
                ),
            },
            Err(err) => log_warn(
                "aegis-indexer",
                &format!(
                    "ohlcv OKX candle seed fetch failed for market {market_id} {}: {err}; trying DeFiLlama fallback",
                    tf.as_str()
                ),
            ),
        }

        match fetch_defillama_series(transport, GRAM_MASTER, tf, now_sec).await {
            Ok(points) => {
                let candles = derive_ohlcv_candles(&points, tf);
                inserted += self.apply_seeded_candles(market_id, tf, candles, now_sec);
                inserted
            }
            Err(err) => {
                log_warn(
                    "aegis-indexer",
                    &format!(
                        "ohlcv DeFiLlama GRAM/USD seed fetch failed for market {market_id} {}: {err}",
                        tf.as_str()
                    ),
                );
                inserted
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn seed_alt_market_timeframe<T: HttpTransport + ?Sized>(
        &self,
        transport: &T,
        market_u8: u8,
        token: &str,
        tf: Timeframe,
        now_sec: u64,
        tonapi_rate_limited: &mut bool,
        gram_cache: &mut HashMap<Timeframe, Option<Vec<HistoricalPricePoint>>>,
    ) -> usize {
        let market_id = u16::from(market_u8);
        let mut inserted = 0usize;
        if !*tonapi_rate_limited {
            let currency = if matches!(market_u8, 2 | 4) {
                "ton"
            } else {
                "usd"
            };
            let window_sec = match tf {
                Timeframe::D1 => 365u64 * 86_400,
                Timeframe::H1 => 30u64 * 86_400,
                _ => return 0,
            };
            let start_date = now_sec.saturating_sub(window_sec);
            let url = format!(
                "{TONAPI_RATES_CHART_URL}?token={token}&currency={currency}&start_date={start_date}&end_date={now_sec}"
            );
            match fetch_seed_json(transport, url, self.config.api_key.as_deref()).await {
                Ok(body) => match parse_tonapi_rates_chart(&body) {
                    Ok(points) => {
                        let candles = derive_ohlcv_candles(&points, tf);
                        inserted += self.apply_seeded_candles(market_id, tf, candles, now_sec);
                        if !self.history_tier_is_sparse(market_id, tf) {
                            return inserted;
                        }
                        log_warn(
                            "aegis-indexer",
                            &format!(
                                "ohlcv TonAPI chart seed remains sparse for market {market_id} {}; trying DeFiLlama fallback",
                                tf.as_str()
                            ),
                        );
                    }
                    Err(err) => log_warn(
                        "aegis-indexer",
                        &format!(
                            "ohlcv TonAPI chart seed parse failed for market {market_id} {}: {err}; trying DeFiLlama fallback",
                            tf.as_str()
                        ),
                    ),
                },
                Err(CoreError::RateLimited { .. }) => {
                    *tonapi_rate_limited = true;
                    log_warn(
                        "aegis-indexer",
                        "ohlcv TonAPI chart rate limited (HTTP 429); skipping TonAPI for remaining pools in this seeding pass",
                    );
                }
                Err(err) => log_warn(
                    "aegis-indexer",
                    &format!(
                        "ohlcv TonAPI chart seed fetch failed for market {market_id} {}: {err}; trying DeFiLlama fallback",
                        tf.as_str()
                    ),
                ),
            }
        }

        let base_points = match fetch_defillama_series(transport, token, tf, now_sec).await {
            Ok(points) => points,
            Err(err) => {
                log_warn(
                    "aegis-indexer",
                    &format!(
                        "ohlcv DeFiLlama base seed fetch failed for market {market_id} {}: {err}",
                        tf.as_str()
                    ),
                );
                return inserted;
            }
        };
        if matches!(market_u8, 1 | 3) {
            let candles = derive_ohlcv_candles(&base_points, tf);
            return inserted + self.apply_seeded_candles(market_id, tf, candles, now_sec);
        }
        let Some(gram_points) = fetch_gram_series_cached(transport, gram_cache, tf, now_sec).await
        else {
            return inserted;
        };
        let candles = derive_cross_rate_candles(&base_points, &gram_points, tf);
        inserted + self.apply_seeded_candles(market_id, tf, candles, now_sec)
    }

    /// Best-effort one-shot horizon seeder. Every pool is skipped unless its
    /// `daily_horizon_count()` is below [`SEED_SPARSE_DAILY_THRESHOLD`].
    /// Cascades across Binance -> OKX -> DeFiLlama for GRAM/USDT and
    /// TonAPI -> DeFiLlama (with cross-rate alignment for GRAM-quoted pools)
    /// for tsTON/STON markets. Network/parse failures are logged and never
    /// fail the indexer.
    async fn seed_long_horizon_if_sparse<T: HttpTransport + ?Sized>(
        &self,
        transport: &T,
        now_sec: u64,
    ) -> usize {
        if !self.config.seed_history {
            return 0;
        }
        let mut seeded_total = 0usize;
        let mut tonapi_rate_limited = false;
        let mut gram_cache: HashMap<Timeframe, Option<Vec<HistoricalPricePoint>>> = HashMap::new();
        for pool in canonical_pools() {
            let market_id = u16::from(pool.market_id);
            let daily_sparse = self.daily_is_sparse(market_id);
            let hourly_sparse = self.hourly_is_sparse(market_id);
            if pool.market_id == 0 {
                if daily_sparse {
                    seeded_total += self
                        .seed_market_zero_timeframe(transport, Timeframe::D1, now_sec)
                        .await;
                } else if self.horizon_needs_full_year_topup(market_id) {
                    // Existing Market 0 checkpoints (e.g. Binance's 177-day
                    // window) still need missing older days filled from DeFiLlama.
                    seeded_total +=
                        self.top_up_market_zero_daily_from_defillama(transport, now_sec).await;
                }
                if hourly_sparse {
                    seeded_total += self
                        .seed_market_zero_timeframe(transport, Timeframe::H1, now_sec)
                        .await;
                }
            } else {
                if !daily_sparse && !hourly_sparse {
                    continue;
                }
                let Some(token) = base_token_master(pool.market_id) else {
                    continue;
                };
                if daily_sparse {
                    seeded_total += self
                        .seed_alt_market_timeframe(
                            transport,
                            pool.market_id,
                            token,
                            Timeframe::D1,
                            now_sec,
                            &mut tonapi_rate_limited,
                            &mut gram_cache,
                        )
                        .await;
                }
                if hourly_sparse {
                    seeded_total += self
                        .seed_alt_market_timeframe(
                            transport,
                            pool.market_id,
                            token,
                            Timeframe::H1,
                            now_sec,
                            &mut tonapi_rate_limited,
                            &mut gram_cache,
                        )
                        .await;
                }
            }
        }
        seeded_total
    }
}

fn spawn_horizon_seeder(seed_ctx: OhlcvSeedContext) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let transport = UreqHttpTransport;
        let seeded = seed_ctx
            .seed_long_horizon_if_sparse(&transport, system_now_sec())
            .await;
        if seeded > 0 {
            log_info(
                "aegis-indexer",
                &format!("ohlcv seeded {seeded} historical horizon candles"),
            );
        }
    })
}

/// Lightweight `LiteClientTrait` adapter around `Arc<LiteClientPool>` so
/// `OhlcvRuntime` can either share a caller-owned mainnet pool or own its own.
struct SharedLitePool(Arc<LiteClientPool>);

impl SharedLitePool {
    fn close_all(&self) {
        self.0.close_all();
    }
}

#[async_trait::async_trait]
impl LiteClientTrait for SharedLitePool {
    async fn get_time(&self) -> CoreResult<u32> {
        self.0.get_time().await
    }

    async fn get_masterchain_info(&self) -> CoreResult<MasterchainInfo> {
        self.0.get_masterchain_info().await
    }

    async fn get_account_state(
        &self,
        block: &BlockIdExt,
        account: &TonAddress,
    ) -> CoreResult<VerifiedAccountState> {
        self.0.get_account_state(block, account).await
    }

    async fn get_transactions(
        &self,
        account: &TonAddress,
        count: u32,
        lt: u64,
        hash: [u8; 32],
    ) -> CoreResult<LiteTxResult> {
        self.0.get_transactions(account, count, lt, hash).await
    }

    async fn send_message(&self, body_boc: &[u8]) -> CoreResult<i32> {
        self.0.send_message(body_boc).await
    }

    async fn run_smc_method(
        &self,
        block: &BlockIdExt,
        account: &TonAddress,
        method_id: i64,
        params_boc: &[u8],
    ) -> CoreResult<GetMethodResult> {
        self.0
            .run_smc_method(block, account, method_id, params_boc)
            .await
    }
}

/// Shared OHLCV runtime attached to the indexer daemon and HTTP server state.
pub struct OhlcvRuntime {
    config: OhlcvRuntimeConfig,
    markets: Arc<RwLock<Vec<OhlcvAggregator>>>,
    /// Monotonic revision bumped on every OHLCV mutation/seed/load so cached
    /// responses and ETags are invalidated without scanning the markets.
    revision: Arc<AtomicU64>,
    /// Bitmask of markets with in-memory mutations not yet checkpointed.
    dirty: Arc<AtomicU64>,
    /// Bounded response/ETag cache keyed by revision, market, timeframe, limit.
    response_cache: StdMutex<OhlcvResponseCache>,
    /// Optional caller-owned mainnet liteserver pool reused instead of dialing
    /// a second duplicate pool.
    shared_mainnet_pool: Option<Arc<LiteClientPool>>,
    /// Test-only delay injected into the blocking checkpoint writer so tests
    /// can verify the markets lock is released before disk I/O starts.
    #[cfg(test)]
    checkpoint_test_delay_ms: Arc<AtomicU64>,
}

impl fmt::Debug for OhlcvRuntime {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OhlcvRuntime")
            .field("config", &self.config)
            .field("dirty", &self.dirty.load(Ordering::SeqCst))
            .field("shared_mainnet_pool", &self.shared_mainnet_pool.is_some())
            .finish_non_exhaustive()
    }
}

/// Builds the OHLCV-owned ADNL pool config. Failover attempts scale with the
/// configured mainnet liteserver count (clamped to 5..=64) so the pool can
/// rotate through unhealthy peers within a single sync cycle, while the ADNL
/// connect/handshake timeouts are clamped to the query timeout budget.
fn ohlcv_lite_pool_config(
    global_config: &GlobalConfig,
    adnl_max_connections: usize,
    adnl_timeout_ms: u64,
) -> LiteClientPoolConfig {
    let mut pool_config = LiteClientPoolConfig {
        max_active_connections: adnl_max_connections,
        query_timeout_ms: adnl_timeout_ms,
        max_failover_attempts: global_config.liteservers.len().clamp(5, 64),
        ..Default::default()
    };
    pool_config.connect_timeout_ms = pool_config.connect_timeout_ms.min(adnl_timeout_ms);
    pool_config.handshake_timeout_ms = pool_config.handshake_timeout_ms.min(adnl_timeout_ms);
    pool_config
}

impl OhlcvRuntime {
    /// Loads each canonical market checkpoint if present. A malformed or
    /// unreadable checkpoint for one market logs a warning and starts that
    /// market empty without ever crashing the indexer.
    pub fn new(config: OhlcvRuntimeConfig) -> Self {
        let mut markets = Vec::with_capacity(CANONICAL_MARKET_COUNT);
        let revision = Arc::new(AtomicU64::new(0));
        // ARCH-13: canonical STON.fi pools 0..=4 are Mainnet-only contracts and
        // intentionally remain pinned to TON Mainnet regardless of the daemon's
        // TON_NETWORK/testnet protocol pools (never mix testnet state here).
        for pool in canonical_pools() {
            let market_id = pool.market_id;
            let path = checkpoint_path_for(&config.data_dir, market_id);
            let aggregator = match std::fs::symlink_metadata(&path) {
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                    OhlcvAggregator::new(pool)
                }
                Err(err) => {
                    log_warn(
                        "aegis-indexer",
                        &format!(
                            "ohlcv checkpoint metadata check failed for market {market_id} at {}: {err} — starting empty",
                            path.display()
                        ),
                    );
                    OhlcvAggregator::new(pool)
                }
                Ok(_) => match OhlcvAggregator::load_checkpoint(&path, pool.clone()) {
                    Ok(aggregator) => {
                        revision.fetch_add(1, Ordering::Release);
                        aggregator
                    }
                    Err(err) => {
                        log_warn(
                            "aegis-indexer",
                            &format!(
                                "ohlcv checkpoint load failed for market {market_id} at {}: {err} — starting empty",
                                path.display()
                            ),
                        );
                        OhlcvAggregator::new(pool)
                    }
                },
            };
            markets.push(aggregator);
        }
        Self {
            config,
            markets: Arc::new(RwLock::new(markets)),
            revision,
            dirty: Arc::new(AtomicU64::new(0)),
            response_cache: StdMutex::new(OhlcvResponseCache::new()),
            shared_mainnet_pool: None,
            #[cfg(test)]
            checkpoint_test_delay_ms: Arc::new(AtomicU64::new(0)),
        }
    }

    /// Reuses an already-initialized mainnet [`LiteClientPool`] instead of
    /// opening a second duplicate pool. The caller retains ownership and must
    /// close the pool only after [`Self::run_sync_loop`] completes.
    pub fn with_shared_mainnet_pool(mut self, pool: Arc<LiteClientPool>) -> Self {
        self.shared_mainnet_pool = Some(pool);
        self
    }

    /// Returns `true` when this runtime reuses a caller-owned mainnet pool.
    pub fn has_shared_mainnet_pool(&self) -> bool {
        self.shared_mainnet_pool.is_some()
    }

    pub fn data_dir(&self) -> &Path {
        &self.config.data_dir
    }

    pub fn checkpoint_path(&self, market_id: u16) -> PathBuf {
        checkpoint_path_for(&self.config.data_dir, market_id as u8)
    }

    pub fn market_ids(&self) -> Vec<u16> {
        self.markets
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .map(|agg| u16::from(agg.market().market_id))
            .collect()
    }

    /// Returns the bitmask of markets with unsaved in-memory state.
    pub fn dirty_mask(&self) -> u64 {
        self.dirty.load(Ordering::SeqCst)
    }

    fn mark_dirty(&self, market_id: u16) {
        self.revision.fetch_add(1, Ordering::Release);
        if (market_id as usize) < 64 {
            self.dirty.fetch_or(1u64 << market_id, Ordering::SeqCst);
        }
    }

    fn seed_context(&self) -> OhlcvSeedContext {
        OhlcvSeedContext {
            config: self.config.clone(),
            markets: Arc::clone(&self.markets),
            dirty: Arc::clone(&self.dirty),
            revision: Arc::clone(&self.revision),
        }
    }

    /// Best-effort historical horizon seeder for sparse pools. Seeds `1h`/`1d`
    /// buckets from Binance (GRAM/USDT) and TonAPI rates/chart (tsTON/STON)
    /// only when a pool's `daily_horizon_count() < 30`, never overwrites live
    /// on-chain buckets, marks touched markets dirty for checkpointing, and
    /// returns the number of buckets inserted.
    pub async fn seed_long_horizon_if_sparse<T: HttpTransport + ?Sized>(
        &self,
        transport: &T,
        now_sec: u64,
    ) -> usize {
        if !self.config.seed_history {
            return 0;
        }
        self.seed_context()
            .seed_long_horizon_if_sparse(transport, now_sec)
            .await
    }

    /// Query the last `limit` candles for `market_id` at `tf`.
    ///
    /// Returns `None` for markets outside the canonical `0..=4` set. The
    /// points are strictly ascending `timestampSec`, sparse (no empty
    /// intervals synthesized), `price = close`, and `volumeUsd = volume_quote`.
    /// A strong `"<sha256-hex>"` ETag over the serialized body is attached.
    pub fn query_candles(
        &self,
        market_id: u16,
        tf: Timeframe,
        limit: usize,
    ) -> Option<OhlcvResponse> {
        self.query_candles_shared(market_id, tf, limit)
            .map(|response| (*response).clone())
    }

    pub(crate) fn query_candles_shared(
        &self,
        market_id: u16,
        tf: Timeframe,
        limit: usize,
    ) -> Option<Arc<OhlcvResponse>> {
        let key = OhlcvResponseCacheKey {
            revision: self.revision.load(Ordering::Acquire),
            market_id,
            timeframe: tf,
            limit,
        };
        {
            let cache = self
                .response_cache
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if let Some(cached) = cache.entries.get(&key) {
                return Some(Arc::clone(cached));
            }
        }
        let points: Vec<OhlcvPoint> = {
            let markets = self.markets.read().unwrap_or_else(|e| e.into_inner());
            let aggregator = markets
                .iter()
                .find(|agg| u16::from(agg.market().market_id) == market_id)?;
            let candles = aggregator.candles_tail(tf, limit);
            candles
                .iter()
                .map(|candle| OhlcvPoint {
                    timestamp_sec: candle.open_time,
                    open: candle.open,
                    high: candle.high,
                    low: candle.low,
                    price: candle.close,
                    volume_usd: candle.volume_quote,
                })
                .collect()
        };
        // Read lock is dropped before serialization/ETag hashing.
        let mut response = OhlcvResponse {
            market_id,
            timeframe: tf.as_str().to_string(),
            points,
            etag: String::new(),
            body: Vec::new(),
        };
        let body = match serde_json::to_vec(&response) {
            Ok(body) => body,
            Err(err) => {
                log_error(
                    "aegis-indexer",
                    &format!(
                        "ohlcv candle response serialization failed for market {market_id} {}: {err}",
                        tf.as_str()
                    ),
                );
                return None;
            }
        };
        response.etag = compute_etag_from_bytes(&body);
        response.body = body;
        let response = Arc::new(response);
        let mut cache = self
            .response_cache
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if let Some(cached) = cache.entries.get(&key) {
            return Some(Arc::clone(cached));
        }
        while cache.entries.len() >= OHLCV_RESPONSE_CACHE_MAX_ENTRIES {
            let Some(old_key) = cache.order.pop_front() else {
                break;
            };
            cache.entries.remove(&old_key);
        }
        cache.order.push_back(key);
        cache.entries.insert(key, Arc::clone(&response));
        Some(response)
    }

    /// Persists every market whose in-memory state changed since the last
    /// successful checkpoint. Failures are logged and keep the market dirty so
    /// the next interval or shutdown retries. Serialization snapshots are
    /// cloned under the markets read lock, then all disk I/O (write + fsync +
    /// rename) runs on Tokio's blocking pool after the lock is released.
    pub async fn save_dirty_checkpoints(&self) -> CoreResult<()> {
        let mask = self.dirty.swap(0, Ordering::SeqCst);
        if mask == 0 {
            return Ok(());
        }
        let mut jobs: Vec<(u16, u64, PathBuf, OhlcvCheckpointSnapshot)> = Vec::new();
        {
            let markets = self.markets.read().unwrap_or_else(|e| e.into_inner());
            for aggregator in markets.iter() {
                let market_id = u16::from(aggregator.market().market_id);
                let bit = 1u64.checked_shl(u32::from(market_id)).unwrap_or(0);
                if bit == 0 || mask & bit == 0 {
                    continue;
                }
                let path =
                    checkpoint_path_for(&self.config.data_dir, aggregator.market().market_id);
                jobs.push((market_id, bit, path, aggregator.checkpoint_snapshot()));
            }
        }
        if jobs.is_empty() {
            return Ok(());
        }
        let attempted_mask = jobs
            .iter()
            .fold(0u64, |acc, (_, bit, _, _)| acc | *bit);
        #[cfg(test)]
        let test_delay_ms = self.checkpoint_test_delay_ms.load(Ordering::SeqCst);
        let results = match tokio::task::spawn_blocking(move || {
            #[cfg(test)]
            if test_delay_ms > 0 {
                std::thread::sleep(Duration::from_millis(test_delay_ms));
            }
            jobs.into_iter()
                .map(|(market_id, bit, path, snapshot)| {
                    let result = snapshot.write_to_path(&path);
                    (market_id, bit, path, result)
                })
                .collect::<Vec<_>>()
        })
        .await
        {
            Ok(results) => results,
            Err(err) => {
                self.dirty.fetch_or(attempted_mask, Ordering::SeqCst);
                return Err(CoreError::Io(format!(
                    "ohlcv checkpoint save task failed: {err}"
                )));
            }
        };
        let mut first_err: Option<CoreError> = None;
        for (market_id, bit, path, result) in results {
            if let Err(err) = result {
                self.dirty.fetch_or(bit, Ordering::SeqCst);
                log_warn(
                    "aegis-indexer",
                    &format!(
                        "ohlcv checkpoint save failed for market {market_id} at {}: {err}",
                        path.display()
                    ),
                );
                if first_err.is_none() {
                    first_err = Some(err);
                }
            }
        }
        match first_err {
            Some(err) => Err(err),
            None => Ok(()),
        }
    }

    fn build_client(&self) -> TonApiClient<UreqHttpTransport> {
        let mut config = TonApiFetcherConfig {
            base_url: TONAPI_BASE_URL.to_string(),
            api_key: self.config.api_key.clone(),
            timeout_ms: DEFAULT_TIMEOUT_MS,
            page_limit: DEFAULT_PAGE_LIMIT,
            min_request_spacing_ms: self.config.min_spacing_ms,
            retry_attempts: DEFAULT_RETRY_ATTEMPTS,
            retry_base_delay_ms: DEFAULT_RETRY_BASE_DELAY_MS,
            toncenter_base_url: None,
            toncenter_api_key: None,
            prefer_toncenter_when_anonymous: true,
        };
        if !self.config.toncenter_base_url.trim().is_empty() {
            config = config.with_toncenter_failover(
                self.config.toncenter_base_url.clone(),
                self.config.toncenter_api_key.clone(),
            );
        }
        TonApiClient::with_config(UreqHttpTransport, config)
    }

    /// Builds the pooled direct ADNL liteserver client. Custom global configs
    /// are always parsed with SSRF filtering enabled (private/loopback IPs are
    /// rejected); when no path is configured the embedded 18 official TON
    /// Foundation mainnet liteservers are used.
    fn build_adnl_pool(&self) -> CoreResult<LiteClientPool> {
        let global_config = match &self.config.liteserver_config_path {
            Some(path) => {
                let global_config = GlobalConfig::from_file_bounded(path, false)?;
                global_config.validate_for_network(aegis_core::ton::lite::TonNetwork::Mainnet)?;
                global_config
            }
            None => GlobalConfig::default_mainnet(),
        };
        let pool_config = ohlcv_lite_pool_config(
            &global_config,
            self.config.adnl_max_connections,
            self.config.adnl_timeout_ms,
        );
        LiteClientPool::new(global_config, pool_config)
    }

    fn market_last_seen_lt(&self, market_id: u16) -> Option<u64> {
        self.markets
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .find(|agg| u16::from(agg.market().market_id) == market_id)
            .and_then(|agg| agg.last_seen_lt())
    }

    fn market_adnl_backfill_cursor(
        &self,
        market_id: u16,
    ) -> (Option<u64>, Option<String>, Option<u64>, bool) {
        self.markets
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .find(|agg| u16::from(agg.market().market_id) == market_id)
            .map(|agg| {
                (
                    agg.backfill_before_lt(),
                    agg.backfill_before_hash().map(str::to_string),
                    agg.backfill_legacy_skip_lt(),
                    agg.backfill_complete(),
                )
            })
            .unwrap_or((None, None, None, true))
    }

    /// Runs one incremental + bounded-backfill ADNL pass across all five
    /// canonical pools. Returns the market ids whose incremental ADNL sync
    /// failed (used by `AdnlWithHttpFallback` to fall back to HTTP for only
    /// those markets).
    async fn sync_cycle_with_adnl<L: LiteClientTrait>(
        &self,
        fetcher: &AdnlPoolFetcher<L>,
        budget: &mut BackfillBudget,
        now_sec: u64,
    ) -> Vec<u16> {
        let mut failed_market_ids = Vec::new();
        for pool in canonical_pools() {
            let market_id = u16::from(pool.market_id);
            let last_seen_lt = self.market_last_seen_lt(market_id);
            let max_pages = if last_seen_lt.is_some() {
                ADNL_INCREMENTAL_SYNC_MAX_PAGES
            } else {
                1
            };
            match fetcher
                .sync_incremental_pool(&pool, last_seen_lt, max_pages)
                .await
            {
                Ok(outcome) => {
                    if last_seen_lt.is_some()
                        && !outcome.reached_previous_cursor
                        && !outcome.exhausted
                    {
                        log_warn(
                            "aegis-indexer",
                            &format!(
                                "ohlcv ADNL incremental sync for market {market_id} did not reach previous cursor within {max_pages} page(s); retrying next cycle"
                            ),
                        );
                    }
                    self.apply_incremental_outcome(market_id, &outcome);
                }
                Err(err) => {
                    failed_market_ids.push(market_id);
                    log_warn(
                        "aegis-indexer",
                        &format!(
                            "ohlcv ADNL incremental sync failed for market {market_id}: {err}; retrying next cycle"
                        ),
                    );
                }
            }
        }

        let active: Vec<OhlcvPoolConfig> = canonical_pools()
            .into_iter()
            .filter(|pool| {
                let (_, _, _, complete) =
                    self.market_adnl_backfill_cursor(u16::from(pool.market_id));
                !complete
            })
            .collect();
        if active.is_empty() {
            return failed_market_ids;
        }
        let remaining = budget.remaining();
        if remaining == 0 {
            return failed_market_ids;
        }
        let base_share = remaining / active.len();
        let extra = remaining % active.len();
        let days = self
            .config
            .backfill_days
            .clamp(MIN_BACKFILL_DAYS, MAX_BACKFILL_DAYS);
        let cutoff_sec = now_sec.saturating_sub(u64::from(days).saturating_mul(86_400));
        for (idx, pool) in active.iter().enumerate() {
            let allowance = base_share + usize::from(idx < extra);
            if allowance == 0 {
                break;
            }
            let market_id = u16::from(pool.market_id);
            let (before_lt, before_hash, legacy_skip_lt, _) =
                self.market_adnl_backfill_cursor(market_id);
            let mut pages_attempted = 0usize;
            match fetcher
                .backfill_pool_with_state(
                    pool,
                    before_lt,
                    before_hash.as_deref(),
                    legacy_skip_lt,
                    allowance,
                    &mut pages_attempted,
                )
                .await
            {
                Ok(outcome) => {
                    budget.record(outcome.pages_fetched);
                    self.apply_adnl_backfill_outcome(market_id, &outcome, cutoff_sec);
                }
                Err(err) => {
                    budget.record(pages_attempted.max(1));
                    log_warn(
                        "aegis-indexer",
                        &format!(
                            "ohlcv ADNL backfill failed for market {market_id}: {err}; retrying next cycle"
                        ),
                    );
                }
            }
        }
        failed_market_ids
    }

    fn market_in_target(target_markets: Option<&[u16]>, market_id: u16) -> bool {
        target_markets.is_none_or(|ids| ids.contains(&market_id))
    }

    /// Runs one incremental + bounded-backfill pass across all five pools
    /// using the supplied serialized TonAPI client.
    async fn sync_cycle_with_client<T: HttpTransport>(
        &self,
        client: &mut TonApiClient<T>,
        budget: &mut BackfillBudget,
        now_sec: u64,
    ) {
        self.sync_cycle_with_client_for_markets(client, budget, now_sec, None)
            .await;
    }

    /// Runs one incremental + bounded-backfill pass across the selected
    /// markets (all canonical markets when `target_markets` is `None`).
    async fn sync_cycle_with_client_for_markets<T: HttpTransport>(
        &self,
        client: &mut TonApiClient<T>,
        budget: &mut BackfillBudget,
        now_sec: u64,
        target_markets: Option<&[u16]>,
    ) {
        // Incremental live sync for each canonical market using its persisted
        // `last_seen_lt` cursor. Failed calls leave cursors untouched and are
        // retried on the next cycle.
        for pool in canonical_pools() {
            let market_id = u16::from(pool.market_id);
            if !Self::market_in_target(target_markets, market_id) {
                continue;
            }
            let last_seen_lt = self.market_last_seen_lt(market_id);
            let max_pages = if last_seen_lt.is_some() {
                INCREMENTAL_SYNC_MAX_PAGES
            } else {
                1
            };
            match client
                .sync_incremental_pool(&pool, last_seen_lt, max_pages)
                .await
            {
                Ok(outcome) => {
                    if last_seen_lt.is_some()
                        && !outcome.reached_previous_cursor
                        && !outcome.exhausted
                    {
                        log_warn(
                            "aegis-indexer",
                            &format!(
                                "ohlcv incremental sync for market {market_id} did not reach previous cursor within {max_pages} page(s); retrying next cycle"
                            ),
                        );
                    }
                    self.apply_incremental_outcome(market_id, &outcome);
                }
                Err(err) => {
                    log_warn(
                        "aegis-indexer",
                        &format!(
                            "ohlcv incremental sync failed for market {market_id}: {err}; retrying next cycle"
                        ),
                    );
                }
            }
        }

        // Bounded historical backfill across markets that have not yet reached
        // the configured horizon or the start of pool history.
        let active: Vec<OhlcvPoolConfig> = canonical_pools()
            .into_iter()
            .filter(|pool| {
                let market_id = u16::from(pool.market_id);
                if !Self::market_in_target(target_markets, market_id) {
                    return false;
                }
                let (_, before_hash, legacy_skip_lt, complete) =
                    self.market_adnl_backfill_cursor(market_id);
                // On partial ADNL fallback, never overwrite a market's paired
                // ADNL/legacy backfill cursor with a single-field HTTP cursor.
                if self.config.sync_source == OhlcvSyncSource::AdnlWithHttpFallback
                    && target_markets.is_some()
                    && (before_hash.is_some() || legacy_skip_lt.is_some())
                {
                    return false;
                }
                !complete
            })
            .collect();
        if active.is_empty() {
            return;
        }
        let remaining = budget.remaining();
        if remaining == 0 {
            return;
        }
        let base_share = remaining / active.len();
        let extra = remaining % active.len();
        let days = self
            .config
            .backfill_days
            .clamp(MIN_BACKFILL_DAYS, MAX_BACKFILL_DAYS);
        let cutoff_sec = now_sec.saturating_sub(u64::from(days).saturating_mul(86_400));
        for (idx, pool) in active.iter().enumerate() {
            let allowance = base_share + usize::from(idx < extra);
            if allowance == 0 {
                break;
            }
            let market_id = u16::from(pool.market_id);
            let (before_lt, before_hash, legacy_skip_lt, _) =
                self.market_adnl_backfill_cursor(market_id);
            // Convert the inclusive ADNL cursor (or legacy migration bound) to
            // the exclusive HTTP `before_lt` so transaction `lt` is never
            // skipped when switching transports. Overflow is an explicit error
            // that leaves the persisted cursor untouched (never restarts at tip).
            let effective_before_lt = match effective_http_before_lt(
                before_lt,
                before_hash.is_some(),
                legacy_skip_lt,
            ) {
                Ok(value) => value,
                Err(err) => {
                    log_warn(
                        "aegis-indexer",
                        &format!(
                            "ohlcv backfill cursor conversion rejected for market {market_id}: {err}; leaving backfill cursor unchanged"
                        ),
                    );
                    continue;
                }
            };
            let mut pages_attempted = 0usize;
            match client
                .backfill_pool_counted(
                    pool,
                    effective_before_lt,
                    allowance,
                    &mut pages_attempted,
                )
                .await
            {
                Ok(outcome) => {
                    budget.record(outcome.pages_fetched);
                    self.apply_backfill_outcome(market_id, &outcome, cutoff_sec);
                }
                Err(err) => {
                    // Charge every page attempted before the failure so retries
                    // stay within the shared <=30 pages/min cap.
                    budget.record(pages_attempted.max(1));
                    log_warn(
                        "aegis-indexer",
                        &format!(
                            "ohlcv backfill failed for market {market_id}: {err}; retrying next cycle"
                        ),
                    );
                }
            }
        }
    }

    fn apply_incremental_outcome(&self, market_id: u16, outcome: &IncrementalOutcome) {
        let mut changed = false;
        {
            let mut markets = self.markets.write().unwrap_or_else(|e| e.into_inner());
            let Some(aggregator) = markets
                .iter_mut()
                .find(|agg| u16::from(agg.market().market_id) == market_id)
            else {
                return;
            };
            let before_cursor = aggregator.last_seen_lt();
            for swap in &outcome.swaps {
                match aggregator.ingest_swap(swap) {
                    Ok(IngestOutcome::Inserted) => changed = true,
                    Ok(IngestOutcome::Duplicate) => {}
                    Err(err) => log_warn(
                        "aegis-indexer",
                        &format!("ohlcv rejected swap for market {market_id}: {err}"),
                    ),
                }
            }
            if let Some(lt) = outcome.last_seen_lt {
                if before_cursor.is_none()
                    || outcome.reached_previous_cursor
                    || outcome.exhausted
                {
                    aggregator.advance_last_seen_lt(lt);
                }
            }
            if aggregator.last_seen_lt() != before_cursor {
                changed = true;
            }
        }
        if changed {
            self.mark_dirty(market_id);
        }
    }

    fn apply_backfill_outcome(
        &self,
        market_id: u16,
        outcome: &BackfillOutcome,
        cutoff_sec: u64,
    ) {
        let mut changed = false;
        {
            let mut markets = self.markets.write().unwrap_or_else(|e| e.into_inner());
            let Some(aggregator) = markets
                .iter_mut()
                .find(|agg| u16::from(agg.market().market_id) == market_id)
            else {
                return;
            };
            let before_before_lt = aggregator.backfill_before_lt();
            let before_before_hash =
                aggregator.backfill_before_hash().map(str::to_string);
            let before_legacy_skip_lt = aggregator.backfill_legacy_skip_lt();
            let before_complete = aggregator.backfill_complete();
            let mut crossed_horizon = false;
            for swap in &outcome.swaps {
                if swap.utime < cutoff_sec {
                    crossed_horizon = true;
                    continue;
                }
                match aggregator.ingest_swap(swap) {
                    Ok(IngestOutcome::Inserted) => changed = true,
                    Ok(IngestOutcome::Duplicate) => {}
                    Err(err) => log_warn(
                        "aegis-indexer",
                        &format!("ohlcv rejected backfill swap for market {market_id}: {err}"),
                    ),
                }
            }
            if let Err(err) = aggregator.set_backfill_cursor(
                outcome.next_before_lt,
                None,
                None,
            ) {
                log_warn(
                    "aegis-indexer",
                    &format!(
                        "ohlcv backfill rejected cursor state for market {market_id}: {err}; leaving backfill cursor and completion state unchanged"
                    ),
                );
            } else {
                if outcome.exhausted || crossed_horizon {
                    aggregator.set_backfill_complete(true);
                }
                if aggregator.backfill_before_lt() != before_before_lt
                    || aggregator.backfill_before_hash()
                        != before_before_hash.as_deref()
                    || aggregator.backfill_legacy_skip_lt() != before_legacy_skip_lt
                    || aggregator.backfill_complete() != before_complete
                {
                    changed = true;
                }
            }
        }
        if changed {
            self.mark_dirty(market_id);
        }
    }

    /// Applies a direct ADNL `(lt, hash)` backfill outcome, persisting the
    /// cursor triple atomically with respect to malformed hashes/cursors. If
    /// `set_backfill_cursor` rejects any component, the completion flag and
    /// cursor are left untouched so corrupted state is never checkpointed.
    fn apply_adnl_backfill_outcome(
        &self,
        market_id: u16,
        outcome: &AdnlBackfillOutcome,
        cutoff_sec: u64,
    ) {
        let mut changed = false;
        let mut cursor_rejected = false;
        {
            let mut markets = self.markets.write().unwrap_or_else(|e| e.into_inner());
            let Some(aggregator) = markets
                .iter_mut()
                .find(|agg| u16::from(agg.market().market_id) == market_id)
            else {
                return;
            };
            let before_before_lt = aggregator.backfill_before_lt();
            let before_before_hash = aggregator.backfill_before_hash().map(str::to_string);
            let before_legacy_skip_lt = aggregator.backfill_legacy_skip_lt();
            let before_complete = aggregator.backfill_complete();
            let mut crossed_horizon = false;
            for swap in &outcome.swaps {
                if swap.utime < cutoff_sec {
                    crossed_horizon = true;
                    continue;
                }
                match aggregator.ingest_swap(swap) {
                    Ok(IngestOutcome::Inserted) => changed = true,
                    Ok(IngestOutcome::Duplicate) => {}
                    Err(err) => log_warn(
                        "aegis-indexer",
                        &format!("ohlcv rejected ADNL backfill swap for market {market_id}: {err}"),
                    ),
                }
            }
            if let Err(err) = aggregator.set_backfill_cursor(
                outcome.next_before_lt,
                outcome.next_before_hash.clone(),
                outcome.next_legacy_skip_lt,
            ) {
                cursor_rejected = true;
                log_warn(
                    "aegis-indexer",
                    &format!(
                        "ohlcv ADNL backfill rejected cursor state for market {market_id}: {err}; leaving backfill cursor and completion state unchanged"
                    ),
                );
            } else {
                if outcome.exhausted || outcome.history_pruned || crossed_horizon {
                    aggregator.set_backfill_complete(true);
                }
                if aggregator.backfill_before_lt() != before_before_lt
                    || aggregator.backfill_before_hash() != before_before_hash.as_deref()
                    || aggregator.backfill_legacy_skip_lt() != before_legacy_skip_lt
                    || aggregator.backfill_complete() != before_complete
                {
                    changed = true;
                }
            }
        }
        if outcome.history_pruned && !cursor_rejected {
            log_info(
                "aegis-indexer",
                &format!(
                    "event=ohlcv_adnl_history_pruned market={market_id} reason=\"public liteserver history retention reached; marking backfill complete\""
                ),
            );
        }
        if changed {
            self.mark_dirty(market_id);
        }
    }

    /// Dispatches one live-sync tick for the configured [`OhlcvSyncSource`].
    ///
    /// Returns `true` when the HTTP live-sync client ran during this tick.
    /// `Adnl` never touches the HTTP client; `AdnlWithHttpFallback` only uses
    /// it when the ADNL pool is unavailable or some market's incremental ADNL
    /// sync failed.
    async fn run_sync_tick_mode<L, T>(
        &self,
        adnl: Option<&AdnlPoolFetcher<L>>,
        http: Option<&mut TonApiClient<T>>,
        adnl_budget: &mut BackfillBudget,
        http_budget: &mut BackfillBudget,
        now_sec: u64,
    ) -> bool
    where
        L: LiteClientTrait,
        T: HttpTransport,
    {
        match self.config.sync_source {
            OhlcvSyncSource::Http => {
                if let Some(client) = http {
                    self.sync_cycle_with_client(client, http_budget, now_sec)
                        .await;
                    true
                } else {
                    false
                }
            }
            OhlcvSyncSource::Adnl => {
                if let Some(fetcher) = adnl {
                    let _ = self
                        .sync_cycle_with_adnl(fetcher, adnl_budget, now_sec)
                        .await;
                }
                false
            }
            OhlcvSyncSource::AdnlWithHttpFallback => {
                let had_adnl = adnl.is_some();
                let failed_market_ids = match adnl {
                    Some(fetcher) => {
                        let failed = self
                            .sync_cycle_with_adnl(fetcher, adnl_budget, now_sec)
                            .await;
                        if failed.is_empty() {
                            return false;
                        }
                        log_warn(
                            "aegis-indexer",
                            &format!(
                                "ohlcv ADNL incremental sync failed for market(s) {failed:?}; falling back to HTTP live sync for those markets only"
                            ),
                        );
                        failed
                    }
                    None => {
                        log_warn(
                            "aegis-indexer",
                            "ohlcv ADNL pool unavailable; falling back to HTTP live sync for this cycle",
                        );
                        Vec::new()
                    }
                };
                if let Some(client) = http {
                    if had_adnl {
                        self.sync_cycle_with_client_for_markets(
                            client,
                            http_budget,
                            now_sec,
                            Some(&failed_market_ids),
                        )
                        .await;
                    } else {
                        self.sync_cycle_with_client_for_markets(
                            client,
                            http_budget,
                            now_sec,
                            None,
                        )
                        .await;
                    }
                    true
                } else {
                    false
                }
            }
        }
    }

    fn select_adnl_fetcher_for_loop(&self) -> CoreResult<(AdnlPoolFetcher<SharedLitePool>, bool)> {
        if let Some(pool) = self.shared_mainnet_pool.as_ref() {
            Ok((AdnlPoolFetcher::new(SharedLitePool(Arc::clone(pool))), false))
        } else {
            let pool = self.build_adnl_pool()?;
            Ok((AdnlPoolFetcher::new(SharedLitePool(Arc::new(pool))), true))
        }
    }

    /// Background OHLCV sync loop. Runs the configured live-sync transport
    /// (`adnl`, `adnl_with_http_fallback`, or `http`) over the five canonical
    /// pools, persists dirty checkpoints every `checkpoint_interval_sec`, and
    /// flushes dirty checkpoints before returning on graceful shutdown.
    pub async fn run_sync_loop(&self, mut shutdown_rx: tokio::sync::watch::Receiver<bool>) {
        if *shutdown_rx.borrow() {
            if let Err(err) = self.save_dirty_checkpoints().await {
                log_warn(
                    "aegis-indexer",
                    &format!("ohlcv shutdown checkpoint flush failed: {err}"),
                );
            }
            return;
        }
        let sync_source = self.config.sync_source;
        let mut http_client = match sync_source {
            OhlcvSyncSource::Http | OhlcvSyncSource::AdnlWithHttpFallback => {
                Some(self.build_client())
            }
            OhlcvSyncSource::Adnl => None,
        };
        let sync_period = Duration::from_secs(self.config.sync_interval_sec.max(1));
        let mut next_adnl_init_retry: Option<tokio::time::Instant> = None;
        let mut adnl_init_failures: u32 = 0;
        let (mut adnl_fetcher, mut owns_pool) = match sync_source {
            OhlcvSyncSource::Adnl | OhlcvSyncSource::AdnlWithHttpFallback => {
                match self.select_adnl_fetcher_for_loop() {
                    Ok((fetcher, owns)) => (Some(fetcher), owns),
                    Err(err) => {
                        adnl_init_failures = adnl_init_failures.saturating_add(1);
                        let delay = adnl_init_backoff_delay(sync_period, adnl_init_failures);
                        next_adnl_init_retry = Some(tokio::time::Instant::now() + delay);
                        log_warn(
                            "aegis-indexer",
                            &format!(
                                "ohlcv ADNL liteserver pool initialization failed: {err}; retrying in {}s",
                                delay.as_secs()
                            ),
                        );
                        (None, true)
                    }
                }
            }
            OhlcvSyncSource::Http => (None, false),
        };
        let mut http_budget = BackfillBudget::new();
        let mut adnl_budget = BackfillBudget::with_limit(MAX_ADNL_BACKFILL_PAGES_PER_MINUTE);
        // Best-effort background historical seeding: spawned so it never
        // blocks `/health`, startup, or the incremental sync loop. Periodically
        // re-attempted every 30 min while any pool remains sparse or Market 0
        // still has fewer than 300 daily candles (and skipped with zero HTTP
        // requests once all five pools have >= 30 and Market 0 has >= 300).
        let mut seed_task = if self.config.seed_history && self.seed_context().needs_seed_pass() {
            Some(spawn_horizon_seeder(self.seed_context()))
        } else {
            None
        };
        let checkpoint_period = Duration::from_secs(self.config.checkpoint_interval_sec.max(1));
        let mut sync_interval = tokio::time::interval(sync_period);
        sync_interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let mut checkpoint_interval = tokio::time::interval(checkpoint_period);
        checkpoint_interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let mut seed_interval = tokio::time::interval(Duration::from_secs(SEED_RETRY_INTERVAL_SEC));
        seed_interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        // Consume the immediate checkpoint/seed ticks; the first sync tick
        // runs promptly so candles become available right after startup.
        checkpoint_interval.tick().await;
        seed_interval.tick().await;
        loop {
            if seed_task
                .as_ref()
                .is_some_and(|task| task.is_finished())
            {
                if let Some(task) = seed_task.take() {
                    let _ = task.await;
                }
            }
            tokio::select! {
                changed = shutdown_rx.changed() => {
                    if changed.is_err() || *shutdown_rx.borrow() {
                        break;
                    }
                }
                _ = sync_interval.tick() => {
                    let retry_due = next_adnl_init_retry.is_none_or(|retry_at| {
                        tokio::time::Instant::now() >= retry_at
                    });
                    if matches!(
                        sync_source,
                        OhlcvSyncSource::Adnl | OhlcvSyncSource::AdnlWithHttpFallback
                    ) && adnl_fetcher.is_none()
                        && retry_due
                    {
                        match self.select_adnl_fetcher_for_loop() {
                            Ok((fetcher, owns)) => {
                                adnl_fetcher = Some(fetcher);
                                owns_pool = owns;
                                adnl_init_failures = 0;
                                next_adnl_init_retry = None;
                            }
                            Err(err) => {
                                adnl_init_failures = adnl_init_failures.saturating_add(1);
                                let delay =
                                    adnl_init_backoff_delay(sync_period, adnl_init_failures);
                                next_adnl_init_retry =
                                    Some(tokio::time::Instant::now() + delay);
                                log_warn(
                                    "aegis-indexer",
                                    &format!(
                                        "ohlcv ADNL liteserver pool initialization failed: {err}; retrying in {}s",
                                        delay.as_secs()
                                    ),
                                );
                            }
                        }
                    }
                    let cycle = self.run_sync_tick_mode(
                        adnl_fetcher.as_ref(),
                        http_client.as_mut(),
                        &mut adnl_budget,
                        &mut http_budget,
                        system_now_sec(),
                    );
                    tokio::pin!(cycle);
                    tokio::select! {
                        _ = &mut cycle => {}
                        changed = shutdown_rx.changed() => {
                            if changed.is_err() || *shutdown_rx.borrow() {
                                break;
                            }
                        }
                    }
                }
                _ = checkpoint_interval.tick() => {
                    if let Err(err) = self.save_dirty_checkpoints().await {
                        log_warn(
                            "aegis-indexer",
                            &format!("ohlcv periodic checkpoint flush failed: {err}"),
                        );
                    }
                }
                _ = seed_interval.tick() => {
                    if self.config.seed_history
                        && seed_task.is_none()
                        && self.seed_context().needs_seed_pass()
                    {
                        seed_task = Some(spawn_horizon_seeder(self.seed_context()));
                    }
                }
            }
        }
        if let Some(task) = seed_task {
            task.abort();
            let _ = task.await;
        }
        if owns_pool {
            if let Some(fetcher) = adnl_fetcher.as_ref() {
                fetcher.client().close_all();
            }
        }
        if let Err(err) = self.save_dirty_checkpoints().await {
            log_warn(
                "aegis-indexer",
                &format!("ohlcv shutdown checkpoint flush failed: {err}"),
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::VecDeque;
    use std::sync::Mutex;

    use aegis_core::env::EnvMap;
    use aegis_core::http::{HttpRequest, HttpResponse};
    use aegis_core::ton::boc_proof::{AccountStatusKind, VerifiedAccountState};
    use aegis_core::ton::lite::{LiteClientTrait, LiteTxResult};
    use aegis_core::ton::tl::{BlockIdExt, MasterchainInfo, ZeroStateIdExt};
    use aegis_core::ton::tlb_tx::{
        ParsedTlbActionPhase, ParsedTlbComputePhase, ParsedTlbMessage, ParsedTlbTransaction,
    };
    use aegis_core::TonAddress;
    use aegis_ohlcv::{pool_by_market_id, DecodedSwap};
    use async_trait::async_trait;
    use std::sync::atomic::AtomicUsize;
    use tempfile::tempdir;

    fn test_config(dir: &Path) -> OhlcvRuntimeConfig {
        OhlcvRuntimeConfig {
            data_dir: dir.to_path_buf(),
            sync_interval_sec: DEFAULT_SYNC_INTERVAL_SEC,
            checkpoint_interval_sec: DEFAULT_CHECKPOINT_INTERVAL_SEC,
            backfill_days: DEFAULT_BACKFILL_DAYS,
            api_key: None,
            min_spacing_ms: 0,
            seed_history: false,
            toncenter_base_url: TONCENTER_BASE_URL.to_string(),
            toncenter_api_key: None,
            sync_source: OhlcvSyncSource::Adnl,
            liteserver_config_path: None,
            adnl_max_connections: DEFAULT_ADNL_MAX_CONNECTIONS,
            adnl_timeout_ms: DEFAULT_ADNL_TIMEOUT_MS,
        }
    }

    fn make_swap(
        market: &OhlcvPoolConfig,
        utime: u64,
        lt: u64,
        tx_hash: &str,
        price: f64,
    ) -> DecodedSwap {
        let base_units = 1_000_000_000u128;
        let quote_units = (price * market.quote_scale() as f64).round() as u128;
        DecodedSwap {
            market_id: market.market_id,
            lt,
            tx_hash: tx_hash.to_string(),
            utime,
            base_units,
            quote_units,
            price,
            volume_quote: market.quote_units_to_f64(quote_units),
            is_buy: true,
        }
    }

    const SWAP_BASE_UTIME: u64 = 1_700_000_040;

    fn save_market_checkpoint(dir: &Path, market_id: u8) {
        let market = pool_by_market_id(market_id).unwrap();
        let mut aggregator = OhlcvAggregator::new(market.clone());
        let swaps = [
            make_swap(&market, SWAP_BASE_UTIME + 5, 100, "aa", 1.5),
            make_swap(&market, SWAP_BASE_UTIME + 20, 110, "bb", 1.8),
            make_swap(&market, SWAP_BASE_UTIME + 185, 200, "cc", 1.2),
        ];
        for swap in &swaps {
            assert_eq!(
                aggregator.ingest_swap(swap).unwrap(),
                IngestOutcome::Inserted
            );
        }
        aggregator
            .save_checkpoint(&dir.join(format!("market-{market_id}.json")))
            .unwrap();
    }

    fn runtime_with_markets(ids: &[u8]) -> (tempfile::TempDir, OhlcvRuntime) {
        let dir = tempdir().unwrap();
        for id in ids {
            save_market_checkpoint(dir.path(), *id);
        }
        let runtime = OhlcvRuntime::new(test_config(dir.path()));
        (dir, runtime)
    }

    #[test]
    fn query_candles_returns_sparse_camel_case_points_and_strong_etag() {
        let (_dir, runtime) = runtime_with_markets(&[3]);
        assert_eq!(runtime.market_ids(), vec![0, 1, 2, 3, 4]);
        assert_eq!(runtime.data_dir(), _dir.path());

        // Canonical markets without checkpoints still return an empty series.
        let empty = runtime.query_candles(0, Timeframe::M15, 256).unwrap();
        assert_eq!(empty.market_id, 0);
        assert_eq!(empty.timeframe, "15m");
        assert!(empty.points.is_empty());
        assert!(empty.etag.starts_with('"') && empty.etag.ends_with('"'));

        let response = runtime.query_candles(3, Timeframe::M1, 256).unwrap();
        assert_eq!(response.market_id, 3);
        assert_eq!(response.timeframe, "1m");
        assert_eq!(response.points.len(), 2);
        let ts1 = (SWAP_BASE_UTIME / 60) * 60;
        let ts2 = ((SWAP_BASE_UTIME + 185) / 60) * 60;
        assert_eq!(response.points[0].timestamp_sec, ts1);
        assert_eq!(response.points[1].timestamp_sec, ts2);
        assert!(response.points[0].timestamp_sec < response.points[1].timestamp_sec);
        // Sparse: no empty 1m bucket is synthesized between ts1 and ts2.
        assert_eq!(response.points[1].timestamp_sec - response.points[0].timestamp_sec, 180);

        let p0 = &response.points[0];
        assert!((p0.open - 1.5).abs() < 1e-12);
        assert!((p0.high - 1.8).abs() < 1e-12);
        assert!((p0.low - 1.5).abs() < 1e-12);
        assert!((p0.price - 1.8).abs() < 1e-12);
        assert!((p0.volume_usd - 3.3).abs() < 1e-9);
        let p1 = &response.points[1];
        assert!((p1.open - 1.8).abs() < 1e-12);
        assert!((p1.high - 1.8).abs() < 1e-12);
        assert!((p1.low - 1.2).abs() < 1e-12);
        assert!((p1.price - 1.2).abs() < 1e-12);
        assert!((p1.volume_usd - 1.2).abs() < 1e-12);

        // Last `limit` points only.
        let limited = runtime.query_candles(3, Timeframe::M1, 1).unwrap();
        assert_eq!(limited.points, vec![p1.clone()]);
        assert_ne!(limited.etag, response.etag);
        let zero = runtime.query_candles(3, Timeframe::M1, 0).unwrap();
        assert!(zero.points.is_empty());
        assert_ne!(zero.etag, response.etag);

        // camelCase contract with no internal field leakage.
        let value = serde_json::to_value(&response).unwrap();
        assert_eq!(value["marketId"], 3);
        assert_eq!(value["timeframe"], "1m");
        assert!(value.get("etag").is_none());
        assert!(value.get("market_id").is_none());
        let point = &value["points"][0];
        assert!(point.get("timestampSec").is_some());
        assert!(point.get("open").is_some());
        assert!(point.get("high").is_some());
        assert!(point.get("low").is_some());
        assert!(point.get("price").is_some());
        assert!(point.get("volumeUsd").is_some());
        assert!(point.get("timestamp_sec").is_none());
        assert!(point.get("volume_quote").is_none());
        assert!(point.get("close").is_none());

        // Strong ETag is the sha256 over the exact serialized body.
        let body = response.to_json_bytes().unwrap();
        let expected = format!("\"{}\"", hex::encode(Sha256::digest(&body)));
        assert_eq!(response.etag, expected);
        let inner = response.etag.trim_matches('"');
        assert_eq!(inner.len(), 64);
        assert!(inner.bytes().all(|b| b.is_ascii_hexdigit()));
        assert_eq!(
            runtime.query_candles(3, Timeframe::M1, 256).unwrap().etag,
            response.etag
        );

        // Out-of-range canonical market ids are absent.
        assert!(runtime.query_candles(5, Timeframe::M1, 10).is_none());
        assert!(runtime.query_candles(99, Timeframe::M1, 10).is_none());
    }

    #[test]
    fn corrupt_checkpoint_warns_and_starts_empty_without_crashing() {
        let dir = tempdir().unwrap();
        save_market_checkpoint(dir.path(), 0);
        std::fs::write(dir.path().join("market-1.json"), b"{not valid json").unwrap();
        // Oversized/empty legacy junk must also not crash startup.
        std::fs::write(dir.path().join("market-2.json"), b"").unwrap();
        let runtime = OhlcvRuntime::new(test_config(dir.path()));
        assert_eq!(runtime.query_candles(0, Timeframe::M1, 10).unwrap().points.len(), 2);
        for market_id in 1..=4u16 {
            let response = runtime.query_candles(market_id, Timeframe::M1, 10).unwrap();
            assert!(response.points.is_empty(), "market {market_id}");
        }
    }

    #[test]
    fn runtime_config_and_env_debug_redact_tonapi_api_key() {
        let cfg = OhlcvRuntimeConfig::new("/tmp/ohlcv")
            .with_api_key(Some("super-secret-tonapi-key".to_string()));
        assert_eq!(cfg.min_spacing_ms, DEFAULT_API_KEY_MIN_SPACING_MS);
        let debug = format!("{cfg:?}");
        assert!(!debug.contains("super-secret-tonapi-key"));
        assert!(debug.contains("redacted"));

        let anonymous = OhlcvRuntimeConfig::new("/tmp/ohlcv");
        assert_eq!(anonymous.min_spacing_ms, 1_000);

        let defaults = crate::daemon::load_indexer_config(&EnvMap::new()).unwrap();
        assert!(!defaults.ohlcv_enabled);
        assert!(defaults.ohlcv_data_dir.is_none());
        assert_eq!(defaults.ohlcv_sync_interval_sec, 60);
        assert_eq!(defaults.ohlcv_checkpoint_interval_sec, 300);
        assert_eq!(defaults.ohlcv_backfill_days, 7);
        assert!(defaults.ohlcv_tonapi_api_key.is_none());
        assert_eq!(defaults.ohlcv_tonapi_min_spacing_ms, 1_000);
        assert!(!defaults.ohlcv_seed_history);
        assert!(!OhlcvRuntimeConfig::new("/tmp/ohlcv").seed_history);

        let mut env = EnvMap::new();
        env.insert("INDEXER_OHLCV_ENABLED".to_string(), "true".to_string());
        env.insert("INDEXER_OHLCV_DIR".to_string(), "/tmp/ohlcv".to_string());
        env.insert("INDEXER_OHLCV_SYNC_INTERVAL_SEC".to_string(), "30".to_string());
        env.insert("INDEXER_OHLCV_CHECKPOINT_INTERVAL_SEC".to_string(), "120".to_string());
        env.insert("INDEXER_OHLCV_BACKFILL_DAYS".to_string(), "30".to_string());
        env.insert("TONAPI_API_KEY".to_string(), "super-secret-tonapi-key".to_string());
        let cfg = crate::daemon::load_indexer_config(&env).unwrap();
        assert!(cfg.ohlcv_enabled);
        assert_eq!(cfg.ohlcv_data_dir, Some(PathBuf::from("/tmp/ohlcv")));
        assert_eq!(cfg.ohlcv_sync_interval_sec, 30);
        assert_eq!(cfg.ohlcv_checkpoint_interval_sec, 120);
        assert_eq!(cfg.ohlcv_backfill_days, 30);
        assert_eq!(cfg.ohlcv_tonapi_api_key.as_deref(), Some("super-secret-tonapi-key"));
        assert_eq!(cfg.ohlcv_tonapi_min_spacing_ms, 350);
        // Default source is strict ADNL => history seeding defaults off.
        assert!(!cfg.ohlcv_seed_history);
        let debug = format!("{cfg:?}");
        assert!(!debug.contains("super-secret-tonapi-key"));
        assert!(debug.contains("redacted"));

        let mut no_seed_env = env.clone();
        no_seed_env.insert("INDEXER_OHLCV_SEED_HISTORY".to_string(), "false".to_string());
        assert!(!crate::daemon::load_indexer_config(&no_seed_env)
            .unwrap()
            .ohlcv_seed_history);

        let mut adnl_explicit_seed = env.clone();
        adnl_explicit_seed.insert("INDEXER_OHLCV_SOURCE".to_string(), "adnl".to_string());
        adnl_explicit_seed.insert("INDEXER_OHLCV_SEED_HISTORY".to_string(), "true".to_string());
        assert!(crate::daemon::load_indexer_config(&adnl_explicit_seed)
            .unwrap()
            .ohlcv_seed_history);

        let mut http_env = env.clone();
        http_env.insert("INDEXER_OHLCV_SOURCE".to_string(), "http".to_string());
        assert!(crate::daemon::load_indexer_config(&http_env)
            .unwrap()
            .ohlcv_seed_history);

        let mut fallback_env = env.clone();
        fallback_env.insert(
            "INDEXER_OHLCV_SOURCE".to_string(),
            "adnl_with_http_fallback".to_string(),
        );
        assert!(crate::daemon::load_indexer_config(&fallback_env)
            .unwrap()
            .ohlcv_seed_history);

        let mut override_env = env.clone();
        override_env.insert(
            "INDEXER_OHLCV_TONAPI_MIN_SPACING_MS".to_string(),
            "750".to_string(),
        );
        let cfg = crate::daemon::load_indexer_config(&override_env).unwrap();
        assert_eq!(cfg.ohlcv_tonapi_min_spacing_ms, 750);

        for bad in ["0", "366", "abc"] {
            let mut bad_env = EnvMap::new();
            bad_env.insert("INDEXER_OHLCV_BACKFILL_DAYS".to_string(), bad.to_string());
            assert!(
                crate::daemon::load_indexer_config(&bad_env).is_err(),
                "backfill days {bad} must be rejected"
            );
        }
    }

    #[test]
    fn backfill_budget_caps_at_30_pages_per_minute() {
        let mut budget = BackfillBudget::new();
        assert_eq!(budget.remaining(), MAX_BACKFILL_PAGES_PER_MINUTE);
        budget.record(17);
        assert_eq!(budget.remaining(), 13);
        budget.record(20);
        assert_eq!(budget.remaining(), 0);
        assert_eq!(budget.pages_used, MAX_BACKFILL_PAGES_PER_MINUTE);
        budget.record(5);
        assert_eq!(budget.remaining(), 0);
    }

    struct MockTransport {
        responses: Mutex<VecDeque<CoreResult<HttpResponse>>>,
        requests: Mutex<Vec<HttpRequest>>,
    }

    impl MockTransport {
        fn new(responses: Vec<CoreResult<HttpResponse>>) -> Self {
            Self {
                responses: Mutex::new(responses.into()),
                requests: Mutex::new(Vec::new()),
            }
        }

        fn requests(&self) -> Vec<HttpRequest> {
            self.requests.lock().unwrap().clone()
        }
    }

    #[async_trait]
    impl HttpTransport for MockTransport {
        async fn send(&self, request: HttpRequest) -> CoreResult<HttpResponse> {
            self.requests.lock().unwrap().push(request);
            let mut queue = self.responses.lock().unwrap();
            match queue.pop_front() {
                Some(response) => response,
                None => Err(CoreError::Http("mock transport exhausted".to_string())),
            }
        }
    }

    fn ok_json(body: serde_json::Value) -> CoreResult<HttpResponse> {
        Ok(HttpResponse {
            status: 200,
            body: serde_json::to_vec(&body).unwrap(),
            headers: vec![],
        })
    }

    fn non_swap_tx(lt: u64) -> serde_json::Value {
        serde_json::json!({
            "hash": format!("tx-{lt}"),
            "lt": lt,
            "utime": 1_700_000_000u64,
            "success": true,
            "aborted": false,
            "compute_phase": {"skipped": false, "success": true, "exit_code": 0},
            "action_phase": {"success": true, "result_code": 0, "skipped_actions": 0},
            "in_msg": {
                "msg_type": "int_msg",
                "bounced": false,
                "op_code": "0x1",
                "raw_body": ""
            }
        })
    }

    fn test_client(transport: MockTransport) -> TonApiClient<MockTransport> {
        test_client_with_page_limit(transport, 100)
    }

    fn test_client_with_page_limit(
        transport: MockTransport,
        page_limit: usize,
    ) -> TonApiClient<MockTransport> {
        TonApiClient::with_config(
            transport,
            TonApiFetcherConfig {
                base_url: "https://tonapi.example".to_string(),
                api_key: None,
                timeout_ms: 5_000,
                page_limit,
                min_request_spacing_ms: 0,
                retry_attempts: 1,
                retry_base_delay_ms: 0,
                toncenter_base_url: None,
                toncenter_api_key: None,
                prefer_toncenter_when_anonymous: true,
            },
        )
    }

    #[tokio::test]
    async fn sync_persists_cursors_and_checkpoints_roundtrip() {
        let dir = tempdir().unwrap();
        let runtime = OhlcvRuntime::new(test_config(dir.path()));
        let mut responses = Vec::new();
        for market_id in 0..5u64 {
            responses.push(ok_json(serde_json::json!({
                "transactions": [non_swap_tx(500 + market_id)]
            })));
        }
        // One empty backfill page per market marks history exhausted.
        for _ in 0..5 {
            responses.push(ok_json(serde_json::json!({ "transactions": [] })));
        }
        let transport = MockTransport::new(responses);
        let mut client = test_client(transport);
        let mut budget = BackfillBudget::new();
        runtime
            .sync_cycle_with_client(&mut client, &mut budget, 1_700_000_000)
            .await;
        assert!(runtime.dirty_mask() != 0);
        for (idx, req) in client.transport().requests().iter().enumerate() {
            assert_eq!(req.method, "GET");
            assert!(req.url.starts_with("https://tonapi.example/v2/blockchain/accounts/"));
            assert!(req.url.contains("limit=100"), "req {idx}: {}", req.url);
        }
        // 5 incremental + 5 backfill pages = 10 requests total, within budget.
        assert_eq!(client.transport().requests().len(), 10);
        assert_eq!(budget.pages_used, 5);

        runtime.save_dirty_checkpoints().await.unwrap();
        assert_eq!(runtime.dirty_mask(), 0);
        for market_id in 0..5u8 {
            assert!(
                runtime.checkpoint_path(u16::from(market_id)).exists(),
                "market-{market_id}.json"
            );
        }
        let reloaded = OhlcvRuntime::new(test_config(dir.path()));
        reloaded
            .markets
            .read()
            .unwrap()
            .iter()
            .for_each(|agg| {
                let id = u64::from(agg.market().market_id);
                assert_eq!(agg.last_seen_lt(), Some(500 + id));
                assert!(agg.backfill_complete());
            });
    }

    #[tokio::test(flavor = "current_thread")]
    async fn save_dirty_checkpoints_releases_markets_lock_before_blocking_io() {
        let dir = tempdir().unwrap();
        let runtime = Arc::new(OhlcvRuntime::new(test_config(dir.path())));
        runtime.mark_dirty(0);
        runtime
            .checkpoint_test_delay_ms
            .store(150, Ordering::SeqCst);
        let saver = Arc::clone(&runtime);
        let save_task = tokio::spawn(async move { saver.save_dirty_checkpoints().await });
        let deadline = Instant::now() + Duration::from_secs(3);
        while runtime.dirty_mask() != 0 && Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
        assert_eq!(runtime.dirty_mask(), 0, "save task should have started");
        let mut acquired_while_save_in_flight = false;
        while Instant::now() < deadline {
            if let Ok(guard) = runtime.markets.try_write() {
                drop(guard);
                if !save_task.is_finished() {
                    acquired_while_save_in_flight = true;
                    break;
                }
            }
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
        assert!(
            acquired_while_save_in_flight,
            "markets lock must be released before blocking checkpoint disk I/O"
        );
        save_task.await.unwrap().unwrap();
        assert_eq!(runtime.dirty_mask(), 0);
        assert!(runtime.checkpoint_path(0).exists());
    }

    #[tokio::test]
    async fn upstream_errors_do_not_advance_cursors_or_mark_dirty() {
        let dir = tempdir().unwrap();
        let runtime = OhlcvRuntime::new(test_config(dir.path()));
        let responses = (0..10)
            .map(|_| {
                Ok(HttpResponse {
                    status: 503,
                    body: b"upstream unavailable".to_vec(),
                    headers: vec![],
                })
            })
            .collect();
        let transport = MockTransport::new(responses);
        let mut client = test_client(transport);
        let mut budget = BackfillBudget::new();
        runtime
            .sync_cycle_with_client(&mut client, &mut budget, 1_700_000_000)
            .await;
        assert_eq!(runtime.dirty_mask(), 0);
        assert_eq!(budget.remaining(), 25); // 5 failed backfill attempts charged 1 each
        for aggregator in runtime.markets.read().unwrap().iter() {
            assert_eq!(aggregator.last_seen_lt(), None);
            assert_eq!(aggregator.backfill_before_lt(), None);
            assert!(!aggregator.backfill_complete());
        }
        runtime.save_dirty_checkpoints().await.unwrap();
        for market_id in 0..5u8 {
            assert!(!runtime.checkpoint_path(u16::from(market_id)).exists());
        }
    }

    #[test]
    fn binance_klines_and_tonapi_chart_parsers_are_clean() {
        let base = 1_700_006_400u64;
        let klines = serde_json::json!([
            [
                base * 1_000,
                "2.00",
                "2.50",
                "1.80",
                "2.20",
                "1000.0",
                (base + 86_399) * 1_000,
                "2200.0",
                42,
                "500.0",
                "1100.0",
                "0"
            ]
        ]);
        let candles = parse_binance_klines(klines.to_string()).unwrap();
        assert_eq!(candles.len(), 1);
        assert_eq!(candles[0].open_time, base);
        assert_eq!(candles[0].open, 2.0);
        assert_eq!(candles[0].high, 2.5);
        assert_eq!(candles[0].low, 1.8);
        assert_eq!(candles[0].close, 2.2);
        assert_eq!(candles[0].volume_quote, 2200.0);
        assert_eq!(candles[0].volume_base, 1000.0);
        assert_eq!(candles[0].trade_count, 42);
        assert!(parse_binance_klines("{}").is_err());
        let bad_ohlc = serde_json::json!([
            [base * 1_000, "2.00", "1.00", "1.80", "2.20", "1", 0, "1", 1, "0", "0", "0"]
        ]);
        assert!(parse_binance_klines(bad_ohlc.to_string()).is_err());

        let chart = serde_json::json!({
            "points": [
                [base + 60, 1.5],
                [base, "1.0"],
                [base + 120, 0.8],
                [base + 3_600 + 30, 0.7],
                [base + 7_200, 0.6],
                [base + 7_260, 0.9],
                ["bad", 9.0],
                [base + 130, -1.0]
            ]
        });
        let points = parse_tonapi_rates_chart(chart.to_string()).unwrap();
        assert_eq!(points.len(), 6);
        assert_eq!(points[0].timestamp_sec, base);
        assert_eq!(points[0].price, 1.0);
        let h1 = derive_ohlcv_candles(&points, Timeframe::H1);
        assert_eq!(h1.len(), 3);
        assert_eq!(h1[0].open_time, base);
        assert_eq!(h1[0].open, 1.0);
        assert_eq!(h1[0].high, 1.5);
        assert_eq!(h1[0].low, 0.8);
        assert_eq!(h1[0].close, 0.8);
        assert_eq!(h1[1].open_time, base + 3_600);
        assert_eq!(h1[1].open, 0.7);
        assert_eq!(h1[1].high, 0.7);
        assert_eq!(h1[1].low, 0.7);
        assert_eq!(h1[1].close, 0.7);
        assert_eq!(h1[2].open_time, base + 7_200);
        assert_eq!(h1[2].open, 0.6);
        assert_eq!(h1[2].high, 0.9);
        assert_eq!(h1[2].low, 0.6);
        assert_eq!(h1[2].close, 0.9);
        let d1 = derive_ohlcv_candles(&points, Timeframe::D1);
        assert_eq!(d1.len(), 1);
        assert_eq!(d1[0].open_time, base);
        assert_eq!(d1[0].open, 1.0);
        assert_eq!(d1[0].high, 1.5);
        assert_eq!(d1[0].low, 0.6);
        assert_eq!(d1[0].close, 0.9);
        assert_eq!(d1[0].volume_quote, 0.0);
        assert_eq!(d1[0].trade_count, 0);
        assert!(derive_ohlcv_candles(&points, Timeframe::M5).is_empty());
        assert!(parse_tonapi_rates_chart("{}").is_err());
        assert!(parse_tonapi_rates_chart(b"not json").is_err());
        let empty = derive_ohlcv_candles(&[], Timeframe::D1);
        assert!(empty.is_empty());
    }

    #[tokio::test]
    async fn seed_long_horizon_if_sparse_fetches_real_sources_and_persists() {
        let dir = tempdir().unwrap();
        let mut cfg = test_config(dir.path());
        cfg.seed_history = true;
        let runtime = OhlcvRuntime::new(cfg);
        let now = 1_800_000_000u64;
        let day_bucket = Timeframe::D1.bucket_start(now - 2 * 86_400);
        let hour_bucket = Timeframe::H1.bucket_start(now - 2 * 3_600);
        let binance_row = |bucket: u64| {
            serde_json::json!([
                bucket * 1_000,
                "1.0",
                "1.2",
                "0.9",
                "1.1",
                "100.0",
                (bucket + 3_599) * 1_000,
                "110.0",
                10,
                "50.0",
                "55.0",
                "0"
            ])
        };
        let chart = |bucket: u64, step: u64, count: u64| {
            let points: Vec<serde_json::Value> = (0..count)
                .map(|i| {
                    let ts = bucket - (count - 1 - i) * step;
                    serde_json::json!([ts, 2.0 + i as f64 * 0.001])
                })
                .collect();
            serde_json::json!({ "points": points })
        };
        // Dense Binance D1/H1 responses meet both sparse thresholds so no
        // fallback is triggered for Market 0.
        let binance_d1_rows: Vec<serde_json::Value> = (0..365u64)
            .map(|i| binance_row(day_bucket - (364 - i) * 86_400))
            .collect();
        let binance_h1_rows: Vec<serde_json::Value> = (0..299u64)
            .map(|i| binance_row(hour_bucket - (298 - i) * 3_600))
            .collect();
        let mut responses = vec![
            ok_json(serde_json::Value::Array(binance_d1_rows)),
            ok_json(serde_json::Value::Array(binance_h1_rows)),
        ];
        for _ in 0..4 {
            responses.push(ok_json(chart(day_bucket, 86_400, 30)));
            responses.push(ok_json(chart(hour_bucket, 3_600, 299)));
        }
        let transport = MockTransport::new(responses);
        let seeded = runtime.seed_long_horizon_if_sparse(&transport, now).await;
        assert_eq!(seeded, 365 + 299 + 4 * (30 + 299));
        assert_eq!(runtime.dirty_mask() & 0b1_1111, 0b1_1111);

        let reqs = transport.requests();
        assert_eq!(reqs.len(), 10);
        assert_eq!(
            reqs[0].url,
            "https://api.binance.com/api/v3/klines?symbol=GRAMUSDT&interval=1d&limit=365"
        );
        assert_eq!(
            reqs[1].url,
            "https://api.binance.com/api/v3/klines?symbol=GRAMUSDT&interval=1h&limit=720"
        );
        let tston = "EQC98_qAmNEptUtPc7W6xdHh_ZHrBUFpw5Ft_IzNU20QAJav";
        let ston = "EQA2kCVNwVsil2EM2mB0SkXytxCqQjS4mttjDpnXmwG9T6bO";
        for (idx, (token, currency)) in [
            (2usize, (tston, "usd")),
            (4, (tston, "ton")),
            (6, (ston, "usd")),
            (8, (ston, "ton")),
        ] {
            assert!(
                reqs[idx].url.starts_with(&format!(
                    "https://tonapi.io/v2/rates/chart?token={token}&currency={currency}&start_date="
                )),
                "req {idx}: {}",
                reqs[idx].url
            );
            assert!(reqs[idx].url.contains(&format!("&end_date={now}")));
        }
        // Daily and hourly windows use distinct start_date spans.
        assert!(reqs[2].url.contains(&format!(
            "start_date={}",
            now - 365 * 86_400
        )));
        assert!(reqs[3].url.contains(&format!(
            "start_date={}",
            now - 30 * 86_400
        )));

        runtime.save_dirty_checkpoints().await.unwrap();
        assert_eq!(runtime.dirty_mask(), 0);
        let reload_cfg = test_config(dir.path());
        let reloaded = OhlcvRuntime::new(reload_cfg);
        for market_id in 0..5u16 {
            let d1 = reloaded
                .query_candles(market_id, Timeframe::D1, 500)
                .unwrap();
            let expected_d1 = if market_id == 0 { 365 } else { 30 };
            assert_eq!(d1.points.len(), expected_d1, "market {market_id} D1");
            assert_eq!(d1.points.last().unwrap().timestamp_sec, day_bucket);
            let h1 = reloaded
                .query_candles(market_id, Timeframe::H1, 500)
                .unwrap();
            assert_eq!(h1.points.len(), 299, "market {market_id} H1");
            assert_eq!(h1.points.last().unwrap().timestamp_sec, hour_bucket);
        }
        // Disabled seeding performs no requests.
        let transport2 = MockTransport::new(vec![]);
        assert_eq!(reloaded.seed_long_horizon_if_sparse(&transport2, now).await, 0);
        assert!(transport2.requests().is_empty());
    }

    #[tokio::test]
    async fn seeder_skips_market_zero_with_full_year_daily_horizon() {
        let dir = tempdir().unwrap();
        let mut cfg = test_config(dir.path());
        cfg.seed_history = true;
        let runtime = OhlcvRuntime::new(cfg);
        let now = 1_800_000_000u64;
        fill_daily_horizon(&runtime, 0, now, SEED_FULL_YEAR_DAILY_THRESHOLD);
        fill_hourly_horizon(&runtime, 0, now, SEED_SPARSE_HOURLY_THRESHOLD);
        // Market 0 already has a full year (no top-up); pools 1..4 remain
        // sparse: empty TonAPI chart responses must still fall through to
        // DeFiLlama (plus cached GRAM cross-rate fetches for markets 2/4).
        let mut responses = Vec::new();
        for market_id in [1u8, 2, 3, 4] {
            for _ in [Timeframe::D1, Timeframe::H1] {
                responses.push(ok_json(serde_json::json!({"points": []})));
                responses.push(ok_json(llama_chart(&[])));
                if market_id == 2 {
                    responses.push(ok_json(llama_chart(&[])));
                }
            }
        }
        let transport = MockTransport::new(responses);
        let _ = runtime.seed_long_horizon_if_sparse(&transport, now).await;
        let reqs = transport.requests();
        assert_eq!(reqs.len(), 18);
        assert!(reqs.iter().all(|r| !r.url.contains("binance.com")), "{reqs:?}");
        assert_eq!(runtime.dirty_mask(), 0);
    }

    #[tokio::test]
    async fn short_binance_and_okx_daily_seeds_fall_through_to_defillama() {
        let dir = tempdir().unwrap();
        let mut cfg = test_config(dir.path());
        cfg.seed_history = true;
        let runtime = OhlcvRuntime::new(cfg);
        let now = 1_800_000_000u64;
        let today = Timeframe::D1.bucket_start(now);
        fill_hourly_horizon(&runtime, 0, now, SEED_SPARSE_HOURLY_THRESHOLD);
        for idx in 1..5 {
            fill_daily_horizon(&runtime, idx, now, SEED_SPARSE_DAILY_THRESHOLD);
            fill_hourly_horizon(&runtime, idx, now, SEED_SPARSE_HOURLY_THRESHOLD);
        }
        let binance_bucket = today - 100 * 86_400;
        let binance_row = serde_json::json!([[
            binance_bucket * 1_000,
            "1.0",
            "1.2",
            "0.9",
            "1.1",
            "100.0",
            (binance_bucket + 3_599) * 1_000,
            "110.0",
            10,
            "50.0",
            "55.0",
            "0"
        ]]);
        let okx_bucket = today - 99 * 86_400;
        let okx_body = serde_json::json!({
            "code": "0",
            "msg": "",
            "data": [[
                okx_bucket * 1_000,
                "1.0",
                "1.2",
                "0.9",
                "1.1",
                "100.0",
                "110.0",
                "0",
                "1"
            ]]
        });
        let llama_points: Vec<(u64, f64)> = (0..30u64)
            .map(|i| {
                let ts = today - (98 - i) * 86_400;
                (ts, 3.0 + i as f64 * 0.01)
            })
            .collect();
        let transport = MockTransport::new(vec![
            ok_json(binance_row),
            ok_json(okx_body),
            ok_json(llama_chart(&llama_points)),
        ]);
        let seeded = runtime.seed_long_horizon_if_sparse(&transport, now).await;
        assert_eq!(seeded, 32);
        let reqs = transport.requests();
        assert_eq!(reqs.len(), 3);
        assert!(reqs[0].url.contains("api.binance.com"));
        assert!(reqs[1].url.contains("okx.com"));
        assert!(reqs[2].url.contains("coins.llama.fi"));
        let d1 = runtime.query_candles(0, Timeframe::D1, 500).unwrap();
        assert_eq!(d1.points.len(), 32);
        assert_eq!(d1.points.first().unwrap().timestamp_sec, binance_bucket);
        assert_eq!(d1.points.last().unwrap().timestamp_sec, today - 69 * 86_400);
    }

    #[tokio::test]
    async fn empty_and_short_tonapi_seeds_fall_through_to_defillama() {
        let dir = tempdir().unwrap();
        let mut cfg = test_config(dir.path());
        cfg.seed_history = true;
        let runtime = OhlcvRuntime::new(cfg);
        let now = 1_800_000_100u64;
        let today = Timeframe::D1.bucket_start(now);
        fill_daily_horizon(&runtime, 0, now, SEED_FULL_YEAR_DAILY_THRESHOLD);
        fill_hourly_horizon(&runtime, 0, now, SEED_SPARSE_HOURLY_THRESHOLD);
        for idx in [2usize, 4] {
            fill_daily_horizon(&runtime, idx, now, SEED_SPARSE_DAILY_THRESHOLD);
            fill_hourly_horizon(&runtime, idx, now, SEED_SPARSE_HOURLY_THRESHOLD);
        }
        for idx in [1usize, 3] {
            fill_hourly_horizon(&runtime, idx, now, SEED_SPARSE_HOURLY_THRESHOLD);
        }
        let short_ts = today - 100 * 86_400;
        let llama_empty_points: Vec<(u64, f64)> = (0..30u64)
            .map(|i| (today - (98 - i) * 86_400, 4.0 + i as f64 * 0.01))
            .collect();
        let llama_short_fallback: Vec<(u64, f64)> = (0..30u64)
            .map(|i| (today - (98 - i) * 86_400, 5.0 + i as f64 * 0.01))
            .collect();
        let transport = MockTransport::new(vec![
            // Market 1 (direct USD): empty TonAPI -> DeFiLlama.
            ok_json(serde_json::json!({"points": []})),
            ok_json(llama_chart(&llama_empty_points)),
            // Market 3 (direct USD): 1-point short TonAPI -> DeFiLlama.
            ok_json(serde_json::json!({"points": [[short_ts, 2.0]]})),
            ok_json(llama_chart(&llama_short_fallback)),
        ]);
        let seeded = runtime.seed_long_horizon_if_sparse(&transport, now).await;
        assert_eq!(seeded, 30 + 1 + 30);
        let reqs = transport.requests();
        assert_eq!(reqs.len(), 4);
        assert!(reqs[0].url.starts_with("https://tonapi.io/"));
        assert!(reqs[1].url.starts_with("https://coins.llama.fi/"));
        assert!(reqs[2].url.starts_with("https://tonapi.io/"));
        assert!(reqs[3].url.starts_with("https://coins.llama.fi/"));
        let d1_m1 = runtime.query_candles(1, Timeframe::D1, 500).unwrap();
        assert_eq!(d1_m1.points.len(), 30);
        let d1_m3 = runtime.query_candles(3, Timeframe::D1, 500).unwrap();
        assert_eq!(d1_m3.points.len(), 31);
        assert_eq!(d1_m3.points.first().unwrap().timestamp_sec, short_ts);
    }

    fn llama_chart(points: &[(u64, f64)]) -> serde_json::Value {
        let prices: Vec<serde_json::Value> = points
            .iter()
            .map(|(timestamp, price)| {
                serde_json::json!({
                    "timestamp": timestamp,
                    "price": price,
                    "symbol": "TON",
                    "confidence": 0.99
                })
            })
            .collect();
        serde_json::json!({
            "coins": {
                "ton:test": {
                    "prices": prices
                }
            }
        })
    }

    fn fill_hourly_horizon(runtime: &OhlcvRuntime, market_index: usize, now: u64, count: usize) {
        let start = Timeframe::H1.bucket_start(now) - (count as u64 + 5) * 3_600;
        let mut markets = runtime.markets.write().unwrap();
        for h in 0..count as u64 {
            let ts = start + h * 3_600;
            assert!(markets[market_index].seed_historical_candle(
                Timeframe::H1,
                Candle {
                    open_time: ts,
                    open: 1.0,
                    high: 1.1,
                    low: 0.9,
                    close: 1.05,
                    volume_quote: 0.0,
                    volume_base: 0.0,
                    trade_count: 0,
                    buy_count: 0,
                    sell_count: 0,
                }
            ));
        }
    }

    fn fill_daily_horizon(runtime: &OhlcvRuntime, market_index: usize, now: u64, count: usize) {
        let start = Timeframe::D1.bucket_start(now) - (count as u64 + 5) * 86_400;
        let mut markets = runtime.markets.write().unwrap();
        for d in 0..count as u64 {
            let ts = start + d * 86_400;
            assert!(markets[market_index].seed_historical_candle(
                Timeframe::D1,
                Candle {
                    open_time: ts,
                    open: 1.0,
                    high: 1.1,
                    low: 0.9,
                    close: 1.05,
                    volume_quote: 0.0,
                    volume_base: 0.0,
                    trade_count: 0,
                    buy_count: 0,
                    sell_count: 0,
                }
            ));
        }
    }

    #[test]
    fn okx_and_defillama_parsers_validate_and_sort() {
        let base = 1_700_006_400u64;
        let row_new = serde_json::json!([
            (base + 3_600) * 1_000,
            "2.00",
            "2.50",
            "1.80",
            "2.20",
            "1000.0",
            "2200.0",
            "0",
            "0"
        ]);
        let row_old = serde_json::json!([
            base * 1_000,
            "1.00",
            "1.10",
            "0.90",
            "1.05",
            "500.0",
            "525.0",
            "525.0",
            "1"
        ]);
        let body = serde_json::json!({"code": "0", "msg": "", "data": [row_new, row_old]});
        let candles = parse_okx_candles(body.to_string()).unwrap();
        assert_eq!(candles.len(), 2);
        assert_eq!(candles[0].open_time, base);
        assert_eq!(candles[0].open, 1.0);
        assert_eq!(candles[0].high, 1.1);
        assert_eq!(candles[0].low, 0.9);
        assert_eq!(candles[0].close, 1.05);
        assert_eq!(candles[0].volume_base, 500.0);
        assert_eq!(candles[0].volume_quote, 525.0);
        assert_eq!(candles[1].open_time, base + 3_600);
        assert_eq!(candles[1].open, 2.0);
        assert_eq!(candles[1].high, 2.5);
        assert_eq!(candles[1].low, 1.8);
        assert_eq!(candles[1].close, 2.2);
        assert_eq!(candles[1].volume_quote, 2200.0);

        let bad_ohlc = serde_json::json!({
            "code": "0",
            "data": [[base * 1_000, "2.00", "1.00", "1.80", "2.20", "1", "1", "0", "1"]]
        });
        assert!(parse_okx_candles(bad_ohlc.to_string()).is_err());
        let bad_low = serde_json::json!({
            "code": "0",
            "data": [[base * 1_000, "2.00", "2.50", "2.10", "2.20", "1", "1", "0", "1"]]
        });
        assert!(parse_okx_candles(bad_low.to_string()).is_err());
        let bad_code = serde_json::json!({"code": "51001", "msg": "bad instId", "data": []});
        assert!(parse_okx_candles(bad_code.to_string()).is_err());
        assert!(parse_okx_candles("{}").is_err());

        let chart = serde_json::json!({
            "coins": {
                "ton:EQTEST": {
                    "prices": [
                        {"timestamp": base + 3_600, "price": 2.5},
                        {"timestamp": base, "price": "1.25"},
                        {"timestamp": base + 120, "price": 0.0},
                        {"timestamp": base + 180, "price": -1.0},
                        {"timestamp": "bad", "price": 3.0}
                    ]
                }
            }
        });
        let points = parse_defillama_chart(chart.to_string()).unwrap();
        assert_eq!(points.len(), 2);
        assert_eq!(
            points[0],
            HistoricalPricePoint {
                timestamp_sec: base,
                price: 1.25
            }
        );
        assert_eq!(
            points[1],
            HistoricalPricePoint {
                timestamp_sec: base + 3_600,
                price: 2.5
            }
        );
        assert!(parse_defillama_chart("{}").is_err());
        assert!(parse_defillama_chart(b"not json").is_err());
    }

    #[test]
    fn cross_rate_candles_align_strictly_by_bucket_and_skip_missing_legs() {
        let tf = Timeframe::D1;
        let b0 = tf.bucket_start(1_700_006_400);
        let b1 = b0 + 86_400;
        let b2 = b1 + 86_400;
        let b3 = b2 + 86_400;
        let base = vec![
            HistoricalPricePoint {
                timestamp_sec: b0 + 100,
                price: 4.0,
            },
            HistoricalPricePoint {
                timestamp_sec: b0 + 20_000,
                price: 5.0,
            },
            HistoricalPricePoint {
                timestamp_sec: b1 + 10,
                price: 7.5,
            },
            HistoricalPricePoint {
                timestamp_sec: b2 + 10,
                price: 8.0,
            },
        ];
        let gram = vec![
            HistoricalPricePoint {
                timestamp_sec: b0 + 50,
                price: 2.0,
            },
            HistoricalPricePoint {
                timestamp_sec: b0 + 50_000,
                price: 2.5,
            },
            HistoricalPricePoint {
                timestamp_sec: b1 + 500,
                price: 3.0,
            },
            HistoricalPricePoint {
                timestamp_sec: b3 + 10,
                price: 1.0,
            },
        ];
        let candles = derive_cross_rate_candles(&base, &gram, tf);
        assert_eq!(candles.len(), 2);
        assert_eq!(candles[0].open_time, b0);
        assert!((candles[0].open - 2.0).abs() < 1e-12);
        assert!((candles[0].high - 2.0).abs() < 1e-12);
        assert!((candles[0].low - 2.0).abs() < 1e-12);
        assert!((candles[0].close - 2.0).abs() < 1e-12);
        assert_eq!(candles[1].open_time, b1);
        assert!((candles[1].close - 2.5).abs() < 1e-12);
        assert!(candles.iter().all(|c| c.open_time != b2 && c.open_time != b3));
        assert_eq!(candles[0].volume_quote, 0.0);
        assert_eq!(candles[0].trade_count, 0);
    }

    #[tokio::test]
    async fn defillama_cross_rate_seeding_skips_misaligned_buckets() {
        let dir = tempdir().unwrap();
        let mut cfg = test_config(dir.path());
        cfg.seed_history = true;
        let runtime = OhlcvRuntime::new(cfg);
        let now = 1_800_000_000u64;
        fill_daily_horizon(&runtime, 0, now, SEED_FULL_YEAR_DAILY_THRESHOLD);
        fill_hourly_horizon(&runtime, 0, now, SEED_SPARSE_HOURLY_THRESHOLD);
        for idx in [1usize, 3, 4] {
            fill_daily_horizon(&runtime, idx, now, 30);
            fill_hourly_horizon(&runtime, idx, now, SEED_SPARSE_HOURLY_THRESHOLD);
        }
        let b0 = Timeframe::D1.bucket_start(now - 4 * 86_400);
        let b1 = b0 + 86_400;
        let b2 = b1 + 86_400;
        let b3 = b2 + 86_400;
        let h0 = Timeframe::H1.bucket_start(now - 4 * 3_600);
        let responses = vec![
            // Market 2 D1: TonAPI 429 -> base & GRAM series only partially overlap.
            Ok(HttpResponse {
                status: 429,
                body: b"rate limited".to_vec(),
                headers: vec![],
            }),
            ok_json(llama_chart(&[(b0, 4.0), (b1, 6.0), (b2, 8.0)])),
            ok_json(llama_chart(&[(b0, 2.0), (b2, 4.0), (b3, 5.0)])),
            // Market 2 H1: TonAPI skipped, aligned hourly bucket.
            ok_json(llama_chart(&[(h0, 9.0)])),
            ok_json(llama_chart(&[(h0, 3.0)])),
        ];
        let transport = MockTransport::new(responses);
        let seeded = runtime.seed_long_horizon_if_sparse(&transport, now).await;
        assert_eq!(seeded, 3);
        let d1 = runtime.query_candles(2, Timeframe::D1, 10).unwrap();
        assert_eq!(d1.points.len(), 2);
        assert_eq!(d1.points[0].timestamp_sec, b0);
        assert!((d1.points[0].price - 2.0).abs() < 1e-12);
        assert_eq!(d1.points[1].timestamp_sec, b2);
        assert!((d1.points[1].price - 2.0).abs() < 1e-12);
        assert!(d1
            .points
            .iter()
            .all(|point| point.timestamp_sec != b1 && point.timestamp_sec != b3));
        let h1 = runtime.query_candles(2, Timeframe::H1, 10).unwrap();
        assert_eq!(h1.points.len(), 1);
        assert!((h1.points[0].price - 3.0).abs() < 1e-12);
        let reqs = transport.requests();
        assert_eq!(reqs.len(), 5);
        assert_eq!(
            reqs.iter()
                .filter(|req| req.url.starts_with("https://tonapi.io/"))
                .count(),
            1
        );
    }

    #[tokio::test]
    async fn tonapi_429_cascades_to_defillama_with_cached_gram_cross_rates() {
        let dir = tempdir().unwrap();
        let mut cfg = test_config(dir.path());
        cfg.seed_history = true;
        let runtime = OhlcvRuntime::new(cfg);
        let now = 1_800_000_000u64;
        fill_daily_horizon(&runtime, 0, now, SEED_FULL_YEAR_DAILY_THRESHOLD);
        fill_hourly_horizon(&runtime, 0, now, SEED_SPARSE_HOURLY_THRESHOLD);
        let day_bucket = Timeframe::D1.bucket_start(now - 2 * 86_400);
        let hour_bucket = Timeframe::H1.bucket_start(now - 2 * 3_600);

        let responses = vec![
            // Market 1 D1: TonAPI 429 -> DeFiLlama direct USD.
            Ok(HttpResponse {
                status: 429,
                body: b"daily limit exceeded".to_vec(),
                headers: vec![],
            }),
            ok_json(llama_chart(&[(day_bucket, 3.0)])),
            // Market 1 H1: TonAPI skipped, direct USD.
            ok_json(llama_chart(&[(hour_bucket, 3.5)])),
            // Market 2 D1: base tsTON/USD then cached GRAM/USD.
            ok_json(llama_chart(&[(day_bucket, 5.0)])),
            ok_json(llama_chart(&[(day_bucket, 2.0)])),
            // Market 2 H1: base then GRAM.
            ok_json(llama_chart(&[(hour_bucket, 6.0)])),
            ok_json(llama_chart(&[(hour_bucket, 3.0)])),
            // Market 3 D1/H1: direct USD.
            ok_json(llama_chart(&[(day_bucket, 4.0)])),
            ok_json(llama_chart(&[(hour_bucket, 4.5)])),
            // Market 4 D1/H1: base then cached GRAM (no extra GRAM requests).
            ok_json(llama_chart(&[(day_bucket, 8.0)])),
            ok_json(llama_chart(&[(hour_bucket, 9.0)])),
        ];
        let transport = MockTransport::new(responses);
        let seeded = runtime.seed_long_horizon_if_sparse(&transport, now).await;
        assert_eq!(seeded, 8);

        let reqs = transport.requests();
        assert_eq!(reqs.len(), 11);
        assert_eq!(
            reqs.iter().filter(|r| r.url.starts_with("https://tonapi.io/")).count(),
            1
        );
        assert!(reqs[0].url.starts_with(
            "https://tonapi.io/v2/rates/chart?token=EQC98_qAmNEptUtPc7W6xdHh_ZHrBUFpw5Ft_IzNU20QAJav&currency=usd"
        ));
        let tston = "EQC98_qAmNEptUtPc7W6xdHh_ZHrBUFpw5Ft_IzNU20QAJav";
        let ston = "EQA2kCVNwVsil2EM2mB0SkXytxCqQjS4mttjDpnXmwG9T6bO";
        let daily_start = now - 365 * 86_400;
        let hourly_start = now - 500 * 3_600;
        assert_eq!(
            reqs[1].url,
            format!(
                "https://coins.llama.fi/chart/ton:{tston}?start={daily_start}&span=365&period=1d"
            )
        );
        assert_eq!(
            reqs[2].url,
            format!(
                "https://coins.llama.fi/chart/ton:{tston}?start={hourly_start}&span=500&period=1h"
            )
        );
        let gram_prefix = format!(
            "https://coins.llama.fi/chart/ton:{GRAM_MASTER}?start="
        );
        let gram_reqs: Vec<_> = reqs
            .iter()
            .filter(|r| r.url.starts_with(&gram_prefix))
            .collect();
        assert_eq!(gram_reqs.len(), 2);
        assert!(gram_reqs[0].url.contains("span=365&period=1d"));
        assert!(gram_reqs[1].url.contains("span=500&period=1h"));
        // Cached GRAM series: market 4 requests only its base STON series.
        assert!(reqs[7].url.contains(&format!("/ton:{ston}?")));
        assert!(reqs[9].url.contains(&format!("/ton:{ston}?")));

        let d1 = |market_id| {
            runtime
                .query_candles(market_id, Timeframe::D1, 10)
                .unwrap()
                .points
        };
        let h1 = |market_id| {
            runtime
                .query_candles(market_id, Timeframe::H1, 10)
                .unwrap()
                .points
        };
        assert!((d1(1)[0].price - 3.0).abs() < 1e-12);
        assert!((h1(1)[0].price - 3.5).abs() < 1e-12);
        assert_eq!(d1(1)[0].timestamp_sec, day_bucket);
        assert!((d1(2)[0].price - 2.5).abs() < 1e-12);
        assert!((h1(2)[0].price - 2.0).abs() < 1e-12);
        assert!((d1(3)[0].price - 4.0).abs() < 1e-12);
        assert!((h1(3)[0].price - 4.5).abs() < 1e-12);
        assert!((d1(4)[0].price - 4.0).abs() < 1e-12);
        assert!((h1(4)[0].price - 3.0).abs() < 1e-12);
        assert_eq!(runtime.dirty_mask() & 0b1_1110, 0b1_1110);
    }

    #[tokio::test]
    async fn binance_failure_cascades_to_okx_then_defillama() {
        let dir = tempdir().unwrap();
        let mut cfg = test_config(dir.path());
        cfg.seed_history = true;
        let runtime = OhlcvRuntime::new(cfg);
        let now = 1_800_000_000u64;
        for idx in 1..5 {
            fill_daily_horizon(&runtime, idx, now, 30);
            fill_hourly_horizon(&runtime, idx, now, SEED_SPARSE_HOURLY_THRESHOLD);
        }
        let day_bucket = Timeframe::D1.bucket_start(now - 2 * 86_400);
        let hour_bucket = Timeframe::H1.bucket_start(now - 2 * 3_600);
        let okx_hour = serde_json::json!({
            "code": "0",
            "msg": "",
            "data": [[
                hour_bucket * 1_000,
                "1.0",
                "1.2",
                "0.9",
                "1.1",
                "100.0",
                "110.0",
                "0",
                "1"
            ]]
        });
        let fallback_hour = hour_bucket - 3_600;
        let responses = vec![
            Ok(HttpResponse {
                status: 503,
                body: b"binance unavailable".to_vec(),
                headers: vec![],
            }),
            Ok(HttpResponse {
                status: 500,
                body: b"okx unavailable".to_vec(),
                headers: vec![],
            }),
            ok_json(llama_chart(&[(day_bucket, 2.0)])),
            Ok(HttpResponse {
                status: 503,
                body: b"binance unavailable".to_vec(),
                headers: vec![],
            }),
            ok_json(okx_hour),
            // OKX returned only one hourly candle (<299 sparse threshold), so
            // seeding must continue to the DeFiLlama fallback.
            ok_json(llama_chart(&[(fallback_hour, 1.0)])),
        ];
        let transport = MockTransport::new(responses);
        let seeded = runtime.seed_long_horizon_if_sparse(&transport, now).await;
        assert_eq!(seeded, 3);
        let reqs = transport.requests();
        assert_eq!(reqs.len(), 6);
        assert_eq!(
            reqs[0].url,
            "https://api.binance.com/api/v3/klines?symbol=GRAMUSDT&interval=1d&limit=365"
        );
        assert_eq!(
            reqs[1].url,
            "https://www.okx.com/api/v5/market/candles?instId=GRAM-USDT&bar=1D&limit=300"
        );
        assert_eq!(
            reqs[2].url,
            format!(
                "https://coins.llama.fi/chart/ton:{GRAM_MASTER}?start={}&span=365&period=1d",
                now - 365 * 86_400
            )
        );
        assert_eq!(
            reqs[3].url,
            "https://api.binance.com/api/v3/klines?symbol=GRAMUSDT&interval=1h&limit=720"
        );
        assert_eq!(
            reqs[4].url,
            "https://www.okx.com/api/v5/market/candles?instId=GRAM-USDT&bar=1H&limit=300"
        );
        assert!(
            reqs[5].url.starts_with(&format!(
                "https://coins.llama.fi/chart/ton:{GRAM_MASTER}?"
            )) && reqs[5].url.contains("period=1h"),
            "req 5: {}",
            reqs[5].url
        );
        let d1 = runtime.query_candles(0, Timeframe::D1, 10).unwrap();
        assert_eq!(d1.points.len(), 1);
        assert_eq!(d1.points[0].timestamp_sec, day_bucket);
        assert!((d1.points[0].price - 2.0).abs() < 1e-12);
        let h1 = runtime.query_candles(0, Timeframe::H1, 10).unwrap();
        assert_eq!(h1.points.len(), 2);
        assert_eq!(h1.points[0].timestamp_sec, fallback_hour);
        assert!((h1.points[0].price - 1.0).abs() < 1e-12);
        let okx_point = &h1.points[1];
        assert_eq!(okx_point.timestamp_sec, hour_bucket);
        assert!((okx_point.high - 1.2).abs() < 1e-12);
        assert!((okx_point.low - 0.9).abs() < 1e-12);
        assert!((okx_point.price - 1.1).abs() < 1e-12);
        assert!((okx_point.volume_usd - 110.0).abs() < 1e-12);
    }

    #[tokio::test]
    async fn seeder_makes_zero_requests_when_market_zero_has_full_year_and_all_pools_are_non_sparse() {
        let dir = tempdir().unwrap();
        let mut cfg = test_config(dir.path());
        cfg.seed_history = true;
        let runtime = OhlcvRuntime::new(cfg);
        let now = 1_800_000_000u64;
        fill_daily_horizon(&runtime, 0, now, SEED_FULL_YEAR_DAILY_THRESHOLD);
        fill_hourly_horizon(&runtime, 0, now, SEED_SPARSE_HOURLY_THRESHOLD);
        for idx in 1..5 {
            fill_daily_horizon(&runtime, idx, now, 30);
            fill_hourly_horizon(&runtime, idx, now, SEED_SPARSE_HOURLY_THRESHOLD);
        }
        assert!(!runtime.seed_context().any_sparse());
        let transport = MockTransport::new(vec![]);
        assert_eq!(runtime.seed_long_horizon_if_sparse(&transport, now).await, 0);
        assert!(transport.requests().is_empty());
        assert_eq!(runtime.dirty_mask(), 0);
    }

    #[tokio::test]
    async fn seeder_tops_up_exact_sparse_threshold_market_zero_from_defillama() {
        let dir = tempdir().unwrap();
        let mut cfg = test_config(dir.path());
        cfg.seed_history = true;
        let runtime = OhlcvRuntime::new(cfg);
        let now = 1_800_000_000u64;
        // Market 0 sits exactly on the sparse boundary (30 daily candles);
        // other markets are non-sparse so only the Market 0 top-up can pass.
        fill_daily_horizon(&runtime, 0, now, SEED_SPARSE_DAILY_THRESHOLD);
        fill_hourly_horizon(&runtime, 0, now, SEED_SPARSE_HOURLY_THRESHOLD);
        for idx in 1..5 {
            fill_daily_horizon(&runtime, idx, now, SEED_SPARSE_DAILY_THRESHOLD);
            fill_hourly_horizon(&runtime, idx, now, SEED_SPARSE_HOURLY_THRESHOLD);
        }
        let seed_ctx = runtime.seed_context();
        assert!(!seed_ctx.is_sparse(0));
        assert!(!seed_ctx.any_sparse());
        assert!(seed_ctx.needs_market_zero_full_year_topup());
        assert!(seed_ctx.needs_seed_pass());

        let today_bucket = Timeframe::D1.bucket_start(now);
        let llama_points: Vec<(u64, f64)> = (0..=365u64)
            .map(|d| (today_bucket - (365 - d) * 86_400, 9.0 + d as f64 * 0.001))
            .collect();
        let transport = MockTransport::new(vec![ok_json(llama_chart(&llama_points))]);
        let seeded = runtime.seed_long_horizon_if_sparse(&transport, now).await;
        assert_eq!(seeded, 365 - SEED_SPARSE_DAILY_THRESHOLD);
        let reqs = transport.requests();
        assert_eq!(reqs.len(), 1);
        assert_eq!(
            reqs[0].url,
            format!(
                "https://coins.llama.fi/chart/ton:{GRAM_MASTER}?start={}&span=365&period=1d",
                now - 365 * 86_400
            )
        );
        assert_eq!(
            runtime.query_candles(0, Timeframe::D1, 500).unwrap().points.len(),
            365
        );
        assert!(!runtime.seed_context().needs_market_zero_full_year_topup());
        assert!(!runtime.seed_context().needs_seed_pass());
    }

    #[tokio::test]
    async fn seeder_with_dense_daily_but_sparse_hourly_still_seeds_h1() {
        let dir = tempdir().unwrap();
        let mut cfg = test_config(dir.path());
        cfg.seed_history = true;
        let runtime = OhlcvRuntime::new(cfg);
        let now = 1_800_000_000u64;
        // Market 0 has >=300 daily candles (daily non-sparse, full-year top-up
        // not needed) but a completely empty hourly horizon => must seed H1.
        fill_daily_horizon(&runtime, 0, now, SEED_FULL_YEAR_DAILY_THRESHOLD);
        for idx in 1..5 {
            fill_daily_horizon(&runtime, idx, now, 30);
            fill_hourly_horizon(&runtime, idx, now, SEED_SPARSE_HOURLY_THRESHOLD);
        }
        let seed_ctx = runtime.seed_context();
        assert!(!seed_ctx.daily_is_sparse(0));
        assert!(seed_ctx.hourly_is_sparse(0));
        assert!(seed_ctx.is_sparse(0));
        assert!(seed_ctx.any_sparse());
        assert!(seed_ctx.needs_seed_pass());

        let hour_bucket = Timeframe::H1.bucket_start(now - 2 * 3_600);
        let binance_rows: Vec<serde_json::Value> = (0..SEED_SPARSE_HOURLY_THRESHOLD as u64)
            .map(|i| {
                let bucket = hour_bucket - (SEED_SPARSE_HOURLY_THRESHOLD as u64 - 1 - i) * 3_600;
                serde_json::json!([
                    bucket * 1_000,
                    "1.0",
                    "1.1",
                    "0.9",
                    "1.05",
                    "100.0",
                    (bucket + 3_599) * 1_000,
                    "105.0",
                    10,
                    "50.0",
                    "52.5",
                    "0"
                ])
            })
            .collect();
        let transport = MockTransport::new(vec![ok_json(serde_json::Value::Array(
            binance_rows,
        ))]);
        let seeded = runtime.seed_long_horizon_if_sparse(&transport, now).await;
        assert_eq!(seeded, SEED_SPARSE_HOURLY_THRESHOLD);
        let reqs = transport.requests();
        assert_eq!(reqs.len(), 1);
        assert_eq!(
            reqs[0].url,
            "https://api.binance.com/api/v3/klines?symbol=GRAMUSDT&interval=1h&limit=720"
        );
        let h1 = runtime.query_candles(0, Timeframe::H1, 500).unwrap();
        assert_eq!(h1.points.len(), SEED_SPARSE_HOURLY_THRESHOLD);
        assert_eq!(h1.points.last().unwrap().timestamp_sec, hour_bucket);
        // Daily horizon was not re-fetched or overridden.
        let d1 = runtime.query_candles(0, Timeframe::D1, 500).unwrap();
        assert_eq!(d1.points.len(), SEED_FULL_YEAR_DAILY_THRESHOLD);
    }

    #[tokio::test]
    async fn okx_h1_limit_300_minus_current_bucket_is_non_sparse_and_terminates() {
        let dir = tempdir().unwrap();
        let mut cfg = test_config(dir.path());
        cfg.seed_history = true;
        let runtime = OhlcvRuntime::new(cfg);
        let now = 1_800_000_000u64;
        let current_hour = Timeframe::H1.bucket_start(now);
        assert_eq!(SEED_SPARSE_HOURLY_THRESHOLD, 299);

        fill_daily_horizon(&runtime, 0, now, SEED_FULL_YEAR_DAILY_THRESHOLD);
        for idx in 1..5 {
            fill_daily_horizon(&runtime, idx, now, SEED_SPARSE_DAILY_THRESHOLD);
            fill_hourly_horizon(&runtime, idx, now, SEED_SPARSE_HOURLY_THRESHOLD);
        }
        assert!(runtime.seed_context().hourly_is_sparse(0));

        // OKX H1 `limit=300` returns 300 rows including the current incomplete
        // bucket, so apply_seeded_candles stores at most 299.
        let okx_rows: Vec<serde_json::Value> = (0..300u64)
            .map(|i| {
                let bucket = current_hour - (299 - i) * 3_600;
                serde_json::json!([
                    bucket * 1_000,
                    "1.0",
                    "1.2",
                    "0.9",
                    "1.1",
                    "100.0",
                    "110.0",
                    "0",
                    "1"
                ])
            })
            .collect();
        let okx_body = serde_json::json!({"code": "0", "msg": "", "data": okx_rows});
        let transport = MockTransport::new(vec![
            Ok(HttpResponse {
                status: 503,
                body: b"binance unavailable".to_vec(),
                headers: vec![],
            }),
            ok_json(okx_body),
        ]);
        let seeded = runtime.seed_long_horizon_if_sparse(&transport, now).await;
        assert_eq!(seeded, 299);
        assert_eq!(
            runtime.markets.read().unwrap()[0].hourly_horizon_count(),
            299
        );
        assert!(!runtime.seed_context().hourly_is_sparse(0));
        assert!(!runtime.seed_context().needs_seed_pass());
        let reqs = transport.requests();
        assert_eq!(reqs.len(), 2);
        assert_eq!(
            reqs[1].url,
            "https://www.okx.com/api/v5/market/candles?instId=GRAM-USDT&bar=1H&limit=300"
        );
        // Once 299 hourly candles exist, the periodic seeder makes zero HTTP
        // requests instead of retrying forever every 30 minutes.
        let transport2 = MockTransport::new(vec![]);
        assert_eq!(runtime.seed_long_horizon_if_sparse(&transport2, now).await, 0);
        assert!(transport2.requests().is_empty());
    }

    #[tokio::test]
    async fn partial_okx_h1_seed_continues_to_defillama_fallback() {
        let dir = tempdir().unwrap();
        let mut cfg = test_config(dir.path());
        cfg.seed_history = true;
        let runtime = OhlcvRuntime::new(cfg);
        let now = 1_800_000_000u64;
        let current_hour = Timeframe::H1.bucket_start(now);
        fill_daily_horizon(&runtime, 0, now, SEED_FULL_YEAR_DAILY_THRESHOLD);
        for idx in 1..5 {
            fill_daily_horizon(&runtime, idx, now, SEED_SPARSE_DAILY_THRESHOLD);
            fill_hourly_horizon(&runtime, idx, now, SEED_SPARSE_HOURLY_THRESHOLD);
        }

        let okx_hour = current_hour - 3_600;
        let okx_body = serde_json::json!({
            "code": "0",
            "msg": "",
            "data": [[
                okx_hour * 1_000,
                "1.0",
                "1.2",
                "0.9",
                "1.1",
                "100.0",
                "110.0",
                "0",
                "1"
            ]]
        });
        let llama_points: Vec<(u64, f64)> = (1..=300u64)
            .map(|i| (current_hour - i * 3_600, 2.0 + (i % 5) as f64 * 0.1))
            .collect();
        let transport = MockTransport::new(vec![
            Ok(HttpResponse {
                status: 503,
                body: b"binance unavailable".to_vec(),
                headers: vec![],
            }),
            ok_json(okx_body),
            ok_json(llama_chart(&llama_points)),
        ]);
        let seeded = runtime.seed_long_horizon_if_sparse(&transport, now).await;
        assert_eq!(seeded, 300);
        assert!(!runtime.seed_context().hourly_is_sparse(0));
        let reqs = transport.requests();
        assert_eq!(reqs.len(), 3);
        assert!(
            reqs[2].url.starts_with(&format!(
                "https://coins.llama.fi/chart/ton:{GRAM_MASTER}?"
            )) && reqs[2].url.contains("period=1h"),
            "req 2: {}",
            reqs[2].url
        );
        assert_eq!(
            runtime.query_candles(0, Timeframe::H1, 500).unwrap().points.len(),
            300
        );
    }

    #[tokio::test]
    async fn seeder_tops_up_177_day_binance_checkpoint_without_overwriting_ohlcv() {
        let dir = tempdir().unwrap();
        let now = 1_800_000_000u64;
        let today_bucket = Timeframe::D1.bucket_start(now);
        let start_bucket = today_bucket - 177 * 86_400;
        let binance_points: Vec<(u64, f64, f64, f64, f64, f64)> = (0..177u64)
            .map(|d| {
                let open = 2.0 + d as f64;
                (
                    start_bucket + d * 86_400,
                    open,
                    open + 0.5,
                    open - 0.25,
                    open + 0.25,
                    1_000.0 + d as f64,
                )
            })
            .collect();
        {
            let mut cfg = test_config(dir.path());
            cfg.seed_history = true;
            let runtime = OhlcvRuntime::new(cfg);
            for idx in 0..5 {
                fill_hourly_horizon(&runtime, idx, now, SEED_SPARSE_HOURLY_THRESHOLD);
            }
            for idx in 1..5 {
                fill_daily_horizon(&runtime, idx, now, 30);
            }
            {
                let mut markets = runtime.markets.write().unwrap();
                for (ts, open, high, low, close, volume_quote) in &binance_points {
                    assert!(markets[0].seed_historical_candle(
                        Timeframe::D1,
                        Candle {
                            open_time: *ts,
                            open: *open,
                            high: *high,
                            low: *low,
                            close: *close,
                            volume_quote: *volume_quote,
                            volume_base: *volume_quote / *close,
                            trade_count: 12,
                            buy_count: 7,
                            sell_count: 5,
                        }
                    ));
                }
            }
            assert_eq!(runtime.query_candles(0, Timeframe::D1, 500).unwrap().points.len(), 177);
            for idx in 0..5u16 {
                runtime.mark_dirty(idx);
            }
            runtime.save_dirty_checkpoints().await.unwrap();
        }

        // Reload from the 177-day checkpoint: Market 0 is no longer "sparse"
        // (>= 30 days) but still needs its full-year daily top-up.
        let mut reload_cfg = test_config(dir.path());
        reload_cfg.seed_history = true;
        let reloaded = OhlcvRuntime::new(reload_cfg);
        assert!(!reloaded.seed_context().any_sparse());
        assert!(reloaded.seed_context().needs_market_zero_full_year_topup());
        assert!(reloaded.seed_context().needs_seed_pass());

        // DeFiLlama provides a full year with deliberately different prices,
        // including overlapping days that must NOT overwrite Binance candles.
        let llama_points: Vec<(u64, f64)> = (0..=365u64)
            .map(|d| (today_bucket - (365 - d) * 86_400, 9.0 + d as f64 * 0.001))
            .collect();
        let transport = MockTransport::new(vec![ok_json(llama_chart(&llama_points))]);
        let seeded = reloaded.seed_long_horizon_if_sparse(&transport, now).await;
        assert_eq!(seeded, 188);
        let reqs = transport.requests();
        assert_eq!(reqs.len(), 1);
        assert_eq!(
            reqs[0].url,
            format!(
                "https://coins.llama.fi/chart/ton:{GRAM_MASTER}?start={}&span=365&period=1d",
                now - 365 * 86_400
            )
        );

        let response = reloaded.query_candles(0, Timeframe::D1, 500).unwrap();
        assert_eq!(response.points.len(), 365);
        assert!(response.points.len() >= SEED_FULL_YEAR_DAILY_THRESHOLD);
        assert_eq!(response.points[0].timestamp_sec, today_bucket - 365 * 86_400);
        assert_eq!(
            response.points.last().unwrap().timestamp_sec,
            today_bucket - 86_400
        );
        let by_ts: HashMap<u64, _> = response
            .points
            .iter()
            .map(|p| (p.timestamp_sec, p.clone()))
            .collect();
        // Raw stored OHLC lives in the checkpoint (query applies carry-forward
        // to `open`/extremes), so inspect the persisted daily buckets directly.
        reloaded.save_dirty_checkpoints().await.unwrap();
        let checkpoint_path = reloaded.checkpoint_path(0);
        let checkpoint: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&checkpoint_path).unwrap()).unwrap();
        let raw_daily = checkpoint["daily_buckets"].as_array().unwrap();
        let raw_by_ts: HashMap<u64, &serde_json::Value> = raw_daily
            .iter()
            .map(|bucket| (bucket["open_time"].as_u64().unwrap(), bucket))
            .collect();
        for (ts, open, high, low, close, volume_quote) in &binance_points {
            let point = by_ts.get(ts).expect("binance candle missing after top-up");
            let raw = raw_by_ts.get(ts).expect("raw binance bucket missing after top-up");
            assert_eq!(raw["open"].as_f64().unwrap(), *open, "open changed at {ts}");
            assert_eq!(raw["high"].as_f64().unwrap(), *high, "high changed at {ts}");
            assert_eq!(raw["low"].as_f64().unwrap(), *low, "low changed at {ts}");
            assert_eq!(raw["close"].as_f64().unwrap(), *close, "close changed at {ts}");
            assert_eq!(point.price, *close, "close changed at {ts}");
            assert_eq!(point.volume_usd, *volume_quote, "volume changed at {ts}");
        }

        // Once >= 300 daily candles exist, no further HTTP requests are made.
        assert!(!reloaded.seed_context().needs_market_zero_full_year_topup());
        assert!(!reloaded.seed_context().needs_seed_pass());
        let transport2 = MockTransport::new(vec![]);
        assert_eq!(reloaded.seed_long_horizon_if_sparse(&transport2, now).await, 0);
        assert!(transport2.requests().is_empty());
    }

    #[test]
    fn runtime_config_env_parses_toncenter_failover_without_reusing_rpc_key() {
        let defaults = crate::daemon::load_indexer_config(&EnvMap::new()).unwrap();
        assert_eq!(defaults.ohlcv_toncenter_url, TONCENTER_BASE_URL);
        assert!(defaults.ohlcv_toncenter_api_key.is_none());
        assert!(defaults.rpc_fallback_endpoints.is_empty());

        let mut env = EnvMap::new();
        env.insert(
            "RPC_API_KEY".to_string(),
            "testnet-rpc-key-must-not-be-reused".to_string(),
        );
        let cfg = crate::daemon::load_indexer_config(&env).unwrap();
        assert!(cfg.ohlcv_toncenter_api_key.is_none());

        env.insert(
            "INDEXER_OHLCV_TONCENTER_URL".to_string(),
            "https://toncenter.example.com/".to_string(),
        );
        env.insert(
            "TONCENTER_MAINNET_API_KEY".to_string(),
            "super-secret-mainnet-key".to_string(),
        );
        let cfg = crate::daemon::load_indexer_config(&env).unwrap();
        assert_eq!(cfg.ohlcv_toncenter_url, "https://toncenter.example.com");
        assert_eq!(
            cfg.ohlcv_toncenter_api_key.as_deref(),
            Some("super-secret-mainnet-key")
        );
        let debug = format!("{cfg:?}");
        assert!(!debug.contains("super-secret-mainnet-key"), "{debug}");
        assert!(!debug.contains("testnet-rpc-key-must-not-be-reused"), "{debug}");
        assert!(debug.contains("ohlcv_toncenter_url"));
        assert!(debug.contains("redacted"));

        let ohlcv_debug = format!(
            "{:?}",
            OhlcvRuntimeConfig::new("/tmp/ohlcv").with_toncenter_failover(
                "https://toncenter.example",
                Some("super-secret-mainnet-key".to_string())
            )
        );
        assert!(!ohlcv_debug.contains("super-secret-mainnet-key"));
        assert!(ohlcv_debug.contains("redacted"));

        // Primary env var takes precedence over alias.
        env.insert(
            "INDEXER_OHLCV_TONCENTER_API_KEY".to_string(),
            "primary-toncenter-key".to_string(),
        );
        let cfg = crate::daemon::load_indexer_config(&env).unwrap();
        assert_eq!(cfg.ohlcv_toncenter_api_key.as_deref(), Some("primary-toncenter-key"));

        env.insert(
            "RPC_FALLBACK_ENDPOINTS".to_string(),
            "https://tc-fallback.example/api/v2/jsonRPC, https://tc-fallback2.example/"
                .to_string(),
        );
        let cfg = crate::daemon::load_indexer_config(&env).unwrap();
        assert_eq!(
            cfg.rpc_fallback_endpoints,
            vec![
                "https://tc-fallback.example/api/v2/jsonRPC".to_string(),
                "https://tc-fallback2.example".to_string()
            ]
        );
        let debug = format!("{cfg:?}");
        assert!(debug.contains("rpc_fallback_endpoints"));

        let mut bad_env = EnvMap::new();
        bad_env.insert(
            "RPC_FALLBACK_ENDPOINTS".to_string(),
            "http://insecure.example".to_string(),
        );
        assert!(crate::daemon::load_indexer_config(&bad_env).is_err());
    }

    #[test]
    fn runtime_build_client_wires_toncenter_failover_config() {
        let dir = tempdir().unwrap();
        let mut cfg = test_config(dir.path());
        cfg.toncenter_base_url = "https://toncenter.example".to_string();
        cfg.toncenter_api_key = Some("tc-key-value".to_string());
        let runtime = OhlcvRuntime::new(cfg);
        let client = runtime.build_client();
        let config = client.config();
        assert_eq!(
            config.toncenter_base_url.as_deref(),
            Some("https://toncenter.example")
        );
        assert_eq!(config.toncenter_api_key.as_deref(), Some("tc-key-value"));
        assert!(config.prefer_toncenter_when_anonymous);
        let debug = format!("{config:?}");
        assert!(!debug.contains("tc-key-value"));
    }

    const FIXTURE_BUY_GRAM_TX_HASH: &str =
        "0495480453a98edf3deb465e227adc938565aec8ab009328ecc2c808a15f04d7";
    const FIXTURE_BUY_GRAM_LT: u64 = 125_506_694_000_061;
    const FIXTURE_BUY_GRAM_UTIME: u64 = 1_798_214_199;
    const FIXTURE_BUY_GRAM_IN_RAW: &str = "b5ee9c720101030100f60001636664de2a1f6725c392c18cd18001ef374b28c22a9641ebbf871b1fc9b77701ee51c386551bd1e19a96ef3ba02226168dfa100101e16664de2a801244183034d9fd59a236f71ec4271be377399056dda4cc3a5ebf5dc40967df6410003de6e965184552c83d77f0e363f936eee03dca3870caa37a3c3352dde7740446003d7282b61feca037cdddf3e3844e6a620400ec83aa4365f6dbe7096f88cf5678800000007fffffffc002009543a9712fe8001ef374b28c22a9641ebbf871b1fc9b77701ee51c386551bd1e19a96ef3ba022200001e4005492f827c95ad63903a32f00a2f61bd1db1de7acd1c6ec4823b43cde4940f9dc8";
    const FIXTURE_BUY_GRAM_PAY_TO_RAW: &str = "b5ee9c720101020100c30001e9657b54f51f6725c392c18cd18001ef374b28c22a9641ebbf871b1fc9b77701ee51c386551bd1e19a96ef3ba0223001eb9415b0ff6501be6eef9f1c227353102007641d521b2fb6df384b7c467ab3c60007bcdd2ca308aa5907aefe1c6c7f26dddc07b9470e19546f47866a5bbcee8088e321b872a001009100801245ac4fafb1db7a01c9c477b618a94eddcbc3e8cae7435e882f0aff47c47d23e8765d21bd002488306069b3fab3446dee3d884e37c6ee7320adbb499874bd7ebb8812cfbec820";

    fn mock_masterchain_info() -> MasterchainInfo {
        MasterchainInfo {
            last: BlockIdExt {
                workchain: -1,
                shard: i64::MIN,
                seqno: 123,
                root_hash: [0x11; 32],
                file_hash: [0x22; 32],
            },
            state_root_hash: [0x33; 32],
            init: ZeroStateIdExt {
                workchain: -1,
                root_hash: [0x44; 32],
                file_hash: [0x55; 32],
            },
        }
    }

    fn present_state(last_trans_lt: u64, last_trans_hash: [u8; 32]) -> VerifiedAccountState {
        VerifiedAccountState::Present {
            last_trans_lt,
            last_trans_hash,
            balance_nano: 1,
            status: AccountStatusKind::Active,
        }
    }

    fn parsed_buy_gram_tx(
        hash_hex: &str,
        lt: u64,
        utime: u64,
        prev_trans_lt: u64,
        prev_trans_hash: [u8; 32],
    ) -> ParsedTlbTransaction {
        let hash_bytes = hex::decode(hash_hex).unwrap();
        let mut hash = [0u8; 32];
        hash.copy_from_slice(&hash_bytes);
        ParsedTlbTransaction {
            hash,
            account_addr: [0xAB; 32],
            lt,
            prev_trans_hash,
            prev_trans_lt,
            utime,
            outmsg_cnt: 1,
            orig_status: "active",
            end_status: "active",
            aborted: false,
            compute_phase: Some(ParsedTlbComputePhase {
                skipped: false,
                success: true,
                exit_code: Some(0),
            }),
            action_phase: Some(ParsedTlbActionPhase {
                success: true,
                result_code: 0,
                skipped_actions: 0,
                total_actions: 1,
            }),
            success: true,
            in_msg: Some(ParsedTlbMessage {
                msg_type: "int_msg",
                bounced: false,
                src: Some(TonAddress::new(0, [0x11; 32])),
                dest: Some(TonAddress::new(0, [0x22; 32])),
                created_lt: 1,
                body_boc: hex::decode(FIXTURE_BUY_GRAM_IN_RAW).unwrap(),
            }),
            out_msgs: vec![ParsedTlbMessage {
                msg_type: "int_msg",
                bounced: false,
                src: Some(TonAddress::new(0, [0x22; 32])),
                dest: Some(TonAddress::new(0, [0x33; 32])),
                created_lt: 2,
                body_boc: hex::decode(FIXTURE_BUY_GRAM_PAY_TO_RAW).unwrap(),
            }],
        }
    }

    fn empty_tx_page() -> CoreResult<LiteTxResult> {
        Ok(LiteTxResult::Transactions(Vec::new()))
    }

    fn tonapi_swap_tx_json(hash: &str, lt: u64, utime: u64) -> serde_json::Value {
        serde_json::json!({
            "hash": hash,
            "lt": lt,
            "utime": utime,
            "success": true,
            "aborted": false,
            "compute_phase": {"skipped": false, "success": true, "exit_code": 0},
            "action_phase": {"success": true, "result_code": 0, "skipped_actions": 0},
            "in_msg": {
                "msg_type": "int_msg",
                "bounced": false,
                "op_code": "0x6664de2a",
                "raw_body": FIXTURE_BUY_GRAM_IN_RAW
            },
            "out_msgs": [{
                "op_code": "0x657b54f5",
                "raw_body": FIXTURE_BUY_GRAM_PAY_TO_RAW
            }]
        })
    }

    struct MockLiteClient {
        state: VerifiedAccountState,
        fail_state_all: bool,
        fail_state_first: bool,
        fail_state_second: bool,
        state_calls: AtomicUsize,
        tx_calls: Mutex<Vec<(u32, u64, [u8; 32])>>,
        pages: Mutex<VecDeque<CoreResult<LiteTxResult>>>,
    }

    impl MockLiteClient {
        fn new(state: VerifiedAccountState) -> Self {
            Self {
                state,
                fail_state_all: false,
                fail_state_first: false,
                fail_state_second: false,
                state_calls: AtomicUsize::new(0),
                tx_calls: Mutex::new(Vec::new()),
                pages: Mutex::new(VecDeque::new()),
            }
        }

        fn tx_calls(&self) -> Vec<(u32, u64, [u8; 32])> {
            self.tx_calls.lock().unwrap().clone()
        }

        fn with_pages(state: VerifiedAccountState, pages: Vec<CoreResult<LiteTxResult>>) -> Self {
            let mock = Self::new(state);
            *mock.pages.lock().unwrap() = pages.into();
            mock
        }

        fn failing_all(state: VerifiedAccountState) -> Self {
            let mut mock = Self::new(state);
            mock.fail_state_all = true;
            mock
        }

        fn failing_first(state: VerifiedAccountState) -> Self {
            let mut mock = Self::new(state);
            mock.fail_state_first = true;
            mock
        }

        fn failing_second(state: VerifiedAccountState) -> Self {
            let mut mock = Self::new(state);
            mock.fail_state_second = true;
            mock
        }
    }

    #[async_trait]
    impl LiteClientTrait for MockLiteClient {
        async fn get_time(&self) -> CoreResult<u32> {
            Ok(1_700_000_000)
        }

        async fn get_masterchain_info(&self) -> CoreResult<MasterchainInfo> {
            Ok(mock_masterchain_info())
        }

        async fn get_account_state(
            &self,
            _block: &BlockIdExt,
            _account: &TonAddress,
        ) -> CoreResult<VerifiedAccountState> {
            let call = self.state_calls.fetch_add(1, Ordering::SeqCst);
            if self.fail_state_all
                || (self.fail_state_first && call == 0)
                || (self.fail_state_second && call == 1)
            {
                return Err(CoreError::Protocol(
                    "mock liteserver unavailable".to_string(),
                ));
            }
            Ok(self.state.clone())
        }

        async fn get_transactions(
            &self,
            _account: &TonAddress,
            count: u32,
            lt: u64,
            hash: [u8; 32],
        ) -> CoreResult<LiteTxResult> {
            self.tx_calls.lock().unwrap().push((count, lt, hash));
            let mut pages = self.pages.lock().unwrap();
            match pages.pop_front() {
                Some(page) => page,
                None => Ok(LiteTxResult::Transactions(Vec::new())),
            }
        }
    }

    #[test]
    fn sync_source_and_adnl_env_defaults_bounds_are_validated() {
        assert_eq!(OhlcvSyncSource::default(), OhlcvSyncSource::Adnl);
        assert_eq!(OhlcvSyncSource::Adnl.as_str(), "adnl");
        assert_eq!(
            OhlcvSyncSource::AdnlWithHttpFallback.as_str(),
            "adnl_with_http_fallback"
        );
        assert_eq!(OhlcvSyncSource::Http.as_str(), "http");
        for (raw, expected) in [
            ("adnl", OhlcvSyncSource::Adnl),
            ("  ADNL  ", OhlcvSyncSource::Adnl),
            (
                "AdNl_WiTh_HtTp_FaLlBaCk",
                OhlcvSyncSource::AdnlWithHttpFallback,
            ),
            ("HTTP", OhlcvSyncSource::Http),
        ] {
            assert_eq!(OhlcvSyncSource::parse(raw).unwrap(), expected);
        }
        for bad in ["", "adhoc", "adnl-http", "http_fallback"] {
            let err = OhlcvSyncSource::parse(bad).unwrap_err();
            assert!(matches!(err, CoreError::Config(_)), "{err}");
        }

        let runtime_defaults = OhlcvRuntimeConfig::new("/tmp/ohlcv");
        assert_eq!(runtime_defaults.sync_source, OhlcvSyncSource::Adnl);
        assert!(!runtime_defaults.seed_history);
        assert!(runtime_defaults.liteserver_config_path.is_none());
        assert_eq!(
            runtime_defaults.adnl_max_connections,
            DEFAULT_ADNL_MAX_CONNECTIONS
        );
        assert_eq!(runtime_defaults.adnl_timeout_ms, DEFAULT_ADNL_TIMEOUT_MS);
        let debug = format!("{runtime_defaults:?}");
        for field in [
            "sync_source",
            "liteserver_config_path",
            "adnl_max_connections",
            "adnl_timeout_ms",
        ] {
            assert!(debug.contains(field), "missing {field} in {debug}");
        }

        let defaults = crate::daemon::load_indexer_config(&EnvMap::new()).unwrap();
        assert_eq!(defaults.ohlcv_sync_source, OhlcvSyncSource::Adnl);
        assert!(!defaults.ohlcv_seed_history);
        assert!(defaults.ohlcv_liteserver_config_path.is_none());
        assert_eq!(defaults.ohlcv_adnl_max_connections, 6);
        assert_eq!(defaults.ohlcv_adnl_timeout_ms, 10_000);

        let mut env = EnvMap::new();
        env.insert(
            "INDEXER_OHLCV_SOURCE".to_string(),
            "  AdNl_WiTh_HtTp_FaLlBaCk ".to_string(),
        );
        env.insert(
            "INDEXER_OHLCV_LITESERVER_CONFIG_PATH".to_string(),
            "  /etc/aegis/global.config.json  ".to_string(),
        );
        env.insert(
            "INDEXER_OHLCV_ADNL_MAX_CONNECTIONS".to_string(),
            "20".to_string(),
        );
        env.insert(
            "INDEXER_OHLCV_ADNL_TIMEOUT_MS".to_string(),
            "60000".to_string(),
        );
        let cfg = crate::daemon::load_indexer_config(&env).unwrap();
        assert_eq!(cfg.ohlcv_sync_source, OhlcvSyncSource::AdnlWithHttpFallback);
        assert!(cfg.ohlcv_seed_history);
        assert_eq!(
            cfg.ohlcv_liteserver_config_path,
            Some(PathBuf::from("/etc/aegis/global.config.json"))
        );
        assert_eq!(cfg.ohlcv_adnl_max_connections, 20);
        assert_eq!(cfg.ohlcv_adnl_timeout_ms, 60_000);
        let debug = format!("{cfg:?}");
        assert!(debug.contains("ohlcv_sync_source"));
        assert!(debug.contains("ohlcv_liteserver_config_path"));
        assert!(debug.contains("ohlcv_adnl_max_connections"));
        assert!(debug.contains("ohlcv_adnl_timeout_ms"));

        let mut http_env = EnvMap::new();
        http_env.insert("INDEXER_OHLCV_SOURCE".to_string(), "HTTP".to_string());
        http_env.insert(
            "INDEXER_OHLCV_ADNL_MAX_CONNECTIONS".to_string(),
            "1".to_string(),
        );
        http_env.insert(
            "INDEXER_OHLCV_ADNL_TIMEOUT_MS".to_string(),
            "1000".to_string(),
        );
        let cfg = crate::daemon::load_indexer_config(&http_env).unwrap();
        assert_eq!(cfg.ohlcv_sync_source, OhlcvSyncSource::Http);
        assert!(cfg.ohlcv_seed_history);
        assert_eq!(cfg.ohlcv_adnl_max_connections, 1);
        assert_eq!(cfg.ohlcv_adnl_timeout_ms, 1_000);

        let mut blank_source = EnvMap::new();
        blank_source.insert("INDEXER_OHLCV_SOURCE".to_string(), "   ".to_string());
        blank_source.insert(
            "INDEXER_OHLCV_LITESERVER_CONFIG_PATH".to_string(),
            "   ".to_string(),
        );
        let cfg = crate::daemon::load_indexer_config(&blank_source).unwrap();
        assert_eq!(cfg.ohlcv_sync_source, OhlcvSyncSource::Adnl);
        assert!(cfg.ohlcv_liteserver_config_path.is_none());

        for bad_source in ["adhoc", "adnl;drop", "tonapi"] {
            let mut bad_env = EnvMap::new();
            bad_env.insert("INDEXER_OHLCV_SOURCE".to_string(), bad_source.to_string());
            assert!(
                crate::daemon::load_indexer_config(&bad_env).is_err(),
                "source {bad_source:?} must be rejected"
            );
        }
        for bad_path in ["/tmp/bad\npath", "bad\0path"] {
            let mut bad_env = EnvMap::new();
            bad_env.insert(
                "INDEXER_OHLCV_LITESERVER_CONFIG_PATH".to_string(),
                bad_path.to_string(),
            );
            assert!(
                crate::daemon::load_indexer_config(&bad_env).is_err(),
                "path {bad_path:?} must be rejected"
            );
        }
        for bad in ["0", "21", "abc", "-1"] {
            let mut bad_env = EnvMap::new();
            bad_env.insert(
                "INDEXER_OHLCV_ADNL_MAX_CONNECTIONS".to_string(),
                bad.to_string(),
            );
            assert!(
                crate::daemon::load_indexer_config(&bad_env).is_err(),
                "max connections {bad} must be rejected"
            );
        }
        for bad in ["999", "60001", "abc", "-1"] {
            let mut bad_env = EnvMap::new();
            bad_env.insert(
                "INDEXER_OHLCV_ADNL_TIMEOUT_MS".to_string(),
                bad.to_string(),
            );
            assert!(
                crate::daemon::load_indexer_config(&bad_env).is_err(),
                "timeout {bad} must be rejected"
            );
        }
    }

    #[test]
    fn build_adnl_pool_defaults_to_mainnet_and_rejects_private_configs() {
        let dir = tempdir().unwrap();
        let runtime = OhlcvRuntime::new(test_config(dir.path()));
        let pool = runtime.build_adnl_pool().unwrap();
        assert_eq!(pool.health_snapshot().total_nodes, 18);
        pool.close_all();

        let cfg_path = dir.path().join("private-liteserver.json");
        let config = serde_json::json!({
            "liteservers": [{
                "ip": 2_130_706_433u32,
                "port": 17491,
                "id": {
                    "@type": "pub.ed25519",
                    "key": "n4VDnSCUuSpjnCyUk9e3QOOd6o0ItSWYbTnW3Wnn8wk="
                }
            }]
        });
        std::fs::write(&cfg_path, serde_json::to_vec(&config).unwrap()).unwrap();
        let mut cfg = test_config(dir.path());
        cfg.liteserver_config_path = Some(cfg_path);
        let runtime = OhlcvRuntime::new(cfg);
        let err = match runtime.build_adnl_pool() {
            Ok(pool) => {
                pool.close_all();
                panic!("private liteserver config must be rejected");
            }
            Err(err) => err,
        };
        assert!(err.to_string().contains("global IPv4"), "{err}");
    }

    #[test]
    fn build_adnl_pool_rejects_testnet_or_missing_zero_state_configs() {
        let dir = tempdir().unwrap();
        let liteserver = serde_json::json!({
            "ip": 1_495_755_372u32,
            "port": 36414,
            "id": {
                "@type": "pub.ed25519",
                "key": "n4VDnSCUuSpjnCyUk9e3QOOd6o0ItSWYbTnW3Wnn8wk="
            }
        });

        // Testnet zero_state on a Mainnet-pinned OHLCV runtime must fail closed.
        let testnet_zero_state = serde_json::json!({
            "liteservers": [liteserver.clone()],
            "validator": {
                "zero_state": {
                    "workchain": -1,
                    "shard": -9223372036854775808i64,
                    "seqno": 0,
                    "root_hash": "gj+B8wb/AmlPk1z1AhVI484rhrUpgSr2oSFIh56VoSg=",
                    "file_hash": "Z+IKwYS54DmmJmesw/nAD5DzWadnOCMzee+kdgSYDOg="
                }
            }
        });
        let testnet_path = dir.path().join("testnet-liteserver.json");
        std::fs::write(&testnet_path, serde_json::to_vec(&testnet_zero_state).unwrap()).unwrap();
        let mut cfg = test_config(dir.path());
        cfg.liteserver_config_path = Some(testnet_path);
        let runtime = OhlcvRuntime::new(cfg);
        match runtime.build_adnl_pool() {
            Ok(pool) => {
                pool.close_all();
                panic!("testnet zero_state config must be rejected");
            }
            Err(err) => assert!(
                matches!(err, CoreError::Config(_)),
                "expected CoreError::Config, got {err:?}"
            ),
        }

        // Missing validator.zero_state must also fail closed.
        let missing_zero_state = serde_json::json!({
            "liteservers": [liteserver],
        });
        let missing_path = dir.path().join("missing-zero-state.json");
        std::fs::write(
            &missing_path,
            serde_json::to_vec(&missing_zero_state).unwrap(),
        )
        .unwrap();
        let mut cfg = test_config(dir.path());
        cfg.liteserver_config_path = Some(missing_path);
        let runtime = OhlcvRuntime::new(cfg);
        match runtime.build_adnl_pool() {
            Ok(pool) => {
                pool.close_all();
                panic!("missing zero_state config must be rejected");
            }
            Err(err) => assert!(
                matches!(err, CoreError::Config(_)),
                "expected CoreError::Config, got {err:?}"
            ),
        }
    }

    #[test]
    fn adnl_backfill_rejects_malformed_hash_without_corrupting_state() {
        let dir = tempdir().unwrap();
        let runtime = OhlcvRuntime::new(test_config(dir.path()));
        let outcome = AdnlBackfillOutcome {
            next_before_lt: Some(123),
            next_before_hash: Some("not-a-valid-hash".to_string()),
            exhausted: true,
            history_pruned: true,
            ..Default::default()
        };
        runtime.apply_adnl_backfill_outcome(0, &outcome, 0);
        {
            let markets = runtime.markets.read().unwrap();
            let market0 = markets
                .iter()
                .find(|agg| agg.market().market_id == 0)
                .unwrap();
            assert!(!market0.backfill_complete());
            assert_eq!(market0.backfill_before_lt(), None);
            assert_eq!(market0.backfill_before_hash(), None);
        }
        assert_eq!(runtime.dirty_mask(), 0);
    }

    #[tokio::test]
    async fn sync_cycle_with_adnl_ingests_swaps_and_persists_both_adnl_cursors() {
        let dir = tempdir().unwrap();
        let runtime = OhlcvRuntime::new(test_config(dir.path()));
        let tip_hash_bytes = hex::decode(FIXTURE_BUY_GRAM_TX_HASH).unwrap();
        let mut tip_hash = [0u8; 32];
        tip_hash.copy_from_slice(&tip_hash_bytes);
        let state = present_state(FIXTURE_BUY_GRAM_LT, tip_hash);

        let incremental_tx = parsed_buy_gram_tx(
            FIXTURE_BUY_GRAM_TX_HASH,
            FIXTURE_BUY_GRAM_LT,
            FIXTURE_BUY_GRAM_UTIME,
            0,
            [0u8; 32],
        );
        let cursor_lt = FIXTURE_BUY_GRAM_LT - 2_000;
        let cursor_hash = [0xBB; 32];
        let expected_cursor_hash = hex::encode(cursor_hash);
        let backfill_tx = parsed_buy_gram_tx(
            &hex::encode([0xCC; 32]),
            FIXTURE_BUY_GRAM_LT - 1_000,
            FIXTURE_BUY_GRAM_UTIME,
            cursor_lt,
            cursor_hash,
        );
        let mut pages: Vec<CoreResult<LiteTxResult>> = Vec::new();
        pages.push(Ok(LiteTxResult::Transactions(vec![incremental_tx])));
        for _ in 0..4 {
            pages.push(empty_tx_page());
        }
        pages.push(Ok(LiteTxResult::Transactions(vec![backfill_tx])));
        for _ in 0..4 {
            pages.push(empty_tx_page());
        }
        let mock = MockLiteClient::with_pages(state, pages);
        let fetcher = AdnlPoolFetcher::with_page_limit(mock, 16).unwrap();
        let mut budget = BackfillBudget::with_limit(5);
        let now_sec = FIXTURE_BUY_GRAM_UTIME + 3_600;
        let failed_market_ids = runtime
            .sync_cycle_with_adnl(&fetcher, &mut budget, now_sec)
            .await;
        assert!(failed_market_ids.is_empty());
        assert!(budget.pages_used > 0);
        assert!(runtime.dirty_mask() & 0b1_1111 != 0);
        let candles = runtime.query_candles(0, Timeframe::M1, 10).unwrap();
        assert!(!candles.points.is_empty());
        {
            let markets = runtime.markets.read().unwrap();
            let market0 = markets
                .iter()
                .find(|agg| agg.market().market_id == 0)
                .unwrap();
            assert_eq!(market0.last_seen_lt(), Some(FIXTURE_BUY_GRAM_LT));
            assert_eq!(market0.backfill_before_lt(), Some(cursor_lt));
            assert_eq!(
                market0.backfill_before_hash(),
                Some(expected_cursor_hash.as_str())
            );
            assert!(!market0.backfill_complete());
        }

        runtime.save_dirty_checkpoints().await.unwrap();
        assert!(runtime.checkpoint_path(0).exists());
        let reloaded = OhlcvRuntime::new(test_config(dir.path()));
        {
            let markets = reloaded.markets.read().unwrap();
            let market0 = markets
                .iter()
                .find(|agg| agg.market().market_id == 0)
                .unwrap();
            assert_eq!(market0.last_seen_lt(), Some(FIXTURE_BUY_GRAM_LT));
            assert_eq!(market0.backfill_before_lt(), Some(cursor_lt));
            assert_eq!(
                market0.backfill_before_hash(),
                Some(expected_cursor_hash.as_str())
            );
            assert!(!market0.backfill_complete());
        }
        let reloaded_candles = reloaded.query_candles(0, Timeframe::M1, 10).unwrap();
        assert_eq!(reloaded_candles.points.len(), candles.points.len());
    }

    #[tokio::test]
    async fn sync_cycle_with_adnl_history_pruned_marks_backfill_complete_and_persists() {
        let dir = tempdir().unwrap();
        let runtime = OhlcvRuntime::new(test_config(dir.path()));
        let state = present_state(FIXTURE_BUY_GRAM_LT, [0xAA; 32]);
        let mut pages: Vec<CoreResult<LiteTxResult>> = Vec::new();
        for _ in 0..5 {
            pages.push(empty_tx_page());
        }
        pages.push(Ok(LiteTxResult::HistoryPruned));
        for _ in 0..4 {
            pages.push(empty_tx_page());
        }
        let mock = MockLiteClient::with_pages(state, pages);
        let fetcher = AdnlPoolFetcher::with_page_limit(mock, 4).unwrap();
        let mut budget = BackfillBudget::with_limit(5);
        let failed_market_ids = runtime
            .sync_cycle_with_adnl(&fetcher, &mut budget, FIXTURE_BUY_GRAM_UTIME)
            .await;
        assert!(failed_market_ids.is_empty());
        {
            let markets = runtime.markets.read().unwrap();
            let market0 = markets
                .iter()
                .find(|agg| agg.market().market_id == 0)
                .unwrap();
            assert!(market0.backfill_complete());
            assert_eq!(market0.backfill_before_lt(), None);
            assert_eq!(market0.backfill_before_hash(), None);
        }
        runtime.save_dirty_checkpoints().await.unwrap();
        assert!(runtime.checkpoint_path(0).exists());
        let reloaded = OhlcvRuntime::new(test_config(dir.path()));
        let markets = reloaded.markets.read().unwrap();
        let market0 = markets
            .iter()
            .find(|agg| agg.market().market_id == 0)
            .unwrap();
        assert!(market0.backfill_complete());
    }

    #[tokio::test]
    async fn adnl_mode_makes_zero_http_live_sync_calls() {
        let dir = tempdir().unwrap();
        let mut cfg = test_config(dir.path());
        cfg.sync_source = OhlcvSyncSource::Adnl;
        let runtime = OhlcvRuntime::new(cfg);
        let mock = MockLiteClient::new(VerifiedAccountState::Absent);
        let fetcher = AdnlPoolFetcher::new(mock);
        let mut adnl_budget = BackfillBudget::with_limit(MAX_ADNL_BACKFILL_PAGES_PER_MINUTE);
        let mut http_budget = BackfillBudget::new();
        let transport = MockTransport::new(Vec::new());
        let mut client = test_client(transport);
        let used_http = runtime
            .run_sync_tick_mode(
                Some(&fetcher),
                Some(&mut client),
                &mut adnl_budget,
                &mut http_budget,
                FIXTURE_BUY_GRAM_UTIME,
            )
            .await;
        assert!(!used_http);
        assert!(client.transport().requests().is_empty());
        assert_eq!(http_budget.pages_used, 0);

        let mut cfg2 = test_config(dir.path());
        cfg2.sync_source = OhlcvSyncSource::Adnl;
        let runtime2 = OhlcvRuntime::new(cfg2);
        let transport2 = MockTransport::new(Vec::new());
        let mut client2 = test_client(transport2);
        let used_http = runtime2
            .run_sync_tick_mode::<MockLiteClient, MockTransport>(
                None,
                Some(&mut client2),
                &mut adnl_budget,
                &mut http_budget,
                FIXTURE_BUY_GRAM_UTIME,
            )
            .await;
        assert!(!used_http);
        assert!(client2.transport().requests().is_empty());
    }

    #[tokio::test]
    async fn adnl_with_http_fallback_uses_http_only_when_adnl_fails_all_markets() {
        let dir = tempdir().unwrap();
        let mut cfg = test_config(dir.path());
        cfg.sync_source = OhlcvSyncSource::AdnlWithHttpFallback;
        let runtime = OhlcvRuntime::new(cfg);

        let mock = MockLiteClient::new(VerifiedAccountState::Absent);
        let fetcher = AdnlPoolFetcher::new(mock);
        let mut adnl_budget = BackfillBudget::with_limit(MAX_ADNL_BACKFILL_PAGES_PER_MINUTE);
        let mut http_budget = BackfillBudget::new();
        let transport = MockTransport::new(Vec::new());
        let mut client = test_client(transport);
        let used_http = runtime
            .run_sync_tick_mode(
                Some(&fetcher),
                Some(&mut client),
                &mut adnl_budget,
                &mut http_budget,
                FIXTURE_BUY_GRAM_UTIME,
            )
            .await;
        assert!(!used_http);
        assert!(client.transport().requests().is_empty());
        assert_eq!(http_budget.pages_used, 0);

        let dir2 = tempdir().unwrap();
        let mut cfg2 = test_config(dir2.path());
        cfg2.sync_source = OhlcvSyncSource::AdnlWithHttpFallback;
        let runtime2 = OhlcvRuntime::new(cfg2);
        let mock_partial = MockLiteClient::failing_first(VerifiedAccountState::Absent);
        let fetcher_partial = AdnlPoolFetcher::new(mock_partial);
        let transport_partial = MockTransport::new(Vec::new());
        let mut client_partial = test_client(transport_partial);
        let used_http = runtime2
            .run_sync_tick_mode(
                Some(&fetcher_partial),
                Some(&mut client_partial),
                &mut adnl_budget,
                &mut http_budget,
                FIXTURE_BUY_GRAM_UTIME,
            )
            .await;
        // Partial ADNL failure now falls back to HTTP only for market 0.
        assert!(used_http);
        let partial_requests = client_partial.transport().requests();
        assert_eq!(partial_requests.len(), 1);
        let market0 = pool_by_market_id(0).unwrap();
        assert!(partial_requests[0].url.contains(&market0.pool_address));

        let dir3 = tempdir().unwrap();
        let mut cfg3 = test_config(dir3.path());
        cfg3.sync_source = OhlcvSyncSource::AdnlWithHttpFallback;
        let runtime3 = OhlcvRuntime::new(cfg3);
        let mock_fail = MockLiteClient::failing_all(VerifiedAccountState::Absent);
        let fetcher_fail = AdnlPoolFetcher::new(mock_fail);
        let mut adnl_budget_fail =
            BackfillBudget::with_limit(MAX_ADNL_BACKFILL_PAGES_PER_MINUTE);
        let mut http_budget_fail = BackfillBudget::new();
        let responses = (0..10)
            .map(|_| ok_json(serde_json::json!({ "transactions": [] })))
            .collect();
        let transport_fail = MockTransport::new(responses);
        let mut client_fail = test_client(transport_fail);
        let used_http = runtime3
            .run_sync_tick_mode(
                Some(&fetcher_fail),
                Some(&mut client_fail),
                &mut adnl_budget_fail,
                &mut http_budget_fail,
                FIXTURE_BUY_GRAM_UTIME,
            )
            .await;
        assert!(used_http);
        let requests = client_fail.transport().requests();
        assert_eq!(requests.len(), 10);
        assert!(requests.iter().all(|req| req
            .url
            .starts_with("https://tonapi.example/v2/blockchain/accounts/")));
    }

    #[tokio::test]
    async fn adnl_with_http_fallback_only_retries_failed_market_via_http() {
        let dir = tempdir().unwrap();
        let mut cfg = test_config(dir.path());
        cfg.sync_source = OhlcvSyncSource::AdnlWithHttpFallback;
        let runtime = OhlcvRuntime::new(cfg);
        // Market 0 succeeds on ADNL (call 0), market 1 fails (call 1).
        let mock = MockLiteClient::failing_second(VerifiedAccountState::Absent);
        let fetcher = AdnlPoolFetcher::new(mock);
        let mut adnl_budget = BackfillBudget::with_limit(MAX_ADNL_BACKFILL_PAGES_PER_MINUTE);
        let mut http_budget = BackfillBudget::new();
        let responses = vec![ok_json(serde_json::json!({ "transactions": [] }))];
        let transport = MockTransport::new(responses);
        let mut client = test_client(transport);
        let used_http = runtime
            .run_sync_tick_mode(
                Some(&fetcher),
                Some(&mut client),
                &mut adnl_budget,
                &mut http_budget,
                FIXTURE_BUY_GRAM_UTIME,
            )
            .await;
        assert!(used_http);
        let requests = client.transport().requests();
        assert_eq!(requests.len(), 1);
        let market0 = pool_by_market_id(0).unwrap();
        let market1 = pool_by_market_id(1).unwrap();
        assert!(requests[0].url.contains(&market1.pool_address));
        assert!(!requests[0].url.contains(&market0.pool_address));
    }

    #[tokio::test]
    async fn adnl_with_http_fallback_uses_http_when_pool_unavailable() {
        let dir = tempdir().unwrap();
        let mut cfg = test_config(dir.path());
        cfg.sync_source = OhlcvSyncSource::AdnlWithHttpFallback;
        let runtime = OhlcvRuntime::new(cfg);
        let mut adnl_budget = BackfillBudget::with_limit(MAX_ADNL_BACKFILL_PAGES_PER_MINUTE);
        let mut http_budget = BackfillBudget::new();
        let responses = (0..10)
            .map(|_| ok_json(serde_json::json!({ "transactions": [] })))
            .collect();
        let transport = MockTransport::new(responses);
        let mut client = test_client(transport);
        let used_http = runtime
            .run_sync_tick_mode::<MockLiteClient, MockTransport>(
                None,
                Some(&mut client),
                &mut adnl_budget,
                &mut http_budget,
                FIXTURE_BUY_GRAM_UTIME,
            )
            .await;
        assert!(used_http);
        assert_eq!(client.transport().requests().len(), 10);
    }

    #[tokio::test]
    async fn adnl_default_config_makes_zero_http_requests_including_seeder() {
        let dir = tempdir().unwrap();
        let defaults = crate::daemon::load_indexer_config(&EnvMap::new()).unwrap();
        assert_eq!(defaults.ohlcv_sync_source, OhlcvSyncSource::Adnl);
        assert!(!defaults.ohlcv_seed_history);

        let cfg = OhlcvRuntimeConfig::new(dir.path());
        assert_eq!(cfg.sync_source, OhlcvSyncSource::Adnl);
        assert!(!cfg.seed_history);
        let runtime = OhlcvRuntime::new(cfg);
        // All pools start empty/sparse, so only the seed_history guard prevents
        // outbound HTTP requests.
        assert!(runtime.seed_context().needs_seed_pass());
        let transport = MockTransport::new(Vec::new());
        let seeded = runtime
            .seed_long_horizon_if_sparse(&transport, 1_800_000_000)
            .await;
        assert_eq!(seeded, 0);
        assert!(transport.requests().is_empty());

        let mut env = EnvMap::new();
        env.insert("INDEXER_OHLCV_SOURCE".to_string(), "adnl".to_string());
        let env_cfg = crate::daemon::load_indexer_config(&env).unwrap();
        assert_eq!(env_cfg.ohlcv_sync_source, OhlcvSyncSource::Adnl);
        assert!(!env_cfg.ohlcv_seed_history);
    }

    #[tokio::test]
    async fn adnl_backfill_budget_charges_all_pages_attempted_on_mid_call_error() {
        let dir = tempdir().unwrap();
        let runtime = OhlcvRuntime::new(test_config(dir.path()));
        {
            let mut markets = runtime.markets.write().unwrap();
            for agg in markets.iter_mut() {
                agg.advance_last_seen_lt(1_000);
                if agg.market().market_id != 0 {
                    agg.set_backfill_complete(true);
                }
            }
        }
        let state = present_state(500, [0xAA; 32]);
        let tx1 = parsed_buy_gram_tx(
            &hex::encode([0x11; 32]),
            500,
            FIXTURE_BUY_GRAM_UTIME,
            400,
            [0x22; 32],
        );
        let tx2 = parsed_buy_gram_tx(
            &hex::encode([0x33; 32]),
            400,
            FIXTURE_BUY_GRAM_UTIME,
            300,
            [0x44; 32],
        );
        let pages = vec![
            Ok(LiteTxResult::Transactions(vec![tx1])),
            Ok(LiteTxResult::Transactions(vec![tx2])),
            Err(CoreError::Protocol("mock page 3 failure".to_string())),
        ];
        let mock = MockLiteClient::with_pages(state, pages);
        let fetcher = AdnlPoolFetcher::with_page_limit(mock, 1).unwrap();
        let mut budget = BackfillBudget::with_limit(5);
        let failed = runtime
            .sync_cycle_with_adnl(&fetcher, &mut budget, FIXTURE_BUY_GRAM_UTIME)
            .await;
        assert!(failed.is_empty());
        assert_eq!(budget.pages_used, 3);
        assert_eq!(budget.remaining(), 2);
        // Budget caps overflow at the configured limit.
        budget.record(usize::MAX);
        assert_eq!(budget.pages_used, 5);
        assert_eq!(budget.remaining(), 0);
        budget.record(10);
        assert_eq!(budget.pages_used, 5);
        assert_eq!(budget.remaining(), 0);
        {
            let markets = runtime.markets.read().unwrap();
            let market0 = markets
                .iter()
                .find(|agg| agg.market().market_id == 0)
                .unwrap();
            assert_eq!(market0.backfill_before_lt(), None);
            assert_eq!(market0.backfill_before_hash(), None);
            assert_eq!(market0.backfill_legacy_skip_lt(), None);
            assert!(!market0.backfill_complete());
        }
        assert_eq!(runtime.dirty_mask(), 0);
    }

    #[test]
    fn apply_incremental_outcome_keeps_cursor_when_gap_not_reached() {
        let dir = tempdir().unwrap();
        let runtime = OhlcvRuntime::new(test_config(dir.path()));
        {
            let mut markets = runtime.markets.write().unwrap();
            let market0 = markets
                .iter_mut()
                .find(|agg| agg.market().market_id == 0)
                .unwrap();
            market0.advance_last_seen_lt(100);
        }
        let gap_outcome = IncrementalOutcome {
            last_seen_lt: Some(500),
            reached_previous_cursor: false,
            exhausted: false,
            ..Default::default()
        };
        runtime.apply_incremental_outcome(0, &gap_outcome);
        {
            let markets = runtime.markets.read().unwrap();
            let market0 = markets
                .iter()
                .find(|agg| agg.market().market_id == 0)
                .unwrap();
            assert_eq!(market0.last_seen_lt(), Some(100));
        }
        let reached = IncrementalOutcome {
            last_seen_lt: Some(500),
            reached_previous_cursor: true,
            ..Default::default()
        };
        runtime.apply_incremental_outcome(0, &reached);
        {
            let markets = runtime.markets.read().unwrap();
            let market0 = markets
                .iter()
                .find(|agg| agg.market().market_id == 0)
                .unwrap();
            assert_eq!(market0.last_seen_lt(), Some(500));
        }
    }

    #[test]
    fn apply_adnl_backfill_outcome_persists_and_clears_legacy_skip() {
        let dir = tempdir().unwrap();
        let runtime = OhlcvRuntime::new(test_config(dir.path()));
        let hash = "ab".repeat(32);
        let pending = AdnlBackfillOutcome {
            next_before_lt: Some(400),
            next_before_hash: Some(hash.clone()),
            next_legacy_skip_lt: Some(350),
            ..Default::default()
        };
        runtime.apply_adnl_backfill_outcome(0, &pending, 0);
        {
            let markets = runtime.markets.read().unwrap();
            let market0 = markets
                .iter()
                .find(|agg| agg.market().market_id == 0)
                .unwrap();
            assert_eq!(market0.backfill_before_lt(), Some(400));
            assert_eq!(market0.backfill_before_hash(), Some(hash.as_str()));
            assert_eq!(market0.backfill_legacy_skip_lt(), Some(350));
            assert!(!market0.backfill_complete());
        }
        // Malformed cursor leaves the entire triple and completion untouched.
        let malformed = AdnlBackfillOutcome {
            next_before_lt: Some(300),
            next_before_hash: Some("bad".to_string()),
            next_legacy_skip_lt: Some(300),
            exhausted: true,
            ..Default::default()
        };
        runtime.apply_adnl_backfill_outcome(0, &malformed, 0);
        {
            let markets = runtime.markets.read().unwrap();
            let market0 = markets
                .iter()
                .find(|agg| agg.market().market_id == 0)
                .unwrap();
            assert_eq!(market0.backfill_before_lt(), Some(400));
            assert_eq!(market0.backfill_before_hash(), Some(hash.as_str()));
            assert_eq!(market0.backfill_legacy_skip_lt(), Some(350));
            assert!(!market0.backfill_complete());
        }
        let crossed = AdnlBackfillOutcome {
            next_before_lt: Some(200),
            next_before_hash: Some(hash.clone()),
            next_legacy_skip_lt: None,
            ..Default::default()
        };
        runtime.apply_adnl_backfill_outcome(0, &crossed, 0);
        {
            let markets = runtime.markets.read().unwrap();
            let market0 = markets
                .iter()
                .find(|agg| agg.market().market_id == 0)
                .unwrap();
            assert_eq!(market0.backfill_before_lt(), Some(200));
            assert_eq!(market0.backfill_before_hash(), Some(hash.as_str()));
            assert_eq!(market0.backfill_legacy_skip_lt(), None);
        }
    }

    #[tokio::test]
    async fn http_backfill_budget_charges_all_pages_attempted_on_mid_call_error() {
        let dir = tempdir().unwrap();
        let runtime = OhlcvRuntime::new(test_config(dir.path()));
        {
            let mut markets = runtime.markets.write().unwrap();
            let market0 = markets
                .iter_mut()
                .find(|agg| agg.market().market_id == 0)
                .unwrap();
            market0.advance_last_seen_lt(1_000);
        }
        let transport = MockTransport::new(vec![
            ok_json(serde_json::json!({"transactions": []})),
            ok_json(serde_json::json!({"transactions": [non_swap_tx(500)]})),
            ok_json(serde_json::json!({"transactions": [non_swap_tx(400)]})),
            Err(CoreError::Http("mock HTTP page 3 failure".to_string())),
        ]);
        let mut client = test_client_with_page_limit(transport, 1);
        let mut budget = BackfillBudget::with_limit(10);
        runtime
            .sync_cycle_with_client_for_markets(
                &mut client,
                &mut budget,
                1_700_000_000,
                Some(&[0]),
            )
            .await;
        assert_eq!(budget.pages_used, 3);
        assert_eq!(budget.remaining(), 7);
        assert_eq!(client.transport().requests().len(), 4);
        let markets = runtime.markets.read().unwrap();
        let market0 = markets
            .iter()
            .find(|agg| agg.market().market_id == 0)
            .unwrap();
        assert_eq!(market0.backfill_before_lt(), None);
        assert_eq!(market0.backfill_before_hash(), None);
        assert!(!market0.backfill_complete());
        drop(markets);
        assert_eq!(runtime.dirty_mask(), 0);
    }

    #[tokio::test]
    async fn adnl_with_http_fallback_partial_failure_preserves_adnl_backfill_cursor() {
        let dir = tempdir().unwrap();
        let mut cfg = test_config(dir.path());
        cfg.sync_source = OhlcvSyncSource::AdnlWithHttpFallback;
        let runtime = OhlcvRuntime::new(cfg);
        let tip_state = present_state(400, [0x40; 32]);
        let hash300 = hex::encode([0xCC; 32]);
        let now_sec = FIXTURE_BUY_GRAM_UTIME + 3_600;
        {
            let mut markets = runtime.markets.write().unwrap();
            for agg in markets.iter_mut() {
                agg.advance_last_seen_lt(400);
                if agg.market().market_id != 1 {
                    agg.set_backfill_complete(true);
                }
            }
        }

        // Prior ADNL backfill advances market 1 to the inclusive (300, H300)
        // cursor by crossing older tx 400 -> prev_trans_lt 300.
        let tx400 = parsed_buy_gram_tx(
            &hex::encode([0x40; 32]),
            400,
            FIXTURE_BUY_GRAM_UTIME,
            300,
            [0xCC; 32],
        );
        let mock = MockLiteClient::with_pages(
            tip_state.clone(),
            vec![Ok(LiteTxResult::Transactions(vec![tx400]))],
        );
        let fetcher = AdnlPoolFetcher::with_page_limit(mock, 4).unwrap();
        let mut adnl_budget = BackfillBudget::with_limit(1);
        let failed = runtime
            .sync_cycle_with_adnl(&fetcher, &mut adnl_budget, now_sec)
            .await;
        assert!(failed.is_empty());
        {
            let markets = runtime.markets.read().unwrap();
            let market1 = markets
                .iter()
                .find(|agg| agg.market().market_id == 1)
                .unwrap();
            assert_eq!(market1.backfill_before_lt(), Some(300));
            assert_eq!(market1.backfill_before_hash(), Some(hash300.as_str()));
            assert_eq!(market1.backfill_legacy_skip_lt(), None);
            assert!(!market1.backfill_complete());
        }

        // Market 1 incremental ADNL fails; HTTP fallback must still run its
        // incremental sync but skip HTTP backfill so the ADNL cursor survives.
        let failing_mock = MockLiteClient::failing_second(tip_state.clone());
        let failing_fetcher = AdnlPoolFetcher::new(failing_mock);
        let mut adnl_budget = BackfillBudget::with_limit(0);
        let mut http_budget = BackfillBudget::with_limit(10);
        let transport =
            MockTransport::new(vec![ok_json(serde_json::json!({"transactions": []}))]);
        let mut client = test_client(transport);
        let used_http = runtime
            .run_sync_tick_mode(
                Some(&failing_fetcher),
                Some(&mut client),
                &mut adnl_budget,
                &mut http_budget,
                now_sec,
            )
            .await;
        assert!(used_http);
        let requests = client.transport().requests();
        assert_eq!(
            requests.len(),
            1,
            "only HTTP incremental sync should run; backfill must be skipped"
        );
        let market1 = pool_by_market_id(1).unwrap();
        assert!(requests[0].url.contains(&market1.pool_address));
        assert!(!requests[0].url.contains("before_lt="));
        assert_eq!(http_budget.pages_used, 0);
        {
            let markets = runtime.markets.read().unwrap();
            let market1 = markets
                .iter()
                .find(|agg| agg.market().market_id == 1)
                .unwrap();
            assert_eq!(market1.backfill_before_lt(), Some(300));
            assert_eq!(market1.backfill_before_hash(), Some(hash300.as_str()));
            assert_eq!(market1.backfill_legacy_skip_lt(), None);
            assert!(!market1.backfill_complete());
        }

        // Next ADNL tick resumes inclusively at (300, H300), so tx 300 is
        // requested rather than skipped.
        let tx300 = parsed_buy_gram_tx(
            &hash300,
            300,
            FIXTURE_BUY_GRAM_UTIME,
            200,
            [0x44; 32],
        );
        let mock = MockLiteClient::with_pages(
            tip_state,
            vec![Ok(LiteTxResult::Transactions(vec![tx300]))],
        );
        let fetcher = AdnlPoolFetcher::with_page_limit(mock, 4).unwrap();
        let mut adnl_budget = BackfillBudget::with_limit(1);
        let failed = runtime
            .sync_cycle_with_adnl(&fetcher, &mut adnl_budget, now_sec)
            .await;
        assert!(failed.is_empty());
        assert_eq!(fetcher.client().tx_calls(), vec![(4, 300, [0xCC; 32])]);
        let hash200 = hex::encode([0x44; 32]);
        {
            let markets = runtime.markets.read().unwrap();
            let market1 = markets
                .iter()
                .find(|agg| agg.market().market_id == 1)
                .unwrap();
            assert_eq!(market1.backfill_before_lt(), Some(200));
            assert_eq!(market1.backfill_before_hash(), Some(hash200.as_str()));
            assert_eq!(market1.backfill_legacy_skip_lt(), None);
            assert!(!market1.backfill_complete());
        }
    }

    #[tokio::test]
    async fn http_switch_from_adnl_converts_inclusive_cursor_and_clears_hash() {
        let dir = tempdir().unwrap();
        let mut cfg = test_config(dir.path());
        cfg.sync_source = OhlcvSyncSource::Http;
        let runtime = OhlcvRuntime::new(cfg);
        let hash300 = "ab".repeat(32);
        let now_sec = FIXTURE_BUY_GRAM_UTIME + 3_600;
        {
            let mut markets = runtime.markets.write().unwrap();
            for agg in markets.iter_mut() {
                agg.advance_last_seen_lt(1_000);
                if agg.market().market_id == 0 {
                    agg.set_backfill_cursor(Some(300), Some(hash300.clone()), None)
                        .unwrap();
                } else {
                    agg.set_backfill_complete(true);
                }
            }
        }
        let tx_hash300 = "cd".repeat(32);
        let tx300 = tonapi_swap_tx_json(&tx_hash300, 300, FIXTURE_BUY_GRAM_UTIME);
        let transport = MockTransport::new(vec![
            ok_json(serde_json::json!({"transactions": []})),
            ok_json(serde_json::json!({"transactions": [tx300]})),
        ]);
        let mut client = test_client_with_page_limit(transport, 1);
        let mut budget = BackfillBudget::with_limit(1);
        runtime
            .sync_cycle_with_client_for_markets(
                &mut client,
                &mut budget,
                now_sec,
                Some(&[0]),
            )
            .await;
        let requests = client.transport().requests();
        assert_eq!(requests.len(), 2);
        assert!(!requests[0].url.contains("before_lt="));
        assert!(
            requests[1].url.contains("before_lt=301"),
            "exclusive HTTP cursor must include tx 300: {}",
            requests[1].url
        );
        assert_eq!(budget.pages_used, 1);
        {
            let markets = runtime.markets.read().unwrap();
            let market0 = markets
                .iter()
                .find(|agg| agg.market().market_id == 0)
                .unwrap();
            assert_eq!(market0.backfill_before_lt(), Some(300));
            assert_eq!(market0.backfill_before_hash(), None);
            assert_eq!(market0.backfill_legacy_skip_lt(), None);
            assert!(!market0.backfill_complete());
            assert_eq!(market0.last_seen_lt(), Some(1_000));
            assert_eq!(market0.seen_count(), 1);
        }

        // ADNL resumption now treats before_lt=300 as a legacy HTTP bound and
        // starts migration from the verified account tip with its real hash.
        let tip_lt = 1_000u64;
        let tip_hash = [0x99u8; 32];
        let tip_hash_hex = hex::encode(tip_hash);
        let tx_tip = parsed_buy_gram_tx(
            &tip_hash_hex,
            tip_lt,
            FIXTURE_BUY_GRAM_UTIME,
            250,
            [0x66; 32],
        );
        let mock = MockLiteClient::with_pages(
            present_state(tip_lt, tip_hash),
            vec![Ok(LiteTxResult::Transactions(vec![tx_tip]))],
        );
        let fetcher = AdnlPoolFetcher::with_page_limit(mock, 4).unwrap();
        let mut adnl_budget = BackfillBudget::with_limit(1);
        let failed = runtime
            .sync_cycle_with_adnl(&fetcher, &mut adnl_budget, now_sec)
            .await;
        assert!(failed.is_empty());
        assert_eq!(fetcher.client().tx_calls(), vec![(4, tip_lt, tip_hash)]);
        let hash250 = hex::encode([0x66; 32]);
        {
            let markets = runtime.markets.read().unwrap();
            let market0 = markets
                .iter()
                .find(|agg| agg.market().market_id == 0)
                .unwrap();
            assert_eq!(market0.backfill_before_lt(), Some(250));
            assert_eq!(market0.backfill_before_hash(), Some(hash250.as_str()));
            assert_eq!(market0.backfill_legacy_skip_lt(), None);
        }
    }

    #[test]
    fn effective_http_before_lt_rejects_inclusive_max_overflow() {
        let max_lt = i64::MAX as u64;
        let err = effective_http_before_lt(Some(max_lt), true, None).unwrap_err();
        assert!(
            err.to_string().contains("cannot be converted"),
            "{err}"
        );
        assert_eq!(
            effective_http_before_lt(Some(299), true, None).unwrap(),
            Some(300)
        );
        assert_eq!(
            effective_http_before_lt(Some(299), false, None).unwrap(),
            Some(299)
        );
        assert_eq!(
            effective_http_before_lt(Some(max_lt), true, Some(123)).unwrap(),
            Some(123)
        );
    }

    #[tokio::test]
    async fn http_switch_rejects_inclusive_cursor_overflow_without_mutating_state() {
        let dir = tempdir().unwrap();
        let mut cfg = test_config(dir.path());
        cfg.sync_source = OhlcvSyncSource::Http;
        let runtime = OhlcvRuntime::new(cfg);
        let hash = "ab".repeat(32);
        let max_lt = i64::MAX as u64;
        {
            let mut markets = runtime.markets.write().unwrap();
            for agg in markets.iter_mut() {
                agg.advance_last_seen_lt(1_000);
                if agg.market().market_id == 0 {
                    agg.set_backfill_cursor(Some(max_lt), Some(hash.clone()), None)
                        .unwrap();
                } else {
                    agg.set_backfill_complete(true);
                }
            }
        }
        let transport = MockTransport::new(vec![ok_json(serde_json::json!({
            "transactions": []
        }))]);
        let mut client = test_client_with_page_limit(transport, 1);
        let mut budget = BackfillBudget::with_limit(5);
        runtime
            .sync_cycle_with_client_for_markets(
                &mut client,
                &mut budget,
                FIXTURE_BUY_GRAM_UTIME + 3_600,
                Some(&[0]),
            )
            .await;
        let requests = client.transport().requests();
        assert_eq!(
            requests.len(),
            1,
            "overflowed backfill cursor must not issue an HTTP backfill request"
        );
        assert!(!requests[0].url.contains("before_lt="));
        assert_eq!(budget.pages_used, 0);
        {
            let markets = runtime.markets.read().unwrap();
            let market0 = markets
                .iter()
                .find(|agg| agg.market().market_id == 0)
                .unwrap();
            assert_eq!(market0.backfill_before_lt(), Some(max_lt));
            assert_eq!(market0.backfill_before_hash(), Some(hash.as_str()));
            assert_eq!(market0.backfill_legacy_skip_lt(), None);
            assert!(!market0.backfill_complete());
        }
        assert_eq!(runtime.dirty_mask(), 0);
    }

    #[tokio::test]
    async fn http_switch_honors_legacy_skip_bound_and_clears_cursor_pair() {
        let dir = tempdir().unwrap();
        let mut cfg = test_config(dir.path());
        cfg.sync_source = OhlcvSyncSource::Http;
        let runtime = OhlcvRuntime::new(cfg);
        let hash = "ab".repeat(32);
        {
            let mut markets = runtime.markets.write().unwrap();
            for agg in markets.iter_mut() {
                agg.advance_last_seen_lt(1_000);
                if agg.market().market_id == 0 {
                    agg.set_backfill_cursor(Some(500), Some(hash.clone()), Some(350))
                        .unwrap();
                } else {
                    agg.set_backfill_complete(true);
                }
            }
        }
        let tx349 = tonapi_swap_tx_json(&"ef".repeat(32), 349, FIXTURE_BUY_GRAM_UTIME);
        let transport = MockTransport::new(vec![
            ok_json(serde_json::json!({"transactions": []})),
            ok_json(serde_json::json!({"transactions": [tx349]})),
        ]);
        let mut client = test_client_with_page_limit(transport, 1);
        let mut budget = BackfillBudget::with_limit(1);
        runtime
            .sync_cycle_with_client_for_markets(
                &mut client,
                &mut budget,
                FIXTURE_BUY_GRAM_UTIME + 3_600,
                Some(&[0]),
            )
            .await;
        let requests = client.transport().requests();
        assert_eq!(requests.len(), 2);
        assert!(
            requests[1].url.contains("before_lt=350"),
            "legacy skip bound must be sent as exclusive HTTP bound: {}",
            requests[1].url
        );
        let markets = runtime.markets.read().unwrap();
        let market0 = markets
            .iter()
            .find(|agg| agg.market().market_id == 0)
            .unwrap();
        assert_eq!(market0.backfill_before_lt(), Some(349));
        assert_eq!(market0.backfill_before_hash(), None);
        assert_eq!(market0.backfill_legacy_skip_lt(), None);
    }

    #[test]
    fn apply_backfill_outcome_rejects_invalid_cursor_without_mutating_state() {
        let dir = tempdir().unwrap();
        let runtime = OhlcvRuntime::new(test_config(dir.path()));
        let hash = "ab".repeat(32);
        {
            let mut markets = runtime.markets.write().unwrap();
            let market0 = markets
                .iter_mut()
                .find(|agg| agg.market().market_id == 0)
                .unwrap();
            market0
                .set_backfill_cursor(Some(500), Some(hash.clone()), None)
                .unwrap();
        }
        let outcome = BackfillOutcome {
            next_before_lt: Some(u64::MAX),
            exhausted: true,
            ..Default::default()
        };
        runtime.apply_backfill_outcome(0, &outcome, 0);
        {
            let markets = runtime.markets.read().unwrap();
            let market0 = markets
                .iter()
                .find(|agg| agg.market().market_id == 0)
                .unwrap();
            assert_eq!(market0.backfill_before_lt(), Some(500));
            assert_eq!(market0.backfill_before_hash(), Some(hash.as_str()));
            assert_eq!(market0.backfill_legacy_skip_lt(), None);
            assert!(!market0.backfill_complete());
        }
        assert_eq!(runtime.dirty_mask(), 0);
    }

    #[test]
    fn adnl_init_backoff_doubles_and_caps_at_300s() {
        let period = Duration::from_secs(60);
        assert_eq!(adnl_init_backoff_delay(period, 1), Duration::from_secs(60));
        assert_eq!(adnl_init_backoff_delay(period, 2), Duration::from_secs(120));
        assert_eq!(adnl_init_backoff_delay(period, 3), Duration::from_secs(240));
        assert_eq!(adnl_init_backoff_delay(period, 4), Duration::from_secs(300));
        assert_eq!(adnl_init_backoff_delay(period, 50), Duration::from_secs(300));
        assert_eq!(
            adnl_init_backoff_delay(Duration::from_secs(1), 1),
            Duration::from_secs(1)
        );
        assert_eq!(
            adnl_init_backoff_delay(Duration::from_secs(600), 1),
            Duration::from_secs(300)
        );
    }

    fn global_config_with_liteservers(count: usize) -> GlobalConfig {
        let endpoints = (0..count)
            .map(|i| aegis_core::ton::lite::LiteServerEndpoint {
                ip: std::net::Ipv4Addr::new(10, 0, (i / 256) as u8, (i % 256) as u8),
                port: 1,
                pubkey: {
                    let mut key = [0u8; 32];
                    key[0] = i as u8;
                    key[1] = (i >> 8) as u8;
                    key
                },
            })
            .collect();
        GlobalConfig::from_endpoints(endpoints)
    }

    #[test]
    fn ohlcv_lite_pool_config_scales_failover_attempts_and_clamps_timeouts() {
        for (count, expected) in [(2usize, 5usize), (18, 18), (80, 64)] {
            let config = ohlcv_lite_pool_config(
                &global_config_with_liteservers(count),
                DEFAULT_ADNL_MAX_CONNECTIONS,
                DEFAULT_ADNL_TIMEOUT_MS,
            );
            assert_eq!(
                config.max_failover_attempts, expected,
                "liteserver count {count} should yield {expected} failover attempts"
            );
            assert_eq!(config.max_active_connections, DEFAULT_ADNL_MAX_CONNECTIONS);
            assert_eq!(config.query_timeout_ms, DEFAULT_ADNL_TIMEOUT_MS);
            assert_eq!(config.connect_timeout_ms, 5_000);
            assert_eq!(config.handshake_timeout_ms, 5_000);
        }
        assert_eq!(LiteClientPoolConfig::default().max_failover_attempts, 5);

        let clamped = ohlcv_lite_pool_config(
            &global_config_with_liteservers(18),
            DEFAULT_ADNL_MAX_CONNECTIONS,
            2_000,
        );
        assert_eq!(clamped.query_timeout_ms, 2_000);
        assert_eq!(clamped.connect_timeout_ms, 2_000);
        assert_eq!(clamped.handshake_timeout_ms, 2_000);
    }

    #[test]
    fn shared_mainnet_pool_sets_owns_pool_false_and_preserves_pointer() {
        let dir = tempdir().unwrap();
        let shared = Arc::new(
            LiteClientPool::new(
                GlobalConfig::default_mainnet(),
                LiteClientPoolConfig::default(),
            )
            .unwrap(),
        );
        let runtime_owned = OhlcvRuntime::new(test_config(dir.path()));
        assert!(!runtime_owned.has_shared_mainnet_pool());
        let (owned_fetcher, owns_owned) = runtime_owned.select_adnl_fetcher_for_loop().unwrap();
        assert!(owns_owned);
        owned_fetcher.client().close_all();

        let runtime_shared =
            OhlcvRuntime::new(test_config(dir.path())).with_shared_mainnet_pool(shared.clone());
        assert!(runtime_shared.has_shared_mainnet_pool());
        let debug = format!("{runtime_shared:?}");
        assert!(debug.contains("shared_mainnet_pool: true"), "{debug}");
        let (shared_fetcher, owns_shared) = runtime_shared.select_adnl_fetcher_for_loop().unwrap();
        assert!(!owns_shared);
        assert!(Arc::ptr_eq(&shared_fetcher.client().0, &shared));
        shared.close_all();
    }
}
