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

use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::RwLock;
use std::time::{Duration, Instant};

use aegis_core::daemon::log_warn;
use aegis_core::error::{CoreError, CoreResult};
use aegis_core::http::{HttpTransport, UreqHttpTransport};
use aegis_core::oracle::sources::system_now_sec;
use aegis_ohlcv::{
    canonical_pools, BackfillOutcome, IngestOutcome, IncrementalOutcome, OhlcvAggregator,
    OhlcvPoolConfig, Timeframe, TonApiClient, TonApiFetcherConfig, CANONICAL_MARKET_COUNT,
    DEFAULT_PAGE_LIMIT, DEFAULT_RETRY_ATTEMPTS, DEFAULT_RETRY_BASE_DELAY_MS, DEFAULT_TIMEOUT_MS,
    TONAPI_BASE_URL,
};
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

/// Runtime configuration for [`OhlcvRuntime`].
#[derive(Clone)]
pub struct OhlcvRuntimeConfig {
    pub data_dir: PathBuf,
    pub sync_interval_sec: u64,
    pub checkpoint_interval_sec: u64,
    pub backfill_days: u32,
    pub api_key: Option<String>,
    pub min_spacing_ms: u64,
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
}

impl OhlcvResponse {
    pub fn etag(&self) -> &str {
        &self.etag
    }

    /// Serializes the response body exactly as served (etag omitted).
    pub fn to_json_bytes(&self) -> CoreResult<Vec<u8>> {
        serde_json::to_vec(self)
            .map_err(|e| CoreError::Json(format!("failed to serialize ohlcv response: {e}")))
    }
}

fn checkpoint_path_for(data_dir: &Path, market_id: u8) -> PathBuf {
    data_dir.join(format!("market-{market_id}.json"))
}

fn compute_etag(response: &OhlcvResponse) -> String {
    let body = serde_json::to_vec(response).unwrap_or_default();
    let digest = Sha256::digest(&body);
    format!("\"{}\"", hex::encode(digest))
}

/// Per-minute backfill page budget shared across all five markets.
struct BackfillBudget {
    window_start: Instant,
    pages_used: usize,
}

impl BackfillBudget {
    fn new() -> Self {
        Self {
            window_start: Instant::now(),
            pages_used: 0,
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
        MAX_BACKFILL_PAGES_PER_MINUTE.saturating_sub(self.pages_used)
    }

    fn record(&mut self, pages: usize) {
        self.refill(Instant::now());
        self.pages_used = self
            .pages_used
            .saturating_add(pages)
            .min(MAX_BACKFILL_PAGES_PER_MINUTE);
    }
}

/// Shared OHLCV runtime attached to the indexer daemon and HTTP server state.
pub struct OhlcvRuntime {
    config: OhlcvRuntimeConfig,
    markets: RwLock<Vec<OhlcvAggregator>>,
    /// Bitmask of markets with in-memory mutations not yet checkpointed.
    dirty: AtomicU64,
}

impl fmt::Debug for OhlcvRuntime {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OhlcvRuntime")
            .field("config", &self.config)
            .field("dirty", &self.dirty.load(Ordering::SeqCst))
            .finish_non_exhaustive()
    }
}

impl OhlcvRuntime {
    /// Loads each canonical market checkpoint if present. A malformed or
    /// unreadable checkpoint for one market logs a warning and starts that
    /// market empty without ever crashing the indexer.
    pub fn new(config: OhlcvRuntimeConfig) -> Self {
        let mut markets = Vec::with_capacity(CANONICAL_MARKET_COUNT);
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
                    Ok(aggregator) => aggregator,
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
            markets: RwLock::new(markets),
            dirty: AtomicU64::new(0),
        }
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
        if (market_id as usize) < 64 {
            self.dirty.fetch_or(1u64 << market_id, Ordering::SeqCst);
        }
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
        let markets = self.markets.read().unwrap_or_else(|e| e.into_inner());
        let aggregator = markets
            .iter()
            .find(|agg| u16::from(agg.market().market_id) == market_id)?;
        let candles = aggregator.candles(tf);
        let start = candles.len().saturating_sub(limit);
        let points = candles[start..]
            .iter()
            .map(|candle| OhlcvPoint {
                timestamp_sec: candle.open_time,
                open: candle.open,
                high: candle.high,
                low: candle.low,
                price: candle.close,
                volume_usd: candle.volume_quote,
            })
            .collect();
        let mut response = OhlcvResponse {
            market_id,
            timeframe: tf.as_str().to_string(),
            points,
            etag: String::new(),
        };
        response.etag = compute_etag(&response);
        Some(response)
    }

    /// Persists every market whose in-memory state changed since the last
    /// successful checkpoint. Failures are logged and keep the market dirty so
    /// the next interval or shutdown retries.
    pub fn save_dirty_checkpoints(&self) -> CoreResult<()> {
        let mask = self.dirty.swap(0, Ordering::SeqCst);
        if mask == 0 {
            return Ok(());
        }
        let markets = self.markets.read().unwrap_or_else(|e| e.into_inner());
        let mut first_err: Option<CoreError> = None;
        for aggregator in markets.iter() {
            let market_id = u16::from(aggregator.market().market_id);
            let bit = 1u64 << market_id;
            if mask & bit == 0 {
                continue;
            }
            let path = checkpoint_path_for(&self.config.data_dir, aggregator.market().market_id);
            if let Err(err) = aggregator.save_checkpoint(&path) {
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
        TonApiClient::with_config(
            UreqHttpTransport,
            TonApiFetcherConfig {
                base_url: TONAPI_BASE_URL.to_string(),
                api_key: self.config.api_key.clone(),
                timeout_ms: DEFAULT_TIMEOUT_MS,
                page_limit: DEFAULT_PAGE_LIMIT,
                min_request_spacing_ms: self.config.min_spacing_ms,
                retry_attempts: DEFAULT_RETRY_ATTEMPTS,
                retry_base_delay_ms: DEFAULT_RETRY_BASE_DELAY_MS,
            },
        )
    }

    fn market_last_seen_lt(&self, market_id: u16) -> Option<u64> {
        self.markets
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .find(|agg| u16::from(agg.market().market_id) == market_id)
            .and_then(|agg| agg.last_seen_lt())
    }

    fn market_backfill_state(&self, market_id: u16) -> (Option<u64>, bool) {
        self.markets
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .find(|agg| u16::from(agg.market().market_id) == market_id)
            .map(|agg| (agg.backfill_before_lt(), agg.backfill_complete()))
            .unwrap_or((None, true))
    }

    /// Runs one incremental + bounded-backfill pass across all five pools
    /// using the supplied serialized TonAPI client.
    async fn sync_cycle_with_client<T: HttpTransport>(
        &self,
        client: &mut TonApiClient<T>,
        budget: &mut BackfillBudget,
        now_sec: u64,
    ) {
        // Incremental live sync for each canonical market using its persisted
        // `last_seen_lt` cursor. Failed calls leave cursors untouched and are
        // retried on the next cycle.
        for pool in canonical_pools() {
            let market_id = u16::from(pool.market_id);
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
                let (_, complete) = self.market_backfill_state(u16::from(pool.market_id));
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
            let (before_lt, _) = self.market_backfill_state(market_id);
            match client.backfill_pool(pool, before_lt, allowance).await {
                Ok(outcome) => {
                    budget.record(outcome.pages_fetched);
                    self.apply_backfill_outcome(market_id, &outcome, cutoff_sec);
                }
                Err(err) => {
                    // Charge one page for the failed attempt so retries stay
                    // within the shared <=30 pages/min cap.
                    budget.record(1);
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
                aggregator.advance_last_seen_lt(lt);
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
            if outcome.exhausted || crossed_horizon {
                aggregator.set_backfill_complete(true);
            }
            if outcome.next_before_lt != before_before_lt {
                aggregator.set_backfill_before_lt(outcome.next_before_lt);
            }
            if aggregator.backfill_before_lt() != before_before_lt
                || aggregator.backfill_complete() != before_complete
            {
                changed = true;
            }
        }
        if changed {
            self.mark_dirty(market_id);
        }
    }

    /// Background OHLCV sync loop. Runs a serialized TonAPI client over all
    /// five canonical pools, persists dirty checkpoints every
    /// `checkpoint_interval_sec`, and flushes dirty checkpoints before
    /// returning on graceful shutdown.
    pub async fn run_sync_loop(&self, mut shutdown_rx: tokio::sync::watch::Receiver<bool>) {
        if *shutdown_rx.borrow() {
            if let Err(err) = self.save_dirty_checkpoints() {
                log_warn(
                    "aegis-indexer",
                    &format!("ohlcv shutdown checkpoint flush failed: {err}"),
                );
            }
            return;
        }
        let mut client = self.build_client();
        let mut budget = BackfillBudget::new();
        let sync_period = Duration::from_secs(self.config.sync_interval_sec.max(1));
        let checkpoint_period = Duration::from_secs(self.config.checkpoint_interval_sec.max(1));
        let mut sync_interval = tokio::time::interval(sync_period);
        sync_interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let mut checkpoint_interval = tokio::time::interval(checkpoint_period);
        checkpoint_interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        // Consume the immediate checkpoint tick; the first sync tick runs
        // promptly so candles become available right after startup.
        checkpoint_interval.tick().await;
        loop {
            tokio::select! {
                changed = shutdown_rx.changed() => {
                    if changed.is_err() || *shutdown_rx.borrow() {
                        break;
                    }
                }
                _ = sync_interval.tick() => {
                    let cycle = self.sync_cycle_with_client(&mut client, &mut budget, system_now_sec());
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
                    if let Err(err) = self.save_dirty_checkpoints() {
                        log_warn(
                            "aegis-indexer",
                            &format!("ohlcv periodic checkpoint flush failed: {err}"),
                        );
                    }
                }
            }
        }
        if let Err(err) = self.save_dirty_checkpoints() {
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
    use aegis_ohlcv::{pool_by_market_id, DecodedSwap};
    use async_trait::async_trait;
    use tempfile::tempdir;

    fn test_config(dir: &Path) -> OhlcvRuntimeConfig {
        OhlcvRuntimeConfig {
            data_dir: dir.to_path_buf(),
            sync_interval_sec: DEFAULT_SYNC_INTERVAL_SEC,
            checkpoint_interval_sec: DEFAULT_CHECKPOINT_INTERVAL_SEC,
            backfill_days: DEFAULT_BACKFILL_DAYS,
            api_key: None,
            min_spacing_ms: 0,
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
        let debug = format!("{cfg:?}");
        assert!(!debug.contains("super-secret-tonapi-key"));
        assert!(debug.contains("redacted"));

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
        TonApiClient::with_config(
            transport,
            TonApiFetcherConfig {
                base_url: "https://tonapi.example".to_string(),
                api_key: None,
                timeout_ms: 5_000,
                page_limit: 100,
                min_request_spacing_ms: 0,
                retry_attempts: 1,
                retry_base_delay_ms: 0,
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

        runtime.save_dirty_checkpoints().unwrap();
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
        runtime.save_dirty_checkpoints().unwrap();
        for market_id in 0..5u8 {
            assert!(!runtime.checkpoint_path(u16::from(market_id)).exists());
        }
    }
}
