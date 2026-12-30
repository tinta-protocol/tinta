//! Async TonAPI pool-transaction fetcher with paginated `before_lt` backfill,
//! incremental `last_seen_lt` live sync, polite pacing, retry/backoff and
//! injectable [`HttpTransport`] for fully offline tests.

use std::collections::BTreeMap;
use std::time::Duration;

use aegis_core::http::{validate_https_url, HttpRequest, HttpTransport};
use aegis_core::{CoreError, CoreResult};
use base64::Engine;
use serde::Deserialize;
use serde_json::Value;
use tokio::time::Instant;

use crate::decoder::{
    decode_swap_transaction, DecodeError, DecodedSwap, RawActionPhase, RawComputePhase,
    RawTonMessage, RawTonTransaction,
};
use crate::pools::OhlcvPoolConfig;

/// Default TonAPI base URL.
pub const TONAPI_BASE_URL: &str = "https://tonapi.io";
/// Default Toncenter v3 base URL used for failover.
pub const TONCENTER_BASE_URL: &str = "https://toncenter.com";
/// Default per-request timeout in milliseconds.
pub const DEFAULT_TIMEOUT_MS: u64 = 20_000;
/// Default page size (TonAPI supports up to 1000; 100 keeps responses < 1 MiB).
pub const DEFAULT_PAGE_LIMIT: usize = 100;
/// Maximum accepted page size for a single request.
pub const MAX_PAGE_LIMIT: usize = 1000;
/// Default retry attempts for transient HTTP errors / 429 / 5xx.
pub const DEFAULT_RETRY_ATTEMPTS: usize = 3;
/// Default base backoff delay in milliseconds (multiplied by 2^attempt).
pub const DEFAULT_RETRY_BASE_DELAY_MS: u64 = 1_500;
/// Default polite minimum spacing between TonAPI requests (live pacing).
pub const DEFAULT_MIN_REQUEST_SPACING_MS: u64 = 500;
/// Hard bound for max pages requested in one sync call.
pub const MAX_SYNC_PAGES: usize = 1000;
/// Base per-provider failover cooldown in seconds.
const BASE_PROVIDER_COOLDOWN_SECS: u64 = 60;
/// Maximum per-provider failover cooldown in seconds.
const MAX_PROVIDER_COOLDOWN_SECS: u64 = 1800;

/// Fetcher configuration.
#[derive(Clone)]
pub struct TonApiFetcherConfig {
    pub base_url: String,
    pub api_key: Option<String>,
    pub timeout_ms: u64,
    pub page_limit: usize,
    pub min_request_spacing_ms: u64,
    pub retry_attempts: usize,
    pub retry_base_delay_ms: u64,
    /// Optional Toncenter v3 base URL. When set, enables multi-provider
    /// TonAPI/Toncenter v3 failover. Default `None` keeps single-provider
    /// TonAPI behavior for backwards compatibility.
    pub toncenter_base_url: Option<String>,
    /// Optional Toncenter v3 `X-API-Key` (redacted in `Debug`).
    pub toncenter_api_key: Option<String>,
    /// Prefer Toncenter v3 over TonAPI when no TonAPI key is configured
    /// (avoids TonAPI's strict anonymous daily cap).
    pub prefer_toncenter_when_anonymous: bool,
}

impl TonApiFetcherConfig {
    /// Enables Toncenter v3 failover with an optional API key.
    pub fn with_toncenter_failover(
        mut self,
        base_url: impl Into<String>,
        api_key: Option<String>,
    ) -> Self {
        let base = base_url.into().trim().trim_end_matches('/').to_string();
        self.toncenter_base_url = if base.is_empty() { None } else { Some(base) };
        self.toncenter_api_key = api_key
            .map(|key| key.trim().to_string())
            .filter(|key| !key.is_empty());
        self
    }
}

impl std::fmt::Debug for TonApiFetcherConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TonApiFetcherConfig")
            .field("base_url", &self.base_url)
            .field("api_key", &self.api_key.as_ref().map(|_| "<redacted>"))
            .field("timeout_ms", &self.timeout_ms)
            .field("page_limit", &self.page_limit)
            .field("min_request_spacing_ms", &self.min_request_spacing_ms)
            .field("retry_attempts", &self.retry_attempts)
            .field("retry_base_delay_ms", &self.retry_base_delay_ms)
            .field("toncenter_base_url", &self.toncenter_base_url)
            .field(
                "toncenter_api_key",
                &self.toncenter_api_key.as_ref().map(|_| "<redacted>"),
            )
            .field(
                "prefer_toncenter_when_anonymous",
                &self.prefer_toncenter_when_anonymous,
            )
            .finish()
    }
}

impl Default for TonApiFetcherConfig {
    fn default() -> Self {
        Self {
            base_url: TONAPI_BASE_URL.to_string(),
            api_key: None,
            timeout_ms: DEFAULT_TIMEOUT_MS,
            page_limit: DEFAULT_PAGE_LIMIT,
            min_request_spacing_ms: DEFAULT_MIN_REQUEST_SPACING_MS,
            retry_attempts: DEFAULT_RETRY_ATTEMPTS,
            retry_base_delay_ms: DEFAULT_RETRY_BASE_DELAY_MS,
            toncenter_base_url: None,
            toncenter_api_key: None,
            prefer_toncenter_when_anonymous: true,
        }
    }
}

/// One fetched TonAPI transactions page plus cursor helpers.
#[derive(Clone, Debug)]
pub struct TonApiPage {
    pub transactions: Vec<RawTonTransaction>,
    pub requested_before_lt: Option<u64>,
    pub limit: usize,
    /// Number of transactions returned by the provider before any strict
    /// boundary filtering (`lt < before_lt`) was applied.
    pub raw_count: usize,
}

impl TonApiPage {
    pub fn is_empty(&self) -> bool {
        self.transactions.is_empty()
    }

    pub fn newest_lt(&self) -> Option<u64> {
        self.transactions.iter().map(|tx| tx.lt).max()
    }

    pub fn oldest_lt(&self) -> Option<u64> {
        self.transactions.iter().map(|tx| tx.lt).min()
    }

    /// Cursor to pass as `before_lt` for the next (older) page.
    pub fn next_before_lt(&self) -> Option<u64> {
        self.oldest_lt()
    }
}

/// Result of a paginated `before_lt` backfill.
#[derive(Clone, Debug, Default)]
pub struct BackfillOutcome {
    /// Decoded swaps sorted ascending by `(utime, lt, tx_hash)`.
    pub swaps: Vec<DecodedSwap>,
    pub pages_fetched: usize,
    pub transactions_seen: usize,
    pub swaps_decoded: usize,
    pub rejected: usize,
    pub ignored_non_swap: usize,
    pub reject_reasons: BTreeMap<String, usize>,
    /// Oldest observed transaction lt; pass as `before_lt` for the next chunk.
    pub next_before_lt: Option<u64>,
    /// `true` when history ended (empty/short page) within this call.
    pub exhausted: bool,
}

/// Result of an incremental newest-first sync bounded by `last_seen_lt`.
#[derive(Clone, Debug, Default)]
pub struct IncrementalOutcome {
    /// Decoded swaps with `lt > previous last_seen_lt`, sorted ascending.
    pub swaps: Vec<DecodedSwap>,
    pub pages_fetched: usize,
    pub transactions_seen: usize,
    pub new_transactions: usize,
    pub swaps_decoded: usize,
    pub rejected: usize,
    pub ignored_non_swap: usize,
    pub reject_reasons: BTreeMap<String, usize>,
    /// Advanced cursor (max observed lt, never decreases).
    pub last_seen_lt: Option<u64>,
    /// `true` when a page reached a transaction at/below the previous cursor.
    pub reached_previous_cursor: bool,
    /// `true` when account history ended (empty/short page) within this call.
    pub exhausted: bool,
}

#[derive(Deserialize)]
struct TonApiTransactionsResponse {
    #[serde(default)]
    transactions: Vec<RawTonTransaction>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Provider {
    TonApi,
    ToncenterV3,
}

#[derive(Default)]
struct ProviderHealth {
    cooldown_until: Option<Instant>,
    strikes: u32,
}

struct ProviderFailure {
    error: CoreError,
    retryable: bool,
    /// Only config/URL validation failures abort failover early; provider
    /// response failures (non-2xx / malformed JSON) continue to the next
    /// configured healthy provider.
    abort_failover: bool,
    daily_or_midnight: bool,
    retry_after_sec: Option<u64>,
}

impl ProviderFailure {
    fn non_retryable(error: CoreError) -> Self {
        Self {
            error,
            retryable: false,
            abort_failover: false,
            daily_or_midnight: false,
            retry_after_sec: None,
        }
    }

    fn fatal_validation(error: CoreError) -> Self {
        Self {
            error,
            retryable: false,
            abort_failover: true,
            daily_or_midnight: false,
            retry_after_sec: None,
        }
    }
}

/// Async TonAPI client generic over [`HttpTransport`].
pub struct TonApiClient<T: HttpTransport> {
    transport: T,
    config: TonApiFetcherConfig,
    last_request_at: Option<Instant>,
    tonapi_health: ProviderHealth,
    toncenter_health: ProviderHealth,
}

impl<T: HttpTransport> TonApiClient<T> {
    /// Create a client with the default live configuration.
    pub fn new(transport: T) -> Self {
        Self::with_config(transport, TonApiFetcherConfig::default())
    }

    /// Create a client with explicit configuration.
    pub fn with_config(transport: T, config: TonApiFetcherConfig) -> Self {
        Self {
            transport,
            config,
            last_request_at: None,
            tonapi_health: ProviderHealth::default(),
            toncenter_health: ProviderHealth::default(),
        }
    }

    pub fn config(&self) -> &TonApiFetcherConfig {
        &self.config
    }

    /// Borrow the underlying transport (useful for tests/inspection).
    pub fn transport(&self) -> &T {
        &self.transport
    }

    fn failover_enabled(&self) -> bool {
        self.config
            .toncenter_base_url
            .as_deref()
            .map(|url| !url.trim().is_empty())
            .unwrap_or(false)
    }

    fn provider_order(&self) -> Vec<Provider> {
        if !self.failover_enabled() {
            return vec![Provider::TonApi];
        }
        let anonymous = self
            .config
            .api_key
            .as_deref()
            .map(|key| key.trim().is_empty())
            .unwrap_or(true);
        if anonymous && self.config.prefer_toncenter_when_anonymous {
            vec![Provider::ToncenterV3, Provider::TonApi]
        } else {
            vec![Provider::TonApi, Provider::ToncenterV3]
        }
    }

    fn health_mut(&mut self, provider: Provider) -> &mut ProviderHealth {
        match provider {
            Provider::TonApi => &mut self.tonapi_health,
            Provider::ToncenterV3 => &mut self.toncenter_health,
        }
    }

    fn in_cooldown(&self, provider: Provider) -> bool {
        let health = match provider {
            Provider::TonApi => &self.tonapi_health,
            Provider::ToncenterV3 => &self.toncenter_health,
        };
        health
            .cooldown_until
            .is_some_and(|until| until > Instant::now())
    }

    fn record_provider_success(&mut self, provider: Provider) {
        let health = self.health_mut(provider);
        health.strikes = 0;
        health.cooldown_until = None;
    }

    fn record_provider_failure(
        &mut self,
        provider: Provider,
        daily_or_midnight: bool,
        retry_after_sec: Option<u64>,
    ) {
        let health = self.health_mut(provider);
        health.strikes = health.strikes.saturating_add(1);
        let secs = cooldown_duration_secs(health.strikes, daily_or_midnight, retry_after_sec);
        health.cooldown_until = Some(Instant::now() + Duration::from_secs(secs));
    }

    fn min_cooldown_remaining_secs(&self) -> Option<u64> {
        let now = Instant::now();
        [&self.tonapi_health, &self.toncenter_health]
            .iter()
            .filter_map(|health| health.cooldown_until)
            .filter(|until| *until > now)
            .map(|until| until.duration_since(now).as_secs().max(1))
            .min()
    }

    fn endpoint_url(
        &self,
        pool_address: &str,
        before_lt: Option<u64>,
        limit: usize,
    ) -> CoreResult<String> {
        validate_pool_address(pool_address)?;
        let base = self.config.base_url.trim_end_matches('/');
        validate_https_url(base, "TonAPI base_url", true)?;
        let mut url =
            format!("{base}/v2/blockchain/accounts/{pool_address}/transactions?limit={limit}");
        if let Some(before) = before_lt {
            url.push_str(&format!("&before_lt={before}"));
        }
        validate_https_url(&url, "TonAPI request URL", true)?;
        Ok(url)
    }

    fn toncenter_endpoint_url(
        &self,
        pool_address: &str,
        before_lt: Option<u64>,
        limit: usize,
    ) -> CoreResult<String> {
        validate_pool_address(pool_address)?;
        let base = self
            .config
            .toncenter_base_url
            .as_deref()
            .unwrap_or("")
            .trim()
            .trim_end_matches('/');
        validate_https_url(base, "Toncenter base_url", true)?;
        let mut url = if base.ends_with("/api/v3") {
            format!("{base}/transactions?account={pool_address}&limit={limit}&sort=desc")
        } else {
            format!("{base}/api/v3/transactions?account={pool_address}&limit={limit}&sort=desc")
        };
        // Toncenter v3 `end_lt` is INCLUSIVE whereas TonAPI `before_lt` is
        // EXCLUSIVE: convert `before_lt = b` to `end_lt = b - 1`.
        if let Some(before) = before_lt.filter(|before| *before > 0) {
            url.push_str(&format!("&end_lt={}", before - 1));
        }
        validate_https_url(&url, "Toncenter request URL", true)?;
        Ok(url)
    }

    async fn pace(&mut self) {
        let spacing = self.config.min_request_spacing_ms;
        if spacing == 0 {
            return;
        }
        if let Some(last) = self.last_request_at {
            let spacing = Duration::from_millis(spacing);
            let elapsed = last.elapsed();
            if elapsed < spacing {
                tokio::time::sleep(spacing - elapsed).await;
            }
        }
        self.last_request_at = Some(Instant::now());
    }

    async fn backoff(&self, attempt: usize) {
        let base_ms = self.config.retry_base_delay_ms;
        if base_ms == 0 {
            return;
        }
        let shift = attempt.min(10) as u32;
        let delay = base_ms.saturating_mul(1u64 << shift);
        if delay > 0 {
            tokio::time::sleep(Duration::from_millis(delay)).await;
        }
    }

    async fn fetch_tonapi_once(
        &mut self,
        pool_address: &str,
        before_lt: Option<u64>,
        limit: usize,
    ) -> Result<TonApiPage, ProviderFailure> {
        let url = self
            .endpoint_url(pool_address, before_lt, limit)
            .map_err(ProviderFailure::fatal_validation)?;
        let mut request =
            HttpRequest::get(url, self.config.timeout_ms).header("accept", "application/json");
        if let Some(key) = self
            .config
            .api_key
            .as_deref()
            .map(str::trim)
            .filter(|key| !key.is_empty())
        {
            request = request.header("authorization", format!("Bearer {key}"));
        }
        self.pace().await;
        let response = self
            .transport
            .send(request)
            .await
            .map_err(classify_transport_failure)?;
        if response.status == 200 {
            let parsed: TonApiTransactionsResponse = serde_json::from_slice(&response.body)
                .map_err(|e| {
                    ProviderFailure::non_retryable(CoreError::Json(format!(
                        "failed to parse TonAPI transactions response: {e}"
                    )))
                })?;
            let raw_count = parsed.transactions.len();
            Ok(TonApiPage {
                transactions: parsed.transactions,
                requested_before_lt: before_lt,
                limit,
                raw_count,
            })
        } else {
            Err(classify_http_failure(
                "TonAPI",
                response.status,
                &response.body,
                &response.headers,
            ))
        }
    }

    async fn fetch_toncenter_once(
        &mut self,
        pool_address: &str,
        before_lt: Option<u64>,
        limit: usize,
    ) -> Result<TonApiPage, ProviderFailure> {
        let url = self
            .toncenter_endpoint_url(pool_address, before_lt, limit)
            .map_err(ProviderFailure::fatal_validation)?;
        let mut request =
            HttpRequest::get(url, self.config.timeout_ms).header("accept", "application/json");
        if let Some(key) = self
            .config
            .toncenter_api_key
            .as_deref()
            .map(str::trim)
            .filter(|key| !key.is_empty())
        {
            request = request.header("X-API-Key", key);
        }
        self.pace().await;
        let response = self
            .transport
            .send(request)
            .await
            .map_err(classify_transport_failure)?;
        if response.status != 200 {
            return Err(classify_http_failure(
                "Toncenter",
                response.status,
                &response.body,
                &response.headers,
            ));
        }
        let mut transactions = parse_toncenter_v3_transactions(&response.body)
            .map_err(ProviderFailure::non_retryable)?;
        let raw_count = transactions.len();
        // Enforce strict `< before_lt` semantics matching TonAPI even though
        // Toncenter's `end_lt` query parameter is inclusive.
        if let Some(before) = before_lt.filter(|before| *before > 0) {
            transactions.retain(|tx| tx.lt < before);
        }
        Ok(TonApiPage {
            transactions,
            requested_before_lt: before_lt,
            limit,
            raw_count,
        })
    }

    async fn fetch_page_single_provider(
        &mut self,
        pool_address: &str,
        before_lt: Option<u64>,
        limit: usize,
    ) -> CoreResult<TonApiPage> {
        let attempts = self.config.retry_attempts.max(1);
        let mut last_error: Option<CoreError> = None;
        for attempt in 0..attempts {
            match self.fetch_tonapi_once(pool_address, before_lt, limit).await {
                Ok(page) => return Ok(page),
                Err(failure) => {
                    if !failure.retryable {
                        return Err(failure.error);
                    }
                    last_error = Some(failure.error);
                }
            }
            if attempt + 1 < attempts {
                self.backoff(attempt).await;
            }
        }
        Err(last_error.unwrap_or_else(|| CoreError::Http("TonAPI request failed".to_string())))
    }

    /// Fetch one page of pool transactions (newest first) with retry/backoff
    /// on 429/5xx/timeouts/transport errors and polite request pacing.
    ///
    /// When Toncenter v3 failover is configured, provider failures record a
    /// per-provider cooldown and immediately fail over to the healthy provider
    /// within the same call. Toncenter's inclusive `end_lt` is converted to
    /// strict `before_lt` semantics and `before_lt == Some(0)` returns empty.
    pub async fn fetch_page(
        &mut self,
        pool_address: &str,
        before_lt: Option<u64>,
        limit: usize,
    ) -> CoreResult<TonApiPage> {
        if limit == 0 || limit > MAX_PAGE_LIMIT {
            return Err(CoreError::invalid(format!(
                "TonAPI page limit must be in 1..={MAX_PAGE_LIMIT}"
            )));
        }
        if self.config.timeout_ms == 0 || self.config.timeout_ms > 120_000 {
            return Err(CoreError::invalid(
                "TonAPI timeout_ms must be in (0, 120000]",
            ));
        }
        validate_pool_address(pool_address)?;
        if before_lt == Some(0) {
            return Ok(TonApiPage {
                transactions: Vec::new(),
                requested_before_lt: before_lt,
                limit,
                raw_count: 0,
            });
        }
        if !self.failover_enabled() {
            return self
                .fetch_page_single_provider(pool_address, before_lt, limit)
                .await;
        }
        let order = self.provider_order();
        let mut last_error: Option<CoreError> = None;
        let mut attempted = false;
        for provider in order {
            if self.in_cooldown(provider) {
                continue;
            }
            attempted = true;
            let result = match provider {
                Provider::TonApi => {
                    self.fetch_tonapi_once(pool_address, before_lt, limit).await
                }
                Provider::ToncenterV3 => {
                    self.fetch_toncenter_once(pool_address, before_lt, limit)
                        .await
                }
            };
            match result {
                Ok(page) => {
                    self.record_provider_success(provider);
                    return Ok(page);
                }
                Err(failure) => {
                    if failure.abort_failover {
                        return Err(failure.error);
                    }
                    if failure.retryable {
                        self.record_provider_failure(
                            provider,
                            failure.daily_or_midnight,
                            failure.retry_after_sec,
                        );
                    }
                    last_error = Some(failure.error);
                    continue;
                }
            }
        }
        if let Some(error) = last_error {
            Err(error)
        } else if attempted {
            Err(CoreError::Http(
                "all transaction providers failed".to_string(),
            ))
        } else {
            let retry_after_sec = self.min_cooldown_remaining_secs().unwrap_or(1).max(1);
            Err(CoreError::RateLimited { retry_after_sec })
        }
    }

    /// Paginated `before_lt` backfill: starts at `before_lt` (or newest when
    /// `None`) and walks older pages until `max_pages`, an empty/short page, or
    /// an error. Decodes every pool transaction with the clean-room decoder.
    pub async fn backfill_pool(
        &mut self,
        market: &OhlcvPoolConfig,
        before_lt: Option<u64>,
        max_pages: usize,
    ) -> CoreResult<BackfillOutcome> {
        let mut pages_attempted = 0usize;
        self.backfill_pool_counted(market, before_lt, max_pages, &mut pages_attempted)
            .await
    }

    /// Same as [`Self::backfill_pool`], but increments `pages_attempted`
    /// immediately before each page request is awaited so callers can charge
    /// mid-call failures accurately against a shared page budget.
    pub async fn backfill_pool_counted(
        &mut self,
        market: &OhlcvPoolConfig,
        before_lt: Option<u64>,
        max_pages: usize,
        pages_attempted: &mut usize,
    ) -> CoreResult<BackfillOutcome> {
        let limit = self.config.page_limit;
        if limit == 0 || limit > MAX_PAGE_LIMIT {
            return Err(CoreError::invalid(format!(
                "TonAPI page_limit must be in 1..={MAX_PAGE_LIMIT}"
            )));
        }
        let mut outcome = BackfillOutcome {
            next_before_lt: before_lt,
            ..Default::default()
        };
        if max_pages == 0 {
            return Ok(outcome);
        }
        let pages_to_fetch = max_pages.min(MAX_SYNC_PAGES);
        let mut cursor = before_lt;
        for _ in 0..pages_to_fetch {
            *pages_attempted += 1;
            let page = self.fetch_page(&market.pool_address, cursor, limit).await?;
            outcome.pages_fetched += 1;
            if page.raw_count == 0 {
                outcome.exhausted = true;
                if outcome.next_before_lt == Some(0) {
                    outcome.next_before_lt = None;
                }
                break;
            }
            let count = page.transactions.len();
            outcome.transactions_seen += count;
            for tx in &page.transactions {
                record_decoding(
                    market,
                    tx,
                    &mut outcome.swaps,
                    &mut outcome.rejected,
                    &mut outcome.ignored_non_swap,
                    &mut outcome.reject_reasons,
                );
            }
            if count == 0 {
                // Every raw row was removed by strict boundary filtering.
                // Never invent a `Some(0)` cursor for an empty filtered page.
                outcome.exhausted = true;
                if outcome.next_before_lt == Some(0) {
                    outcome.next_before_lt = None;
                }
                break;
            }
            let min_lt = page.oldest_lt().unwrap_or(0);
            let next_cursor = match cursor {
                Some(prev) if min_lt >= prev => min_lt.saturating_sub(1),
                _ => min_lt,
            };
            if next_cursor == 0 {
                outcome.exhausted = true;
                outcome.next_before_lt = None;
                break;
            }
            cursor = Some(next_cursor);
            outcome.next_before_lt = cursor;
            if page.raw_count < limit {
                outcome.exhausted = true;
                break;
            }
        }
        outcome.swaps.sort_by(|a, b| {
            (a.utime, a.lt, a.tx_hash.as_str()).cmp(&(b.utime, b.lt, b.tx_hash.as_str()))
        });
        outcome.swaps_decoded = outcome.swaps.len();
        Ok(outcome)
    }

    /// Incremental newest-first live sync bounded by `last_seen_lt`.
    ///
    /// Walks backwards from the newest page until a transaction with
    /// `lt <= last_seen_lt` is observed (or `max_pages`/history end), decoding
    /// only transactions with `lt > last_seen_lt`. Non-swap and rejected
    /// transactions still advance `last_seen_lt` so overlapping windows are not
    /// refetched. When `last_seen_lt` is `None`, up to `max_pages` newest pages
    /// are returned (callers normally pass `Some(1)` for bootstrap).
    pub async fn sync_incremental_pool(
        &mut self,
        market: &OhlcvPoolConfig,
        last_seen_lt: Option<u64>,
        max_pages: usize,
    ) -> CoreResult<IncrementalOutcome> {
        let limit = self.config.page_limit;
        if limit == 0 || limit > MAX_PAGE_LIMIT {
            return Err(CoreError::invalid(format!(
                "TonAPI page_limit must be in 1..={MAX_PAGE_LIMIT}"
            )));
        }
        let mut outcome = IncrementalOutcome {
            last_seen_lt,
            ..Default::default()
        };
        if max_pages == 0 {
            return Ok(outcome);
        }
        let pages_to_fetch = max_pages.min(MAX_SYNC_PAGES);
        let mut before: Option<u64> = None;
        let mut highest_seen: Option<u64> = None;
        for _ in 0..pages_to_fetch {
            let page = self.fetch_page(&market.pool_address, before, limit).await?;
            outcome.pages_fetched += 1;
            if page.raw_count == 0 {
                outcome.exhausted = true;
                if last_seen_lt.is_some() {
                    outcome.reached_previous_cursor = true;
                }
                break;
            }
            let count = page.transactions.len();
            outcome.transactions_seen += count;
            if let Some(newest) = page.newest_lt() {
                highest_seen = Some(highest_seen.map_or(newest, |cur| cur.max(newest)));
            }
            let mut reached = false;
            for tx in &page.transactions {
                if let Some(cursor) = last_seen_lt {
                    if tx.lt <= cursor {
                        reached = true;
                        continue;
                    }
                }
                outcome.new_transactions += 1;
                record_decoding(
                    market,
                    tx,
                    &mut outcome.swaps,
                    &mut outcome.rejected,
                    &mut outcome.ignored_non_swap,
                    &mut outcome.reject_reasons,
                );
            }
            if reached {
                outcome.reached_previous_cursor = true;
                break;
            }
            if count == 0 {
                // All raw rows were filtered out at the strict boundary; a
                // short raw page is exhausted, otherwise stop without
                // fabricating a `before_lt = 0` cursor.
                outcome.exhausted = true;
                if last_seen_lt.is_some() {
                    outcome.reached_previous_cursor = true;
                }
                break;
            }
            let min_lt = page.oldest_lt().unwrap_or(0);
            let next_before = match before {
                Some(prev) if min_lt >= prev => min_lt.saturating_sub(1),
                _ => min_lt,
            };
            if next_before == 0 {
                outcome.exhausted = true;
                if last_seen_lt.is_some() {
                    outcome.reached_previous_cursor = true;
                }
                break;
            }
            before = Some(next_before);
            if page.raw_count < limit {
                outcome.exhausted = true;
                if last_seen_lt.is_some() {
                    outcome.reached_previous_cursor = true;
                }
                break;
            }
        }
        // Only advance the persisted cursor when the walk reached the
        // previous cursor, exhausted history, or had no prior cursor. If the
        // page budget ran out mid-gap, keep `last_seen_lt` unchanged so the
        // unfetched middle transactions are never silently skipped.
        if let Some(highest) = highest_seen {
            if last_seen_lt.is_none()
                || outcome.reached_previous_cursor
                || outcome.exhausted
            {
                outcome.last_seen_lt = Some(
                    outcome
                        .last_seen_lt
                        .map_or(highest, |cursor| cursor.max(highest)),
                );
            }
        }
        outcome.swaps.sort_by(|a, b| {
            (a.utime, a.lt, a.tx_hash.as_str()).cmp(&(b.utime, b.lt, b.tx_hash.as_str()))
        });
        outcome.swaps_decoded = outcome.swaps.len();
        Ok(outcome)
    }
}

fn cooldown_duration_secs(
    strikes: u32,
    daily_or_midnight: bool,
    retry_after_sec: Option<u64>,
) -> u64 {
    let base = if daily_or_midnight {
        MAX_PROVIDER_COOLDOWN_SECS
    } else {
        let shift = strikes.saturating_sub(1).min(5);
        BASE_PROVIDER_COOLDOWN_SECS
            .saturating_mul(1u64 << shift)
            .min(MAX_PROVIDER_COOLDOWN_SECS)
    };
    match retry_after_sec {
        Some(secs) if secs > 0 => base.max(secs.min(MAX_PROVIDER_COOLDOWN_SECS)),
        _ => base,
    }
}

fn retry_after_from_headers(headers: &[(String, String)]) -> Option<u64> {
    headers.iter().find_map(|(name, value)| {
        if name.eq_ignore_ascii_case("retry-after") {
            value.trim().parse::<u64>().ok()
        } else {
            None
        }
    })
}

fn classify_transport_failure(error: CoreError) -> ProviderFailure {
    let retry_after_sec = match &error {
        CoreError::RateLimited { retry_after_sec } => Some(*retry_after_sec),
        _ => None,
    };
    let retryable = matches!(
        error,
        CoreError::Timeout(_) | CoreError::Http(_) | CoreError::RateLimited { .. }
    );
    let abort_failover = matches!(error, CoreError::Config(_));
    ProviderFailure {
        error,
        retryable,
        abort_failover,
        daily_or_midnight: false,
        retry_after_sec,
    }
}

fn classify_http_failure(
    provider: &str,
    status: u16,
    body: &[u8],
    headers: &[(String, String)],
) -> ProviderFailure {
    if status == 429 {
        let lower = String::from_utf8_lossy(body).to_ascii_lowercase();
        let daily_or_midnight = lower.contains("daily") || lower.contains("midnight");
        let retry_after_sec = retry_after_from_headers(headers);
        ProviderFailure {
            error: CoreError::RateLimited {
                retry_after_sec: retry_after_sec.unwrap_or(1).max(1),
            },
            retryable: true,
            abort_failover: false,
            daily_or_midnight,
            retry_after_sec,
        }
    } else if (500..=599).contains(&status) {
        ProviderFailure {
            error: CoreError::Http(format!("{provider} HTTP {status} (server error)")),
            retryable: true,
            abort_failover: false,
            daily_or_midnight: false,
            retry_after_sec: None,
        }
    } else {
        ProviderFailure {
            error: CoreError::Http(format!("{provider} HTTP {status} for pool request")),
            retryable: false,
            abort_failover: false,
            daily_or_midnight: false,
            retry_after_sec: None,
        }
    }
}

fn decode_base64_bytes(raw: &str) -> Option<Vec<u8>> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Some(Vec::new());
    }
    base64::engine::general_purpose::STANDARD
        .decode(trimmed)
        .or_else(|_| base64::engine::general_purpose::STANDARD_NO_PAD.decode(trimmed))
        .or_else(|_| base64::engine::general_purpose::URL_SAFE.decode(trimmed))
        .or_else(|_| base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(trimmed))
        .ok()
}

fn json_u64_flexible(value: Option<&Value>) -> Option<u64> {
    match value? {
        Value::Number(number) => number.as_u64(),
        Value::String(text) => text.trim().parse::<u64>().ok(),
        _ => None,
    }
}

fn json_i64_flexible(value: Option<&Value>) -> Option<i64> {
    match value? {
        Value::Number(number) => number
            .as_i64()
            .or_else(|| number.as_u64().and_then(|v| i64::try_from(v).ok())),
        Value::String(text) => text.trim().parse::<i64>().ok(),
        _ => None,
    }
}

fn decode_toncenter_hash(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.len() == 64 && trimmed.chars().all(|c| c.is_ascii_hexdigit()) {
        return trimmed.to_ascii_lowercase();
    }
    match decode_base64_bytes(trimmed) {
        Some(bytes) if bytes.len() == 32 => hex::encode(bytes),
        _ => String::new(),
    }
}

fn extract_body_string(value: &Value) -> Option<&str> {
    match value {
        Value::String(text) => Some(text.as_str()),
        Value::Object(map) => {
            for key in ["body", "bytes", "data", "content"] {
                if let Some(inner) = map.get(key) {
                    if let Some(text) = extract_body_string(inner) {
                        return Some(text);
                    }
                }
            }
            None
        }
        _ => None,
    }
}

fn toncenter_message_body_hex(message: &serde_json::Map<String, Value>) -> Option<String> {
    for key in ["message_content", "msg_data", "body"] {
        let Some(value) = message.get(key) else {
            continue;
        };
        let Some(raw) = extract_body_string(value) else {
            continue;
        };
        return decode_base64_bytes(raw).map(hex::encode);
    }
    None
}

fn parse_toncenter_v3_message(value: &Value) -> Option<RawTonMessage> {
    let obj = value.as_object()?;
    let bounced = obj.get("bounced").and_then(Value::as_bool);
    let msg_type = obj
        .get("msg_type")
        .and_then(Value::as_str)
        .map(str::to_string);
    let raw_body = toncenter_message_body_hex(obj);
    Some(RawTonMessage {
        msg_type,
        bounced,
        op_code: None,
        raw_body,
    })
}

fn parse_toncenter_v3_transaction(value: &Value) -> CoreResult<RawTonTransaction> {
    let obj = value.as_object().ok_or_else(|| {
        CoreError::Json("Toncenter v3 transaction entry is not an object".to_string())
    })?;
    let hash = obj
        .get("hash")
        .and_then(Value::as_str)
        .map(decode_toncenter_hash)
        .unwrap_or_default();
    let lt = json_u64_flexible(obj.get("lt")).unwrap_or(0);
    let utime = json_u64_flexible(obj.get("now")).unwrap_or(0);
    let description = obj.get("description");
    let aborted = description
        .and_then(|desc| desc.get("aborted"))
        .and_then(Value::as_bool);
    let compute_phase = description
        .and_then(|desc| desc.get("compute_ph"))
        .filter(|value| value.is_object())
        .map(|value| RawComputePhase {
            skipped: value.get("skipped").and_then(Value::as_bool),
            success: value.get("success").and_then(Value::as_bool),
            exit_code: json_i64_flexible(value.get("exit_code")),
        });
    let action_phase = description
        .and_then(|desc| desc.get("action").or_else(|| desc.get("action_ph")))
        .filter(|value| value.is_object())
        .map(|value| RawActionPhase {
            success: value.get("success").and_then(Value::as_bool),
            result_code: json_i64_flexible(value.get("result_code")),
            skipped_actions: json_u64_flexible(value.get("skipped_actions")),
            total_actions: json_u64_flexible(value.get("total_actions")),
        });
    let compute_ok = compute_phase
        .as_ref()
        .map(|phase| {
            phase.skipped != Some(true)
                && phase.success != Some(false)
                && phase.exit_code == Some(0)
        })
        .unwrap_or(false);
    let action_ok = action_phase
        .as_ref()
        .map(|phase| {
            phase.success != Some(false)
                && phase.result_code == Some(0)
                && phase.skipped_actions.unwrap_or(0) == 0
        })
        .unwrap_or(false);
    let success = Some(!aborted.unwrap_or(false) && compute_ok && action_ok);
    let in_msg = obj
        .get("in_msg")
        .filter(|value| !value.is_null())
        .and_then(parse_toncenter_v3_message);
    let out_msgs = obj
        .get("out_msgs")
        .and_then(Value::as_array)
        .map(|messages| {
            messages
                .iter()
                .filter_map(parse_toncenter_v3_message)
                .collect()
        })
        .unwrap_or_default();
    Ok(RawTonTransaction {
        hash,
        lt,
        utime,
        success,
        aborted,
        orig_status: obj
            .get("orig_status")
            .and_then(Value::as_str)
            .map(str::to_string),
        end_status: obj
            .get("end_status")
            .and_then(Value::as_str)
            .map(str::to_string),
        compute_phase,
        action_phase,
        in_msg,
        out_msgs,
    })
}

/// Parses a Toncenter v3 `/api/v3/transactions` JSON response into clean-room
/// [`RawTonTransaction`] values with TonAPI-compatible lowercase hex hashes
/// and lowercase hex message bodies.
pub fn parse_toncenter_v3_transactions(
    body: impl AsRef<[u8]>,
) -> CoreResult<Vec<RawTonTransaction>> {
    let value: Value = serde_json::from_slice(body.as_ref()).map_err(|e| {
        CoreError::Json(format!(
            "failed to parse Toncenter v3 transactions response: {e}"
        ))
    })?;
    let transactions = value
        .get("transactions")
        .and_then(Value::as_array)
        .ok_or_else(|| {
            CoreError::Json(
                "Toncenter v3 transactions response is missing transactions array".to_string(),
            )
        })?;
    let mut out = Vec::with_capacity(transactions.len());
    for tx in transactions {
        out.push(parse_toncenter_v3_transaction(tx)?);
    }
    Ok(out)
}

fn validate_pool_address(pool_address: &str) -> CoreResult<()> {
    if pool_address.is_empty()
        || pool_address.len() > 128
        || !pool_address
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | ':' | '+' | '='))
    {
        return Err(CoreError::invalid(
            "invalid pool address for TonAPI request",
        ));
    }
    Ok(())
}

fn record_decoding(
    market: &OhlcvPoolConfig,
    tx: &RawTonTransaction,
    swaps: &mut Vec<DecodedSwap>,
    rejected: &mut usize,
    ignored_non_swap: &mut usize,
    reject_reasons: &mut BTreeMap<String, usize>,
) {
    match decode_swap_transaction(market, tx) {
        Ok(swap) => swaps.push(swap),
        Err(DecodeError::NotSwap) => *ignored_non_swap += 1,
        Err(err) => {
            *rejected += 1;
            *reject_reasons.entry(err.code().to_string()).or_insert(0) += 1;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::VecDeque;
    use std::sync::Mutex;

    use aegis_core::http::{HttpResponse, HttpTransport};
    use async_trait::async_trait;
    use serde_json::json;

    use crate::pools::pool_by_market_id;

    // Real live raw bodies (v2 GRAM/USDT) shared with integration tests.
    use crate::test_fixtures as common;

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
                Some(resp) => resp,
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

    fn test_config() -> TonApiFetcherConfig {
        TonApiFetcherConfig {
            base_url: "https://tonapi.example".to_string(),
            api_key: None,
            timeout_ms: 5_000,
            page_limit: 2,
            min_request_spacing_ms: 0,
            retry_attempts: 3,
            retry_base_delay_ms: 0,
            toncenter_base_url: None,
            toncenter_api_key: None,
            prefer_toncenter_when_anonymous: true,
        }
    }

    fn sample_tx_json(
        hash: &str,
        lt: u64,
        utime: u64,
        in_raw: &str,
        out_raw: &str,
    ) -> serde_json::Value {
        json!({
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
                "raw_body": in_raw
            },
            "out_msgs": [
                {"op_code": "0x63381632", "raw_body": ""},
                {"op_code": "0x657b54f5", "raw_body": out_raw}
            ]
        })
    }

    #[tokio::test]
    async fn backfill_paginates_with_before_lt_and_decodes_pages() {
        let market = pool_by_market_id(0).unwrap();
        let tx_new = sample_tx_json(
            common::V2_SELL_GRAM_TX_HASH,
            common::V2_SELL_GRAM_LT,
            common::V2_SELL_GRAM_UTIME,
            common::V2_SELL_GRAM_IN_RAW,
            common::V2_SELL_GRAM_PAY_TO_RAW,
        );
        let tx_old = sample_tx_json(
            common::V2_BUY_GRAM_TX_HASH,
            common::V2_BUY_GRAM_LT,
            common::V2_BUY_GRAM_UTIME,
            common::V2_BUY_GRAM_IN_RAW,
            common::V2_BUY_GRAM_PAY_TO_RAW,
        );
        let mut tx_older = tx_old.clone();
        tx_older["lt"] = json!(common::V2_BUY_GRAM_LT - 1000);
        let older_lt = common::V2_BUY_GRAM_LT - 1000;
        // Page 1: 2 txs; page 2: 1 older tx (short page -> exhausted).
        let transport = MockTransport::new(vec![
            ok_json(json!({"transactions": [tx_new, tx_old]})),
            ok_json(json!({"transactions": [tx_older]})),
        ]);
        let mut client = TonApiClient::with_config(transport, test_config());
        let out = client.backfill_pool(&market, None, 5).await.unwrap();
        assert_eq!(out.pages_fetched, 2);
        assert_eq!(out.transactions_seen, 3);
        assert_eq!(out.swaps_decoded, 3);
        assert_eq!(out.rejected, 0);
        assert!(out.exhausted);
        assert_eq!(out.next_before_lt, Some(older_lt));
        // Sorted ascending by (utime, lt).
        assert_eq!(out.swaps[0].lt, older_lt);
        assert_eq!(out.swaps[1].lt, common::V2_BUY_GRAM_LT);
        assert_eq!(out.swaps[2].lt, common::V2_SELL_GRAM_LT);
        let reqs = client.transport().requests();
        assert!(reqs[0].url.contains("limit=2"));
        assert!(!reqs[0].url.contains("before_lt="));
        assert!(reqs[1]
            .url
            .contains(&format!("before_lt={}", common::V2_BUY_GRAM_LT)));
        assert_eq!(reqs[0].method, "GET");
        assert_eq!(
            reqs[0]
                .headers
                .iter()
                .find(|(k, _)| k == "accept")
                .map(|(_, v)| v.as_str()),
            Some("application/json")
        );
    }

    #[tokio::test]
    async fn backfill_resumes_from_explicit_before_lt_cursor() {
        let market = pool_by_market_id(0).unwrap();
        let tx = sample_tx_json(
            common::V2_BUY_GRAM_TX_HASH,
            500,
            common::V2_BUY_GRAM_UTIME,
            common::V2_BUY_GRAM_IN_RAW,
            common::V2_BUY_GRAM_PAY_TO_RAW,
        );
        let transport = MockTransport::new(vec![ok_json(json!({"transactions": [tx]}))]);
        let mut client = TonApiClient::with_config(transport, test_config());
        let out = client.backfill_pool(&market, Some(9_999), 1).await.unwrap();
        assert_eq!(out.pages_fetched, 1);
        assert_eq!(out.swaps_decoded, 1);
        let reqs = client.transport().requests();
        assert!(reqs[0].url.contains("before_lt=9999"));
        assert_eq!(out.next_before_lt, Some(500));
    }

    #[tokio::test]
    async fn incremental_sync_stops_at_last_seen_lt_and_advances_cursor() {
        let market = pool_by_market_id(0).unwrap();
        let tx_new = sample_tx_json(
            common::V2_SELL_GRAM_TX_HASH,
            common::V2_SELL_GRAM_LT,
            common::V2_SELL_GRAM_UTIME,
            common::V2_SELL_GRAM_IN_RAW,
            common::V2_SELL_GRAM_PAY_TO_RAW,
        );
        let tx_old = sample_tx_json(
            common::V2_BUY_GRAM_TX_HASH,
            common::V2_BUY_GRAM_LT,
            common::V2_BUY_GRAM_UTIME,
            common::V2_BUY_GRAM_IN_RAW,
            common::V2_BUY_GRAM_PAY_TO_RAW,
        );
        let transport =
            MockTransport::new(vec![ok_json(json!({"transactions": [tx_new, tx_old]}))]);
        let mut client = TonApiClient::with_config(transport, test_config());
        let cursor = common::V2_BUY_GRAM_LT;
        let out = client
            .sync_incremental_pool(&market, Some(cursor), 5)
            .await
            .unwrap();
        assert_eq!(out.pages_fetched, 1);
        assert_eq!(out.transactions_seen, 2);
        assert_eq!(out.new_transactions, 1);
        assert_eq!(out.swaps_decoded, 1);
        assert_eq!(out.swaps[0].lt, common::V2_SELL_GRAM_LT);
        assert!(out.reached_previous_cursor);
        assert_eq!(out.last_seen_lt, Some(common::V2_SELL_GRAM_LT));
        let reqs = client.transport().requests();
        assert!(!reqs[0].url.contains("before_lt="));
    }

    #[tokio::test]
    async fn incremental_sync_walks_pages_when_cursor_is_older_than_first_page() {
        let market = pool_by_market_id(0).unwrap();
        let tx_new = sample_tx_json(
            common::V2_SELL_GRAM_TX_HASH,
            common::V2_SELL_GRAM_LT,
            common::V2_SELL_GRAM_UTIME,
            common::V2_SELL_GRAM_IN_RAW,
            common::V2_SELL_GRAM_PAY_TO_RAW,
        );
        let tx_old = sample_tx_json(
            common::V2_BUY_GRAM_TX_HASH,
            common::V2_BUY_GRAM_LT,
            common::V2_BUY_GRAM_UTIME,
            common::V2_BUY_GRAM_IN_RAW,
            common::V2_BUY_GRAM_PAY_TO_RAW,
        );
        // Page 1 has 2 txs both above cursor; page 2 reaches cursor.
        let transport = MockTransport::new(vec![
            ok_json(json!({"transactions": [tx_new.clone(), tx_new]})),
            ok_json(json!({"transactions": [tx_old]})),
        ]);
        let mut client = TonApiClient::with_config(transport, test_config());
        let out = client
            .sync_incremental_pool(&market, Some(common::V2_BUY_GRAM_LT.saturating_sub(5)), 5)
            .await
            .unwrap();
        assert_eq!(out.pages_fetched, 2);
        assert!(out.reached_previous_cursor);
        let reqs = client.transport().requests();
        assert!(reqs[1]
            .url
            .contains(&format!("before_lt={}", common::V2_SELL_GRAM_LT)));
    }

    #[tokio::test]
    async fn fetcher_retries_429_and_adds_api_key_header() {
        let market = pool_by_market_id(0).unwrap();
        let tx = sample_tx_json(
            common::V2_BUY_GRAM_TX_HASH,
            common::V2_BUY_GRAM_LT,
            common::V2_BUY_GRAM_UTIME,
            common::V2_BUY_GRAM_IN_RAW,
            common::V2_BUY_GRAM_PAY_TO_RAW,
        );
        let transport = MockTransport::new(vec![
            Ok(HttpResponse {
                status: 429,
                body: b"rate limited".to_vec(),
                headers: vec![],
            }),
            ok_json(json!({"transactions": [tx]})),
        ]);
        let mut cfg = test_config();
        cfg.api_key = Some("test-key".to_string());
        let mut client = TonApiClient::with_config(transport, cfg);
        let out = client.backfill_pool(&market, None, 1).await.unwrap();
        assert_eq!(out.swaps_decoded, 1);
        let reqs = client.transport().requests();
        assert_eq!(reqs.len(), 2);
        assert_eq!(
            reqs[0]
                .headers
                .iter()
                .find(|(k, _)| k == "authorization")
                .map(|(_, v)| v.as_str()),
            Some("Bearer test-key")
        );
    }

    #[test]
    fn fetcher_config_debug_redacts_api_key() {
        let cfg = TonApiFetcherConfig {
            api_key: Some("dummy-super-secret-tonapi-key".to_string()),
            ..TonApiFetcherConfig::default()
        };
        let debug = format!("{cfg:?}");
        assert!(!debug.contains("dummy-super-secret-tonapi-key"), "{debug}");
        assert!(debug.contains("Some(\"<redacted>\")"), "{debug}");
        let none = format!("{:?}", TonApiFetcherConfig::default());
        assert!(none.contains("api_key: None"), "{none}");
    }

    #[tokio::test]
    async fn fetcher_rejects_invalid_limits_and_addresses_without_transport_calls() {
        let transport = MockTransport::new(vec![]);
        let mut client = TonApiClient::with_config(transport, test_config());
        assert!(client.fetch_page("pool", None, 0).await.is_err());
        assert!(client
            .fetch_page("pool", None, MAX_PAGE_LIMIT + 1)
            .await
            .is_err());
        assert!(client.fetch_page("../evil", None, 10).await.is_err());
        assert!(client.transport().requests().is_empty());
    }

    use base64::Engine;

    fn b64(bytes: &[u8]) -> String {
        base64::engine::general_purpose::STANDARD.encode(bytes)
    }

    fn toncenter_fixture_tx(
        hash_hex: &str,
        lt: u64,
        utime: u64,
        in_raw: &str,
        out_raws: &[&str],
    ) -> serde_json::Value {
        let hash_bytes = hex::decode(hash_hex).unwrap();
        let in_bytes = hex::decode(in_raw).unwrap();
        let out_msgs: Vec<serde_json::Value> = out_raws
            .iter()
            .map(|raw| {
                let bytes = hex::decode(raw).unwrap();
                json!({
                    "@type": "ton.message",
                    "bounced": false,
                    "message_content": {
                        "@type": "ton.msg.dataRaw",
                        "body": b64(&bytes)
                    }
                })
            })
            .collect();
        json!({
            "@type": "ton.transaction",
            "hash": b64(&hash_bytes),
            "lt": lt.to_string(),
            "now": utime,
            "orig_status": "active",
            "end_status": "active",
            "description": {
                "@type": "ton.txDescription",
                "aborted": false,
                "compute_ph": {
                    "@type": "ton.txComputePhaseVm",
                    "skipped": false,
                    "success": true,
                    "exit_code": 0
                },
                "action": {
                    "@type": "ton.txAction",
                    "success": true,
                    "result_code": 0,
                    "skipped_actions": 0,
                    "total_actions": out_raws.len()
                }
            },
            "in_msg": {
                "@type": "ton.message",
                "bounced": false,
                "message_content": {
                    "@type": "ton.msg.dataRaw",
                    "body": b64(&in_bytes)
                }
            },
            "out_msgs": out_msgs
        })
    }

    #[test]
    fn toncenter_v3_fixture_parses_to_exact_swap_decoder_parity() {
        let market = pool_by_market_id(0).unwrap();
        let tx_json = toncenter_fixture_tx(
            common::V2_BUY_GRAM_TX_HASH,
            common::V2_BUY_GRAM_LT,
            common::V2_BUY_GRAM_UTIME,
            common::V2_BUY_GRAM_IN_RAW,
            &[common::V2_BUY_GRAM_PAY_TO_RAW],
        );
        let parsed =
            parse_toncenter_v3_transactions(json!({"transactions": [tx_json]}).to_string())
                .unwrap();
        assert_eq!(parsed.len(), 1);
        let parsed_tx = &parsed[0];
        assert_eq!(parsed_tx.hash, common::V2_BUY_GRAM_TX_HASH);
        assert_eq!(parsed_tx.hash.len(), 64);
        assert_eq!(parsed_tx.lt, common::V2_BUY_GRAM_LT);
        assert_eq!(parsed_tx.utime, common::V2_BUY_GRAM_UTIME);
        assert_eq!(parsed_tx.success, Some(true));
        assert_eq!(parsed_tx.aborted, Some(false));
        assert_eq!(
            parsed_tx.compute_phase.as_ref().unwrap().exit_code,
            Some(0)
        );
        assert_eq!(
            parsed_tx.action_phase.as_ref().unwrap().result_code,
            Some(0)
        );
        let in_msg = parsed_tx.in_msg.as_ref().unwrap();
        assert_eq!(in_msg.bounced, Some(false));
        assert_eq!(
            in_msg.raw_body.as_deref(),
            Some(common::V2_BUY_GRAM_IN_RAW)
        );
        assert_eq!(parsed_tx.out_msgs.len(), 1);
        assert_eq!(
            parsed_tx.out_msgs[0].raw_body.as_deref(),
            Some(common::V2_BUY_GRAM_PAY_TO_RAW)
        );

        let decoded_parsed = decode_swap_transaction(&market, parsed_tx).unwrap();
        let tonapi_tx = RawTonTransaction {
            hash: common::V2_BUY_GRAM_TX_HASH.to_string(),
            lt: common::V2_BUY_GRAM_LT,
            utime: common::V2_BUY_GRAM_UTIME,
            success: Some(true),
            aborted: Some(false),
            compute_phase: Some(RawComputePhase {
                skipped: Some(false),
                success: Some(true),
                exit_code: Some(0),
            }),
            action_phase: Some(RawActionPhase {
                success: Some(true),
                result_code: Some(0),
                skipped_actions: Some(0),
                total_actions: Some(1),
            }),
            in_msg: Some(RawTonMessage {
                msg_type: Some("int_msg".to_string()),
                bounced: Some(false),
                op_code: Some("0x6664de2a".to_string()),
                raw_body: Some(common::V2_BUY_GRAM_IN_RAW.to_string()),
            }),
            out_msgs: vec![RawTonMessage {
                msg_type: None,
                bounced: Some(false),
                op_code: Some("0x657b54f5".to_string()),
                raw_body: Some(common::V2_BUY_GRAM_PAY_TO_RAW.to_string()),
            }],
            ..Default::default()
        };
        let decoded_tonapi = decode_swap_transaction(&market, &tonapi_tx).unwrap();
        assert_eq!(decoded_parsed, decoded_tonapi);
    }

    #[tokio::test]
    async fn toncenter_v3_inclusive_end_lt_is_converted_and_boundary_filtered() {
        let market = pool_by_market_id(0).unwrap();
        let boundary = toncenter_fixture_tx(
            common::V2_BUY_GRAM_TX_HASH,
            500,
            1_700_000_000,
            common::V2_BUY_GRAM_IN_RAW,
            &[common::V2_BUY_GRAM_PAY_TO_RAW],
        );
        let older = toncenter_fixture_tx(
            common::V2_BUY_GRAM_TX_HASH,
            499,
            1_700_000_000,
            common::V2_BUY_GRAM_IN_RAW,
            &[common::V2_BUY_GRAM_PAY_TO_RAW],
        );
        let transport =
            MockTransport::new(vec![ok_json(json!({"transactions": [boundary, older]}))]);
        let mut cfg = test_config();
        cfg.toncenter_base_url = Some("https://toncenter.example".to_string());
        let mut client = TonApiClient::with_config(transport, cfg);
        let zero = client
            .fetch_page(&market.pool_address, Some(0), 100)
            .await
            .unwrap();
        assert!(zero.is_empty());
        assert_eq!(zero.requested_before_lt, Some(0));
        assert!(client.transport().requests().is_empty());

        let page = client
            .fetch_page(&market.pool_address, Some(500), 100)
            .await
            .unwrap();
        assert_eq!(page.transactions.len(), 1);
        assert_eq!(page.raw_count, 2);
        assert_eq!(page.transactions[0].lt, 499);
        assert_eq!(page.oldest_lt(), Some(499));
        let reqs = client.transport().requests();
        assert_eq!(reqs.len(), 1);
        assert!(reqs[0]
            .url
            .starts_with("https://toncenter.example/api/v3/transactions?"));
        assert!(reqs[0]
            .url
            .contains(&format!("account={}", market.pool_address)));
        assert!(reqs[0].url.contains("limit=100"));
        assert!(reqs[0].url.contains("sort=desc"));
        assert!(reqs[0].url.contains("end_lt=499"), "{}", reqs[0].url);
        assert!(!reqs[0].url.contains("end_lt=500"));
        assert_eq!(
            reqs[0]
                .headers
                .iter()
                .find(|(k, _)| k == "accept")
                .map(|(_, v)| v.as_str()),
            Some("application/json")
        );
    }

    #[tokio::test]
    async fn toncenter_boundary_filtered_full_page_does_not_mark_exhausted() {
        let market = pool_by_market_id(0).unwrap();
        let boundary = toncenter_fixture_tx(
            common::V2_BUY_GRAM_TX_HASH,
            500,
            1_700_000_000,
            common::V2_BUY_GRAM_IN_RAW,
            &[common::V2_BUY_GRAM_PAY_TO_RAW],
        );
        let older = toncenter_fixture_tx(
            common::V2_BUY_GRAM_TX_HASH,
            499,
            1_700_000_000,
            common::V2_BUY_GRAM_IN_RAW,
            &[common::V2_BUY_GRAM_PAY_TO_RAW],
        );
        let mut cfg = test_config();
        cfg.toncenter_base_url = Some("https://toncenter.example".to_string());
        cfg.page_limit = 2;
        let transport =
            MockTransport::new(vec![ok_json(json!({"transactions": [boundary, older]}))]);
        let mut client = TonApiClient::with_config(transport, cfg);
        let out = client.backfill_pool(&market, Some(500), 1).await.unwrap();
        assert_eq!(out.pages_fetched, 1);
        assert_eq!(out.transactions_seen, 1);
        assert!(!out.exhausted);
        assert_eq!(out.next_before_lt, Some(499));
    }

    #[tokio::test]
    async fn toncenter_all_filtered_page_never_emits_zero_cursor() {
        let market = pool_by_market_id(0).unwrap();
        let boundary = toncenter_fixture_tx(
            common::V2_BUY_GRAM_TX_HASH,
            500,
            1_700_000_000,
            common::V2_BUY_GRAM_IN_RAW,
            &[common::V2_BUY_GRAM_PAY_TO_RAW],
        );
        let newer = toncenter_fixture_tx(
            common::V2_BUY_GRAM_TX_HASH,
            501,
            1_700_000_000,
            common::V2_BUY_GRAM_IN_RAW,
            &[common::V2_BUY_GRAM_PAY_TO_RAW],
        );
        let mut cfg = test_config();
        cfg.toncenter_base_url = Some("https://toncenter.example".to_string());
        cfg.page_limit = 2;
        let transport =
            MockTransport::new(vec![ok_json(json!({"transactions": [boundary, newer]}))]);
        let mut client = TonApiClient::with_config(transport, cfg);
        let out = client.backfill_pool(&market, Some(500), 1).await.unwrap();
        assert_eq!(out.pages_fetched, 1);
        assert!(out.exhausted);
        assert_ne!(out.next_before_lt, Some(0));
    }

    #[tokio::test]
    async fn incremental_sync_boundary_filtered_full_page_does_not_mark_exhausted() {
        let market = pool_by_market_id(0).unwrap();
        let tx600 = toncenter_fixture_tx(
            common::V2_BUY_GRAM_TX_HASH,
            600,
            1_700_000_000,
            common::V2_BUY_GRAM_IN_RAW,
            &[common::V2_BUY_GRAM_PAY_TO_RAW],
        );
        let tx500 = toncenter_fixture_tx(
            common::V2_BUY_GRAM_TX_HASH,
            500,
            1_700_000_000,
            common::V2_BUY_GRAM_IN_RAW,
            &[common::V2_BUY_GRAM_PAY_TO_RAW],
        );
        let tx499 = toncenter_fixture_tx(
            common::V2_BUY_GRAM_TX_HASH,
            499,
            1_700_000_000,
            common::V2_BUY_GRAM_IN_RAW,
            &[common::V2_BUY_GRAM_PAY_TO_RAW],
        );
        let mut cfg = test_config();
        cfg.toncenter_base_url = Some("https://toncenter.example".to_string());
        cfg.page_limit = 2;
        let transport = MockTransport::new(vec![
            ok_json(json!({"transactions": [tx600, tx500]})),
            ok_json(json!({"transactions": [tx500, tx499]})),
        ]);
        let mut client = TonApiClient::with_config(transport, cfg);
        let out = client.sync_incremental_pool(&market, None, 2).await.unwrap();
        assert_eq!(out.pages_fetched, 2);
        assert_eq!(out.transactions_seen, 3);
        assert!(!out.exhausted);
        assert_eq!(out.last_seen_lt, Some(600));
    }

    #[tokio::test]
    async fn fetch_page_fails_over_from_tonapi_429_to_toncenter_immediately() {
        let market = pool_by_market_id(0).unwrap();
        let tc_tx = toncenter_fixture_tx(
            common::V2_BUY_GRAM_TX_HASH,
            common::V2_BUY_GRAM_LT,
            common::V2_BUY_GRAM_UTIME,
            common::V2_BUY_GRAM_IN_RAW,
            &[common::V2_BUY_GRAM_PAY_TO_RAW],
        );
        let transport = MockTransport::new(vec![
            Ok(HttpResponse {
                status: 429,
                body: b"rate limited".to_vec(),
                headers: vec![],
            }),
            ok_json(json!({"transactions": [tc_tx]})),
        ]);
        let mut cfg = test_config();
        cfg.api_key = Some("tonapi-test-key".to_string());
        cfg.toncenter_base_url = Some("https://toncenter.example".to_string());
        let mut client = TonApiClient::with_config(transport, cfg);
        let page = client
            .fetch_page(&market.pool_address, None, 10)
            .await
            .unwrap();
        assert_eq!(page.transactions.len(), 1);
        assert_eq!(page.transactions[0].hash, common::V2_BUY_GRAM_TX_HASH);
        let reqs = client.transport().requests();
        assert_eq!(reqs.len(), 2);
        assert!(reqs[0]
            .url
            .starts_with("https://tonapi.example/v2/blockchain/accounts/"));
        assert!(reqs[1]
            .url
            .starts_with("https://toncenter.example/api/v3/transactions?"));
        assert!(!reqs[1].url.contains("end_lt="));
    }

    #[tokio::test]
    async fn fetch_page_fails_over_from_toncenter_429_to_tonapi_when_anonymous() {
        let market = pool_by_market_id(0).unwrap();
        let tonapi_tx = sample_tx_json(
            common::V2_BUY_GRAM_TX_HASH,
            common::V2_BUY_GRAM_LT,
            common::V2_BUY_GRAM_UTIME,
            common::V2_BUY_GRAM_IN_RAW,
            common::V2_BUY_GRAM_PAY_TO_RAW,
        );
        let transport = MockTransport::new(vec![
            Ok(HttpResponse {
                status: 429,
                body: b"too many requests".to_vec(),
                headers: vec![],
            }),
            ok_json(json!({"transactions": [tonapi_tx]})),
        ]);
        let mut cfg = test_config();
        cfg.api_key = None;
        cfg.toncenter_base_url = Some("https://toncenter.example".to_string());
        cfg.toncenter_api_key = Some("tc-secret-key".to_string());
        let mut client = TonApiClient::with_config(transport, cfg);
        let page = client
            .fetch_page(&market.pool_address, Some(1000), 10)
            .await
            .unwrap();
        assert_eq!(page.transactions.len(), 1);
        let reqs = client.transport().requests();
        assert_eq!(reqs.len(), 2);
        assert!(reqs[0]
            .url
            .starts_with("https://toncenter.example/api/v3/transactions?"));
        assert!(reqs[0].url.contains("end_lt=999"), "{}", reqs[0].url);
        assert_eq!(
            reqs[0]
                .headers
                .iter()
                .find(|(k, _)| k == "X-API-Key")
                .map(|(_, v)| v.as_str()),
            Some("tc-secret-key")
        );
        assert!(reqs[1]
            .url
            .starts_with("https://tonapi.example/v2/blockchain/accounts/"));
        assert!(reqs[1].url.contains("before_lt=1000"));
    }

    #[tokio::test]
    async fn fetch_page_failover_continues_past_non_retryable_provider_errors() {
        let market = pool_by_market_id(0).unwrap();
        let tc_tx = toncenter_fixture_tx(
            common::V2_BUY_GRAM_TX_HASH,
            common::V2_BUY_GRAM_LT,
            common::V2_BUY_GRAM_UTIME,
            common::V2_BUY_GRAM_IN_RAW,
            &[common::V2_BUY_GRAM_PAY_TO_RAW],
        );
        // Non-2xx provider-specific error on TonAPI still fails over.
        let transport = MockTransport::new(vec![
            Ok(HttpResponse {
                status: 404,
                body: b"not found".to_vec(),
                headers: vec![],
            }),
            ok_json(json!({"transactions": [tc_tx.clone()]})),
        ]);
        let mut cfg = test_config();
        cfg.api_key = Some("tonapi-test-key".to_string());
        cfg.toncenter_base_url = Some("https://toncenter.example".to_string());
        let mut client = TonApiClient::with_config(transport, cfg.clone());
        let page = client
            .fetch_page(&market.pool_address, None, 10)
            .await
            .unwrap();
        assert_eq!(page.transactions.len(), 1);
        let reqs = client.transport().requests();
        assert_eq!(reqs.len(), 2);
        assert!(reqs[0].url.starts_with("https://tonapi.example/"));
        assert!(reqs[1].url.starts_with("https://toncenter.example/"));

        // Malformed 200 JSON from TonAPI is also provider-specific and fails over.
        let transport = MockTransport::new(vec![
            Ok(HttpResponse {
                status: 200,
                body: b"not-json".to_vec(),
                headers: vec![],
            }),
            ok_json(json!({"transactions": [tc_tx]})),
        ]);
        let mut client = TonApiClient::with_config(transport, cfg.clone());
        let page = client
            .fetch_page(&market.pool_address, None, 10)
            .await
            .unwrap();
        assert_eq!(page.transactions.len(), 1);
        let reqs = client.transport().requests();
        assert_eq!(reqs.len(), 2);
        assert!(reqs[0].url.starts_with("https://tonapi.example/"));
        assert!(reqs[1].url.starts_with("https://toncenter.example/"));

        // Config/URL validation errors abort early without trying failover.
        let mut bad_cfg = cfg;
        bad_cfg.base_url = "http://insecure.example".to_string();
        let transport = MockTransport::new(vec![]);
        let mut client = TonApiClient::with_config(transport, bad_cfg);
        let err = client
            .fetch_page(&market.pool_address, None, 10)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("HTTPS"), "{err}");
        assert!(client.transport().requests().is_empty());
    }

    #[tokio::test]
    async fn cooled_down_provider_is_skipped_on_subsequent_fetch_page() {
        let market = pool_by_market_id(0).unwrap();
        let tc_tx = toncenter_fixture_tx(
            common::V2_BUY_GRAM_TX_HASH,
            common::V2_BUY_GRAM_LT,
            common::V2_BUY_GRAM_UTIME,
            common::V2_BUY_GRAM_IN_RAW,
            &[common::V2_BUY_GRAM_PAY_TO_RAW],
        );
        let transport = MockTransport::new(vec![
            Ok(HttpResponse {
                status: 429,
                body: b"daily limit reached; resets at midnight".to_vec(),
                headers: vec![("retry-after".to_string(), "120".to_string())],
            }),
            ok_json(json!({"transactions": [tc_tx.clone()]})),
            ok_json(json!({"transactions": [tc_tx]})),
        ]);
        let mut cfg = test_config();
        cfg.api_key = Some("tonapi-key".to_string());
        cfg.toncenter_base_url = Some("https://toncenter.example".to_string());
        let mut client = TonApiClient::with_config(transport, cfg);
        let first = client
            .fetch_page(&market.pool_address, None, 10)
            .await
            .unwrap();
        assert_eq!(first.transactions.len(), 1);
        let second = client
            .fetch_page(&market.pool_address, None, 10)
            .await
            .unwrap();
        assert_eq!(second.transactions.len(), 1);
        let reqs = client.transport().requests();
        assert_eq!(reqs.len(), 3);
        assert!(reqs[0].url.starts_with("https://tonapi.example/"));
        assert!(reqs[1].url.starts_with("https://toncenter.example/"));
        assert!(reqs[2].url.starts_with("https://toncenter.example/"));
        assert!(client.tonapi_health.cooldown_until.is_some());
        assert!(client.in_cooldown(Provider::TonApi));
    }

    #[test]
    fn cooldown_escalates_and_respects_daily_and_retry_after() {
        assert_eq!(cooldown_duration_secs(1, false, None), 60);
        assert_eq!(cooldown_duration_secs(2, false, None), 120);
        assert_eq!(cooldown_duration_secs(3, false, None), 240);
        assert_eq!(cooldown_duration_secs(8, false, None), 1800);
        assert_eq!(cooldown_duration_secs(1, true, None), 1800);
        assert_eq!(cooldown_duration_secs(1, false, Some(300)), 300);
        assert_eq!(cooldown_duration_secs(1, false, Some(5000)), 1800);
    }

    #[test]
    fn fetcher_config_debug_redacts_both_api_keys_and_builder_enables_failover() {
        let cfg = TonApiFetcherConfig::default().with_toncenter_failover(
            "https://toncenter.example/",
            Some("dummy-super-secret-toncenter-key".to_string()),
        );
        assert_eq!(
            cfg.toncenter_base_url.as_deref(),
            Some("https://toncenter.example")
        );
        assert_eq!(
            cfg.toncenter_api_key.as_deref(),
            Some("dummy-super-secret-toncenter-key")
        );
        let cfg = TonApiFetcherConfig {
            api_key: Some("dummy-super-secret-tonapi-key".to_string()),
            ..cfg
        };
        let debug = format!("{cfg:?}");
        assert!(
            !debug.contains("dummy-super-secret-toncenter-key"),
            "{debug}"
        );
        assert!(!debug.contains("dummy-super-secret-tonapi-key"), "{debug}");
        assert!(
            debug.contains("toncenter_api_key: Some(\"<redacted>\")"),
            "{debug}"
        );
        assert!(debug.contains("api_key: Some(\"<redacted>\")"), "{debug}");
        assert!(debug.contains("prefer_toncenter_when_anonymous: true"), "{debug}");
        let default = TonApiFetcherConfig::default();
        assert!(default.toncenter_base_url.is_none());
        assert!(default.toncenter_api_key.is_none());
    }

    #[tokio::test]
    async fn incremental_sync_keeps_last_seen_lt_when_page_budget_exhausted() {
        let market = pool_by_market_id(0).unwrap();
        let tx_new = sample_tx_json(
            common::V2_SELL_GRAM_TX_HASH,
            common::V2_SELL_GRAM_LT,
            common::V2_SELL_GRAM_UTIME,
            common::V2_SELL_GRAM_IN_RAW,
            common::V2_SELL_GRAM_PAY_TO_RAW,
        );
        let mut tx_newest = tx_new.clone();
        tx_newest["hash"] = json!("ab".repeat(32));
        tx_newest["lt"] = json!(common::V2_SELL_GRAM_LT + 1_000);
        let transport = MockTransport::new(vec![ok_json(json!({
            "transactions": [tx_newest, tx_new]
        }))]);
        let mut client = TonApiClient::with_config(transport, test_config());
        let cursor = common::V2_BUY_GRAM_LT;
        let out = client
            .sync_incremental_pool(&market, Some(cursor), 1)
            .await
            .unwrap();
        assert_eq!(out.pages_fetched, 1);
        assert_eq!(out.new_transactions, 2);
        assert!(!out.reached_previous_cursor);
        assert!(!out.exhausted);
        assert_eq!(out.last_seen_lt, Some(cursor));
    }
}
