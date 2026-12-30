//! Cancellation-safe singleflight + bounded-TTL read-only TON gateway.
//!
//! Serves `/api/v1/ton/pq-state/:address`, `/api/v1/wallet/:address/balances`,
//! and `/api/v1/markets/:id/activity` over the indexer's shared
//! [`TonRpcTransport`] without leaking upstream error details or allowing
//! arbitrary contract reads (jetton masters are strictly allowlisted).

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::fmt;
use std::future::Future;
use std::hash::Hash;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex as StdMutex, OnceLock, RwLock};
use std::time::{Duration, Instant};

use percent_encoding::{utf8_percent_encode, NON_ALPHANUMERIC};
use serde::Serialize;
use serde_json::{json, Value};
use tokio::sync::{watch, Semaphore};

use aegis_core::address::TonAddress;
use aegis_core::alerts::truncate_chars;
use aegis_core::daemon::log_warn;
use aegis_core::oracle::sources::system_now_sec;
use aegis_core::ton::cell::{Cell, CellBuilder};
use aegis_core::ton::lite::TonNetwork;
use aegis_core::ton::rpc::{TonMessage, TonRpcTransport, TonTransaction};
use aegis_core::ton::stack::{decode_pq_state, StackValue};

use crate::state::{market_config_for_offchain, IndexerState};

pub const DEFAULT_GATEWAY_UPSTREAM_TIMEOUT_MS: u64 = 8_000;

/// Global cap on concurrent upstream TON RPC operations across every gateway
/// cache (fail-fast 503 overload instead of unbounded fan-out).
pub const MAX_GATEWAY_CONCURRENT_UPSTREAM: usize = 32;
/// Per-cache cap on in-flight singleflight leaders.
pub const MAX_GATEWAY_INFLIGHT_PER_CACHE: usize = 128;

pub const PQ_STATE_CACHE_MAX_ENTRIES: usize = 1_024;
pub const PQ_STATE_CACHE_TTL: Duration = Duration::from_secs(3);
pub const PQ_STATE_MIN_FRESH_AGE: Duration = Duration::from_secs(1);

pub const WALLET_BALANCES_CACHE_MAX_ENTRIES: usize = 2_048;
pub const WALLET_BALANCES_CACHE_TTL: Duration = Duration::from_secs(10);
pub const WALLET_BALANCES_MIN_FRESH_AGE: Duration = Duration::from_secs(1);

pub const JETTON_WALLET_ADDR_CACHE_MAX_ENTRIES: usize = 4_096;
pub const JETTON_WALLET_ADDR_CACHE_TTL: Duration = Duration::from_secs(3_600);

pub const MARKET_ACTIVITY_CACHE_MAX_ENTRIES: usize = 32;
pub const MARKET_ACTIVITY_CACHE_TTL: Duration = Duration::from_secs(15);
pub const MARKET_ACTIVITY_FETCH_LIMIT: usize = 128;
pub const MARKET_ACTIVITY_DEFAULT_LIMIT: usize = 12;
/// Maximum rendered `limit` variants retained per cached market activity entry.
pub const MAX_RENDERED_ACTIVITY_VARIANTS: usize = 8;

/// Canonical TON Mainnet jetton masters matching TMA `livePrices.ts`.
pub const MAINNET_USDT_MASTER: &str = "EQCxE6mUtQJKFnGfaROTKOt1lZbDiiX1kCixRv7Nw2Id_sDs";
pub const MAINNET_TSTON_MASTER: &str = "EQC98_qAmNEptUtPc7W6xdHh_ZHrBUFpw5Ft_IzNU20QAJav";
pub const MAINNET_STON_MASTER: &str = "EQA2kCVNwVsil2EM2mB0SkXytxCqQjS4mttjDpnXmwG9T6bO";

const OP_JETTON_TRANSFER: u32 = 0x0f8a_7ea5;
const OP_JETTON_TRANSFER_NOTIFICATION: u32 = 0x7362_d09c;
const SUBOP_SUPPLY: u8 = 0x01;
const SUBOP_DEPOSIT_COL: u8 = 0x02;
const SUBOP_REPAY: u8 = 0x03;
const SUBOP_LIQUIDATE: u8 = 0x04;

const OP_CREDIT_SUP: u32 = 0xae20_0001;
const OP_CREDIT_COL: u32 = 0xae20_0002;
const OP_WD_COL_REQ: u32 = 0xae20_0010;
const OP_WD_SUP_REQ: u32 = 0xae20_0011;
const OP_BRW_REQ: u32 = 0xae20_0020;
const OP_EMERGENCY_EXIT_REQ: u32 = 0xae20_0060;

/// User-facing protocol opcodes matching `services/src/tma/src/app/onchainHistory.ts`.
const USER_OP_LABELS: &[(u32, &str)] = &[
    (0xae20_0001, "Supply"),
    (0xae20_0002, "Deposit collateral"),
    (0xae20_0010, "Withdraw collateral"),
    (0xae20_0011, "Withdraw supply"),
    (0xae20_0020, "Borrow"),
    (0xae20_0021, "Borrow"),
    (0xae20_0030, "Repay"),
    (0xae20_0040, "Liquidation"),
    (0xae20_0060, "Emergency exit"),
    (0xae10_0001, "Position init"),
    (0xae10_0010, "Withdraw collateral"),
    (0xae10_0011, "Withdraw supply"),
    (0xae10_0012, "Borrow request"),
    (0xae10_0014, "Emergency exit"),
    (0xae10_0015, "Retry release"),
    (0xae10_0016, "Recover lock"),
    (0xae30_0001, "Claim refund"),
];

// ============================================================================
// Errors & metrics
// ============================================================================

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GatewayErrorKind {
    BadRequest,
    NotFound,
    Upstream,
    Overloaded,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GatewayError {
    kind: GatewayErrorKind,
    message: String,
}

impl GatewayError {
    pub fn bad_request(code: &'static str) -> Self {
        Self {
            kind: GatewayErrorKind::BadRequest,
            message: code.to_string(),
        }
    }

    pub fn not_found(code: &'static str) -> Self {
        Self {
            kind: GatewayErrorKind::NotFound,
            message: code.to_string(),
        }
    }

    pub fn upstream(message: impl Into<String>) -> Self {
        Self {
            kind: GatewayErrorKind::Upstream,
            message: message.into(),
        }
    }

    pub fn overloaded(code: &str) -> Self {
        Self {
            kind: GatewayErrorKind::Overloaded,
            message: code.to_string(),
        }
    }

    pub fn kind(&self) -> GatewayErrorKind {
        self.kind
    }

    pub fn message(&self) -> &str {
        &self.message
    }
}

impl fmt::Display for GatewayError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for GatewayError {}

fn uninitialized_pq_state_json(network: TonNetwork) -> Value {
    let slots: Vec<Value> = (0..4)
        .map(|i| {
            json!({
                "slot": i,
                "nextLeaf": 0,
                "bitmap": "0x0000000000000000",
            })
        })
        .collect();
    json!({
        "initialized": false,
        "xmssRootHex": "0".repeat(64),
        "xmssHeight": 0,
        "networkId": 0,
        "slots": slots,
        "source": "indexer",
        "network": network.as_str(),
    })
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize)]
pub struct CacheMetricsSnapshot {
    pub cache_hits: u64,
    pub cache_misses: u64,
    pub coalesced_waits: u64,
    pub upstream_errors: u64,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize)]
pub struct TonGatewayMetricsSnapshot {
    pub cache_hits: u64,
    pub cache_misses: u64,
    pub coalesced_waits: u64,
    pub upstream_errors: u64,
    pub pq_state: CacheMetricsSnapshot,
    pub wallet_balances: CacheMetricsSnapshot,
    pub jetton_wallet_addr: CacheMetricsSnapshot,
    pub market_activity: CacheMetricsSnapshot,
}

#[derive(Default)]
struct CacheMetrics {
    cache_hits: AtomicU64,
    cache_misses: AtomicU64,
    coalesced_waits: AtomicU64,
    upstream_errors: AtomicU64,
}

impl CacheMetrics {
    fn snapshot(&self) -> CacheMetricsSnapshot {
        CacheMetricsSnapshot {
            cache_hits: self.cache_hits.load(Ordering::Relaxed),
            cache_misses: self.cache_misses.load(Ordering::Relaxed),
            coalesced_waits: self.coalesced_waits.load(Ordering::Relaxed),
            upstream_errors: self.upstream_errors.load(Ordering::Relaxed),
        }
    }
}

#[derive(Default)]
struct GatewayMetrics {
    pq_state: Arc<CacheMetrics>,
    wallet_balances: Arc<CacheMetrics>,
    jetton_wallet_addr: Arc<CacheMetrics>,
    market_activity: Arc<CacheMetrics>,
}

impl GatewayMetrics {
    fn snapshot(&self) -> TonGatewayMetricsSnapshot {
        let pq_state = self.pq_state.snapshot();
        let wallet_balances = self.wallet_balances.snapshot();
        let jetton_wallet_addr = self.jetton_wallet_addr.snapshot();
        let market_activity = self.market_activity.snapshot();
        TonGatewayMetricsSnapshot {
            cache_hits: pq_state.cache_hits
                + wallet_balances.cache_hits
                + jetton_wallet_addr.cache_hits
                + market_activity.cache_hits,
            cache_misses: pq_state.cache_misses
                + wallet_balances.cache_misses
                + jetton_wallet_addr.cache_misses
                + market_activity.cache_misses,
            coalesced_waits: pq_state.coalesced_waits
                + wallet_balances.coalesced_waits
                + jetton_wallet_addr.coalesced_waits
                + market_activity.coalesced_waits,
            upstream_errors: pq_state.upstream_errors
                + wallet_balances.upstream_errors
                + jetton_wallet_addr.upstream_errors
                + market_activity.upstream_errors,
            pq_state,
            wallet_balances,
            jetton_wallet_addr,
            market_activity,
        }
    }
}

// ============================================================================
// Cancellation-safe singleflight + bounded TTL cache
// ============================================================================

struct CacheEntry<V> {
    value: Arc<V>,
    inserted_at: Instant,
    expires_at: Instant,
    flight_generation: u64,
}

type InflightOutcome<V> = Result<Arc<V>, GatewayError>;

struct CacheInner<V, K> {
    entries: HashMap<K, CacheEntry<V>>,
    inflight: HashMap<(K, bool), watch::Receiver<Option<InflightOutcome<V>>>>,
    next_flight_generation: u64,
    eviction_order: VecDeque<(K, u64)>,
}

struct InflightGuard<V: Clone + Send + Sync + 'static, K: Eq + Hash> {
    inner: Arc<StdMutex<CacheInner<V, K>>>,
    key: (K, bool),
    armed: bool,
}

impl<V: Clone + Send + Sync + 'static, K: Eq + Hash> Drop for InflightGuard<V, K> {
    fn drop(&mut self) {
        if self.armed {
            let mut locked = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            locked.inflight.remove(&self.key);
        }
    }
}

struct CoalescedCache<V: Clone + Send + Sync + 'static, K = String> {
    inner: Arc<StdMutex<CacheInner<V, K>>>,
    max_entries: usize,
    max_inflight: usize,
    ttl: Duration,
    upstream_semaphore: Option<Arc<Semaphore>>,
    metrics: Arc<CacheMetrics>,
}

impl<V, K> CoalescedCache<V, K>
where
    V: Clone + Send + Sync + 'static,
    K: Clone + Eq + Hash + Send + Sync + 'static,
{
    fn new(
        max_entries: usize,
        max_inflight: usize,
        ttl: Duration,
        upstream_semaphore: Option<Arc<Semaphore>>,
        metrics: Arc<CacheMetrics>,
    ) -> Self {
        Self {
            inner: Arc::new(StdMutex::new(CacheInner {
                entries: HashMap::new(),
                inflight: HashMap::new(),
                next_flight_generation: 0,
                eviction_order: VecDeque::new(),
            })),
            max_entries: max_entries.max(1),
            max_inflight: max_inflight.max(1),
            ttl,
            upstream_semaphore,
            metrics,
        }
    }

    #[cfg(test)]
    fn entry_count(&self) -> usize {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .entries
            .len()
    }

    #[cfg(test)]
    fn inflight_count(&self) -> usize {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .inflight
            .len()
    }

    #[cfg(test)]
    fn eviction_order_len(&self) -> usize {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .eviction_order
            .len()
    }

    async fn get_or_fetch<F, Fut>(
        &self,
        key: K,
        bypass_if_older_than: Option<Duration>,
        timeout: Duration,
        fetcher: F,
    ) -> Result<Arc<V>, GatewayError>
    where
        F: FnOnce() -> Fut + Send + 'static,
        Fut: Future<Output = Result<V, GatewayError>> + Send + 'static,
    {
        let mut rx = {
            let mut locked = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            let now = Instant::now();
            let mut bypassing = false;
            let mut remove_expired = false;
            if let Some(entry) = locked.entries.get(&key) {
                if now < entry.expires_at {
                    let should_bypass = bypass_if_older_than.is_some_and(|min_age| {
                        now.saturating_duration_since(entry.inserted_at) >= min_age
                    });
                    if !should_bypass {
                        self.metrics.cache_hits.fetch_add(1, Ordering::Relaxed);
                        return Ok(Arc::clone(&entry.value));
                    }
                    bypassing = true;
                } else {
                    remove_expired = true;
                }
            }
            if remove_expired {
                locked.entries.remove(&key);
            }
            // A9: all concurrent fresh bypasses for the same key coalesce on
            // a stable fresh namespace distinct from the normal base-key
            // flight (so a fresh bypass still never joins an older normal
            // fetch), while monotonic `flight_generation` keeps stale-write
            // rejection intact.
            let flight_key = (key.clone(), bypassing);
            if let Some(existing_rx) = locked.inflight.get(&flight_key).cloned() {
                drop(locked);
                self.metrics.coalesced_waits.fetch_add(1, Ordering::Relaxed);
                existing_rx
            } else {
                if locked.inflight.len() >= self.max_inflight {
                    return Err(GatewayError::overloaded("ton_gateway_overloaded"));
                }
                // Acquire a global upstream permit BEFORE recording/spawning
                // the leader so an overloaded request fails fast without
                // leaking an `inflight` entry. Inner leaf caches whose callers
                // already hold an outer permit pass `None` so they do not
                // double-charge the same global semaphore.
                let permit = match &self.upstream_semaphore {
                    Some(semaphore) => Some(
                        semaphore
                            .clone()
                            .try_acquire_owned()
                            .map_err(|_| GatewayError::overloaded("ton_gateway_overloaded"))?,
                    ),
                    None => None,
                };
                let flight_generation = locked.next_flight_generation.wrapping_add(1);
                locked.next_flight_generation = flight_generation;
                let (tx, rx) = watch::channel(None);
                locked.inflight.insert(flight_key.clone(), rx.clone());
                drop(locked);
                self.metrics.cache_misses.fetch_add(1, Ordering::Relaxed);

                let inner = Arc::clone(&self.inner);
                let metrics = Arc::clone(&self.metrics);
                let leader_key = key;
                let inflight_key = flight_key;
                let max_entries = self.max_entries;
                let ttl = self.ttl;
                // Arm the cleanup guard before spawning so a panic while
                // spawning (e.g. runtime shutdown) cannot leak `inflight`.
                let guard = InflightGuard {
                    inner: Arc::clone(&self.inner),
                    key: inflight_key.clone(),
                    armed: true,
                };

                // Spawn leader independently so dropping the initiating caller
                // never cancels the fetch or stalls other coalesced waiters.
                tokio::spawn(async move {
                    // Move the whole guard into the task so `armed` stays
                    // owned here and cleanup runs if this task is cancelled.
                    let mut guard = guard;
                    // Holding the permit here guarantees it is released on
                    // success, timeout, cancellation or panic.
                    let _permit = permit;
                    let outcome = match tokio::time::timeout(timeout, fetcher()).await {
                        Ok(res) => res,
                        Err(_) => {
                            log_warn("aegis-indexer", "ton_gateway upstream timeout");
                            Err(GatewayError::upstream("ton_upstream_error"))
                        }
                    };
                    let outcome = outcome.map(Arc::new);
                    if let Err(err) = &outcome {
                        if err.kind() == GatewayErrorKind::Upstream {
                            metrics.upstream_errors.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                    {
                        let mut locked = inner.lock().unwrap_or_else(|e| e.into_inner());
                        if let Ok(ref value) = outcome {
                            let should_write = locked
                                .entries
                                .get(&leader_key)
                                .is_none_or(|existing| {
                                    flight_generation >= existing.flight_generation
                                });
                            if should_write {
                                let now = Instant::now();
                                // Lazy amortized O(1) FIFO eviction: only evict
                                // when inserting a new key at the entry cap.
                                while !locked.entries.contains_key(&leader_key)
                                    && locked.entries.len() >= max_entries
                                {
                                    match locked.eviction_order.pop_front() {
                                        Some((cand_key, cand_gen)) => {
                                            if locked.entries.get(&cand_key).is_some_and(
                                                |entry| entry.flight_generation == cand_gen,
                                            ) {
                                                locked.entries.remove(&cand_key);
                                            }
                                        }
                                        None => {
                                            // Safe fallback: prevents unbounded
                                            // growth if the order deque is ever
                                            // empty at the entry cap.
                                            if let Some(fallback_key) =
                                                locked.entries.keys().next().cloned()
                                            {
                                                locked.entries.remove(&fallback_key);
                                            }
                                            break;
                                        }
                                    }
                                }
                                locked.entries.insert(
                                    leader_key.clone(),
                                    CacheEntry {
                                        value: Arc::clone(value),
                                        inserted_at: now,
                                        expires_at: now + ttl,
                                        flight_generation,
                                    },
                                );
                                locked
                                    .eviction_order
                                    .push_back((leader_key.clone(), flight_generation));
                                // Keep the order deque bounded under repeated
                                // overwrites of the same key (amortized O(1)).
                                if locked.eviction_order.len() > max_entries.saturating_mul(4) {
                                    let inner_ref = &mut *locked;
                                    let entries = &inner_ref.entries;
                                    inner_ref.eviction_order.retain(|(k, gen)| {
                                        entries.get(k).is_some_and(|entry| {
                                            entry.flight_generation == *gen
                                        })
                                    });
                                }
                            }
                        }
                    }
                    let _ = tx.send(Some(outcome));
                    let mut locked = inner.lock().unwrap_or_else(|e| e.into_inner());
                    locked.inflight.remove(&inflight_key);
                    guard.armed = false;
                });

                rx
            }
        };

        loop {
            if let Some(res) = rx.borrow_and_update().clone() {
                return res;
            }
            if rx.changed().await.is_err() {
                if let Some(res) = rx.borrow().clone() {
                    return res;
                }
                self.metrics.upstream_errors.fetch_add(1, Ordering::Relaxed);
                return Err(GatewayError::upstream("ton_upstream_error"));
            }
        }
    }
}

// ============================================================================
// Query / DTO types
// ============================================================================

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct WalletMasterQuery {
    pub usdt_master: Option<String>,
    pub tston_master: Option<String>,
    pub ston_master: Option<String>,
    pub fresh: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
struct WalletBalancesKey {
    owner: TonAddress,
    usdt: Option<TonAddress>,
    tston: Option<TonAddress>,
    ston: Option<TonAddress>,
    ston_explicit: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct AllowedJetton {
    master: TonAddress,
    decimals: u32,
}

const EMPTY_ALLOWED_JETTON: AllowedJetton = AllowedJetton {
    master: TonAddress {
        workchain: 0,
        hash: [0u8; 32],
    },
    decimals: 0,
};
const INLINE_JETTON_CAPACITY: usize = 4;

/// Small inline list: no heap allocation for the canonical 1-4 entries per
/// symbol; falls back to a `Vec` only for unusually large custom allowlists.
struct JettonList {
    inline: [AllowedJetton; INLINE_JETTON_CAPACITY],
    len: usize,
    overflow: Vec<AllowedJetton>,
}

impl Default for JettonList {
    fn default() -> Self {
        Self {
            inline: [EMPTY_ALLOWED_JETTON; INLINE_JETTON_CAPACITY],
            len: 0,
            overflow: Vec::new(),
        }
    }
}

impl JettonList {
    fn iter(&self) -> impl Iterator<Item = AllowedJetton> + '_ {
        self.inline[..self.len]
            .iter()
            .copied()
            .chain(self.overflow.iter().copied())
    }

    fn first(&self) -> Option<AllowedJetton> {
        if self.len > 0 {
            self.inline.first().copied()
        } else {
            self.overflow.first().copied()
        }
    }

    fn contains(&self, master: TonAddress) -> bool {
        self.iter().any(|entry| entry.master == master)
    }

    fn push_unique(&mut self, master: TonAddress, decimals: u32) {
        if self.contains(master) {
            return;
        }
        let entry = AllowedJetton { master, decimals };
        if self.len < INLINE_JETTON_CAPACITY {
            self.inline[self.len] = entry;
            self.len += 1;
        } else {
            self.overflow.push(entry);
        }
    }

}

#[derive(Default)]
struct JettonAllowlist {
    usdt: JettonList,
    tston: JettonList,
    ston: JettonList,
}

#[derive(Clone, Copy, Default)]
struct MainnetMasters {
    usdt: Option<AllowedJetton>,
    tston: Option<AllowedJetton>,
    ston: Option<AllowedJetton>,
}

static MAINNET_JETTON_MASTERS: OnceLock<MainnetMasters> = OnceLock::new();

fn mainnet_jetton_masters() -> MainnetMasters {
    *MAINNET_JETTON_MASTERS.get_or_init(|| MainnetMasters {
        usdt: TonAddress::parse_basechain(MAINNET_USDT_MASTER)
            .ok()
            .map(|master| AllowedJetton { master, decimals: 6 }),
        tston: TonAddress::parse_basechain(MAINNET_TSTON_MASTER)
            .ok()
            .map(|master| AllowedJetton { master, decimals: 9 }),
        ston: TonAddress::parse_basechain(MAINNET_STON_MASTER)
            .ok()
            .map(|master| AllowedJetton { master, decimals: 9 }),
    })
}

impl JettonAllowlist {
    fn push_unique(list: &mut JettonList, master: TonAddress, decimals: u32) {
        list.push_unique(master, decimals);
    }

    /// Keeps per-symbol allowlist sets disjoint so an override targeting one
    /// symbol can never silently resolve to a different symbol's master.
    fn enforce_disjoint_symbols(&mut self) {
        let mut kept_tston = JettonList::default();
        for entry in self.tston.iter() {
            if !self.usdt.contains(entry.master) {
                kept_tston.push_unique(entry.master, entry.decimals);
            }
        }
        self.tston = kept_tston;
        let mut kept_ston = JettonList::default();
        for entry in self.ston.iter() {
            if !self.usdt.contains(entry.master) && !self.tston.contains(entry.master) {
                kept_ston.push_unique(entry.master, entry.decimals);
            }
        }
        self.ston = kept_ston;
    }

    fn resolve_slot(
        list: &JettonList,
        query_override: Option<&str>,
    ) -> Result<Option<(AllowedJetton, bool)>, GatewayError> {
        if let Some(raw) = query_override.map(str::trim).filter(|s| !s.is_empty()) {
            let parsed = TonAddress::parse_basechain(raw)
                .map_err(|_| GatewayError::bad_request("unrecognized_jetton_master"))?;
            let matched = list
                .iter()
                .find(|entry| entry.master == parsed)
                .ok_or_else(|| GatewayError::bad_request("unrecognized_jetton_master"))?;
            Ok(Some((matched, true)))
        } else {
            Ok(list.first().map(|entry| (entry, false)))
        }
    }
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct ActivityEntry {
    event_id: String,
    timestamp_sec: u64,
    action_label: String,
    amount_text: String,
    success: bool,
    pending: bool,
    tx_hash: String,
    explorer_url: String,
    direction: &'static str,
    amount_num: Option<f64>,
    token_symbol: String,
    actor_address: String,
    actor_explorer_url: String,
    #[serde(skip)]
    lt: u64,
}

#[derive(Clone, Debug, Default)]
struct RenderedActivityVariants {
    values: HashMap<usize, Arc<Value>>,
    order: VecDeque<usize>,
}

impl RenderedActivityVariants {
    fn get(&self, limit: usize) -> Option<Arc<Value>> {
        self.values.get(&limit).map(Arc::clone)
    }

    fn insert(&mut self, limit: usize, value: Arc<Value>) -> Arc<Value> {
        if let Some(existing) = self.values.get(&limit) {
            return Arc::clone(existing);
        }
        while self.values.len() >= MAX_RENDERED_ACTIVITY_VARIANTS {
            let Some(oldest) = self.order.pop_front() else {
                break;
            };
            self.values.remove(&oldest);
        }
        self.order.push_back(limit);
        self.values.insert(limit, Arc::clone(&value));
        value
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.values.len()
    }
}

#[derive(Clone, Debug)]
struct CachedMarketActivity {
    pool_address: String,
    entries: Vec<ActivityEntry>,
    raw_event_count: usize,
    rendered: Arc<StdMutex<RenderedActivityVariants>>,
}

#[derive(Clone, Debug)]
struct MarketActivityMeta {
    pool_address: TonAddress,
    col_symbol: String,
    loan_symbol: String,
    col_decimals: u32,
    loan_decimals: u32,
    col_jetton_master: Option<TonAddress>,
    loan_jetton_master: Option<TonAddress>,
}

// ============================================================================
// TonReadGateway
// ============================================================================

pub struct TonReadGateway {
    transport: Arc<dyn TonRpcTransport>,
    network: TonNetwork,
    state: Arc<RwLock<IndexerState>>,
    pool_addresses: BTreeMap<u16, TonAddress>,
    configured_usdt_master: Option<TonAddress>,
    configured_tston_master: Option<TonAddress>,
    upstream_timeout: Duration,
    pq_state_min_fresh_age: Duration,
    wallet_balances_min_fresh_age: Duration,
    upstream_semaphore: Arc<Semaphore>,
    metrics: Arc<GatewayMetrics>,
    pq_state_cache: CoalescedCache<Value, TonAddress>,
    wallet_balances_cache: CoalescedCache<Value, WalletBalancesKey>,
    jetton_wallet_addr_cache: Arc<CoalescedCache<TonAddress, (TonAddress, TonAddress)>>,
    market_activity_cache: CoalescedCache<CachedMarketActivity, u16>,
}

impl TonReadGateway {
    pub fn new(
        transport: Arc<dyn TonRpcTransport>,
        network: TonNetwork,
        state: Arc<RwLock<IndexerState>>,
    ) -> Self {
        Self::new_with_limits(
            transport,
            network,
            state,
            MAX_GATEWAY_CONCURRENT_UPSTREAM,
            MAX_GATEWAY_INFLIGHT_PER_CACHE,
        )
    }

    fn new_with_limits(
        transport: Arc<dyn TonRpcTransport>,
        network: TonNetwork,
        state: Arc<RwLock<IndexerState>>,
        max_concurrent_upstream: usize,
        max_inflight_per_cache: usize,
    ) -> Self {
        let metrics = Arc::new(GatewayMetrics::default());
        let upstream_semaphore = Arc::new(Semaphore::new(max_concurrent_upstream.max(1)));
        Self {
            transport,
            network,
            state,
            pool_addresses: BTreeMap::new(),
            configured_usdt_master: None,
            configured_tston_master: None,
            upstream_timeout: Duration::from_millis(DEFAULT_GATEWAY_UPSTREAM_TIMEOUT_MS),
            pq_state_min_fresh_age: PQ_STATE_MIN_FRESH_AGE,
            wallet_balances_min_fresh_age: WALLET_BALANCES_MIN_FRESH_AGE,
            upstream_semaphore: Arc::clone(&upstream_semaphore),
            pq_state_cache: CoalescedCache::new(
                PQ_STATE_CACHE_MAX_ENTRIES,
                max_inflight_per_cache,
                PQ_STATE_CACHE_TTL,
                Some(Arc::clone(&upstream_semaphore)),
                Arc::clone(&metrics.pq_state),
            ),
            wallet_balances_cache: CoalescedCache::new(
                WALLET_BALANCES_CACHE_MAX_ENTRIES,
                max_inflight_per_cache,
                WALLET_BALANCES_CACHE_TTL,
                Some(Arc::clone(&upstream_semaphore)),
                Arc::clone(&metrics.wallet_balances),
            ),
            jetton_wallet_addr_cache: Arc::new(CoalescedCache::new(
                JETTON_WALLET_ADDR_CACHE_MAX_ENTRIES,
                max_inflight_per_cache,
                JETTON_WALLET_ADDR_CACHE_TTL,
                None,
                Arc::clone(&metrics.jetton_wallet_addr),
            )),
            market_activity_cache: CoalescedCache::new(
                MARKET_ACTIVITY_CACHE_MAX_ENTRIES,
                max_inflight_per_cache,
                MARKET_ACTIVITY_CACHE_TTL,
                Some(Arc::clone(&upstream_semaphore)),
                Arc::clone(&metrics.market_activity),
            ),
            metrics,
        }
    }

    #[cfg(test)]
    pub(crate) fn with_test_limits(
        transport: Arc<dyn TonRpcTransport>,
        network: TonNetwork,
        state: Arc<RwLock<IndexerState>>,
        max_concurrent_upstream: usize,
        max_inflight_per_cache: usize,
    ) -> Self {
        Self::new_with_limits(
            transport,
            network,
            state,
            max_concurrent_upstream,
            max_inflight_per_cache,
        )
    }

    pub fn with_upstream_timeout(mut self, timeout: Duration) -> Self {
        self.upstream_timeout = timeout.max(Duration::from_millis(1));
        self
    }

    pub fn with_pool_addresses(mut self, pools: BTreeMap<u16, TonAddress>) -> Self {
        self.pool_addresses = pools
            .into_iter()
            .filter(|(_, addr)| addr.is_basechain())
            .collect();
        self
    }

    pub fn with_configured_jetton_masters(
        mut self,
        usdt: Option<TonAddress>,
        tston: Option<TonAddress>,
    ) -> Self {
        self.configured_usdt_master = usdt.filter(|addr| addr.is_basechain());
        self.configured_tston_master = tston.filter(|addr| addr.is_basechain());
        self
    }

    #[cfg(test)]
    pub(crate) fn with_pq_state_min_fresh_age(mut self, age: Duration) -> Self {
        self.pq_state_min_fresh_age = age;
        self
    }

    #[cfg(test)]
    pub(crate) fn with_wallet_balances_min_fresh_age(mut self, age: Duration) -> Self {
        self.wallet_balances_min_fresh_age = age;
        self
    }

    pub fn network(&self) -> TonNetwork {
        self.network
    }

    pub fn metrics_snapshot(&self) -> TonGatewayMetricsSnapshot {
        self.metrics.snapshot()
    }

    /// Global upstream concurrency permits currently available across all
    /// gateway caches.
    pub fn available_upstream_permits(&self) -> usize {
        self.upstream_semaphore.available_permits()
    }

    pub async fn get_pq_state(
        &self,
        raw_address: &str,
        fresh: bool,
    ) -> Result<Arc<Value>, GatewayError> {
        let trimmed = raw_address.trim();
        if trimmed.is_empty() || trimmed.len() > 128 {
            return Err(GatewayError::bad_request("invalid_address"));
        }
        let addr = TonAddress::parse_basechain(trimmed)
            .map_err(|_| GatewayError::bad_request("invalid_address"))?;
        let bypass = if fresh {
            Some(self.pq_state_min_fresh_age)
        } else {
            None
        };
        let transport = Arc::clone(&self.transport);
        let network = self.network;
        self.pq_state_cache
            .get_or_fetch(addr, bypass, self.upstream_timeout, move || async move {
                let res = match transport
                    .run_get_method(&addr, "getPqState", Vec::new())
                    .await
                {
                    Ok(res) => res,
                    Err(err) => {
                        log_warn(
                            "aegis-indexer",
                            &format!(
                                "ton_gateway getPqState transport error: {}",
                                truncate_chars(&err.to_string(), 180)
                            ),
                        );
                        return match transport.get_account_active(&addr).await {
                            Ok(Some(false)) => Ok(uninitialized_pq_state_json(network)),
                            _ => Err(GatewayError::upstream("ton_upstream_error")),
                        };
                    }
                };
                if res.exit_code == 11 {
                    log_warn(
                        "aegis-indexer",
                        &format!(
                            "ton_gateway getPqState unsupported getter (exit_code {})",
                            res.exit_code
                        ),
                    );
                    return Err(GatewayError::not_found("pq_state_not_supported"));
                }
                if res.exit_code == -13 || res.exit_code == -256 {
                    log_warn(
                        "aegis-indexer",
                        &format!(
                            "ton_gateway getPqState rejected (exit_code {})",
                            res.exit_code
                        ),
                    );
                    return match transport.get_account_active(&addr).await {
                        Ok(Some(false)) => Ok(uninitialized_pq_state_json(network)),
                        Ok(Some(true)) if res.exit_code == -13 => {
                            Err(GatewayError::not_found("pq_state_not_supported"))
                        }
                        _ => Err(GatewayError::upstream("ton_upstream_error")),
                    };
                }
                if res.exit_code != 0 {
                    log_warn(
                        "aegis-indexer",
                        &format!(
                            "ton_gateway getPqState non-zero exit_code {}",
                            res.exit_code
                        ),
                    );
                    return Err(GatewayError::upstream("ton_upstream_error"));
                }
                let pq = decode_pq_state(&res.stack).map_err(|err| {
                    log_warn(
                        "aegis-indexer",
                        &format!(
                            "ton_gateway getPqState decode error: {}",
                            truncate_chars(&err.to_string(), 180)
                        ),
                    );
                    GatewayError::upstream("ton_upstream_error")
                })?;
                let initialized = pq.xmss_height > 0 && !pq.xmss_root.is_zero();
                let expected_network_id = network.network_id();
                let network_id_ok = if initialized {
                    pq.network_id == expected_network_id
                } else {
                    pq.network_id == 0 || pq.network_id == expected_network_id
                };
                if !network_id_ok {
                    log_warn(
                        "aegis-indexer",
                        &format!(
                            "ton_gateway getPqState network_id mismatch got={} expected={} initialized={}",
                            pq.network_id, expected_network_id, initialized
                        ),
                    );
                    return Err(GatewayError::upstream("ton_upstream_error"));
                }
                let xmss_root_hex = hex::encode(pq.xmss_root.to_be_bytes());
                let slots: Vec<Value> = pq
                    .slots
                    .iter()
                    .enumerate()
                    .map(|(i, s)| {
                        json!({
                            "slot": i,
                            "nextLeaf": s.next_leaf,
                            "bitmap": format!("0x{:016x}", s.bitmap),
                        })
                    })
                    .collect();
                Ok(json!({
                    "initialized": initialized,
                    "xmssRootHex": xmss_root_hex,
                    "xmssHeight": pq.xmss_height,
                    "networkId": pq.network_id,
                    "slots": slots,
                    "source": "indexer",
                    "network": network.as_str(),
                }))
            })
            .await
    }

    fn build_jetton_allowlist(&self) -> JettonAllowlist {
        let mut allowlist = JettonAllowlist::default();
        if self.network == TonNetwork::Mainnet {
            let masters = mainnet_jetton_masters();
            if let Some(entry) = masters.usdt {
                JettonAllowlist::push_unique(&mut allowlist.usdt, entry.master, entry.decimals);
            }
            if let Some(entry) = masters.tston {
                JettonAllowlist::push_unique(
                    &mut allowlist.tston,
                    entry.master,
                    entry.decimals,
                );
            }
            if let Some(entry) = masters.ston {
                JettonAllowlist::push_unique(&mut allowlist.ston, entry.master, entry.decimals);
            }
        }
        // Configured Basechain masters (e.g. testnet deployment metadata) are
        // allowlisted even before market state has been hydrated.
        if let Some(addr) = self.configured_usdt_master {
            JettonAllowlist::push_unique(&mut allowlist.usdt, addr, 6);
        }
        if let Some(addr) = self.configured_tston_master {
            JettonAllowlist::push_unique(&mut allowlist.tston, addr, 9);
        }
        let state = self.state.read().unwrap_or_else(|e| e.into_inner());
        for market in &state.markets {
            let cfg = market_config_for_offchain(market.market_id);
            let col_decimals = cfg
                .as_ref()
                .map(|c| c.col_decimals)
                .unwrap_or_else(|| default_decimals_for_symbol(&market.col_symbol));
            let loan_decimals = cfg
                .as_ref()
                .map(|c| c.loan_decimals)
                .unwrap_or_else(|| default_decimals_for_symbol(&market.loan_symbol));
            register_allowlist_entry(
                &mut allowlist,
                &market.col_symbol,
                market.col_jetton_master.as_deref(),
                col_decimals,
            );
            register_allowlist_entry(
                &mut allowlist,
                &market.loan_symbol,
                market.loan_jetton_master.as_deref(),
                loan_decimals,
            );
        }
        allowlist.enforce_disjoint_symbols();
        allowlist
    }

    pub async fn get_wallet_balances(
        &self,
        raw_address: &str,
        query_masters: WalletMasterQuery,
    ) -> Result<Arc<Value>, GatewayError> {
        let trimmed = raw_address.trim();
        if trimmed.is_empty() || trimmed.len() > 128 {
            return Err(GatewayError::bad_request("invalid_address"));
        }
        let addr = TonAddress::parse_basechain(trimmed)
            .map_err(|_| GatewayError::bad_request("invalid_address"))?;

        let allowlist = self.build_jetton_allowlist();
        let usdt_sel =
            JettonAllowlist::resolve_slot(&allowlist.usdt, query_masters.usdt_master.as_deref())?;
        let tston_sel =
            JettonAllowlist::resolve_slot(&allowlist.tston, query_masters.tston_master.as_deref())?;
        let ston_sel =
            JettonAllowlist::resolve_slot(&allowlist.ston, query_masters.ston_master.as_deref())?;

        let cache_key = WalletBalancesKey {
            owner: addr,
            usdt: usdt_sel.map(|(j, _)| j.master),
            tston: tston_sel.map(|(j, _)| j.master),
            ston: ston_sel.map(|(j, _)| j.master),
            ston_explicit: ston_sel.is_some_and(|(_, explicit)| explicit),
        };
        let bypass = if query_masters.fresh {
            Some(self.wallet_balances_min_fresh_age)
        } else {
            None
        };

        let transport = Arc::clone(&self.transport);
        let jw_cache = Arc::clone(&self.jetton_wallet_addr_cache);
        let upstream_timeout = self.upstream_timeout;
        let network = self.network;

        self.wallet_balances_cache
            .get_or_fetch(cache_key, bypass, upstream_timeout, move || async move {
                let owner_raw = addr.to_raw_string();
                let ton_fut = async {
                    match transport.get_address_balance(&addr).await {
                        Ok(Some(nano)) => Ok(nano as f64 / 1e9),
                        Ok(None) => {
                            log_warn(
                                "aegis-indexer",
                                "ton_gateway get_address_balance returned None",
                            );
                            Err(GatewayError::upstream("ton_upstream_error"))
                        }
                        Err(err) => {
                            log_warn(
                                "aegis-indexer",
                                &format!(
                                    "ton_gateway get_address_balance error: {}",
                                    truncate_chars(&err.to_string(), 180)
                                ),
                            );
                            Err(GatewayError::upstream("ton_upstream_error"))
                        }
                    }
                };

                let usdt_fut = fetch_jetton_balance_leg(
                    Arc::clone(&transport),
                    &jw_cache,
                    upstream_timeout,
                    addr,
                    usdt_sel.map(|(j, _)| j),
                );
                let tston_fut = fetch_jetton_balance_leg(
                    Arc::clone(&transport),
                    &jw_cache,
                    upstream_timeout,
                    addr,
                    tston_sel.map(|(j, _)| j),
                );
                let ston_fut = fetch_jetton_balance_leg(
                    Arc::clone(&transport),
                    &jw_cache,
                    upstream_timeout,
                    addr,
                    ston_sel.map(|(j, _)| j),
                );

                let (ton_res, usdt_res, tston_res, ston_res) =
                    tokio::join!(ton_fut, usdt_fut, tston_fut, ston_fut);
                let ton = ton_res?;

                let mut jettons_unavailable = false;
                let usdt = match usdt_res {
                    Ok(v) => v,
                    Err(_) => {
                        jettons_unavailable = true;
                        0.0
                    }
                };
                let tston = match tston_res {
                    Ok(v) => v,
                    Err(_) => {
                        jettons_unavailable = true;
                        0.0
                    }
                };
                let (ston, ston_ok) = match ston_res {
                    Ok(v) => (v, true),
                    Err(_) => {
                        jettons_unavailable = true;
                        (0.0, false)
                    }
                };

                let mut obj = serde_json::Map::new();
                obj.insert("address".to_string(), json!(owner_raw));
                obj.insert("ton".to_string(), json!(ton));
                obj.insert("usdt".to_string(), json!(usdt));
                obj.insert("tston".to_string(), json!(tston));
                let ston_explicit = ston_sel.is_some_and(|(_, explicit)| explicit);
                if ston_ok && (ston > 0.0 || ston_explicit) {
                    obj.insert("ston".to_string(), json!(ston));
                }
                if jettons_unavailable {
                    obj.insert("jettonsUnavailable".to_string(), json!(true));
                }
                obj.insert("source".to_string(), json!("indexer"));
                obj.insert("network".to_string(), json!(network.as_str()));
                obj.insert("fetchedAtSec".to_string(), json!(system_now_sec()));
                Ok(Value::Object(obj))
            })
            .await
    }

    pub async fn get_market_activity(
        &self,
        market_id: u16,
        limit: usize,
    ) -> Result<Arc<Value>, GatewayError> {
        let effective_limit = limit.clamp(1, MARKET_ACTIVITY_FETCH_LIMIT);
        let pool_fallback = self.pool_addresses.get(&market_id).copied();
        let state = Arc::clone(&self.state);
        let transport = Arc::clone(&self.transport);
        let jw_cache = Arc::clone(&self.jetton_wallet_addr_cache);
        let upstream_timeout = self.upstream_timeout;
        let network = self.network;

        let cached = self
            .market_activity_cache
            .get_or_fetch(market_id, None, upstream_timeout, move || async move {
                let meta = resolve_market_activity_meta(&state, pool_fallback, market_id)?;
                // Resolve and verify the pool's own collateral/loan jetton
                // wallets before trusting any TEP-74 transfer notification,
                // concurrently with fetching the pool's latest transactions.
                // All three upstream reads are independent.
                let col_master = meta.col_jetton_master;
                let loan_master = meta
                    .loan_jetton_master
                    .filter(|master| Some(*master) != col_master);
                let col_fut = resolve_expected_jetton_wallet(
                    Arc::clone(&transport),
                    &jw_cache,
                    meta.pool_address,
                    col_master,
                    upstream_timeout,
                );
                let loan_fut = resolve_expected_jetton_wallet(
                    Arc::clone(&transport),
                    &jw_cache,
                    meta.pool_address,
                    loan_master,
                    upstream_timeout,
                );
                let txs_fut = transport
                    .get_latest_transactions(&meta.pool_address, MARKET_ACTIVITY_FETCH_LIMIT);
                let (col_res, loan_res, txs_res) = tokio::join!(col_fut, loan_fut, txs_fut);

                let mut expected_jetton_wallets: Vec<TonAddress> = Vec::new();
                for (master, resolved) in [col_res, loan_res].into_iter().flatten() {
                    match resolved {
                        Ok(wallet) => {
                            if !expected_jetton_wallets.contains(&wallet) {
                                expected_jetton_wallets.push(wallet);
                            }
                        }
                        Err(err) if err.kind() == GatewayErrorKind::NotFound => {}
                        Err(err) => {
                            log_warn(
                                "aegis-indexer",
                                &format!(
                                    "ton_gateway resolve_jetton_wallet_address failed for master {}: {}",
                                    master.to_raw_string(),
                                    truncate_chars(err.message(), 180),
                                ),
                            );
                        }
                    }
                }
                let txs = txs_res.map_err(|err| {
                    log_warn(
                        "aegis-indexer",
                        &format!(
                            "ton_gateway get_latest_transactions error: {}",
                            truncate_chars(&err.to_string(), 180)
                        ),
                    );
                    GatewayError::upstream("ton_upstream_error")
                })?;
                let raw_event_count = txs.len();
                let mut entries: Vec<ActivityEntry> = Vec::new();
                for tx in &txs {
                    // Failed / aborted transactions must never surface as
                    // successful user activity.
                    if !tx.success || tx.aborted {
                        continue;
                    }
                    if let Some(entry) = decode_transaction_activity(
                        tx,
                        &meta,
                        network,
                        &expected_jetton_wallets,
                    ) {
                        entries.push(entry);
                    }
                }
                entries.sort_by(|a, b| {
                    b.timestamp_sec
                        .cmp(&a.timestamp_sec)
                        .then_with(|| b.lt.cmp(&a.lt))
                });
                Ok(CachedMarketActivity {
                    pool_address: meta.pool_address.to_raw_string(),
                    entries,
                    raw_event_count,
                    rendered: Arc::new(StdMutex::new(RenderedActivityVariants::default())),
                })
            })
            .await?;

        {
            let rendered = cached
                .rendered
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if let Some(value) = rendered.get(effective_limit) {
                return Ok(value);
            }
        }
        let entries_len = cached.entries.len().min(effective_limit);
        let value = Arc::new(json!({
            "marketId": market_id,
            "poolAddress": &cached.pool_address,
            "network": self.network.as_str(),
            "source": "indexer",
            "entries": &cached.entries[..entries_len],
            "rawEventCount": cached.raw_event_count,
            "pagesFetched": 1,
        }));
        let mut rendered = cached
            .rendered
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        Ok(rendered.insert(effective_limit, value))
    }
}

fn resolve_market_activity_meta(
    state: &Arc<RwLock<IndexerState>>,
    pool_fallback: Option<TonAddress>,
    market_id: u16,
) -> Result<MarketActivityMeta, GatewayError> {
    let state = state.read().unwrap_or_else(|e| e.into_inner());
    let market = state
        .markets
        .iter()
        .find(|m| m.market_id == market_id)
        .ok_or_else(|| GatewayError::not_found("market_not_found"))?;
    let pool_raw = state
        .registry
        .as_ref()
        .and_then(|reg| reg.markets.iter().find(|m| m.market_id == market_id))
        .map(|m| m.active_pool_addr.trim())
        .filter(|s| !s.is_empty());
    let pool_address = if let Some(raw) = pool_raw {
        TonAddress::parse_basechain(raw)
            .map_err(|_| GatewayError::not_found("market_pool_unavailable"))?
    } else if let Some(addr) = pool_fallback {
        addr
    } else {
        return Err(GatewayError::not_found("market_pool_unavailable"));
    };
    let cfg = market_config_for_offchain(market_id);
    let col_decimals = cfg
        .as_ref()
        .map(|c| c.col_decimals)
        .unwrap_or_else(|| default_decimals_for_symbol(&market.col_symbol));
    let loan_decimals = cfg
        .as_ref()
        .map(|c| c.loan_decimals)
        .unwrap_or_else(|| default_decimals_for_symbol(&market.loan_symbol));
    let col_jetton_master = market
        .col_jetton_master
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .and_then(|raw| TonAddress::parse_basechain(raw).ok());
    let loan_jetton_master = market
        .loan_jetton_master
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .and_then(|raw| TonAddress::parse_basechain(raw).ok());
    Ok(MarketActivityMeta {
        pool_address,
        col_symbol: market.col_symbol.clone(),
        loan_symbol: market.loan_symbol.clone(),
        col_decimals,
        loan_decimals,
        col_jetton_master,
        loan_jetton_master,
    })
}

// ============================================================================
// Jetton balance helpers
// ============================================================================

fn default_decimals_for_symbol(symbol: &str) -> u32 {
    if symbol.trim().eq_ignore_ascii_case("USDT") {
        6
    } else {
        9
    }
}

fn register_allowlist_entry(
    allowlist: &mut JettonAllowlist,
    symbol: &str,
    master_opt: Option<&str>,
    decimals: u32,
) {
    let Some(raw) = master_opt.map(str::trim).filter(|s| !s.is_empty()) else {
        return;
    };
    let Ok(master) = TonAddress::parse_basechain(raw) else {
        return;
    };
    let symbol = symbol.trim();
    if symbol.eq_ignore_ascii_case("USDT") {
        JettonAllowlist::push_unique(&mut allowlist.usdt, master, decimals);
    } else if symbol.eq_ignore_ascii_case("TSTON") {
        JettonAllowlist::push_unique(&mut allowlist.tston, master, decimals);
    } else if symbol.eq_ignore_ascii_case("STON") {
        JettonAllowlist::push_unique(&mut allowlist.ston, master, decimals);
    }
}

fn decode_stack_basechain_address(item: &StackValue) -> Option<TonAddress> {
    let boc = match item {
        StackValue::Slice(b) | StackValue::Cell(b) => b,
        _ => return None,
    };
    let roots = Cell::from_boc(boc).ok()?;
    if roots.len() != 1 {
        return None;
    }
    let cell = roots.first()?;
    cell.parse_basechain_address_slice().ok()
}

fn units_to_f64(amount: u128, decimals: u32) -> f64 {
    let value = amount as f64 / 10f64.powi(decimals as i32);
    if value.is_finite() {
        value
    } else {
        0.0
    }
}

async fn resolve_expected_jetton_wallet(
    transport: Arc<dyn TonRpcTransport>,
    jw_cache: &CoalescedCache<TonAddress, (TonAddress, TonAddress)>,
    owner: TonAddress,
    master: Option<TonAddress>,
    timeout: Duration,
) -> Option<(TonAddress, Result<TonAddress, GatewayError>)> {
    let master = master?;
    let resolved =
        resolve_jetton_wallet_address(transport, jw_cache, owner, master, timeout).await;
    Some((master, resolved))
}

async fn resolve_jetton_wallet_address(
    transport: Arc<dyn TonRpcTransport>,
    jw_cache: &CoalescedCache<TonAddress, (TonAddress, TonAddress)>,
    owner: TonAddress,
    master: TonAddress,
    timeout: Duration,
) -> Result<TonAddress, GatewayError> {
    jw_cache
        .get_or_fetch((master, owner), None, timeout, move || async move {
            let owner_boc = CellBuilder::new()
                .store_address(&owner)
                .map_err(|_| GatewayError::upstream("ton_upstream_error"))?
                .build()
                .map_err(|_| GatewayError::upstream("ton_upstream_error"))?
                .to_boc();
            let res = transport
                .run_get_method(&master, "get_wallet_address", vec![StackValue::Slice(owner_boc)])
                .await
                .map_err(|err| {
                    log_warn(
                        "aegis-indexer",
                        &format!(
                            "ton_gateway get_wallet_address error: {}",
                            truncate_chars(&err.to_string(), 180)
                        ),
                    );
                    GatewayError::upstream("ton_upstream_error")
                })?;
            if res.exit_code != 0 {
                // Do not cache non-zero exit codes; treat as absent wallet.
                return Err(GatewayError::not_found("jetton_wallet_uninitialized"));
            }
            let addr = res
                .stack
                .first()
                .and_then(decode_stack_basechain_address)
                .ok_or_else(|| {
                    log_warn(
                        "aegis-indexer",
                        "ton_gateway get_wallet_address returned invalid address slice",
                    );
                    GatewayError::upstream("ton_upstream_error")
                })?;
            Ok(addr)
        })
        .await
        .map(|addr| *addr)
}

async fn fetch_jetton_balance_leg(
    transport: Arc<dyn TonRpcTransport>,
    jw_cache: &CoalescedCache<TonAddress, (TonAddress, TonAddress)>,
    timeout: Duration,
    owner: TonAddress,
    jetton: Option<AllowedJetton>,
) -> Result<f64, GatewayError> {
    let Some(jetton) = jetton else {
        return Ok(0.0);
    };
    let jw_addr = match resolve_jetton_wallet_address(
        Arc::clone(&transport),
        jw_cache,
        owner,
        jetton.master,
        timeout,
    )
    .await
    {
        Ok(addr) => addr,
        Err(err) if err.kind() == GatewayErrorKind::NotFound => return Ok(0.0),
        Err(err) => return Err(err),
    };

    let data_res = tokio::time::timeout(
        timeout,
        transport.run_get_method(&jw_addr, "get_wallet_data", Vec::new()),
    )
    .await
    .map_err(|_| {
        log_warn("aegis-indexer", "ton_gateway get_wallet_data timeout");
        GatewayError::upstream("ton_upstream_error")
    })?
    .map_err(|err| {
        log_warn(
            "aegis-indexer",
            &format!(
                "ton_gateway get_wallet_data error: {}",
                truncate_chars(&err.to_string(), 180)
            ),
        );
        GatewayError::upstream("ton_upstream_error")
    })?;

    if data_res.exit_code != 0 {
        return Ok(0.0);
    }
    if data_res.stack.len() < 3 {
        log_warn(
            "aegis-indexer",
            "ton_gateway get_wallet_data stack shorter than 3 items",
        );
        return Err(GatewayError::upstream("ton_upstream_error"));
    }
    let balance = match &data_res.stack[0] {
        StackValue::Int(v) => v.to_u128().map_err(|_| {
            log_warn("aegis-indexer", "ton_gateway get_wallet_data invalid balance");
            GatewayError::upstream("ton_upstream_error")
        })?,
        _ => {
            log_warn(
                "aegis-indexer",
                "ton_gateway get_wallet_data balance is not int",
            );
            return Err(GatewayError::upstream("ton_upstream_error"));
        }
    };
    let returned_owner = decode_stack_basechain_address(&data_res.stack[1]).ok_or_else(|| {
        log_warn(
            "aegis-indexer",
            "ton_gateway get_wallet_data owner slice invalid",
        );
        GatewayError::upstream("ton_upstream_error")
    })?;
    let returned_master = decode_stack_basechain_address(&data_res.stack[2]).ok_or_else(|| {
        log_warn(
            "aegis-indexer",
            "ton_gateway get_wallet_data master slice invalid",
        );
        GatewayError::upstream("ton_upstream_error")
    })?;
    if returned_owner != owner || returned_master != jetton.master {
        log_warn(
            "aegis-indexer",
            "ton_gateway get_wallet_data owner/master verification mismatch",
        );
        return Err(GatewayError::upstream("ton_upstream_error"));
    }
    Ok(units_to_f64(balance, jetton.decimals))
}

// ============================================================================
// Transaction / opcode decoding for market activity
// ============================================================================

struct BitReader<'a> {
    cell: &'a Cell,
    offset: usize,
}

impl<'a> BitReader<'a> {
    fn new(cell: &'a Cell) -> Self {
        Self { cell, offset: 0 }
    }

    fn remaining_bits(&self) -> usize {
        self.cell.bit_len().saturating_sub(self.offset)
    }

    fn read_bit(&mut self) -> Option<bool> {
        if self.remaining_bits() < 1 {
            return None;
        }
        let v = self.cell.read_uint_bits(self.offset, 1).ok()?.low_u64();
        self.offset += 1;
        Some(v != 0)
    }

    fn read_u64(&mut self, bits: usize) -> Option<u64> {
        if bits == 0 || bits > 64 || self.remaining_bits() < bits {
            return None;
        }
        let v = self.cell.read_uint_bits(self.offset, bits).ok()?.low_u64();
        self.offset += bits;
        Some(v)
    }

    fn read_u128(&mut self, bits: usize) -> Option<u128> {
        if bits == 0 || bits > 128 || self.remaining_bits() < bits {
            return None;
        }
        let v = self.cell.read_uint_bits(self.offset, bits).ok()?.to_u128().ok()?;
        self.offset += bits;
        Some(v)
    }

    fn read_coins(&mut self) -> Option<u128> {
        let len_bytes = self.read_u64(4)? as usize;
        if len_bytes == 0 {
            return Some(0);
        }
        if len_bytes > 15 {
            return None;
        }
        self.read_u128(len_bytes * 8)
    }

    fn read_optional_basechain_address(&mut self) -> Option<Option<TonAddress>> {
        if self.remaining_bits() < 2 {
            return None;
        }
        let tag = self.cell.read_uint_bits(self.offset, 2).ok()?.low_u64();
        match tag {
            0 => {
                self.offset += 2;
                Some(None)
            }
            2 => {
                if self.remaining_bits() < 267 {
                    return None;
                }
                let addr = self.cell.parse_basechain_address_at(self.offset).ok()?;
                self.offset += 267;
                Some(Some(addr))
            }
            _ => None,
        }
    }
}

fn lookup_user_op_label(op: u32) -> Option<&'static str> {
    USER_OP_LABELS
        .iter()
        .find_map(|(code, label)| (*code == op).then_some(*label))
}

fn classify_action_direction(label: &str) -> &'static str {
    match label {
        "Supply" | "Deposit collateral" | "Repay" => "inflow",
        "Withdraw supply"
        | "Withdraw collateral"
        | "Borrow"
        | "Borrow request"
        | "Emergency exit" => "outflow",
        "Liquidation" => "liquidation",
        _ => "neutral",
    }
}

fn is_collateral_action(label: &str) -> bool {
    matches!(label, "Deposit collateral" | "Withdraw collateral")
}

fn is_loan_action(label: &str) -> bool {
    matches!(
        label,
        "Supply" | "Withdraw supply" | "Borrow" | "Borrow request" | "Repay" | "Liquidation"
    )
}

fn normalize_display_symbol(symbol: &str) -> String {
    let trimmed = symbol.trim();
    if trimmed.eq_ignore_ascii_case("TON") || trimmed.eq_ignore_ascii_case("WTON") {
        "GRAM".to_string()
    } else {
        trimmed.to_string()
    }
}

fn format_with_commas(mut n: u128) -> String {
    if n == 0 {
        return "0".to_string();
    }
    let mut digits = Vec::new();
    while n > 0 {
        digits.push((b'0' + (n % 10) as u8) as char);
        n /= 10;
    }
    let mut out = String::with_capacity(digits.len() + digits.len() / 3);
    for (i, ch) in digits.iter().rev().enumerate() {
        if i > 0 && (digits.len() - i) % 3 == 0 {
            out.push(',');
        }
        out.push(*ch);
    }
    out
}

fn format_raw_token_amount(amount: u128, decimals: u32) -> String {
    if amount == 0 {
        return String::new();
    }
    let dec = decimals.min(18);
    let scale = 10u128.pow(dec);
    let whole = amount / scale;
    let frac = amount % scale;
    let whole_str = format_with_commas(whole);
    if dec == 0 {
        return whole_str;
    }
    let padded = format!("{frac:0width$}", width = dec as usize);
    let trimmed_frac: String = padded
        .chars()
        .take(4)
        .collect::<String>()
        .trim_end_matches('0')
        .to_string();
    if trimmed_frac.is_empty() {
        if whole == 0 {
            "<0.0001".to_string()
        } else {
            whole_str
        }
    } else {
        format!("{whole_str}.{trimmed_frac}")
    }
}

fn tonviewer_host(network: TonNetwork) -> &'static str {
    match network {
        TonNetwork::Testnet => "https://testnet.tonviewer.com",
        TonNetwork::Mainnet => "https://tonviewer.com",
    }
}

fn tonviewer_tx_url(network: TonNetwork, hash: &str) -> String {
    if hash.is_empty() {
        String::new()
    } else {
        format!(
            "{}/transaction/{}",
            tonviewer_host(network),
            utf8_percent_encode(hash, NON_ALPHANUMERIC)
        )
    }
}

fn tonviewer_address_url(network: TonNetwork, address: &str) -> String {
    if address.is_empty() {
        String::new()
    } else {
        format!(
            "{}/address/{}",
            tonviewer_host(network),
            utf8_percent_encode(address, NON_ALPHANUMERIC)
        )
    }
}

fn message_counterparty(pool: &TonAddress, msg: &TonMessage) -> Option<TonAddress> {
    if let Some(src) = msg.source {
        if src != *pool {
            return Some(src);
        }
    }
    if let Some(dst) = msg.destination {
        if dst != *pool {
            return Some(dst);
        }
    }
    None
}

fn decode_transfer_notification_body(
    cell: &Cell,
) -> Option<(&'static str, Option<u128>, Option<TonAddress>)> {
    let mut r = BitReader::new(cell);
    let op = r.read_u64(32)? as u32;
    if op != OP_JETTON_TRANSFER_NOTIFICATION {
        return None;
    }
    let _query_id = r.read_u64(64)?;
    let amount = r.read_coins()?;
    let sender = r.read_optional_basechain_address()?;
    let is_ref = r.read_bit()?;
    let (fwd_cell, fwd_offset) = if is_ref {
        (cell.refs().first()?, 0usize)
    } else {
        (cell, r.offset)
    };
    let rem = fwd_cell.bit_len().saturating_sub(fwd_offset);
    if rem >= 32 {
        if let Ok(inner_op_u) = fwd_cell.read_uint_bits(fwd_offset, 32) {
            let inner_op = inner_op_u.low_u64() as u32;
            if let Some(label) = lookup_user_op_label(inner_op) {
                return Some((label, (amount > 0).then_some(amount), sender));
            }
        }
    }
    if rem >= 72 {
        if let Ok(subop_u) = fwd_cell.read_uint_bits(fwd_offset, 8) {
            let subop = subop_u.low_u64() as u8;
            let label = match subop {
                SUBOP_SUPPLY => "Supply",
                SUBOP_DEPOSIT_COL => "Deposit collateral",
                SUBOP_REPAY => "Repay",
                SUBOP_LIQUIDATE => "Liquidation",
                _ => return None,
            };
            return Some((label, (amount > 0).then_some(amount), sender));
        }
    }
    None
}

fn decode_jetton_transfer_hint(cell: &Cell) -> Option<(u128, Option<TonAddress>)> {
    let mut r = BitReader::new(cell);
    let op = r.read_u64(32)? as u32;
    if op != OP_JETTON_TRANSFER {
        return None;
    }
    let _query_id = r.read_u64(64)?;
    let amount = r.read_coins()?;
    let destination = r.read_optional_basechain_address()?;
    Some((amount, destination))
}

fn decode_direct_op_body(
    cell: &Cell,
    op: u32,
) -> Option<(&'static str, Option<u128>, Option<TonAddress>)> {
    let label = lookup_user_op_label(op)?;
    let mut amount = None;
    let mut actor = None;
    match op {
        OP_CREDIT_SUP | OP_CREDIT_COL => {
            if cell.bit_len() >= 224 {
                if let Ok(v) = cell.read_uint_bits(96, 128).and_then(|u| u.to_u128()) {
                    if v > 0 {
                        amount = Some(v);
                    }
                }
            }
            if cell.bit_len() >= 480 {
                if let Ok(u) = cell.read_uint_bits(224, 256) {
                    actor = Some(TonAddress::new(0, u.to_be_bytes()));
                }
            }
        }
        OP_WD_COL_REQ | OP_WD_SUP_REQ | OP_BRW_REQ | OP_EMERGENCY_EXIT_REQ
            if cell.bit_len() >= 352 =>
        {
            if let Ok(u) = cell.read_uint_bits(96, 256) {
                actor = Some(TonAddress::new(0, u.to_be_bytes()));
            }
        }
        _ => {}
    }
    Some((label, amount, actor))
}

fn decode_transaction_activity(
    tx: &TonTransaction,
    meta: &MarketActivityMeta,
    network: TonNetwork,
    expected_jetton_wallets: &[TonAddress],
) -> Option<ActivityEntry> {
    if !tx.success || tx.aborted {
        return None;
    }
    let mut action_label: Option<&'static str> = None;
    let mut amount: Option<u128> = None;
    let mut actor: Option<TonAddress> = None;
    let mut transfer_hint: Option<(u128, Option<TonAddress>)> = None;

    let messages = tx
        .in_msg
        .iter()
        .map(|msg| (msg, true))
        .chain(tx.out_msgs.iter().map(|msg| (msg, false)));
    for (msg, is_in_msg) in messages {
        if msg.body_boc.is_empty() {
            continue;
        }
        let Ok(roots) = Cell::from_boc(&msg.body_boc) else {
            continue;
        };
        if roots.len() != 1 {
            continue;
        }
        let Some(cell) = roots.first() else {
            continue;
        };
        if cell.bit_len() < 32 {
            continue;
        }
        let Ok(op_u) = cell.read_uint_bits(0, 32) else {
            continue;
        };
        let op = op_u.low_u64() as u32;

        if op == OP_JETTON_TRANSFER_NOTIFICATION {
            // Only authenticated in-msg notifications sent by one of the
            // pool's verified jetton wallets are decoded; arbitrary senders
            // spoofing 0x7362d09c must be ignored.
            if !is_in_msg {
                continue;
            }
            let authenticated_source = msg
                .source
                .is_some_and(|src| expected_jetton_wallets.contains(&src));
            if !authenticated_source {
                continue;
            }
            if let Some((label, notif_amt, sender)) = decode_transfer_notification_body(cell) {
                if action_label.is_none() {
                    action_label = Some(label);
                }
                if amount.is_none() {
                    amount = notif_amt;
                }
                if actor.is_none() {
                    actor = sender.filter(|a| *a != meta.pool_address);
                }
            }
            continue;
        }
        if op == OP_JETTON_TRANSFER {
            if transfer_hint.is_none() {
                transfer_hint = decode_jetton_transfer_hint(cell);
            }
            continue;
        }
        if let Some((label, op_amt, op_actor)) = decode_direct_op_body(cell, op) {
            if action_label.is_none() {
                action_label = Some(label);
            }
            if amount.is_none() {
                amount = op_amt;
            }
            if actor.is_none() {
                actor = op_actor
                    .filter(|a| *a != meta.pool_address)
                    .or_else(|| message_counterparty(&meta.pool_address, msg));
            }
        }
    }

    let label = action_label?;
    if let Some((hint_amt, hint_dst)) = transfer_hint {
        if amount.is_none() && hint_amt > 0 {
            amount = Some(hint_amt);
        }
        if actor.is_none() {
            actor = hint_dst.filter(|a| *a != meta.pool_address);
        }
    }

    let (token_symbol, decimals) = if is_collateral_action(label) {
        (normalize_display_symbol(&meta.col_symbol), meta.col_decimals)
    } else if is_loan_action(label) {
        (normalize_display_symbol(&meta.loan_symbol), meta.loan_decimals)
    } else {
        (String::new(), 9)
    };
    let (amount_text, amount_num) = match amount.filter(|&a| a > 0) {
        Some(raw) => {
            let formatted = format_raw_token_amount(raw, decimals);
            let text = if formatted.is_empty() {
                String::new()
            } else if token_symbol.is_empty() {
                formatted
            } else {
                format!("{formatted} {token_symbol}")
            };
            let num = units_to_f64(raw, decimals);
            (text, (num.is_finite() && num > 0.0).then_some(num))
        }
        None => (String::new(), None),
    };

    let tx_hash = tx.hash.trim().to_ascii_lowercase();
    let event_id = if !tx_hash.is_empty() {
        tx_hash.clone()
    } else {
        format!("lt:{}", tx.lt)
    };
    let actor_address = actor.map(|a| a.to_raw_string()).unwrap_or_default();

    Some(ActivityEntry {
        event_id,
        timestamp_sec: u64::from(tx.now),
        action_label: label.to_string(),
        amount_text,
        success: tx.success && !tx.aborted,
        pending: false,
        explorer_url: tonviewer_tx_url(network, &tx_hash),
        tx_hash,
        direction: classify_action_direction(label),
        amount_num,
        token_symbol,
        actor_explorer_url: tonviewer_address_url(network, &actor_address),
        actor_address,
        lt: tx.lt,
    })
}

// ============================================================================
// Unit tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap as StdHashMap;
    use std::sync::atomic::AtomicUsize;

    use aegis_core::error::{CoreError, CoreResult};
    use aegis_core::ton::stack::{GetMethodResult, SendBocResult, TonInt};
    use aegis_core::u256::U256;
    use async_trait::async_trait;

    use crate::state::{create_default_indexer_state, RegistryMarketTelemetry, RegistryTelemetry};

    struct MockTransport {
        delay: Duration,
        pq_calls: AtomicUsize,
        balance_calls: AtomicUsize,
        jw_addr_calls: AtomicUsize,
        jw_data_calls: AtomicUsize,
        tx_calls: AtomicUsize,
        pq_result: StdMutex<CoreResult<GetMethodResult>>,
        active_result: StdMutex<CoreResult<Option<bool>>>,
        active_calls: AtomicUsize,
        balance_result: StdMutex<CoreResult<Option<u128>>>,
        jw_addrs: StdMutex<StdHashMap<TonAddress, CoreResult<GetMethodResult>>>,
        jw_data: StdMutex<StdHashMap<TonAddress, CoreResult<GetMethodResult>>>,
        txs: StdMutex<CoreResult<Vec<TonTransaction>>>,
    }

    impl MockTransport {
        fn new() -> Self {
            Self {
                delay: Duration::ZERO,
                pq_calls: AtomicUsize::new(0),
                balance_calls: AtomicUsize::new(0),
                jw_addr_calls: AtomicUsize::new(0),
                jw_data_calls: AtomicUsize::new(0),
                tx_calls: AtomicUsize::new(0),
                pq_result: StdMutex::new(Ok(GetMethodResult {
                    exit_code: -13,
                    stack: Vec::new(),
                    gas_used: None,
                })),
                active_result: StdMutex::new(Ok(None)),
                active_calls: AtomicUsize::new(0),
                balance_result: StdMutex::new(Ok(Some(2_500_000_000))),
                jw_addrs: StdMutex::new(StdHashMap::new()),
                jw_data: StdMutex::new(StdHashMap::new()),
                txs: StdMutex::new(Ok(Vec::new())),
            }
        }

        fn with_delay(mut self, delay: Duration) -> Self {
            self.delay = delay;
            self
        }
    }

    #[async_trait]
    impl TonRpcTransport for MockTransport {
        async fn run_get_method(
            &self,
            address: &TonAddress,
            method: &str,
            _stack: Vec<StackValue>,
        ) -> CoreResult<GetMethodResult> {
            if !self.delay.is_zero() {
                tokio::time::sleep(self.delay).await;
            }
            match method {
                "getPqState" => {
                    self.pq_calls.fetch_add(1, Ordering::SeqCst);
                    self.pq_result.lock().unwrap().clone()
                }
                "get_wallet_address" => {
                    self.jw_addr_calls.fetch_add(1, Ordering::SeqCst);
                    self.jw_addrs
                        .lock()
                        .unwrap()
                        .get(address)
                        .cloned()
                        .unwrap_or_else(|| {
                            Ok(GetMethodResult {
                                exit_code: -13,
                                stack: Vec::new(),
                                gas_used: None,
                            })
                        })
                }
                "get_wallet_data" => {
                    self.jw_data_calls.fetch_add(1, Ordering::SeqCst);
                    self.jw_data
                        .lock()
                        .unwrap()
                        .get(address)
                        .cloned()
                        .unwrap_or_else(|| {
                            Ok(GetMethodResult {
                                exit_code: -13,
                                stack: Vec::new(),
                                gas_used: None,
                            })
                        })
                }
                other => Err(CoreError::RpcTransport(format!("unexpected method {other}"))),
            }
        }

        async fn send_boc(&self, _boc: &[u8]) -> CoreResult<SendBocResult> {
            Err(CoreError::RpcTransport("read-only".to_string()))
        }

        async fn get_address_balance(&self, _address: &TonAddress) -> CoreResult<Option<u128>> {
            self.balance_calls.fetch_add(1, Ordering::SeqCst);
            self.balance_result.lock().unwrap().clone()
        }

        async fn get_account_active(&self, _address: &TonAddress) -> CoreResult<Option<bool>> {
            self.active_calls.fetch_add(1, Ordering::SeqCst);
            self.active_result.lock().unwrap().clone()
        }

        async fn get_latest_transactions(
            &self,
            _address: &TonAddress,
            _limit: usize,
        ) -> CoreResult<Vec<TonTransaction>> {
            self.tx_calls.fetch_add(1, Ordering::SeqCst);
            self.txs.lock().unwrap().clone()
        }
    }

    /// Mock transport that rendezvous-waits for both `get_wallet_address` and
    /// `get_latest_transactions` to be in flight simultaneously. Sequential
    /// execution would deadlock (and trip the test's timeout).
    struct BarrierTransport {
        barrier: Arc<tokio::sync::Barrier>,
        pool_jw: TonAddress,
        get_wallet_addr_calls: AtomicUsize,
        tx_calls: AtomicUsize,
    }

    #[async_trait]
    impl TonRpcTransport for BarrierTransport {
        async fn run_get_method(
            &self,
            _address: &TonAddress,
            method: &str,
            _stack: Vec<StackValue>,
        ) -> CoreResult<GetMethodResult> {
            match method {
                "get_wallet_address" => {
                    self.get_wallet_addr_calls.fetch_add(1, Ordering::SeqCst);
                    self.barrier.wait().await;
                    Ok(GetMethodResult {
                        exit_code: 0,
                        stack: vec![addr_slice(&self.pool_jw)],
                        gas_used: None,
                    })
                }
                other => Err(CoreError::RpcTransport(format!("unexpected method {other}"))),
            }
        }

        async fn send_boc(&self, _boc: &[u8]) -> CoreResult<SendBocResult> {
            Err(CoreError::RpcTransport("read-only".to_string()))
        }

        async fn get_address_balance(&self, _address: &TonAddress) -> CoreResult<Option<u128>> {
            Err(CoreError::RpcTransport("unused".to_string()))
        }

        async fn get_latest_transactions(
            &self,
            _address: &TonAddress,
            _limit: usize,
        ) -> CoreResult<Vec<TonTransaction>> {
            self.tx_calls.fetch_add(1, Ordering::SeqCst);
            self.barrier.wait().await;
            Ok(Vec::new())
        }
    }

    fn sample_pq_stack(height: u8, network_id: i32) -> Vec<StackValue> {
        let root = U256::from_u64(0x1234_abcd);
        let pk_seed = U256::from_u64(0x5678);
        let backup = U256::ZERO;
        vec![
            StackValue::Int(TonInt::from_u256(root)),
            StackValue::Int(TonInt::from_u256(pk_seed)),
            StackValue::int_u64(u64::from(height)),
            StackValue::int_i64(i64::from(network_id)),
            StackValue::Int(TonInt::from_u256(backup)),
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

    fn addr_slice(addr: &TonAddress) -> StackValue {
        let boc = CellBuilder::new()
            .store_address(addr)
            .unwrap()
            .build()
            .unwrap()
            .to_boc();
        StackValue::Slice(boc)
    }

    fn state_with_registry_pool(pool: TonAddress) -> Arc<RwLock<IndexerState>> {
        let mut state = create_default_indexer_state(1_700_000_000);
        state.registry = Some(RegistryTelemetry {
            protocol_version: 1,
            min_client_version: 1,
            guardian_addr: TonAddress::new(0, [0x01; 32]).to_raw_string(),
            oracle_addr: TonAddress::new(0, [0x02; 32]).to_raw_string(),
            wton_master_addr: TonAddress::new(0, [0x03; 32]).to_raw_string(),
            entry_count: 1,
            updated_at: 1_700_000_000,
            markets: vec![RegistryMarketTelemetry {
                market_id: 0,
                status: "active".to_string(),
                active_version: 1,
                active_pool_addr: pool.to_raw_string(),
                active_status: "active".to_string(),
                active_successor_addr: None,
                active_code_hash: "00".repeat(32),
                active_deployed_at: 1_700_000_000,
                sunset_version: 0,
                sunset_pool_addr: None,
                sunset_status: None,
                sunset_successor_addr: None,
                sunset_code_hash: None,
                sunset_deployed_at: None,
                successor_addr: None,
                code_hash: "00".repeat(32),
                deployed_at: 1_700_000_000,
                migration_deadline: 0,
            }],
        });
        Arc::new(RwLock::new(state))
    }

    #[tokio::test]
    async fn singleflight_coalesces_20_concurrent_pq_state_calls() {
        let transport = Arc::new(MockTransport::new().with_delay(Duration::from_millis(60)));
        *transport.pq_result.lock().unwrap() = Ok(GetMethodResult {
            exit_code: 0,
            stack: sample_pq_stack(12, -239),
            gas_used: Some(1200),
        });
        let state = Arc::new(RwLock::new(create_default_indexer_state(1_700_000_000)));
        let gw = Arc::new(TonReadGateway::new(transport.clone(), TonNetwork::Mainnet, state));
        let target = TonAddress::new(0, [0xaa; 32]).to_raw_string();

        let mut handles = Vec::new();
        for _ in 0..20 {
            let gw = Arc::clone(&gw);
            let addr = target.clone();
            handles.push(tokio::spawn(async move { gw.get_pq_state(&addr, false).await }));
        }
        for h in handles {
            let val = h.await.unwrap().unwrap();
            assert_eq!(val["initialized"], true);
            assert_eq!(val["xmssHeight"], 12);
        }
        assert_eq!(transport.pq_calls.load(Ordering::SeqCst), 1);
        let snap = gw.metrics_snapshot();
        assert_eq!(snap.cache_misses, 1);
        assert_eq!(snap.coalesced_waits, 19);
    }

    #[tokio::test]
    async fn singleflight_is_cancellation_safe_when_leader_caller_dropped() {
        let transport = Arc::new(MockTransport::new().with_delay(Duration::from_millis(120)));
        *transport.pq_result.lock().unwrap() = Ok(GetMethodResult {
            exit_code: 0,
            stack: sample_pq_stack(10, -239),
            gas_used: None,
        });
        let state = Arc::new(RwLock::new(create_default_indexer_state(1_700_000_000)));
        let gw = Arc::new(TonReadGateway::new(transport.clone(), TonNetwork::Mainnet, state));
        let target = TonAddress::new(0, [0xbb; 32]).to_raw_string();

        // Start initiating caller and drop it quickly while leader is still running.
        let gw1 = Arc::clone(&gw);
        let t1 = target.clone();
        let leader_handle = tokio::spawn(async move { gw1.get_pq_state(&t1, false).await });
        tokio::time::sleep(Duration::from_millis(15)).await;

        let gw2 = Arc::clone(&gw);
        let t2 = target.clone();
        let waiter_handle = tokio::spawn(async move { gw2.get_pq_state(&t2, false).await });
        tokio::time::sleep(Duration::from_millis(10)).await;
        leader_handle.abort();

        let waiter_val = waiter_handle.await.unwrap().unwrap();
        assert_eq!(waiter_val["initialized"], true);
        assert_eq!(transport.pq_calls.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn pq_state_fresh_flag_respects_min_age_and_handles_edge_cases() {
        let transport = Arc::new(MockTransport::new());
        *transport.pq_result.lock().unwrap() = Ok(GetMethodResult {
            exit_code: 0,
            stack: sample_pq_stack(12, -239),
            gas_used: None,
        });
        let state = Arc::new(RwLock::new(create_default_indexer_state(1_700_000_000)));
        let gw = TonReadGateway::new(transport.clone(), TonNetwork::Mainnet, state)
            .with_pq_state_min_fresh_age(Duration::from_millis(80));
        let target = TonAddress::new(0, [0xcc; 32]).to_raw_string();

        let v1 = gw.get_pq_state(&target, false).await.unwrap();
        assert_eq!(v1["initialized"], true);
        assert_eq!(v1["xmssRootHex"].as_str().unwrap().len(), 64);
        assert_eq!(v1["slots"][0]["bitmap"], "0x0000000000000007");
        assert_eq!(v1["slots"][2]["bitmap"], "0x00000000deadbeef");
        assert_eq!(v1["source"], "indexer");
        assert_eq!(v1["network"], "mainnet");

        // Immediate fresh=1 (< min_age) serves cached entry.
        let _ = gw.get_pq_state(&target, true).await.unwrap();
        assert_eq!(transport.pq_calls.load(Ordering::SeqCst), 1);

        // After >= min_age, fresh=1 refreshes upstream.
        tokio::time::sleep(Duration::from_millis(100)).await;
        let _ = gw.get_pq_state(&target, true).await.unwrap();
        assert_eq!(transport.pq_calls.load(Ordering::SeqCst), 2);

        // Non-zero exit code -> fail-closed Upstream error (never cached,
        // never HTTP 200 initialized:false).
        let uninit_addr = TonAddress::new(0, [0xcd; 32]).to_raw_string();
        *transport.pq_result.lock().unwrap() = Ok(GetMethodResult {
            exit_code: -13,
            stack: Vec::new(),
            gas_used: None,
        });
        let calls_before = transport.pq_calls.load(Ordering::SeqCst);
        let err = gw.get_pq_state(&uninit_addr, false).await.unwrap_err();
        assert_eq!(err.kind(), GatewayErrorKind::Upstream);
        assert_eq!(err.message(), "ton_upstream_error");
        // Upstream failures are never cached: a retry hits upstream again.
        let err_retry = gw.get_pq_state(&uninit_addr, false).await.unwrap_err();
        assert_eq!(err_retry.kind(), GatewayErrorKind::Upstream);
        assert_eq!(transport.pq_calls.load(Ordering::SeqCst), calls_before + 2);

        // Malformed stack -> redacted Upstream error.
        let bad_stack_addr = TonAddress::new(0, [0xce; 32]).to_raw_string();
        *transport.pq_result.lock().unwrap() = Ok(GetMethodResult {
            exit_code: 0,
            stack: vec![StackValue::int_u64(1)],
            gas_used: None,
        });
        let err = gw.get_pq_state(&bad_stack_addr, false).await.unwrap_err();
        assert_eq!(err.kind(), GatewayErrorKind::Upstream);
        assert_eq!(err.message(), "ton_upstream_error");

        // Masterchain address rejected -> BadRequest.
        let mc = format!("-1:{}", "00".repeat(32));
        let err = gw.get_pq_state(&mc, false).await.unwrap_err();
        assert_eq!(err.kind(), GatewayErrorKind::BadRequest);
    }

    #[tokio::test]
    async fn pq_state_fresh_burst_coalesces_ten_requests_into_one_upstream_call() {
        let transport = Arc::new(MockTransport::new().with_delay(Duration::from_millis(120)));
        *transport.pq_result.lock().unwrap() = Ok(GetMethodResult {
            exit_code: 0,
            stack: sample_pq_stack(12, -239),
            gas_used: None,
        });
        let state = Arc::new(RwLock::new(create_default_indexer_state(1_700_000_000)));
        let gw = Arc::new(
            TonReadGateway::with_test_limits(
                transport.clone(),
                TonNetwork::Mainnet,
                state,
                32,
                64,
            )
            .with_pq_state_min_fresh_age(Duration::from_millis(5)),
        );
        let target = TonAddress::new(0, [0xee; 32]).to_raw_string();
        let initial = gw.get_pq_state(&target, false).await.unwrap();
        assert_eq!(initial["initialized"], true);
        assert_eq!(transport.pq_calls.load(Ordering::SeqCst), 1);
        tokio::time::sleep(Duration::from_millis(15)).await;

        let mut handles = Vec::new();
        for _ in 0..10 {
            let gw = Arc::clone(&gw);
            let addr = target.clone();
            handles.push(tokio::spawn(async move { gw.get_pq_state(&addr, true).await }));
        }
        for handle in handles {
            let value = handle.await.unwrap().unwrap();
            assert_eq!(value["initialized"], true);
        }
        assert_eq!(
            transport.pq_calls.load(Ordering::SeqCst),
            2,
            "10 concurrent fresh=1 requests for one key must coalesce into 1 refresh"
        );
        let snap = gw.metrics_snapshot();
        assert_eq!(snap.pq_state.cache_misses, 2);
        assert!(snap.pq_state.coalesced_waits >= 9);
        assert_eq!(gw.available_upstream_permits(), 32);
    }

    #[tokio::test]
    async fn pq_state_zero_uninitialized_and_network_id_validation() {
        let transport = Arc::new(MockTransport::new());
        let state = Arc::new(RwLock::new(create_default_indexer_state(1_700_000_000)));
        let gw = TonReadGateway::new(transport.clone(), TonNetwork::Mainnet, state);

        // Valid 13-item all-zero uninitialized state (network_id 0) -> success
        // with all four zeroed slots and a 64-hex zero root.
        let zero_stack = vec![
            StackValue::Int(TonInt::from_u256(U256::ZERO)),
            StackValue::Int(TonInt::from_u256(U256::ZERO)),
            StackValue::int_u64(0),
            StackValue::int_i64(0),
            StackValue::Int(TonInt::from_u256(U256::ZERO)),
            StackValue::int_u64(0),
            StackValue::int_u64(0),
            StackValue::int_u64(0),
            StackValue::int_u64(0),
            StackValue::int_u64(0),
            StackValue::int_u64(0),
            StackValue::int_u64(0),
            StackValue::int_u64(0),
        ];
        *transport.pq_result.lock().unwrap() = Ok(GetMethodResult {
            exit_code: 0,
            stack: zero_stack,
            gas_used: None,
        });
        let zero_addr = TonAddress::new(0, [0xd1; 32]).to_raw_string();
        let v = gw.get_pq_state(&zero_addr, false).await.unwrap();
        assert_eq!(v["initialized"], false);
        assert_eq!(v["xmssRootHex"], "0".repeat(64));
        assert_eq!(v["xmssHeight"], 0);
        assert_eq!(v["networkId"], 0);
        let slots = v["slots"].as_array().unwrap();
        assert_eq!(slots.len(), 4);
        for (i, slot) in slots.iter().enumerate() {
            assert_eq!(slot["slot"], i);
            assert_eq!(slot["nextLeaf"], 0);
            assert_eq!(slot["bitmap"], "0x0000000000000000");
        }

        // Uninitialized state may carry the network's own network_id too.
        let mut uninit_own_net = vec![
            StackValue::Int(TonInt::from_u256(U256::ZERO)),
            StackValue::Int(TonInt::from_u256(U256::ZERO)),
            StackValue::int_u64(0),
            StackValue::int_i64(-239),
            StackValue::Int(TonInt::from_u256(U256::ZERO)),
        ];
        for _ in 0..8 {
            uninit_own_net.push(StackValue::int_u64(0));
        }
        *transport.pq_result.lock().unwrap() = Ok(GetMethodResult {
            exit_code: 0,
            stack: uninit_own_net,
            gas_used: None,
        });
        let own_net_addr = TonAddress::new(0, [0xd2; 32]).to_raw_string();
        let v = gw.get_pq_state(&own_net_addr, false).await.unwrap();
        assert_eq!(v["initialized"], false);
        assert_eq!(v["networkId"], -239);
        assert_eq!(v["slots"].as_array().unwrap().len(), 4);

        // Uninitialized state with an unrelated network_id -> Upstream.
        let mut wrong_uninit = vec![
            StackValue::Int(TonInt::from_u256(U256::ZERO)),
            StackValue::Int(TonInt::from_u256(U256::ZERO)),
            StackValue::int_u64(0),
            StackValue::int_i64(-3),
            StackValue::Int(TonInt::from_u256(U256::ZERO)),
        ];
        for _ in 0..8 {
            wrong_uninit.push(StackValue::int_u64(0));
        }
        *transport.pq_result.lock().unwrap() = Ok(GetMethodResult {
            exit_code: 0,
            stack: wrong_uninit,
            gas_used: None,
        });
        let wrong_uninit_addr = TonAddress::new(0, [0xd3; 32]).to_raw_string();
        let err = gw
            .get_pq_state(&wrong_uninit_addr, false)
            .await
            .unwrap_err();
        assert_eq!(err.kind(), GatewayErrorKind::Upstream);
        assert_eq!(err.message(), "ton_upstream_error");

        // Initialized state with mismatched network_id (-3 on Mainnet) -> Upstream.
        *transport.pq_result.lock().unwrap() = Ok(GetMethodResult {
            exit_code: 0,
            stack: sample_pq_stack(12, -3),
            gas_used: None,
        });
        let wrong_init_addr = TonAddress::new(0, [0xd4; 32]).to_raw_string();
        let err = gw
            .get_pq_state(&wrong_init_addr, false)
            .await
            .unwrap_err();
        assert_eq!(err.kind(), GatewayErrorKind::Upstream);
        assert_eq!(err.message(), "ton_upstream_error");
    }

    #[tokio::test]
    async fn pq_state_uninit_absent_and_unsupported_getter_semantics() {
        let transport = Arc::new(MockTransport::new());
        let state = Arc::new(RwLock::new(create_default_indexer_state(1_700_000_000)));
        let gw = TonReadGateway::new(transport.clone(), TonNetwork::Mainnet, state);

        // exit_code -13 + Merkle-proven absent account -> 200 initialized:false schema.
        let uninit_exit_addr = TonAddress::new(0, [0xe1; 32]).to_raw_string();
        *transport.pq_result.lock().unwrap() = Ok(GetMethodResult {
            exit_code: -13,
            stack: Vec::new(),
            gas_used: None,
        });
        *transport.active_result.lock().unwrap() = Ok(Some(false));
        let v = gw.get_pq_state(&uninit_exit_addr, false).await.unwrap();
        assert_eq!(v["initialized"], false);
        assert_eq!(v["xmssRootHex"], "0".repeat(64));
        assert_eq!(v["xmssHeight"], 0);
        assert_eq!(v["networkId"], 0);
        let slots = v["slots"].as_array().unwrap();
        assert_eq!(slots.len(), 4);
        for (i, slot) in slots.iter().enumerate() {
            assert_eq!(slot["slot"], i);
            assert_eq!(slot["nextLeaf"], 0);
            assert_eq!(slot["bitmap"], "0x0000000000000000");
        }
        assert_eq!(v["source"], "indexer");
        assert_eq!(v["network"], "mainnet");

        // transport error + absent account -> same 200 initialized:false.
        let err_addr = TonAddress::new(0, [0xe2; 32]).to_raw_string();
        *transport.pq_result.lock().unwrap() =
            Err(CoreError::RpcTransport("transient".to_string()));
        let err_v = gw.get_pq_state(&err_addr, false).await.unwrap();
        assert_eq!(err_v["initialized"], false);
        assert_eq!(err_v["xmssRootHex"], "0".repeat(64));
        assert_eq!(err_v["slots"].as_array().unwrap().len(), 4);

        // exit_code 11 (unknown method for Pool/Registry/Wallet) -> NotFound.
        let not_supported_addr = TonAddress::new(0, [0xe3; 32]).to_raw_string();
        *transport.pq_result.lock().unwrap() = Ok(GetMethodResult {
            exit_code: 11,
            stack: Vec::new(),
            gas_used: None,
        });
        let err = gw
            .get_pq_state(&not_supported_addr, false)
            .await
            .unwrap_err();
        assert_eq!(err.kind(), GatewayErrorKind::NotFound);
        assert_eq!(err.message(), "pq_state_not_supported");

        // active non-UserPosition contract (-13 + active true) -> NotFound.
        let active_addr = TonAddress::new(0, [0xe4; 32]).to_raw_string();
        *transport.pq_result.lock().unwrap() = Ok(GetMethodResult {
            exit_code: -13,
            stack: Vec::new(),
            gas_used: None,
        });
        *transport.active_result.lock().unwrap() = Ok(Some(true));
        let err = gw.get_pq_state(&active_addr, false).await.unwrap_err();
        assert_eq!(err.kind(), GatewayErrorKind::NotFound);
        assert_eq!(err.message(), "pq_state_not_supported");

        // active true on transport error remains fail-closed upstream.
        *transport.pq_result.lock().unwrap() =
            Err(CoreError::RpcTransport("transient".to_string()));
        let active_err_addr = TonAddress::new(0, [0xe5; 32]).to_raw_string();
        let err = gw.get_pq_state(&active_err_addr, false).await.unwrap_err();
        assert_eq!(err.kind(), GatewayErrorKind::Upstream);
        assert_eq!(err.message(), "ton_upstream_error");

        // failed get_account_active -> fail-closed upstream.
        *transport.pq_result.lock().unwrap() = Ok(GetMethodResult {
            exit_code: -13,
            stack: Vec::new(),
            gas_used: None,
        });
        *transport.active_result.lock().unwrap() =
            Err(CoreError::RpcTransport("active failed".to_string()));
        let active_fail_addr = TonAddress::new(0, [0xe6; 32]).to_raw_string();
        let err = gw
            .get_pq_state(&active_fail_addr, false)
            .await
            .unwrap_err();
        assert_eq!(err.kind(), GatewayErrorKind::Upstream);
    }

    #[tokio::test]
    async fn pq_state_exit_minus_256_account_activity_semantics() {
        let transport = Arc::new(MockTransport::new());
        let state = Arc::new(RwLock::new(create_default_indexer_state(1_700_000_000)));
        let gw = TonReadGateway::new(transport.clone(), TonNetwork::Mainnet, state);

        // exit_code -256 + Merkle-proven absent account -> 200 initialized:false schema.
        let absent_addr = TonAddress::new(0, [0xf1; 32]).to_raw_string();
        *transport.pq_result.lock().unwrap() = Ok(GetMethodResult {
            exit_code: -256,
            stack: Vec::new(),
            gas_used: None,
        });
        *transport.active_result.lock().unwrap() = Ok(Some(false));
        let v = gw.get_pq_state(&absent_addr, false).await.unwrap();
        assert_eq!(v["initialized"], false);
        assert_eq!(v["xmssRootHex"], "0".repeat(64));
        assert_eq!(v["xmssHeight"], 0);
        assert_eq!(v["networkId"], 0);
        let slots = v["slots"].as_array().unwrap();
        assert_eq!(slots.len(), 4);
        for (i, slot) in slots.iter().enumerate() {
            assert_eq!(slot["slot"], i);
            assert_eq!(slot["nextLeaf"], 0);
            assert_eq!(slot["bitmap"], "0x0000000000000000");
        }
        assert_eq!(v["source"], "indexer");
        assert_eq!(v["network"], "mainnet");

        // exit_code -256 + active true -> fail-closed 502 upstream, not treated
        // as uninitialized and not cached.
        let active_addr = TonAddress::new(0, [0xf2; 32]).to_raw_string();
        *transport.active_result.lock().unwrap() = Ok(Some(true));
        let err = gw.get_pq_state(&active_addr, false).await.unwrap_err();
        assert_eq!(err.kind(), GatewayErrorKind::Upstream);
        assert_eq!(err.message(), "ton_upstream_error");
        let active_calls_after_err = transport.active_calls.load(Ordering::SeqCst);
        let pq_calls_after_err = transport.pq_calls.load(Ordering::SeqCst);
        *transport.active_result.lock().unwrap() = Ok(Some(false));
        let v = gw.get_pq_state(&active_addr, false).await.unwrap();
        assert_eq!(v["initialized"], false);
        assert_eq!(
            transport.active_calls.load(Ordering::SeqCst),
            active_calls_after_err + 1,
            "fail-closed -256 active-true result must not be cached"
        );
        assert_eq!(
            transport.pq_calls.load(Ordering::SeqCst),
            pq_calls_after_err + 1,
            "fail-closed -256 active-true result must not be cached"
        );

        // exit_code -256 + active None -> fail-closed 502 upstream, not cached.
        let unknown_addr = TonAddress::new(0, [0xf3; 32]).to_raw_string();
        *transport.pq_result.lock().unwrap() = Ok(GetMethodResult {
            exit_code: -256,
            stack: Vec::new(),
            gas_used: None,
        });
        *transport.active_result.lock().unwrap() = Ok(None);
        let err = gw.get_pq_state(&unknown_addr, false).await.unwrap_err();
        assert_eq!(err.kind(), GatewayErrorKind::Upstream);
        assert_eq!(err.message(), "ton_upstream_error");
        let active_calls_after_none = transport.active_calls.load(Ordering::SeqCst);
        let pq_calls_after_none = transport.pq_calls.load(Ordering::SeqCst);
        *transport.active_result.lock().unwrap() = Ok(Some(false));
        let v = gw.get_pq_state(&unknown_addr, false).await.unwrap();
        assert_eq!(v["initialized"], false);
        assert_eq!(
            transport.active_calls.load(Ordering::SeqCst),
            active_calls_after_none + 1,
            "fail-closed -256 active-None result must not be cached"
        );
        assert_eq!(
            transport.pq_calls.load(Ordering::SeqCst),
            pq_calls_after_none + 1,
            "fail-closed -256 active-None result must not be cached"
        );
    }

    #[tokio::test]
    async fn coalesced_cache_bounds_entries_at_max() {
        let metrics = Arc::new(CacheMetrics::default());
        let semaphore = Arc::new(Semaphore::new(MAX_GATEWAY_CONCURRENT_UPSTREAM));
        let cache = CoalescedCache::<u64>::new(
            4,
            MAX_GATEWAY_INFLIGHT_PER_CACHE,
            Duration::from_secs(60),
            Some(semaphore),
            metrics,
        );
        for i in 0..9u64 {
            let v = cache
                .get_or_fetch(
                    format!("k{i}"),
                    None,
                    Duration::from_secs(1),
                    move || async move { Ok(i) },
                )
                .await
                .unwrap();
            assert_eq!(*v, i);
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
        assert!(cache.entry_count() <= 4);
    }

    #[tokio::test]
    async fn wallet_balances_allowlist_jw_cache_and_spoof_rejection() {
        let owner = TonAddress::new(0, [0x55; 32]);
        let usdt_master = TonAddress::parse_basechain(MAINNET_USDT_MASTER).unwrap();
        let usdt_jw = TonAddress::new(0, [0x66; 32]);

        let transport = Arc::new(MockTransport::new());
        transport.jw_addrs.lock().unwrap().insert(
            usdt_master,
            Ok(GetMethodResult {
                exit_code: 0,
                stack: vec![addr_slice(&usdt_jw)],
                gas_used: None,
            }),
        );
        transport.jw_data.lock().unwrap().insert(
            usdt_jw,
            Ok(GetMethodResult {
                exit_code: 0,
                stack: vec![
                    StackValue::int(12_500_000),
                    addr_slice(&owner),
                    addr_slice(&usdt_master),
                ],
                gas_used: None,
            }),
        );
        let state = Arc::new(RwLock::new(create_default_indexer_state(1_700_000_000)));
        let gw = TonReadGateway::new(transport.clone(), TonNetwork::Mainnet, state.clone());

        // Arbitrary user-supplied usdtMaster rejected with 400 and zero RPC calls.
        let evil_master = TonAddress::new(0, [0xde; 32]).to_raw_string();
        let err = gw
            .get_wallet_balances(
                &owner.to_raw_string(),
                WalletMasterQuery {
                    usdt_master: Some(evil_master.clone()),
                    ..Default::default()
                },
            )
            .await
            .unwrap_err();
        assert_eq!(err.kind(), GatewayErrorKind::BadRequest);
        assert_eq!(err.message(), "unrecognized_jetton_master");
        assert_eq!(transport.balance_calls.load(Ordering::SeqCst), 0);
        assert_eq!(transport.jw_addr_calls.load(Ordering::SeqCst), 0);

        // Canonical allowlisted lookup succeeds and caches jetton wallet addr.
        let res = gw
            .get_wallet_balances(&owner.to_raw_string(), WalletMasterQuery::default())
            .await
            .unwrap();
        assert_eq!(res["ton"], 2.5);
        assert_eq!(res["usdt"], 12.5);
        assert_eq!(res["tston"], 0.0);
        assert!(res.get("ston").is_none());
        assert!(res.get("jettonsUnavailable").is_none());
        assert_eq!(transport.jw_addr_calls.load(Ordering::SeqCst), 3);

        // Force fresh balance cache entry by expiring only wallet_balances_cache;
        // jetton_wallet_addr_cache MUST still hit for USDT (0 extra get_wallet_address).
        gw.wallet_balances_cache
            .inner
            .lock()
            .unwrap()
            .entries
            .clear();
        let res2 = gw
            .get_wallet_balances(&owner.to_raw_string(), WalletMasterQuery::default())
            .await
            .unwrap();
        assert_eq!(res2["usdt"], 12.5);
        // Only tsTON and STON (which had exit_code=-13 and were not cached) re-query.
        assert_eq!(transport.jw_addr_calls.load(Ordering::SeqCst), 5);
        assert_eq!(transport.jw_data_calls.load(Ordering::SeqCst), 2);

        // Owner/master spoofing in get_wallet_data is rejected with jettonsUnavailable=true.
        gw.wallet_balances_cache
            .inner
            .lock()
            .unwrap()
            .entries
            .clear();
        transport.jw_data.lock().unwrap().insert(
            usdt_jw,
            Ok(GetMethodResult {
                exit_code: 0,
                stack: vec![
                    StackValue::int(999_000_000),
                    addr_slice(&TonAddress::new(0, [0x77; 32])), // spoofed owner
                    addr_slice(&usdt_master),
                ],
                gas_used: None,
            }),
        );
        let spoofed = gw
            .get_wallet_balances(&owner.to_raw_string(), WalletMasterQuery::default())
            .await
            .unwrap();
        assert_eq!(spoofed["usdt"], 0.0);
        assert_eq!(spoofed["jettonsUnavailable"], true);

        // Testnet mode must NOT allow hardcoded mainnet defaults.
        let testnet_gw = TonReadGateway::new(transport.clone(), TonNetwork::Testnet, state);
        let err = testnet_gw
            .get_wallet_balances(
                &owner.to_raw_string(),
                WalletMasterQuery {
                    usdt_master: Some(MAINNET_USDT_MASTER.to_string()),
                    ..Default::default()
                },
            )
            .await
            .unwrap_err();
        assert_eq!(err.kind(), GatewayErrorKind::BadRequest);
        assert_eq!(err.message(), "unrecognized_jetton_master");
    }

    #[tokio::test]
    async fn market_activity_decodes_direct_and_tep74_skips_system_and_limits() {
        let pool = TonAddress::new(0, [0x10; 32]);
        let human = TonAddress::new(0, [0x44; 32]);
        let usdt_master = TonAddress::parse_basechain(MAINNET_USDT_MASTER).unwrap();
        let pool_usdt_jw = TonAddress::new(0, [0x45; 32]);

        // Tx 1: TEP-74 transfer_notification wrapping Supply (0xae200001) with 1,250.5 USDT.
        let fwd_supply = CellBuilder::new()
            .store_uint_u64(0xae20_0001, 32)
            .unwrap()
            .store_uint_u64(7, 64)
            .unwrap()
            .build()
            .unwrap();
        let notif_boc = CellBuilder::new()
            .store_uint_u64(u64::from(OP_JETTON_TRANSFER_NOTIFICATION), 32)
            .unwrap()
            .store_uint_u64(1, 64)
            .unwrap()
            .store_coins(1_250_500_000)
            .unwrap()
            .store_address(&human)
            .unwrap()
            .store_bit(true)
            .unwrap()
            .store_ref(fwd_supply)
            .unwrap()
            .build()
            .unwrap()
            .to_boc();

        // Tx 2: Direct Borrow request + outbound Jetton transfer hint.
        let borrow_boc = CellBuilder::new()
            .store_uint_u64(u64::from(OP_BRW_REQ), 32)
            .unwrap()
            .store_uint_u64(2, 64)
            .unwrap()
            .store_bytes(&human.hash)
            .unwrap()
            .build()
            .unwrap()
            .to_boc();
        let transfer_out_boc = CellBuilder::new()
            .store_uint_u64(u64::from(OP_JETTON_TRANSFER), 32)
            .unwrap()
            .store_uint_u64(2, 64)
            .unwrap()
            .store_coins(500_000_000)
            .unwrap()
            .store_address(&human)
            .unwrap()
            .build()
            .unwrap()
            .to_boc();

        // Tx 3: System oracle push (must be skipped).
        let oracle_boc = CellBuilder::new()
            .store_uint_u64(0xae30_0006, 32)
            .unwrap()
            .store_uint_u64(99, 64)
            .unwrap()
            .build()
            .unwrap()
            .to_boc();

        let transport = Arc::new(MockTransport::new());
        transport.jw_addrs.lock().unwrap().insert(
            usdt_master,
            Ok(GetMethodResult {
                exit_code: 0,
                stack: vec![addr_slice(&pool_usdt_jw)],
                gas_used: None,
            }),
        );
        *transport.txs.lock().unwrap() = Ok(vec![
            TonTransaction {
                account: pool,
                lt: 100,
                hash: "aa".repeat(32),
                now: 1_700_000_100,
                in_msg: Some(TonMessage {
                    source: Some(pool_usdt_jw),
                    destination: Some(pool),
                    body_boc: notif_boc,
                    created_lt: 99,
                }),
                out_msgs: Vec::new(),
                success: true,
                aborted: false,
            },
            TonTransaction {
                account: pool,
                lt: 200,
                hash: "bb".repeat(32),
                now: 1_700_000_200,
                in_msg: Some(TonMessage {
                    source: Some(TonAddress::new(0, [0x98; 32])),
                    destination: Some(pool),
                    body_boc: borrow_boc,
                    created_lt: 199,
                }),
                out_msgs: vec![TonMessage {
                    source: Some(pool),
                    destination: Some(TonAddress::new(0, [0x97; 32])),
                    body_boc: transfer_out_boc,
                    created_lt: 201,
                }],
                success: true,
                aborted: false,
            },
            TonTransaction {
                account: pool,
                lt: 300,
                hash: "cc".repeat(32),
                now: 1_700_000_300,
                in_msg: Some(TonMessage {
                    source: Some(TonAddress::new(0, [0x96; 32])),
                    destination: Some(pool),
                    body_boc: oracle_boc,
                    created_lt: 299,
                }),
                out_msgs: Vec::new(),
                success: true,
                aborted: false,
            },
        ]);

        let state = state_with_registry_pool(pool);
        {
            let mut locked = state.write().unwrap();
            locked.markets[0].loan_jetton_master = Some(MAINNET_USDT_MASTER.to_string());
        }
        let gw = TonReadGateway::new(transport.clone(), TonNetwork::Testnet, state);

        let full = gw.get_market_activity(0, 12).await.unwrap();
        assert_eq!(full["marketId"], 0);
        assert_eq!(full["network"], "testnet");
        assert_eq!(full["source"], "indexer");
        assert_eq!(full["rawEventCount"], 3);
        let entries = full["entries"].as_array().unwrap();
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0]["actionLabel"], "Borrow");
        assert_eq!(entries[0]["direction"], "outflow");
        assert_eq!(entries[0]["amountText"], "500 USDT");
        assert_eq!(entries[0]["actorAddress"], human.to_raw_string());
        assert!(entries[0]["explorerUrl"]
            .as_str()
            .unwrap()
            .starts_with("https://testnet.tonviewer.com/transaction/"));
        assert_eq!(entries[1]["actionLabel"], "Supply");
        assert_eq!(entries[1]["direction"], "inflow");
        assert_eq!(entries[1]["amountText"], "1,250.5 USDT");
        assert_eq!(entries[1]["actorAddress"], human.to_raw_string());

        // Different limit shares the same cache entry (still 1 upstream call).
        let limited = gw.get_market_activity(0, 1).await.unwrap();
        assert_eq!(limited["entries"].as_array().unwrap().len(), 1);
        assert_eq!(transport.tx_calls.load(Ordering::SeqCst), 1);

        // Unknown market -> NotFound.
        let err = gw.get_market_activity(99, 12).await.unwrap_err();
        assert_eq!(err.kind(), GatewayErrorKind::NotFound);
        assert_eq!(err.message(), "market_not_found");
    }

    #[tokio::test]
    async fn market_activity_rendered_variants_are_bounded_and_exact_across_limit_sweep() {
        let pool = TonAddress::new(0, [0x10; 32]);
        let human = TonAddress::new(0, [0x44; 32]);
        let borrow_boc = CellBuilder::new()
            .store_uint_u64(u64::from(OP_BRW_REQ), 32)
            .unwrap()
            .store_uint_u64(2, 64)
            .unwrap()
            .store_bytes(&human.hash)
            .unwrap()
            .build()
            .unwrap()
            .to_boc();

        let txs: Vec<TonTransaction> = (0..MARKET_ACTIVITY_FETCH_LIMIT as u64)
            .map(|i| TonTransaction {
                account: pool,
                lt: 1_000 + i,
                hash: format!("{:064x}", i + 1),
                now: 1_700_000_000 + i as u32,
                in_msg: Some(TonMessage {
                    source: Some(human),
                    destination: Some(pool),
                    body_boc: borrow_boc.clone(),
                    created_lt: 999 + i,
                }),
                out_msgs: Vec::new(),
                success: true,
                aborted: false,
            })
            .collect();

        let transport = Arc::new(MockTransport::new());
        *transport.txs.lock().unwrap() = Ok(txs);
        let state = state_with_registry_pool(pool);
        let pool_raw = pool.to_raw_string();
        let gw = TonReadGateway::new(transport.clone(), TonNetwork::Testnet, state);

        let full = gw
            .get_market_activity(0, MARKET_ACTIVITY_FETCH_LIMIT)
            .await
            .unwrap();
        let expected_entries = full["entries"].as_array().unwrap().clone();
        assert_eq!(expected_entries.len(), MARKET_ACTIVITY_FETCH_LIMIT);
        assert_eq!(full["rawEventCount"], MARKET_ACTIVITY_FETCH_LIMIT);

        for limit in 1..=MARKET_ACTIVITY_FETCH_LIMIT {
            let res = gw.get_market_activity(0, limit).await.unwrap();
            assert_eq!(res["marketId"], 0);
            assert_eq!(res["poolAddress"], pool_raw.as_str());
            assert_eq!(res["network"], "testnet");
            assert_eq!(res["source"], "indexer");
            assert_eq!(res["rawEventCount"], MARKET_ACTIVITY_FETCH_LIMIT);
            assert_eq!(res["pagesFetched"], 1);
            let entries = res["entries"].as_array().unwrap();
            assert_eq!(entries.len(), limit, "limit={limit}");
            assert_eq!(entries, &expected_entries[..limit], "limit={limit}");

            let cached = {
                let inner = gw
                    .market_activity_cache
                    .inner
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                inner
                    .entries
                    .get(&0)
                    .map(|entry| Arc::clone(&entry.value))
                    .unwrap()
            };
            let rendered = cached
                .rendered
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            assert!(
                rendered.len() <= MAX_RENDERED_ACTIVITY_VARIANTS,
                "limit={limit} rendered variants={}",
                rendered.len()
            );
            assert_eq!(rendered.order.len(), rendered.values.len());
            assert!(rendered
                .order
                .iter()
                .all(|variant| rendered.values.contains_key(variant)));
        }

        let final_rendered = {
            let inner = gw
                .market_activity_cache
                .inner
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            let cached = inner
                .entries
                .get(&0)
                .map(|entry| Arc::clone(&entry.value))
                .unwrap();
            let rendered = cached
                .rendered
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            (rendered.values.len(), rendered.order.len())
        };
        assert_eq!(
            final_rendered,
            (
                MAX_RENDERED_ACTIVITY_VARIANTS,
                MAX_RENDERED_ACTIVITY_VARIANTS
            )
        );

        let hot = gw.get_market_activity(0, 12).await.unwrap();
        assert_eq!(hot["entries"].as_array().unwrap(), &expected_entries[..12]);
        assert_eq!(transport.tx_calls.load(Ordering::SeqCst), 1);
        let snap = gw.metrics_snapshot();
        assert_eq!(snap.market_activity.cache_misses, 1);
        assert_eq!(
            snap.market_activity.cache_hits,
            MARKET_ACTIVITY_FETCH_LIMIT as u64 + 1
        );
    }

    #[tokio::test]
    async fn market_activity_rejects_spoofed_notifications_and_failed_or_aborted_txs() {
        let pool = TonAddress::new(0, [0x10; 32]);
        let human = TonAddress::new(0, [0x44; 32]);
        let attacker = TonAddress::new(0, [0x66; 32]);
        let usdt_master = TonAddress::parse_basechain(MAINNET_USDT_MASTER).unwrap();
        let pool_usdt_jw = TonAddress::new(0, [0x45; 32]);

        let fwd_supply = CellBuilder::new()
            .store_uint_u64(0xae20_0001, 32)
            .unwrap()
            .store_uint_u64(7, 64)
            .unwrap()
            .build()
            .unwrap();
        let notif_boc = CellBuilder::new()
            .store_uint_u64(u64::from(OP_JETTON_TRANSFER_NOTIFICATION), 32)
            .unwrap()
            .store_uint_u64(1, 64)
            .unwrap()
            .store_coins(2_000_000)
            .unwrap()
            .store_address(&human)
            .unwrap()
            .store_bit(true)
            .unwrap()
            .store_ref(fwd_supply)
            .unwrap()
            .build()
            .unwrap()
            .to_boc();
        let borrow_boc = CellBuilder::new()
            .store_uint_u64(u64::from(OP_BRW_REQ), 32)
            .unwrap()
            .store_uint_u64(2, 64)
            .unwrap()
            .store_bytes(&human.hash)
            .unwrap()
            .build()
            .unwrap()
            .to_boc();

        let transport = Arc::new(MockTransport::new());
        transport.jw_addrs.lock().unwrap().insert(
            usdt_master,
            Ok(GetMethodResult {
                exit_code: 0,
                stack: vec![addr_slice(&pool_usdt_jw)],
                gas_used: None,
            }),
        );
        let tx = |lt: u64,
                  hash: &str,
                  source: TonAddress,
                  body: Vec<u8>,
                  success: bool,
                  aborted: bool| TonTransaction {
            account: pool,
            lt,
            hash: hash.to_string(),
            now: 1_700_000_000 + lt as u32,
            in_msg: Some(TonMessage {
                source: Some(source),
                destination: Some(pool),
                body_boc: body,
                created_lt: lt.saturating_sub(1),
            }),
            out_msgs: Vec::new(),
            success,
            aborted,
        };
        *transport.txs.lock().unwrap() = Ok(vec![
            // Spoofed notification from an attacker address -> ignored.
            tx(100, &"11".repeat(32), attacker, notif_boc.clone(), true, false),
            // Failed and aborted direct ops -> ignored.
            tx(200, &"22".repeat(32), human, borrow_boc.clone(), false, false),
            tx(300, &"33".repeat(32), human, borrow_boc, true, true),
            // Authenticated notification from the pool's verified USDT wallet.
            tx(400, &"44".repeat(32), pool_usdt_jw, notif_boc, true, false),
        ]);
        let state = state_with_registry_pool(pool);
        {
            let mut locked = state.write().unwrap();
            locked.markets[0].loan_jetton_master = Some(MAINNET_USDT_MASTER.to_string());
        }
        let gw = TonReadGateway::new(transport.clone(), TonNetwork::Testnet, state);
        let res = gw.get_market_activity(0, 12).await.unwrap();
        assert_eq!(res["rawEventCount"], 4);
        let entries = res["entries"].as_array().unwrap();
        assert_eq!(entries.len(), 1, "entries: {entries:?}");
        assert_eq!(entries[0]["actionLabel"], "Supply");
        assert_eq!(entries[0]["success"], true);
        assert_eq!(entries[0]["actorAddress"], human.to_raw_string());
        assert_eq!(entries[0]["txHash"], "44".repeat(32));
        assert_eq!(gw.metrics_snapshot().market_activity.cache_misses, 1);
    }

    #[tokio::test]
    async fn coalesced_cache_enforces_inflight_and_semaphore_caps_and_recovers() {
        use tokio::sync::oneshot;

        // Case 1: per-cache max_inflight saturation.
        let cache = Arc::new(CoalescedCache::<u64>::new(
            8,
            1,
            Duration::from_secs(60),
            Some(Arc::new(Semaphore::new(4))),
            Arc::new(CacheMetrics::default()),
        ));
        let spawns = Arc::new(AtomicUsize::new(0));
        let (started_tx, started_rx) = oneshot::channel();
        let (release_tx, release_rx) = oneshot::channel();
        let c1 = Arc::clone(&cache);
        let s1 = Arc::clone(&spawns);
        let task = tokio::spawn(async move {
            c1.get_or_fetch(
                "a".to_string(),
                None,
                Duration::from_secs(5),
                move || async move {
                    s1.fetch_add(1, Ordering::SeqCst);
                    let _ = started_tx.send(());
                    let _ = release_rx.await;
                    Ok(1u64)
                },
            )
            .await
        });
        started_rx.await.unwrap();
        let s2 = Arc::clone(&spawns);
        let err = cache
            .get_or_fetch(
                "b".to_string(),
                None,
                Duration::from_secs(5),
                move || async move {
                    s2.fetch_add(1, Ordering::SeqCst);
                    Ok(2u64)
                },
            )
            .await
            .unwrap_err();
        assert_eq!(err.kind(), GatewayErrorKind::Overloaded);
        assert_eq!(err.message(), "ton_gateway_overloaded");
        assert_eq!(spawns.load(Ordering::SeqCst), 1);
        assert_eq!(cache.inflight_count(), 1);
        release_tx.send(()).unwrap();
        assert_eq!(*task.await.unwrap().unwrap(), 1);
        assert_eq!(cache.inflight_count(), 0);
        let recovered = cache
            .get_or_fetch(
                "b".to_string(),
                None,
                Duration::from_secs(5),
                move || async move { Ok(2u64) },
            )
            .await
            .unwrap();
        assert_eq!(*recovered, 2);
        assert_eq!(spawns.load(Ordering::SeqCst), 1);

        // Case 2: global upstream semaphore saturation (max_inflight ample).
        let cache = Arc::new(CoalescedCache::<u64>::new(
            8,
            8,
            Duration::from_secs(60),
            Some(Arc::new(Semaphore::new(1))),
            Arc::new(CacheMetrics::default()),
        ));
        let spawns = Arc::new(AtomicUsize::new(0));
        let (started_tx, started_rx) = oneshot::channel();
        let (release_tx, release_rx) = oneshot::channel();
        let c1 = Arc::clone(&cache);
        let s1 = Arc::clone(&spawns);
        let task = tokio::spawn(async move {
            c1.get_or_fetch(
                "x".to_string(),
                None,
                Duration::from_secs(5),
                move || async move {
                    s1.fetch_add(1, Ordering::SeqCst);
                    let _ = started_tx.send(());
                    let _ = release_rx.await;
                    Ok(10u64)
                },
            )
            .await
        });
        started_rx.await.unwrap();
        let s2 = Arc::clone(&spawns);
        let err = cache
            .get_or_fetch(
                "y".to_string(),
                None,
                Duration::from_secs(5),
                move || async move {
                    s2.fetch_add(1, Ordering::SeqCst);
                    Ok(20u64)
                },
            )
            .await
            .unwrap_err();
        assert_eq!(err.kind(), GatewayErrorKind::Overloaded);
        assert_eq!(spawns.load(Ordering::SeqCst), 1);
        assert_eq!(cache.inflight_count(), 1);
        release_tx.send(()).unwrap();
        assert_eq!(*task.await.unwrap().unwrap(), 10);
        assert_eq!(cache.inflight_count(), 0);
        let recovered = cache
            .get_or_fetch(
                "y".to_string(),
                None,
                Duration::from_secs(5),
                move || async move { Ok(20u64) },
            )
            .await
            .unwrap();
        assert_eq!(*recovered, 20);
        assert_eq!(spawns.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn fresh_bypass_does_not_coalesce_onto_older_inflight_fetch() {
        use tokio::sync::oneshot;

        let cache = Arc::new(CoalescedCache::<u64>::new(
            8,
            8,
            Duration::from_secs(60),
            Some(Arc::new(Semaphore::new(8))),
            Arc::new(CacheMetrics::default()),
        ));
        let (started_tx, started_rx) = oneshot::channel();
        let (release_tx, release_rx) = oneshot::channel();
        let c1 = Arc::clone(&cache);
        // Older in-flight normal fetch on the base key.
        let older = tokio::spawn(async move {
            c1.get_or_fetch(
                "k".to_string(),
                None,
                Duration::from_secs(5),
                move || async move {
                    let _ = started_tx.send(());
                    let _ = release_rx.await;
                    Ok(11u64)
                },
            )
            .await
        });
        started_rx.await.unwrap();
        // Seed a valid-but-aged cache entry so the next caller is a fresh
        // bypass while the older base-key flight is still in flight.
        {
            let mut inner = cache.inner.lock().unwrap();
            inner.entries.insert(
                "k".to_string(),
                CacheEntry {
                    value: Arc::new(1u64),
                    inserted_at: Instant::now() - Duration::from_millis(20),
                    expires_at: Instant::now() + Duration::from_secs(60),
                    flight_generation: 0,
                },
            );
        }
        let fresh = tokio::time::timeout(
            Duration::from_millis(250),
            cache.get_or_fetch(
                "k".to_string(),
                Some(Duration::from_millis(5)),
                Duration::from_secs(5),
                move || async move { Ok(22u64) },
            ),
        )
        .await
        .expect("fresh bypass must not wait on older in-flight fetch")
        .unwrap();
        assert_eq!(*fresh, 22);
        release_tx.send(()).unwrap();
        assert_eq!(*older.await.unwrap().unwrap(), 11);
        assert_eq!(cache.inflight_count(), 0);
        // Fresh generation-2 value must survive the stale generation-1 write.
        let cached = cache
            .get_or_fetch(
                "k".to_string(),
                None,
                Duration::from_secs(5),
                move || async move { Ok(999u64) },
            )
            .await
            .unwrap();
        assert_eq!(*cached, 22);
    }

    #[tokio::test]
    async fn wallet_balances_fresh_cooldown_and_explicit_slot_cache_key() {
        let owner = TonAddress::new(0, [0x55; 32]);
        let transport = Arc::new(MockTransport::new());
        *transport.balance_result.lock().unwrap() = Ok(Some(2_000_000_000));
        let state = Arc::new(RwLock::new(create_default_indexer_state(1_700_000_000)));
        let gw = TonReadGateway::new(transport.clone(), TonNetwork::Mainnet, state)
            .with_wallet_balances_min_fresh_age(Duration::from_millis(500));

        let default_query = WalletMasterQuery::default();
        let first = gw
            .get_wallet_balances(&owner.to_raw_string(), default_query.clone())
            .await
            .unwrap();
        assert_eq!(first["ton"], 2.0);
        assert!(first.get("ston").is_none());
        assert_eq!(transport.balance_calls.load(Ordering::SeqCst), 1);

        // Explicit canonical USDT master keeps the same fixed-slot cache key.
        let usdt_query = WalletMasterQuery {
            usdt_master: Some(MAINNET_USDT_MASTER.to_string()),
            ..Default::default()
        };
        gw.get_wallet_balances(&owner.to_raw_string(), usdt_query)
            .await
            .unwrap();
        assert_eq!(transport.balance_calls.load(Ordering::SeqCst), 1);

        // Immediate fresh=1 (< min_age) is served from cache.
        let fresh_query = WalletMasterQuery {
            fresh: true,
            ..Default::default()
        };
        gw.get_wallet_balances(&owner.to_raw_string(), fresh_query.clone())
            .await
            .unwrap();
        assert_eq!(transport.balance_calls.load(Ordering::SeqCst), 1);

        // Explicit STON changes the key (explicit flag) and forces a fetch.
        let ston_explicit = WalletMasterQuery {
            ston_master: Some(MAINNET_STON_MASTER.to_string()),
            ..Default::default()
        };
        let res = gw
            .get_wallet_balances(&owner.to_raw_string(), ston_explicit)
            .await
            .unwrap();
        assert_eq!(res["ston"], 0.0);
        assert_eq!(transport.balance_calls.load(Ordering::SeqCst), 2);

        // After min_age, fresh=1 bypasses the cached entry and refetches.
        tokio::time::sleep(Duration::from_millis(550)).await;
        gw.get_wallet_balances(&owner.to_raw_string(), fresh_query)
            .await
            .unwrap();
        assert_eq!(transport.balance_calls.load(Ordering::SeqCst), 3);

        let snap = gw.metrics_snapshot();
        assert_eq!(snap.wallet_balances.cache_misses, 3);
        assert_eq!(snap.wallet_balances.cache_hits, 2);
        assert_eq!(snap.pq_state, CacheMetricsSnapshot::default());
    }

    #[tokio::test]
    async fn testnet_configured_jetton_masters_are_allowlisted_before_market_state() {
        let owner = TonAddress::new(0, [0x55; 32]);
        let usdt_master = TonAddress::parse_basechain(MAINNET_USDT_MASTER).unwrap();
        let tston_master = TonAddress::parse_basechain(MAINNET_TSTON_MASTER).unwrap();
        let usdt_jw = TonAddress::new(0, [0x61; 32]);
        let tston_jw = TonAddress::new(0, [0x62; 32]);

        let transport = Arc::new(MockTransport::new());
        {
            let mut addrs = transport.jw_addrs.lock().unwrap();
            addrs.insert(
                usdt_master,
                Ok(GetMethodResult {
                    exit_code: 0,
                    stack: vec![addr_slice(&usdt_jw)],
                    gas_used: None,
                }),
            );
            addrs.insert(
                tston_master,
                Ok(GetMethodResult {
                    exit_code: 0,
                    stack: vec![addr_slice(&tston_jw)],
                    gas_used: None,
                }),
            );
        }
        {
            let mut data = transport.jw_data.lock().unwrap();
            data.insert(
                usdt_jw,
                Ok(GetMethodResult {
                    exit_code: 0,
                    stack: vec![
                        StackValue::int(5_000_000),
                        addr_slice(&owner),
                        addr_slice(&usdt_master),
                    ],
                    gas_used: None,
                }),
            );
            data.insert(
                tston_jw,
                Ok(GetMethodResult {
                    exit_code: 0,
                    stack: vec![
                        StackValue::int(9_000_000_000),
                        addr_slice(&owner),
                        addr_slice(&tston_master),
                    ],
                    gas_used: None,
                }),
            );
        }
        let state = Arc::new(RwLock::new(create_default_indexer_state(1_700_000_000)));
        let gw = TonReadGateway::new(transport.clone(), TonNetwork::Testnet, state)
            .with_configured_jetton_masters(Some(usdt_master), Some(tston_master));
        let res = gw
            .get_wallet_balances(&owner.to_raw_string(), WalletMasterQuery::default())
            .await
            .unwrap();
        assert_eq!(res["usdt"], 5.0);
        assert_eq!(res["tston"], 9.0);
        assert_eq!(res["ton"], 2.5);
        assert!(res.get("jettonsUnavailable").is_none());

        // Overlapping configured masters across different symbols are kept
        // disjoint: the second symbol's override is rejected, not ambiguous.
        let state2 = Arc::new(RwLock::new(create_default_indexer_state(1_700_000_000)));
        let overlapping = TonReadGateway::new(transport, TonNetwork::Testnet, state2)
            .with_configured_jetton_masters(Some(usdt_master), Some(usdt_master));
        let err = overlapping
            .get_wallet_balances(
                &owner.to_raw_string(),
                WalletMasterQuery {
                    tston_master: Some(usdt_master.to_raw_string()),
                    ..Default::default()
                },
            )
            .await
            .unwrap_err();
        assert_eq!(err.kind(), GatewayErrorKind::BadRequest);
        assert_eq!(err.message(), "unrecognized_jetton_master");
    }

    #[tokio::test]
    async fn gateway_metrics_split_per_cache_and_count_upstream_error_once() {
        let owner = TonAddress::new(0, [0x55; 32]);
        let usdt_master = TonAddress::parse_basechain(MAINNET_USDT_MASTER).unwrap();
        let transport = Arc::new(MockTransport::new());
        transport.jw_addrs.lock().unwrap().insert(
            usdt_master,
            Err(CoreError::RpcTransport("simulated jw failure".to_string())),
        );
        let state = Arc::new(RwLock::new(create_default_indexer_state(1_700_000_000)));
        let gw = TonReadGateway::new(transport, TonNetwork::Mainnet, state);
        let res = gw
            .get_wallet_balances(&owner.to_raw_string(), WalletMasterQuery::default())
            .await
            .unwrap();
        assert_eq!(res["jettonsUnavailable"], true);
        let snap = gw.metrics_snapshot();
        assert_eq!(snap.wallet_balances.cache_misses, 1);
        assert_eq!(snap.wallet_balances.upstream_errors, 0);
        assert_eq!(snap.jetton_wallet_addr.upstream_errors, 1);
        assert_eq!(snap.upstream_errors, 1);
        assert_eq!(
            snap.pq_state.cache_misses + snap.market_activity.cache_misses,
            0
        );
    }

    #[tokio::test]
    async fn fresh_bypass_stale_completion_cannot_overwrite_newer_cached_entry() {
        use tokio::sync::oneshot;

        let cache = Arc::new(CoalescedCache::<u64>::new(
            8,
            8,
            Duration::from_secs(60),
            Some(Arc::new(Semaphore::new(8))),
            Arc::new(CacheMetrics::default()),
        ));
        let initial = cache
            .get_or_fetch(
                "k".to_string(),
                None,
                Duration::from_secs(5),
                move || async move { Ok(1u64) },
            )
            .await
            .unwrap();
        assert_eq!(*initial, 1);
        {
            let mut inner = cache.inner.lock().unwrap();
            let entry = inner.entries.get_mut("k").unwrap();
            entry.inserted_at = Instant::now() - Duration::from_millis(20);
        }

        let (started_tx, started_rx) = oneshot::channel();
        let (release_tx, release_rx) = oneshot::channel();
        let c1 = Arc::clone(&cache);
        let older = tokio::spawn(async move {
            c1.get_or_fetch(
                "k".to_string(),
                Some(Duration::from_millis(5)),
                Duration::from_secs(5),
                move || async move {
                    let _ = started_tx.send(());
                    let _ = release_rx.await;
                    Ok(11u64)
                },
            )
            .await
        });
        started_rx.await.unwrap();

        // Expire the cached entry so a newer normal flight can start on the
        // base key (concurrent fresh bypasses now coalesce on fresh\0key).
        {
            let mut inner = cache.inner.lock().unwrap();
            inner.entries.get_mut("k").unwrap().expires_at =
                Instant::now() - Duration::from_millis(1);
        }
        let newer = cache
            .get_or_fetch(
                "k".to_string(),
                None,
                Duration::from_secs(5),
                move || async move { Ok(22u64) },
            )
            .await
            .unwrap();
        assert_eq!(*newer, 22);

        // The older generation-2 flight completes after the newer generation-3
        // flight; it must not overwrite the newer cached entry.
        release_tx.send(()).unwrap();
        assert_eq!(*older.await.unwrap().unwrap(), 11);
        assert_eq!(cache.inflight_count(), 0);

        let cached = cache
            .get_or_fetch(
                "k".to_string(),
                None,
                Duration::from_secs(5),
                move || async move { Ok(999u64) },
            )
            .await
            .unwrap();
        assert_eq!(*cached, 22);
    }

    #[tokio::test]
    async fn market_activity_survives_wallet_resolution_error_and_excludes_notification() {
        let pool = TonAddress::new(0, [0x10; 32]);
        let human = TonAddress::new(0, [0x44; 32]);
        let attacker = TonAddress::new(0, [0x66; 32]);
        let usdt_master = TonAddress::parse_basechain(MAINNET_USDT_MASTER).unwrap();

        let fwd_supply = CellBuilder::new()
            .store_uint_u64(0xae20_0001, 32)
            .unwrap()
            .store_uint_u64(7, 64)
            .unwrap()
            .build()
            .unwrap();
        let notif_boc = CellBuilder::new()
            .store_uint_u64(u64::from(OP_JETTON_TRANSFER_NOTIFICATION), 32)
            .unwrap()
            .store_uint_u64(1, 64)
            .unwrap()
            .store_coins(2_000_000)
            .unwrap()
            .store_address(&human)
            .unwrap()
            .store_bit(true)
            .unwrap()
            .store_ref(fwd_supply)
            .unwrap()
            .build()
            .unwrap()
            .to_boc();
        let borrow_boc = CellBuilder::new()
            .store_uint_u64(u64::from(OP_BRW_REQ), 32)
            .unwrap()
            .store_uint_u64(2, 64)
            .unwrap()
            .store_bytes(&human.hash)
            .unwrap()
            .build()
            .unwrap()
            .to_boc();

        let transport = Arc::new(MockTransport::new());
        transport.jw_addrs.lock().unwrap().insert(
            usdt_master,
            Err(CoreError::RpcTransport(
                "simulated get_wallet_address failure".to_string(),
            )),
        );
        *transport.txs.lock().unwrap() = Ok(vec![
            TonTransaction {
                account: pool,
                lt: 100,
                hash: "aa".repeat(32),
                now: 1_700_000_100,
                in_msg: Some(TonMessage {
                    source: Some(attacker),
                    destination: Some(pool),
                    body_boc: notif_boc,
                    created_lt: 99,
                }),
                out_msgs: Vec::new(),
                success: true,
                aborted: false,
            },
            TonTransaction {
                account: pool,
                lt: 200,
                hash: "bb".repeat(32),
                now: 1_700_000_200,
                in_msg: Some(TonMessage {
                    source: Some(human),
                    destination: Some(pool),
                    body_boc: borrow_boc,
                    created_lt: 199,
                }),
                out_msgs: Vec::new(),
                success: true,
                aborted: false,
            },
        ]);
        let state = state_with_registry_pool(pool);
        {
            let mut locked = state.write().unwrap();
            locked.markets[0].loan_jetton_master = Some(MAINNET_USDT_MASTER.to_string());
        }
        let gw = TonReadGateway::new(transport.clone(), TonNetwork::Testnet, state);

        let res = gw.get_market_activity(0, 12).await.unwrap();
        assert_eq!(res["rawEventCount"], 2);
        let entries = res["entries"].as_array().unwrap();
        assert_eq!(entries.len(), 1, "entries: {entries:?}");
        assert_eq!(entries[0]["actionLabel"], "Borrow");
        assert_eq!(entries[0]["actorAddress"], human.to_raw_string());
        assert_eq!(entries[0]["txHash"], "bb".repeat(32));
        assert_eq!(transport.jw_addr_calls.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn nested_jetton_cache_does_not_double_charge_upstream_semaphore() {
        let owner = TonAddress::new(0, [0x55; 32]);
        let owner2 = TonAddress::new(0, [0x56; 32]);
        let pool = TonAddress::new(0, [0x10; 32]);
        let human = TonAddress::new(0, [0x44; 32]);
        let usdt_master = TonAddress::parse_basechain(MAINNET_USDT_MASTER).unwrap();
        let usdt_jw = TonAddress::new(0, [0x66; 32]);

        let transport = Arc::new(MockTransport::new().with_delay(Duration::from_millis(150)));
        transport.jw_addrs.lock().unwrap().insert(
            usdt_master,
            Ok(GetMethodResult {
                exit_code: 0,
                stack: vec![addr_slice(&usdt_jw)],
                gas_used: None,
            }),
        );
        transport.jw_data.lock().unwrap().insert(
            usdt_jw,
            Ok(GetMethodResult {
                exit_code: 0,
                stack: vec![
                    StackValue::int(12_500_000),
                    addr_slice(&owner),
                    addr_slice(&usdt_master),
                ],
                gas_used: None,
            }),
        );
        let borrow_boc = CellBuilder::new()
            .store_uint_u64(u64::from(OP_BRW_REQ), 32)
            .unwrap()
            .store_uint_u64(2, 64)
            .unwrap()
            .store_bytes(&human.hash)
            .unwrap()
            .build()
            .unwrap()
            .to_boc();
        *transport.txs.lock().unwrap() = Ok(vec![TonTransaction {
            account: pool,
            lt: 200,
            hash: "bb".repeat(32),
            now: 1_700_000_200,
            in_msg: Some(TonMessage {
                source: Some(human),
                destination: Some(pool),
                body_boc: borrow_boc,
                created_lt: 199,
            }),
            out_msgs: Vec::new(),
            success: true,
            aborted: false,
        }]);

        let state = state_with_registry_pool(pool);
        {
            let mut locked = state.write().unwrap();
            locked.markets[0].loan_jetton_master = Some(MAINNET_USDT_MASTER.to_string());
        }
        let gw = TonReadGateway::with_test_limits(
            transport.clone(),
            TonNetwork::Mainnet,
            state,
            1,
            128,
        );

        let balances = gw
            .get_wallet_balances(&owner.to_raw_string(), WalletMasterQuery::default())
            .await
            .unwrap();
        assert_eq!(balances["usdt"], 12.5);
        assert!(
            balances.get("jettonsUnavailable").is_none(),
            "nested jetton cache must not overload outer wallet permits: {balances}"
        );
        assert_eq!(gw.available_upstream_permits(), 1);

        let activity = gw.get_market_activity(0, 12).await.unwrap();
        let entries = activity["entries"].as_array().unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0]["actionLabel"], "Borrow");
        assert_eq!(gw.available_upstream_permits(), 1);

        // With max_concurrent_upstream=1, a concurrent outer request while a
        // wallet-balances leader holds the sole permit must fail fast 503.
        let gw = Arc::new(gw);
        let gw_blocker = Arc::clone(&gw);
        let owner2_raw = owner2.to_raw_string();
        let blocker = tokio::spawn(async move {
            gw_blocker
                .get_wallet_balances(&owner2_raw, WalletMasterQuery::default())
                .await
        });
        tokio::time::timeout(Duration::from_secs(2), async {
            while gw.available_upstream_permits() != 0 {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        })
        .await
        .expect("wallet balances leader must acquire the sole upstream permit");

        let other_addr = TonAddress::new(0, [0x99; 32]).to_raw_string();
        let err = gw.get_pq_state(&other_addr, false).await.unwrap_err();
        assert_eq!(err.kind(), GatewayErrorKind::Overloaded);
        assert_eq!(err.message(), "ton_gateway_overloaded");

        let blocker_res = blocker.await.unwrap();
        assert!(
            blocker_res.is_ok(),
            "blocking wallet balances must still finish successfully: {blocker_res:?}"
        );
        assert_eq!(gw.available_upstream_permits(), 1);
    }

    #[tokio::test]
    async fn coalesced_cache_fifo_eviction_bounds_entries_and_evicts_oldest() {
        let cache = CoalescedCache::<u64>::new(
            3,
            MAX_GATEWAY_INFLIGHT_PER_CACHE,
            Duration::from_secs(60),
            None,
            Arc::new(CacheMetrics::default()),
        );
        for (key, value) in [("a", 1u64), ("b", 2u64), ("c", 3u64)] {
            let got = cache
                .get_or_fetch(
                    key.to_string(),
                    None,
                    Duration::from_secs(5),
                    move || async move { Ok(value) },
                )
                .await
                .unwrap();
            assert_eq!(*got, value);
        }
        assert_eq!(cache.entry_count(), 3);
        assert_eq!(cache.eviction_order_len(), 3);

        let got = cache
            .get_or_fetch(
                "d".to_string(),
                None,
                Duration::from_secs(5),
                move || async move { Ok(4u64) },
            )
            .await
            .unwrap();
        assert_eq!(*got, 4);
        assert_eq!(cache.entry_count(), 3);
        {
            let locked = cache.inner.lock().unwrap();
            assert!(!locked.entries.contains_key("a"));
            assert!(locked.entries.contains_key("b"));
            assert!(locked.entries.contains_key("c"));
            assert!(locked.entries.contains_key("d"));
        }

        // Re-fetching "a" misses the cache and evicts the next oldest ("b").
        let got_a = cache
            .get_or_fetch(
                "a".to_string(),
                None,
                Duration::from_secs(5),
                move || async move { Ok(10u64) },
            )
            .await
            .unwrap();
        assert_eq!(*got_a, 10);
        assert_eq!(cache.entry_count(), 3);
        {
            let locked = cache.inner.lock().unwrap();
            assert!(locked.entries.contains_key("a"));
            assert!(!locked.entries.contains_key("b"));
            assert!(locked.entries.contains_key("c"));
            assert!(locked.entries.contains_key("d"));
        }
    }

    #[tokio::test]
    async fn coalesced_cache_actively_removes_expired_entry_on_lookup_and_refreshes() {
        use tokio::sync::oneshot;

        let metrics = Arc::new(CacheMetrics::default());
        let cache = Arc::new(CoalescedCache::<u64>::new(
            8,
            MAX_GATEWAY_INFLIGHT_PER_CACHE,
            Duration::from_secs(60),
            None,
            Arc::clone(&metrics),
        ));
        let first = cache
            .get_or_fetch(
                "k".to_string(),
                None,
                Duration::from_secs(5),
                move || async move { Ok(1u64) },
            )
            .await
            .unwrap();
        assert_eq!(*first, 1);
        assert_eq!(cache.entry_count(), 1);
        let snap = metrics.snapshot();
        assert_eq!(snap.cache_hits, 0);
        assert_eq!(snap.cache_misses, 1);
        assert_eq!(snap.coalesced_waits, 0);
        assert_eq!(snap.upstream_errors, 0);
        while cache.inflight_count() != 0 {
            tokio::task::yield_now().await;
        }

        // Expire the cached entry, then start a refresh whose fetch blocks so
        // we can observe active removal before the new value is written.
        {
            let mut inner = cache.inner.lock().unwrap_or_else(|e| e.into_inner());
            inner
                .entries
                .get_mut("k")
                .unwrap()
                .expires_at = Instant::now() - Duration::from_millis(1);
        }
        let (started_tx, started_rx) = oneshot::channel();
        let (release_tx, release_rx) = oneshot::channel();
        let c = Arc::clone(&cache);
        let refresh = tokio::spawn(async move {
            c.get_or_fetch(
                "k".to_string(),
                None,
                Duration::from_secs(5),
                move || async move {
                    let _ = started_tx.send(());
                    let _ = release_rx.await;
                    Ok(2u64)
                },
            )
            .await
        });
        started_rx.await.unwrap();
        assert_eq!(
            cache.entry_count(),
            0,
            "expired entry must be removed on lookup before refresh completes"
        );
        let during_refresh = metrics.snapshot();
        assert_eq!(during_refresh.cache_hits, 0);
        assert_eq!(during_refresh.cache_misses, 2);
        assert_eq!(during_refresh.coalesced_waits, 0);
        assert_eq!(during_refresh.upstream_errors, 0);
        release_tx.send(()).unwrap();
        assert_eq!(*refresh.await.unwrap().unwrap(), 2);
        assert_eq!(cache.entry_count(), 1);
        let refreshed_snap = metrics.snapshot();
        assert_eq!(refreshed_snap.cache_hits, 0);
        assert_eq!(refreshed_snap.cache_misses, 2);
        assert_eq!(refreshed_snap.coalesced_waits, 0);
        assert_eq!(refreshed_snap.upstream_errors, 0);

        let hit = cache
            .get_or_fetch(
                "k".to_string(),
                None,
                Duration::from_secs(5),
                move || async move { Ok(999u64) },
            )
            .await
            .unwrap();
        assert_eq!(*hit, 2);
        assert_eq!(cache.entry_count(), 1);
        let hit_snap = metrics.snapshot();
        assert_eq!(hit_snap.cache_hits, 1);
        assert_eq!(hit_snap.cache_misses, 2);
        assert_eq!(hit_snap.coalesced_waits, 0);
        assert_eq!(hit_snap.upstream_errors, 0);
    }

    #[tokio::test]
    async fn coalesced_cache_eviction_order_compacts_and_skips_stale_generations() {
        let max_entries = 2usize;
        let cache = CoalescedCache::<u64>::new(
            max_entries,
            MAX_GATEWAY_INFLIGHT_PER_CACHE,
            Duration::from_secs(60),
            None,
            Arc::new(CacheMetrics::default()),
        );

        // Repeated fresh overwrites of the same key must keep the order deque
        // bounded and never exceed the entry cap.
        for i in 0..32u64 {
            let got = cache
                .get_or_fetch(
                    "hot".to_string(),
                    Some(Duration::ZERO),
                    Duration::from_secs(5),
                    move || async move { Ok(i) },
                )
                .await
                .unwrap();
            assert_eq!(*got, i);
            assert!(cache.entry_count() <= max_entries);
            assert!(
                cache.eviction_order_len() <= max_entries * 4,
                "eviction_order_len={} exceeds bound",
                cache.eviction_order_len()
            );
        }
        assert_eq!(cache.entry_count(), 1);

        // Build a case where a stale ("a", old_gen) reaches the front of the
        // deque while "a" holds a newer generation. "hot" (older live entry)
        // must be evicted instead of prematurely evicting refreshed "a".
        let cache = CoalescedCache::<u64>::new(
            max_entries,
            MAX_GATEWAY_INFLIGHT_PER_CACHE,
            Duration::from_secs(60),
            None,
            Arc::new(CacheMetrics::default()),
        );
        let _ = cache
            .get_or_fetch(
                "a".to_string(),
                None,
                Duration::from_secs(5),
                move || async move { Ok(1u64) },
            )
            .await
            .unwrap();
        let _ = cache
            .get_or_fetch(
                "hot".to_string(),
                None,
                Duration::from_secs(5),
                move || async move { Ok(2u64) },
            )
            .await
            .unwrap();
        let refreshed = cache
            .get_or_fetch(
                "a".to_string(),
                Some(Duration::ZERO),
                Duration::from_secs(5),
                move || async move { Ok(11u64) },
            )
            .await
            .unwrap();
        assert_eq!(*refreshed, 11);

        let inserted = cache
            .get_or_fetch(
                "b".to_string(),
                None,
                Duration::from_secs(5),
                move || async move { Ok(4u64) },
            )
            .await
            .unwrap();
        assert_eq!(*inserted, 4);
        assert_eq!(cache.entry_count(), 2);
        {
            let locked = cache.inner.lock().unwrap();
            assert!(locked.entries.contains_key("a"));
            assert!(!locked.entries.contains_key("hot"));
            assert!(locked.entries.contains_key("b"));
        }
        let cached_a = cache
            .get_or_fetch(
                "a".to_string(),
                None,
                Duration::from_secs(5),
                move || async move { Ok(999u64) },
            )
            .await
            .unwrap();
        assert_eq!(*cached_a, 11);
        assert_eq!(cache.entry_count(), 2);
    }

    #[tokio::test]
    async fn market_activity_resolves_jetton_wallets_and_fetches_txs_concurrently() {
        let pool = TonAddress::new(0, [0x10; 32]);
        let pool_usdt_jw = TonAddress::new(0, [0x45; 32]);
        let transport = Arc::new(BarrierTransport {
            barrier: Arc::new(tokio::sync::Barrier::new(2)),
            pool_jw: pool_usdt_jw,
            get_wallet_addr_calls: AtomicUsize::new(0),
            tx_calls: AtomicUsize::new(0),
        });
        let state = state_with_registry_pool(pool);
        {
            let mut locked = state.write().unwrap();
            locked.markets[0].loan_jetton_master = Some(MAINNET_USDT_MASTER.to_string());
        }
        let gw = TonReadGateway::new(transport.clone(), TonNetwork::Testnet, state);

        let res = tokio::time::timeout(
            Duration::from_millis(500),
            gw.get_market_activity(0, 12),
        )
        .await
        .expect("get_wallet_address and get_latest_transactions must run concurrently")
        .unwrap();
        assert_eq!(res["rawEventCount"], 0);
        assert_eq!(transport.get_wallet_addr_calls.load(Ordering::SeqCst), 1);
        assert_eq!(transport.tx_calls.load(Ordering::SeqCst), 1);
    }
}
