//! Toncenter v2/v3 HTTP-RPC adapter with an injectable async transport trait
//! and typed wrappers for all 9 Aegis contract getters.

use async_trait::async_trait;
use base64::Engine;
use percent_encoding::{utf8_percent_encode, NON_ALPHANUMERIC};
use serde::Serialize;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::future::Future;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use url::Url;

use crate::address::TonAddress;
use crate::alerts::truncate_chars;
use crate::env::{parse_u64_env, validate_path_env, EnvMap};
use crate::error::{CoreError, CoreResult};
use crate::http::{redact_secret, validate_https_url, HttpRequest, HttpTransport};
use crate::ton::boc_proof::{AccountStatusKind, VerifiedAccountState};
use crate::ton::cell::Cell;
use crate::ton::lite::{
    GlobalConfig, LiteClientPool, LiteClientPoolConfig, LiteClientTrait, LiteTxResult, TonNetwork,
    MAX_LITESERVER_TX_COUNT,
};
use crate::ton::registry::{
    decode_jetton_data, decode_latest_market_version, decode_market_version,
    decode_registry_info, decode_security_guards, JettonData, LatestMarketVersion,
    MarketVersion, RegistryInfo, SecurityGuards,
};
use crate::ton::stack::{
    decode_cap_state, decode_circuit_breaker_state, decode_epoch_state, decode_escrow_counts,
    decode_gov_state, decode_irm_state, decode_oracle_state, decode_pool_state,
    decode_position_state, decode_pq_state, decode_refund_balances, decode_risk_params,
    encode_vm_stack, parse_stack_json, parse_tvm_method_id, CapState, EpochState,
    GetMethodResult, GovState, PoolCircuitBreakerState, PoolEscrowCounts, PoolIrmState,
    PoolOracleState, PoolRiskParams, PoolState, PositionState, PqState, SendBocResult,
    StackValue,
};
use crate::ton::tlb_tx::{ParsedTlbMessage, ParsedTlbTransaction};
use crate::u256::U256;

/// Maximum page size accepted by the transaction discovery transport.
pub const MAX_TRANSACTIONS_PAGE_SIZE: usize = 256;
/// Hard cap on pages fetched while catching up a v2 transaction cursor.
const MAX_V2_CATCHUP_PAGES: usize = 8;
/// Hard cap on newest-first ADNL liteserver pages fetched per `get_transactions` call.
const MAX_ADNL_RPC_TX_PAGES: usize = 128;

/// Default maximum concurrent ADNL liteserver connections for [`TonRpcStackConfig`].
pub const DEFAULT_TON_ADNL_MAX_CONNECTIONS: usize = 6;
/// Minimum allowed `TON_ADNL_MAX_CONNECTIONS`.
pub const MIN_TON_ADNL_MAX_CONNECTIONS: usize = 1;
/// Maximum allowed `TON_ADNL_MAX_CONNECTIONS`.
pub const MAX_TON_ADNL_MAX_CONNECTIONS: usize = 20;
/// Default per-query ADNL timeout in milliseconds for [`TonRpcStackConfig`].
pub const DEFAULT_TON_ADNL_TIMEOUT_MS: u64 = 10_000;
/// Minimum allowed `TON_ADNL_TIMEOUT_MS`.
pub const MIN_TON_ADNL_TIMEOUT_MS: u64 = 1_000;
/// Maximum allowed `TON_ADNL_TIMEOUT_MS`.
pub const MAX_TON_ADNL_TIMEOUT_MS: u64 = 60_000;

/// Primary/fallback RPC transport strategy configured via `TON_RPC_SOURCE`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum TonRpcSource {
    Adnl,
    #[default]
    AdnlWithHttpFallback,
    Http,
}

impl TonRpcSource {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Adnl => "adnl",
            Self::AdnlWithHttpFallback => "adnl_with_http_fallback",
            Self::Http => "http",
        }
    }

    pub fn parse(raw: &str) -> CoreResult<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "adnl" => Ok(Self::Adnl),
            "adnl_with_http_fallback" => Ok(Self::AdnlWithHttpFallback),
            "http" => Ok(Self::Http),
            other => Err(CoreError::Config(format!(
                "unknown TON_RPC_SOURCE {other:?}, expected \"adnl\", \"adnl_with_http_fallback\", or \"http\""
            ))),
        }
    }
}

impl std::fmt::Display for TonRpcSource {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Transport protocol kind used for endpoint-aware failover and telemetry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TransportEndpointKind {
    Adnl,
    Http,
}

/// Serializable snapshot of [`LiteClientPool::health_snapshot`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct LitePoolHealthSnapshot {
    pub total_nodes: usize,
    pub connected_nodes: usize,
    pub healthy_nodes: usize,
    pub cooldown_nodes: usize,
}

/// Serializable snapshot of [`TonTransportTelemetry`] counters and pool health.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct TonTransportSnapshot {
    pub source: String,
    pub network: String,
    pub adnl_ok: u64,
    pub adnl_err: u64,
    pub http_fallback_ok: u64,
    pub http_fallback_err: u64,
    pub http_primary_ok: u64,
    pub http_primary_err: u64,
    pub lite_pool: Option<LitePoolHealthSnapshot>,
}

/// Shared lock-free telemetry counters for a unified TON RPC transport stack.
pub struct TonTransportTelemetry {
    source: TonRpcSource,
    network: TonNetwork,
    lite_pool: Option<Arc<LiteClientPool>>,
    adnl_ok: AtomicU64,
    adnl_err: AtomicU64,
    http_fallback_ok: AtomicU64,
    http_fallback_err: AtomicU64,
    http_primary_ok: AtomicU64,
    http_primary_err: AtomicU64,
}

impl TonTransportTelemetry {
    pub fn new(
        source: TonRpcSource,
        network: TonNetwork,
        lite_pool: Option<Arc<LiteClientPool>>,
    ) -> Self {
        Self {
            source,
            network,
            lite_pool,
            adnl_ok: AtomicU64::new(0),
            adnl_err: AtomicU64::new(0),
            http_fallback_ok: AtomicU64::new(0),
            http_fallback_err: AtomicU64::new(0),
            http_primary_ok: AtomicU64::new(0),
            http_primary_err: AtomicU64::new(0),
        }
    }

    pub fn source(&self) -> TonRpcSource {
        self.source
    }

    pub fn network(&self) -> TonNetwork {
        self.network
    }

    pub fn record_success(&self, kind: TransportEndpointKind, is_fallback: bool) {
        let counter = match (kind, is_fallback) {
            (TransportEndpointKind::Adnl, _) => &self.adnl_ok,
            (TransportEndpointKind::Http, true) => &self.http_fallback_ok,
            (TransportEndpointKind::Http, false) => &self.http_primary_ok,
        };
        counter.fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_error(&self, kind: TransportEndpointKind, is_fallback: bool) {
        let counter = match (kind, is_fallback) {
            (TransportEndpointKind::Adnl, _) => &self.adnl_err,
            (TransportEndpointKind::Http, true) => &self.http_fallback_err,
            (TransportEndpointKind::Http, false) => &self.http_primary_err,
        };
        counter.fetch_add(1, Ordering::Relaxed);
    }

    pub fn snapshot(&self) -> TonTransportSnapshot {
        let lite_pool = self.lite_pool.as_ref().map(|pool| {
            let h = pool.health_snapshot();
            LitePoolHealthSnapshot {
                total_nodes: h.total_nodes,
                connected_nodes: h.connected_nodes,
                healthy_nodes: h.healthy_nodes,
                cooldown_nodes: h.cooldown_nodes,
            }
        });
        TonTransportSnapshot {
            source: self.source.as_str().to_string(),
            network: self.network.as_str().to_string(),
            adnl_ok: self.adnl_ok.load(Ordering::Relaxed),
            adnl_err: self.adnl_err.load(Ordering::Relaxed),
            http_fallback_ok: self.http_fallback_ok.load(Ordering::Relaxed),
            http_fallback_err: self.http_fallback_err.load(Ordering::Relaxed),
            http_primary_ok: self.http_primary_ok.load(Ordering::Relaxed),
            http_primary_err: self.http_primary_err.load(Ordering::Relaxed),
            lite_pool,
        }
    }
}

fn is_caller_error(error: &CoreError) -> bool {
    matches!(
        error,
        CoreError::Address(_)
            | CoreError::InvalidInput(_)
            | CoreError::Config(_)
            | CoreError::Rpc { .. }
            | CoreError::CursorTooOld(_)
    )
}

/// Lightweight telemetry-only wrapper used for single-endpoint ADNL stacks so
/// `LiteClientPool` retains its own per-node health/cooldown scheduling without
/// imposing an extra whole-pool retry or cooldown on top.
struct TelemetryTonRpcTransport {
    inner: Arc<dyn TonRpcTransport>,
    kind: TransportEndpointKind,
    is_fallback: bool,
    telemetry: Arc<TonTransportTelemetry>,
}

impl TelemetryTonRpcTransport {
    fn record_result<T>(&self, result: &CoreResult<T>) {
        match result {
            Ok(_) => self.telemetry.record_success(self.kind, self.is_fallback),
            Err(error) if !is_caller_error(error) => {
                self.telemetry.record_error(self.kind, self.is_fallback)
            }
            Err(_) => {}
        }
    }
}

#[async_trait]
impl TonRpcTransport for TelemetryTonRpcTransport {
    async fn run_get_method(
        &self,
        address: &TonAddress,
        method: &str,
        stack: Vec<StackValue>,
    ) -> CoreResult<GetMethodResult> {
        let res = self.inner.run_get_method(address, method, stack).await;
        self.record_result(&res);
        res
    }

    async fn send_boc(&self, boc: &[u8]) -> CoreResult<SendBocResult> {
        let res = self.inner.send_boc(boc).await;
        self.record_result(&res);
        res
    }

    async fn get_address_balance(&self, address: &TonAddress) -> CoreResult<Option<u128>> {
        let res = self.inner.get_address_balance(address).await;
        self.record_result(&res);
        res
    }

    async fn get_account_active(&self, address: &TonAddress) -> CoreResult<Option<bool>> {
        let res = self.inner.get_account_active(address).await;
        self.record_result(&res);
        res
    }

    async fn get_transactions(
        &self,
        address: &TonAddress,
        limit: usize,
        after_lt: Option<u64>,
        after_hash: Option<&str>,
    ) -> CoreResult<Vec<TonTransaction>> {
        let res = self
            .inner
            .get_transactions(address, limit, after_lt, after_hash)
            .await;
        self.record_result(&res);
        res
    }

    async fn get_transactions_before(
        &self,
        address: &TonAddress,
        limit: usize,
        before_lt: u64,
        before_hash: &str,
    ) -> CoreResult<Option<Vec<TonTransaction>>> {
        let res = self
            .inner
            .get_transactions_before(address, limit, before_lt, before_hash)
            .await;
        self.record_result(&res);
        res
    }

    async fn get_latest_transactions(
        &self,
        address: &TonAddress,
        limit: usize,
    ) -> CoreResult<Vec<TonTransaction>> {
        let res = self.inner.get_latest_transactions(address, limit).await;
        self.record_result(&res);
        res
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TonMessage {
    /// Source address, parsed only when it is a valid Basechain (wc = 0) address.
    pub source: Option<TonAddress>,
    /// Destination address, parsed only when it is a valid Basechain (wc = 0) address.
    pub destination: Option<TonAddress>,
    /// Raw BOC bytes of the message body (empty when absent or malformed).
    pub body_boc: Vec<u8>,
    pub created_lt: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TonTransaction {
    pub account: TonAddress,
    pub lt: u64,
    /// Transaction hash exactly as RPC provided it (used as an opaque cursor token).
    pub hash: String,
    pub now: u32,
    pub in_msg: Option<TonMessage>,
    pub out_msgs: Vec<TonMessage>,
    /// True when the transaction was not aborted and both its compute and
    /// action phases succeeded.
    pub success: bool,
    /// True when `description.aborted` (or the TL-B `aborted` bit) was set.
    pub aborted: bool,
}

#[async_trait]
pub trait TonRpcTransport: Send + Sync {
    async fn run_get_method(
        &self,
        address: &TonAddress,
        method: &str,
        stack: Vec<StackValue>,
    ) -> CoreResult<GetMethodResult>;

    async fn send_boc(&self, boc: &[u8]) -> CoreResult<SendBocResult>;

    /// Optional TON balance lookup used by the indexer gas-reserve alert hook.
    /// Transports that do not implement balance endpoints return `Ok(None)`
    /// (including test mocks) so telemetry polling remains optional.
    async fn get_address_balance(&self, address: &TonAddress) -> CoreResult<Option<u128>> {
        let _ = address;
        Ok(None)
    }

    /// Optional Merkle-proven account activity lookup used to classify
    /// uninitialized/frozen (non-UserPosition) accounts on non-zero getters.
    /// Transports that cannot prove account state return `Ok(None)`.
    async fn get_account_active(&self, _address: &TonAddress) -> CoreResult<Option<bool>> {
        Ok(None)
    }

    /// Optional transaction history lookup used for live position discovery.
    /// Returns up to `limit` newest transactions with `lt > after_lt`, sorted in
    /// ascending logical-time order and deduplicated by `(lt, hash)`.
    /// Transports that do not implement transaction endpoints return
    /// `Ok(Vec::new())` (including test mocks) so existing mocks compile cleanly.
    async fn get_transactions(
        &self,
        _address: &TonAddress,
        _limit: usize,
        _after_lt: Option<u64>,
        _after_hash: Option<&str>,
    ) -> CoreResult<Vec<TonTransaction>> {
        Ok(Vec::new())
    }

    /// Optional backwards transaction history lookup used for bounded
    /// cold-start backfill. Returns up to `limit` transactions strictly older
    /// than `(before_lt, before_hash)`, sorted ascending by `(lt, hash)` and
    /// deduplicated. Transports that do not implement it return `Ok(None)` so
    /// callers never mistake an unsupported transport for empty history.
    async fn get_transactions_before(
        &self,
        _address: &TonAddress,
        _limit: usize,
        _before_lt: u64,
        _before_hash: &str,
    ) -> CoreResult<Option<Vec<TonTransaction>>> {
        Ok(None)
    }

    /// Fresh-cursor newest-first transaction seed (AUD2-M5). Default forwards
    /// to `get_transactions(.., None, None)` so existing mock transports work;
    /// Toncenter v3 overrides with `sort=desc` so established pools are
    /// observed from the newest transactions instead of crawling from `lt=0`.
    async fn get_latest_transactions(
        &self,
        address: &TonAddress,
        limit: usize,
    ) -> CoreResult<Vec<TonTransaction>> {
        self.get_transactions(address, limit, None, None).await
    }
}

#[async_trait]
impl<T: TonRpcTransport + ?Sized> TonRpcTransport for Arc<T> {
    async fn run_get_method(
        &self,
        address: &TonAddress,
        method: &str,
        stack: Vec<StackValue>,
    ) -> CoreResult<GetMethodResult> {
        (**self).run_get_method(address, method, stack).await
    }

    async fn send_boc(&self, boc: &[u8]) -> CoreResult<SendBocResult> {
        (**self).send_boc(boc).await
    }

    async fn get_address_balance(&self, address: &TonAddress) -> CoreResult<Option<u128>> {
        (**self).get_address_balance(address).await
    }

    async fn get_account_active(&self, address: &TonAddress) -> CoreResult<Option<bool>> {
        (**self).get_account_active(address).await
    }

    async fn get_transactions(
        &self,
        address: &TonAddress,
        limit: usize,
        after_lt: Option<u64>,
        after_hash: Option<&str>,
    ) -> CoreResult<Vec<TonTransaction>> {
        (**self)
            .get_transactions(address, limit, after_lt, after_hash)
            .await
    }

    async fn get_transactions_before(
        &self,
        address: &TonAddress,
        limit: usize,
        before_lt: u64,
        before_hash: &str,
    ) -> CoreResult<Option<Vec<TonTransaction>>> {
        (**self)
            .get_transactions_before(address, limit, before_lt, before_hash)
            .await
    }

    async fn get_latest_transactions(
        &self,
        address: &TonAddress,
        limit: usize,
    ) -> CoreResult<Vec<TonTransaction>> {
        (**self).get_latest_transactions(address, limit).await
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ToncenterApiVersion {
    V2,
    V3,
}

#[derive(Clone)]
pub struct ToncenterConfig {
    pub base_url: String,
    pub api_key: Option<String>,
    pub version: ToncenterApiVersion,
    pub timeout_ms: u64,
    pub max_response_bytes: usize,
}

impl std::fmt::Debug for ToncenterConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ToncenterConfig")
            .field("base_url", &self.base_url)
            .field("api_key", &self.api_key.as_ref().map(|_| "<redacted>"))
            .field("version", &self.version)
            .field("timeout_ms", &self.timeout_ms)
            .field("max_response_bytes", &self.max_response_bytes)
            .finish()
    }
}

impl ToncenterConfig {
    pub fn v2(base_url: impl Into<String>, api_key: Option<String>) -> CoreResult<Self> {
        Self::new(base_url, api_key, ToncenterApiVersion::V2)
    }

    pub fn v3(base_url: impl Into<String>, api_key: Option<String>) -> CoreResult<Self> {
        Self::new(base_url, api_key, ToncenterApiVersion::V3)
    }

    fn new(
        base_url: impl Into<String>,
        api_key: Option<String>,
        version: ToncenterApiVersion,
    ) -> CoreResult<Self> {
        let raw = base_url.into();
        let url = validate_https_url(raw.trim(), "RPC_ENDPOINT", true)?;
        let normalized = url.as_str().trim_end_matches('/').to_string();
        if let Some(key) = &api_key {
            if key.len() > 512 || key.chars().any(|c| c == '\r' || c == '\n' || c == '\0') {
                return Err(CoreError::Config("RPC_API_KEY is invalid".to_string()));
            }
        }
        Ok(Self {
            base_url: normalized,
            api_key,
            version,
            timeout_ms: 15_000,
            max_response_bytes: 4_000_000,
        })
    }

    pub fn with_timeout_ms(mut self, timeout_ms: u64) -> Self {
        self.timeout_ms = timeout_ms;
        self
    }

    pub fn with_max_response_bytes(mut self, max: usize) -> Self {
        self.max_response_bytes = max;
        self
    }
}

pub struct ToncenterTransport {
    http: Arc<dyn HttpTransport>,
    config: ToncenterConfig,
}

impl ToncenterTransport {
    pub fn new(http: Arc<dyn HttpTransport>, config: ToncenterConfig) -> Self {
        Self { http, config }
    }

    pub fn config(&self) -> &ToncenterConfig {
        &self.config
    }

    fn endpoint(&self, v3_path: &str) -> String {
        let base = self.config.base_url.trim_end_matches('/');
        match self.config.version {
            ToncenterApiVersion::V2 => {
                if base.ends_with("/jsonRPC") {
                    base.to_string()
                } else if base.ends_with("/api/v2") {
                    format!("{base}/jsonRPC")
                } else {
                    format!("{base}/api/v2/jsonRPC")
                }
            }
            ToncenterApiVersion::V3 => {
                if base.ends_with("/api/v3") {
                    format!("{base}/{v3_path}")
                } else {
                    format!("{base}/api/v3/{v3_path}")
                }
            }
        }
    }

    fn build_headers(&self, extra: Vec<(String, String)>) -> Vec<(String, String)> {
        let mut headers = vec![("content-type".to_string(), "application/json".to_string())];
        if let Some(key) = &self.config.api_key {
            headers.push(("X-API-Key".to_string(), key.clone()));
        }
        headers.extend(extra);
        headers
    }

    fn sanitize_error(&self, text: &str) -> String {
        let redacted = match &self.config.api_key {
            Some(key) => redact_secret(text, key),
            None => text.to_string(),
        };
        truncate_chars(&redacted, 240)
    }

    fn v2_rest_endpoint(&self, path: &str) -> String {
        let base = self.config.base_url.trim_end_matches('/');
        let root = if let Some(stripped) = base.strip_suffix("/jsonRPC") {
            stripped.to_string()
        } else if base.ends_with("/api/v2") {
            base.to_string()
        } else {
            format!("{base}/api/v2")
        };
        format!("{root}/{path}")
    }

    async fn post_json(&self, url: String, body: Value, timeout_ms: u64) -> CoreResult<Value> {
        let body_bytes = serde_json::to_vec(&body)?;
        let mut req =
            HttpRequest::post_json(url, body_bytes, timeout_ms, self.config.max_response_bytes);
        req.headers = self.build_headers(Vec::new());
        let resp = self.http.send(req).await?;
        let text = String::from_utf8_lossy(&resp.body).to_string();
        if resp.status < 200 || resp.status >= 300 {
            return Err(CoreError::RpcTransport(format!(
                "HTTP status {}: {}",
                resp.status,
                self.sanitize_error(&text)
            )));
        }
        serde_json::from_str::<Value>(&text).map_err(|_| {
            CoreError::RpcTransport(format!(
                "malformed JSON response: {}",
                self.sanitize_error(&text)
            ))
        })
    }

    async fn get_json(&self, url: String) -> CoreResult<Value> {
        let mut req = HttpRequest::get(url, self.config.timeout_ms);
        req.max_response_bytes = self.config.max_response_bytes;
        req.headers = self.build_headers(Vec::new());
        let resp = self.http.send(req).await?;
        let text = String::from_utf8_lossy(&resp.body).to_string();
        if resp.status < 200 || resp.status >= 300 {
            return Err(CoreError::RpcTransport(format!(
                "HTTP status {}: {}",
                resp.status,
                self.sanitize_error(&text)
            )));
        }
        serde_json::from_str::<Value>(&text).map_err(|_| {
            CoreError::RpcTransport(format!(
                "malformed JSON response: {}",
                self.sanitize_error(&text)
            ))
        })
    }
}

fn parse_exit_code(v: &Value) -> CoreResult<i64> {
    if let Some(n) = v.as_i64() {
        return Ok(n);
    }
    if let Some(s) = v.as_str() {
        return s
            .parse::<i64>()
            .map_err(|_| CoreError::RpcTransport(format!("invalid exit_code {s:?}")));
    }
    Err(CoreError::RpcTransport(
        "response missing exit_code".to_string(),
    ))
}

fn parse_get_method_result(result: &Value) -> CoreResult<GetMethodResult> {
    let obj = result.as_object().ok_or_else(|| {
        CoreError::RpcTransport("runGetMethod result is not an object".to_string())
    })?;
    let exit_code = parse_exit_code(
        obj.get("exit_code")
            .or_else(|| obj.get("exitCode"))
            .ok_or_else(|| CoreError::RpcTransport("missing exit_code".to_string()))?,
    )?;
    let stack_arr = obj
        .get("stack")
        .and_then(|v| v.as_array())
        .ok_or_else(|| CoreError::RpcTransport("missing stack array".to_string()))?;
    if stack_arr.len() > 1024 {
        return Err(CoreError::RpcTransport(
            "stack array exceeds max 1024 entries".to_string(),
        ));
    }
    let mut stack = Vec::with_capacity(stack_arr.len());
    for item in stack_arr {
        stack.push(parse_stack_json(item)?);
    }
    let gas_used = match obj.get("gas_used").or_else(|| obj.get("gasUsed")) {
        Some(Value::Number(n)) => n.as_u64(),
        Some(Value::String(s)) => s.parse::<u64>().ok(),
        _ => None,
    };
    Ok(GetMethodResult {
        exit_code,
        stack,
        gas_used,
    })
}

fn parse_u64_flexible(v: &Value) -> Option<u64> {
    match v {
        Value::Number(n) => n.as_u64(),
        Value::String(s) => {
            let t = s.trim();
            if t.is_empty() {
                return None;
            }
            if let Some(hexpart) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
                u64::from_str_radix(hexpart, 16).ok()
            } else {
                t.parse::<u64>().ok()
            }
        }
        _ => None,
    }
}

fn parse_optional_basechain(v: Option<&Value>) -> Option<TonAddress> {
    let v = v?;
    let raw = match v {
        Value::String(s) => s.as_str(),
        Value::Object(o) => o.get("address")?.as_str()?,
        _ => return None,
    };
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let addr = TonAddress::parse(trimmed).ok()?;
    if addr.is_basechain() {
        Some(addr)
    } else {
        None
    }
}

fn decode_body_string(raw: &str) -> Option<Vec<u8>> {
    let t = raw.trim();
    if t.is_empty() {
        return Some(Vec::new());
    }
    if let Ok(b) = base64::engine::general_purpose::STANDARD.decode(t) {
        return Some(b);
    }
    if let Ok(b) = base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(t) {
        return Some(b);
    }
    if let Ok(b) = base64::engine::general_purpose::URL_SAFE.decode(t) {
        return Some(b);
    }
    let hexpart = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")).unwrap_or(t);
    if !hexpart.is_empty()
        && hexpart.len().is_multiple_of(2)
        && hexpart.chars().all(|c| c.is_ascii_hexdigit())
    {
        return hex::decode(hexpart).ok();
    }
    None
}

fn extract_body_value(v: &Value, depth: usize) -> Option<Vec<u8>> {
    if depth > 4 {
        return None;
    }
    match v {
        Value::String(s) => decode_body_string(s),
        Value::Object(o) => {
            for key in ["bytes", "body", "data", "content"] {
                if let Some(inner) = o.get(key) {
                    if let Some(bytes) = extract_body_value(inner, depth + 1) {
                        return Some(bytes);
                    }
                }
            }
            if let Some(cell) = o.get("cell") {
                if let Some(bytes) = extract_body_value(cell, depth + 1) {
                    return Some(bytes);
                }
            }
            None
        }
        _ => None,
    }
}

fn extract_message_body(obj: &serde_json::Map<String, Value>) -> Vec<u8> {
    for key in ["body", "msg_data", "message_content", "message_data"] {
        if let Some(v) = obj.get(key) {
            if let Some(bytes) = extract_body_value(v, 0) {
                return bytes;
            }
        }
    }
    Vec::new()
}

fn parse_ton_message(v: &Value) -> Option<TonMessage> {
    let obj = v.as_object()?;
    let source = parse_optional_basechain(
        obj.get("source").or_else(|| obj.get("src")),
    );
    let destination = parse_optional_basechain(
        obj.get("destination").or_else(|| obj.get("dest")),
    );
    let body_boc = extract_message_body(obj);
    let created_lt = obj
        .get("created_lt")
        .or_else(|| obj.get("createdLt"))
        .and_then(parse_u64_flexible)
        .unwrap_or(0);
    Some(TonMessage {
        source,
        destination,
        body_boc,
        created_lt,
    })
}

fn parse_outcome_i64(v: &Value) -> Option<i64> {
    match v {
        Value::Number(n) => n.as_i64(),
        Value::String(s) => s.trim().parse::<i64>().ok(),
        _ => None,
    }
}

fn parse_raw_transaction_data_value(v: &Value) -> Option<&str> {
    match v {
        Value::String(s) => Some(s.as_str()),
        Value::Object(o) => o.get("bytes").and_then(Value::as_str),
        _ => None,
    }
}

fn parse_transaction_boc_from_data(raw: &str) -> Option<ParsedTlbTransaction> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let mut candidates: Vec<Vec<u8>> = Vec::new();
    for bytes in [
        base64::engine::general_purpose::STANDARD.decode(trimmed),
        base64::engine::general_purpose::STANDARD_NO_PAD.decode(trimmed),
        base64::engine::general_purpose::URL_SAFE.decode(trimmed),
        base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(trimmed),
    ]
    .into_iter()
    .flatten()
    {
        candidates.push(bytes);
    }
    let hexpart = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
        .unwrap_or(trimmed);
    if !hexpart.is_empty()
        && hexpart.len().is_multiple_of(2)
        && hexpart.chars().all(|c| c.is_ascii_hexdigit())
    {
        if let Ok(bytes) = hex::decode(hexpart) {
            candidates.push(bytes);
        }
    }
    for bytes in candidates {
        if let Ok(parsed) = crate::ton::tlb_tx::parse_transaction_boc(&bytes) {
            return Some(parsed);
        }
    }
    None
}

/// Extracts `(success, aborted)` outcome metadata from a Toncenter transaction.
///
/// A present `description` object is evaluated version-aware: on v3 both
/// `compute_ph` and `action.success` must be explicitly present (missing means
/// unsuccessful). When `description` is absent, a raw transaction BOC in
/// `data` is parsed instead; otherwise the outcome fails closed as
/// `(false, false)`.
fn parse_ton_transaction_outcome(
    obj: &serde_json::Map<String, Value>,
    version: ToncenterApiVersion,
) -> (bool, bool) {
    let Some(description) = obj.get("description").and_then(Value::as_object) else {
        if let Some(parsed) = obj
            .get("data")
            .and_then(parse_raw_transaction_data_value)
            .and_then(parse_transaction_boc_from_data)
        {
            return (parsed.success, parsed.aborted);
        }
        return (false, false);
    };
    let aborted = description
        .get("aborted")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let compute_ok = match description.get("compute_ph").and_then(Value::as_object) {
        None => !matches!(version, ToncenterApiVersion::V3),
        Some(compute) => {
            let type_is_skipped = compute
                .get("type")
                .and_then(Value::as_str)
                .is_some_and(|t| {
                    t.eq_ignore_ascii_case("tr_phase_compute_skipped")
                        || t.eq_ignore_ascii_case("skipped")
                });
            let flag_skipped = compute
                .get("skipped")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            if type_is_skipped || flag_skipped {
                true
            } else {
                let success = compute.get("success").and_then(Value::as_bool);
                let exit_ok = compute.get("exit_code").and_then(parse_outcome_i64).map(|c| c == 0);
                match (success, exit_ok) {
                    (Some(success), Some(exit_ok)) => success && exit_ok,
                    (Some(success), None) => success,
                    (None, Some(exit_ok)) => exit_ok,
                    (None, None) => false,
                }
            }
        }
    };
    let action_ok = match description
        .get("action")
        .or_else(|| description.get("action_ph"))
        .and_then(Value::as_object)
    {
        None => true,
        Some(action) => {
            let success = action
                .get("success")
                .and_then(Value::as_bool)
                .unwrap_or(matches!(version, ToncenterApiVersion::V2));
            let valid = action.get("valid").and_then(Value::as_bool).unwrap_or(true);
            let no_funds = action
                .get("no_funds")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            success && valid && !no_funds
        }
    };
    (!aborted && compute_ok && action_ok, aborted)
}

/// Normalizes a 32-byte transaction hash (lowercase/uppercase hex, base64,
/// base64url) into canonical lowercase 64-character hex. Non-32-byte synthetic
/// test hashes are preserved unchanged.
fn normalize_transaction_hash(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.len() == 64 && trimmed.chars().all(|c| c.is_ascii_hexdigit()) {
        return trimmed.to_ascii_lowercase();
    }
    let hexpart = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
        .unwrap_or(trimmed);
    if hexpart.len() == 64 && hexpart.chars().all(|c| c.is_ascii_hexdigit()) {
        if let Ok(bytes) = hex::decode(hexpart) {
            if bytes.len() == 32 {
                return hex::encode(bytes);
            }
        }
    }
    for bytes in [
        base64::engine::general_purpose::STANDARD.decode(trimmed),
        base64::engine::general_purpose::STANDARD_NO_PAD.decode(trimmed),
        base64::engine::general_purpose::URL_SAFE.decode(trimmed),
        base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(trimmed),
    ]
    .into_iter()
    .flatten()
    {
        if bytes.len() == 32 {
            return hex::encode(bytes);
        }
    }
    raw.to_string()
}

fn parse_ton_transaction(
    v: &Value,
    requested_address: Option<&TonAddress>,
    version: ToncenterApiVersion,
) -> CoreResult<TonTransaction> {
    let obj = v
        .as_object()
        .ok_or_else(|| CoreError::RpcTransport("transaction entry is not an object".to_string()))?;
    let account = match obj.get("account").or_else(|| obj.get("address")) {
        Some(Value::String(raw)) => TonAddress::parse_basechain(raw)?,
        Some(Value::Object(o)) => {
            let raw = o
                .get("address")
                .and_then(|x| x.as_str())
                .ok_or_else(|| CoreError::RpcTransport("transaction account missing address".to_string()))?;
            TonAddress::parse_basechain(raw)?
        }
        Some(_) => {
            return Err(CoreError::RpcTransport(
                "transaction account has invalid type".to_string(),
            ))
        }
        None => {
            let addr = requested_address.ok_or_else(|| {
                CoreError::RpcTransport("transaction missing account address".to_string())
            })?;
            if !addr.is_basechain() {
                return Err(CoreError::Address(
                    "Basechain-only (wc=0) required; rejected workchain".to_string(),
                ));
            }
            *addr
        }
    };
    let tx_id = obj.get("transaction_id");
    let lt = tx_id
        .and_then(|t| t.get("lt"))
        .or_else(|| obj.get("lt"))
        .and_then(parse_u64_flexible)
        .ok_or_else(|| CoreError::RpcTransport("transaction missing lt".to_string()))?;
    let hash = normalize_transaction_hash(
        tx_id
            .and_then(|t| t.get("hash"))
            .or_else(|| obj.get("hash"))
            .and_then(|x| x.as_str())
            .unwrap_or(""),
    );
    let now = obj
        .get("now")
        .or_else(|| obj.get("utime"))
        .and_then(parse_u64_flexible)
        .unwrap_or(0)
        .min(u32::MAX as u64) as u32;
    let in_msg = match obj.get("in_msg").or_else(|| obj.get("inMessage")) {
        None | Some(Value::Null) => None,
        Some(v) => parse_ton_message(v),
    };
    let mut out_msgs = Vec::new();
    if let Some(arr) = obj
        .get("out_msgs")
        .or_else(|| obj.get("outMessages"))
        .and_then(|x| x.as_array())
    {
        if arr.len() > 256 {
            return Err(CoreError::RpcTransport(
                "transaction out_msgs exceeds max 256 entries".to_string(),
            ));
        }
        for m in arr {
            if let Some(parsed) = parse_ton_message(m) {
                out_msgs.push(parsed);
            }
        }
    }
    let (success, aborted) = parse_ton_transaction_outcome(obj, version);
    Ok(TonTransaction {
        account,
        lt,
        hash,
        now,
        in_msg,
        out_msgs,
        success,
        aborted,
    })
}

fn extract_transactions_array(value: &Value) -> CoreResult<&[Value]> {
    if let Some(arr) = value.as_array() {
        return Ok(arr);
    }
    let obj = value
        .as_object()
        .ok_or_else(|| CoreError::RpcTransport("transactions response is not JSON object/array".to_string()))?;
    if let Some(err) = obj.get("error") {
        if !err.is_null() {
            return Err(CoreError::RpcTransport(format!(
                "transactions RPC error: {}",
                truncate_chars(&err.to_string(), 240)
            )));
        }
    }
    if obj.get("ok").and_then(Value::as_bool) == Some(false) {
        return Err(CoreError::RpcTransport(
            "transactions RPC returned ok=false".to_string(),
        ));
    }
    if let Some(arr) = obj.get("transactions").and_then(Value::as_array) {
        return Ok(arr);
    }
    if let Some(result) = obj.get("result") {
        if let Some(arr) = result.as_array() {
            return Ok(arr);
        }
        if let Some(arr) = result.get("transactions").and_then(Value::as_array) {
            return Ok(arr);
        }
    }
    Err(CoreError::RpcTransport(
        "transactions response missing array".to_string(),
    ))
}

fn decode_transaction_page(
    value: &Value,
    address: &TonAddress,
    limit: usize,
    version: ToncenterApiVersion,
) -> CoreResult<Vec<TonTransaction>> {
    let arr = extract_transactions_array(value)?;
    if arr.len() > 2048 {
        return Err(CoreError::RpcTransport(
            "transactions page exceeds max 2048 entries".to_string(),
        ));
    }
    let mut txs = Vec::with_capacity(arr.len().min(limit.saturating_mul(2).max(16)));
    for item in arr {
        match parse_ton_transaction(item, Some(address), version) {
            Ok(tx) => txs.push(tx),
            Err(_) => continue, // reject malformed / non-Basechain entries (T-08)
        }
    }
    Ok(txs)
}

fn dedupe_sort_transactions(txs: Vec<TonTransaction>) -> Vec<TonTransaction> {
    let mut map: BTreeMap<(u64, String), TonTransaction> = BTreeMap::new();
    for tx in txs {
        map.entry((tx.lt, tx.hash.clone())).or_insert(tx);
    }
    map.into_values().collect()
}

fn encode_hash_for_v2_query(hash: &str) -> String {
    let trimmed = hash.trim();
    if trimmed.len() == 64 && trimmed.chars().all(|c| c.is_ascii_hexdigit()) {
        return trimmed.to_ascii_lowercase();
    }
    if let Ok(bytes) = base64::engine::general_purpose::STANDARD.decode(trimmed) {
        return hex::encode(bytes);
    }
    if let Ok(bytes) = base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(trimmed) {
        return hex::encode(bytes);
    }
    trimmed.to_string()
}

#[async_trait]
impl TonRpcTransport for ToncenterTransport {
    async fn run_get_method(
        &self,
        address: &TonAddress,
        method: &str,
        stack: Vec<StackValue>,
    ) -> CoreResult<GetMethodResult> {
        if !address.is_basechain() {
            return Err(CoreError::Address(format!(
                "Basechain-only (wc=0) required; rejected workchain {}",
                address.workchain
            )));
        }
        let raw_addr = address.to_raw_string();
        let (url, body) = match self.config.version {
            ToncenterApiVersion::V2 => {
                let stack_json: Vec<Value> = stack.iter().map(StackValue::to_request_json).collect();
                (
                    self.endpoint(""),
                    json!({
                        "id": "1",
                        "jsonrpc": "2.0",
                        "method": "runGetMethod",
                        "params": {
                            "address": raw_addr,
                            "method": method,
                            "stack": stack_json
                        }
                    }),
                )
            }
            ToncenterApiVersion::V3 => {
                let stack_json: Vec<Value> =
                    stack.iter().map(StackValue::to_v3_request_json).collect();
                (
                    self.endpoint("runGetMethod"),
                    json!({
                        "address": raw_addr,
                        "method": method,
                        "stack": stack_json
                    }),
                )
            }
        };
        let resp = self.post_json(url, body, self.config.timeout_ms).await?;
        if let Some(err) = resp.get("error") {
            return Err(CoreError::RpcTransport(format!(
                "JSON-RPC error: {}",
                self.sanitize_error(&err.to_string())
            )));
        }
        let result = resp.get("result").unwrap_or(&resp);
        parse_get_method_result(result)
    }

    async fn send_boc(&self, boc: &[u8]) -> CoreResult<SendBocResult> {
        let b64 = base64::engine::general_purpose::STANDARD.encode(boc);
        let (url, body) = match self.config.version {
            ToncenterApiVersion::V2 => (
                self.endpoint(""),
                json!({
                    "id": "1",
                    "jsonrpc": "2.0",
                    "method": "sendBoc",
                    "params": { "boc": b64 }
                }),
            ),
            ToncenterApiVersion::V3 => (self.endpoint("message"), json!({ "boc": b64 })),
        };
        let resp = self.post_json(url, body, self.config.timeout_ms).await?;
        if let Some(err) = resp.get("error") {
            return Err(CoreError::RpcTransport(format!(
                "sendBoc error: {}",
                self.sanitize_error(&err.to_string())
            )));
        }
        if resp.get("ok").and_then(Value::as_bool) == Some(false) {
            return Err(CoreError::RpcTransport(
                "sendBoc rejected: response returned ok=false".to_string(),
            ));
        }
        let result = resp.get("result").unwrap_or(&resp);
        if result.get("ok").and_then(Value::as_bool) == Some(false) {
            return Err(CoreError::RpcTransport(
                "sendBoc rejected: result returned ok=false".to_string(),
            ));
        }
        let hash = result
            .get("hash")
            .or_else(|| result.get("message_hash"))
            .and_then(|v| v.as_str())
            .map(|s| s.to_string());
        Ok(SendBocResult {
            accepted: true,
            hash,
        })
    }

    async fn get_address_balance(&self, address: &TonAddress) -> CoreResult<Option<u128>> {
        if !address.is_basechain() {
            return Err(CoreError::Address(format!(
                "Basechain-only (wc=0) required; rejected workchain {}",
                address.workchain
            )));
        }
        let raw_addr = address.to_raw_string();
        let encoded = utf8_percent_encode(&raw_addr, NON_ALPHANUMERIC).to_string();
        let url = match self.config.version {
            ToncenterApiVersion::V2 => format!(
                "{}?address={encoded}",
                self.v2_rest_endpoint("getAddressBalance")
            ),
            ToncenterApiVersion::V3 => format!(
                "{}?address={encoded}",
                self.endpoint("addressInformation")
            ),
        };
        let mut req = HttpRequest::get(url, self.config.timeout_ms);
        req.max_response_bytes = self.config.max_response_bytes;
        req.headers = self.build_headers(Vec::new());
        let resp = self.http.send(req).await?;
        let text = String::from_utf8_lossy(&resp.body);
        if resp.status < 200 || resp.status >= 300 {
            return Err(CoreError::RpcTransport(format!(
                "HTTP status {}: {}",
                resp.status,
                self.sanitize_error(&text)
            )));
        }
        let value: Value = serde_json::from_slice(&resp.body).map_err(|_| {
            CoreError::RpcTransport(format!(
                "malformed balance JSON response: {}",
                self.sanitize_error(&text)
            ))
        })?;
        if let Some(err) = value.get("error").filter(|v| !v.is_null()) {
            return Err(CoreError::RpcTransport(format!(
                "balance error: {}",
                self.sanitize_error(&err.to_string())
            )));
        }
        if value.get("ok").and_then(|v| v.as_bool()) == Some(false) {
            return Err(CoreError::RpcTransport(format!(
                "balance error: {}",
                self.sanitize_error(&text)
            )));
        }
        let candidate = value
            .get("result")
            .and_then(|r| {
                if r.is_object() {
                    r.get("balance").or_else(|| r.get("result"))
                } else {
                    Some(r)
                }
            })
            .or_else(|| value.get("balance"));
        let status = value
            .get("result")
            .and_then(Value::as_object)
            .and_then(|r| r.get("status"))
            .or_else(|| value.get("status"))
            .and_then(Value::as_str)
            .map(|s| s.to_ascii_lowercase());
        let is_zero_balance_status = matches!(
            status.as_deref(),
            Some("uninit") | Some("nonexist") | Some("frozen")
        );
        let candidate = match candidate {
            Some(Value::Null) => {
                if is_zero_balance_status {
                    return Ok(Some(0));
                }
                return Err(CoreError::RpcTransport(
                    "balance response has invalid type".to_string(),
                ));
            }
            Some(value) => value,
            None => {
                if is_zero_balance_status {
                    return Ok(Some(0));
                }
                return Err(CoreError::RpcTransport(
                    "balance response missing result".to_string(),
                ));
            }
        };
        let balance: u128 = match candidate {
            Value::String(s) => {
                let t = s.trim();
                if t.is_empty() || !t.chars().all(|c| c.is_ascii_digit()) {
                    return Err(CoreError::RpcTransport(
                        "balance response is not a non-negative integer".to_string(),
                    ));
                }
                t.parse::<u128>().map_err(|_| {
                    CoreError::RpcTransport("balance response overflows u128".to_string())
                })?
            }
            Value::Number(n) => {
                if let Some(u) = n.as_u64() {
                    u as u128
                } else {
                    return Err(CoreError::RpcTransport(
                        "balance response is not a non-negative integer".to_string(),
                    ));
                }
            }
            _ => {
                if is_zero_balance_status {
                    return Ok(Some(0));
                }
                return Err(CoreError::RpcTransport(
                    "balance response has invalid type".to_string(),
                ));
            }
        };
        Ok(Some(balance))
    }

    async fn get_transactions(
        &self,
        address: &TonAddress,
        limit: usize,
        after_lt: Option<u64>,
        after_hash: Option<&str>,
    ) -> CoreResult<Vec<TonTransaction>> {
        if !address.is_basechain() {
            return Err(CoreError::Address(format!(
                "Basechain-only (wc=0) required; rejected workchain {}",
                address.workchain
            )));
        }
        if limit == 0 || limit > MAX_TRANSACTIONS_PAGE_SIZE {
            return Err(CoreError::invalid(format!(
                "transactions limit must be in 1..={MAX_TRANSACTIONS_PAGE_SIZE}"
            )));
        }
        let raw_addr = address.to_raw_string();
        let encoded_addr = utf8_percent_encode(&raw_addr, NON_ALPHANUMERIC).to_string();
        match self.config.version {
            ToncenterApiVersion::V3 => {
                let url = if let Some(cursor_lt) = after_lt {
                    if cursor_lt == u64::MAX {
                        return Ok(Vec::new());
                    }
                    format!(
                        "{}?account={encoded_addr}&limit={limit}&sort=asc&start_lt={}",
                        self.endpoint("transactions"),
                        cursor_lt.saturating_add(1)
                    )
                } else {
                    format!(
                        "{}?account={encoded_addr}&limit={limit}&sort=desc",
                        self.endpoint("transactions")
                    )
                };
                let value = self.get_json(url).await?;
                let txs = decode_transaction_page(&value, address, limit, self.config.version)?;
                let mut filtered: Vec<TonTransaction> = txs
                    .into_iter()
                    .filter(|tx| after_lt.map(|c| tx.lt > c).unwrap_or(true))
                    .collect();
                filtered = dedupe_sort_transactions(filtered);
                filtered.truncate(limit);
                Ok(filtered)
            }
            ToncenterApiVersion::V2 => {
                let _cursor_hash = after_hash;
                let endpoint = self.v2_rest_endpoint("getTransactions");
                let mut collected: Vec<TonTransaction> = Vec::new();
                if after_lt.is_none() {
                    let url = format!(
                        "{endpoint}?address={encoded_addr}&limit={limit}&to_lt=0&archival=true"
                    );
                    let value = self.get_json(url).await?;
                    let txs = decode_transaction_page(&value, address, limit, self.config.version)?;
                    let mut sorted = dedupe_sort_transactions(txs);
                    sorted.truncate(limit);
                    return Ok(sorted);
                }
                let cursor_lt = after_lt.unwrap_or(0);
                let mut request_cursor: Option<(u64, String)> = None;
                for page in 0..MAX_V2_CATCHUP_PAGES {
                    let mut url = format!(
                        "{endpoint}?address={encoded_addr}&limit={limit}&to_lt=0&archival=true"
                    );
                    if let Some((lt, hash)) = &request_cursor {
                        let q_hash = utf8_percent_encode(
                            &encode_hash_for_v2_query(hash),
                            NON_ALPHANUMERIC,
                        )
                        .to_string();
                        url.push_str(&format!("&lt={lt}&hash={q_hash}"));
                    }
                    let value = self.get_json(url).await?;
                    let page_txs =
                        decode_transaction_page(&value, address, limit, self.config.version)?;
                    if page_txs.is_empty() {
                        break;
                    }
                    let page_len = page_txs.len();
                    let mut page_desc = dedupe_sort_transactions(page_txs);
                    page_desc.sort_by(|a, b| b.lt.cmp(&a.lt).then_with(|| b.hash.cmp(&a.hash)));
                    let min_lt = page_desc
                        .last()
                        .map(|t| t.lt)
                        .unwrap_or(u64::MAX);
                    let min_hash = page_desc
                        .last()
                        .map(|t| t.hash.clone())
                        .unwrap_or_default();
                    let reached_cursor = page_desc.iter().any(|tx| tx.lt <= cursor_lt);
                    let prev_min = request_cursor.as_ref().map(|(lt, _)| *lt);
                    collected.extend(page_desc);
                    if reached_cursor || page_len < limit {
                        break;
                    }
                    if prev_min == Some(min_lt) {
                        return Err(CoreError::RpcTransport(
                            "v2 transactions pagination did not advance".to_string(),
                        ));
                    }
                    if page + 1 == MAX_V2_CATCHUP_PAGES {
                        return Err(CoreError::CursorTooOld(format!(
                            "v2 transactions catch-up exceeded max {MAX_V2_CATCHUP_PAGES} pages"
                        )));
                    }
                    request_cursor = Some((min_lt, min_hash));
                }
                let mut filtered = dedupe_sort_transactions(collected);
                filtered.retain(|tx| tx.lt > cursor_lt);
                filtered.truncate(limit);
                Ok(filtered)
            }
        }
    }

    async fn get_transactions_before(
        &self,
        address: &TonAddress,
        limit: usize,
        before_lt: u64,
        before_hash: &str,
    ) -> CoreResult<Option<Vec<TonTransaction>>> {
        if !address.is_basechain() {
            return Err(CoreError::Address(format!(
                "Basechain-only (wc=0) required; rejected workchain {}",
                address.workchain
            )));
        }
        if limit == 0 || limit > MAX_TRANSACTIONS_PAGE_SIZE {
            return Err(CoreError::invalid(format!(
                "transactions limit must be in 1..={MAX_TRANSACTIONS_PAGE_SIZE}"
            )));
        }
        if before_lt == 0 {
            return Ok(Some(Vec::new()));
        }
        let raw_addr = address.to_raw_string();
        let encoded_addr = utf8_percent_encode(&raw_addr, NON_ALPHANUMERIC).to_string();
        match self.config.version {
            ToncenterApiVersion::V3 => {
                let end_lt = before_lt.saturating_sub(1);
                let url = format!(
                    "{}?account={encoded_addr}&limit={limit}&sort=desc&end_lt={end_lt}",
                    self.endpoint("transactions")
                );
                let value = self.get_json(url).await?;
                let txs =
                    decode_transaction_page(&value, address, limit, self.config.version)?;
                let filtered: Vec<TonTransaction> =
                    txs.into_iter().filter(|tx| tx.lt < before_lt).collect();
                let mut sorted = dedupe_sort_transactions(filtered);
                if sorted.len() > limit {
                    sorted.drain(..sorted.len() - limit);
                }
                Ok(Some(sorted))
            }
            ToncenterApiVersion::V2 => {
                if before_hash.trim().is_empty() {
                    return Err(CoreError::invalid("before_hash must not be empty"));
                }
                let endpoint = self.v2_rest_endpoint("getTransactions");
                let mut cursor_lt = before_lt;
                let mut cursor_hash = before_hash.to_string();
                let mut collected: Vec<TonTransaction> = Vec::new();
                let mut seen: std::collections::HashSet<(u64, String)> =
                    std::collections::HashSet::new();
                for page in 0..MAX_V2_CATCHUP_PAGES {
                    let remaining = limit.saturating_sub(collected.len());
                    if remaining == 0 {
                        break;
                    }
                    let req_limit = remaining
                        .saturating_add(1)
                        .clamp(1, MAX_TRANSACTIONS_PAGE_SIZE);
                    let q_hash = utf8_percent_encode(
                        &encode_hash_for_v2_query(&cursor_hash),
                        NON_ALPHANUMERIC,
                    )
                    .to_string();
                    let url = format!(
                        "{endpoint}?address={encoded_addr}&limit={req_limit}&to_lt=0&archival=true&lt={cursor_lt}&hash={q_hash}"
                    );
                    let value = self.get_json(url).await?;
                    let page_txs = decode_transaction_page(
                        &value,
                        address,
                        req_limit,
                        self.config.version,
                    )?;
                    if page_txs.is_empty() {
                        break;
                    }
                    let raw_page_len = page_txs.len();
                    let oldest = page_txs
                        .iter()
                        .map(|tx| (tx.lt, tx.hash.clone()))
                        .min_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
                    for tx in page_txs {
                        if tx.lt < before_lt && seen.insert((tx.lt, tx.hash.clone())) {
                            collected.push(tx);
                        }
                    }
                    let Some((min_lt, min_hash)) = oldest else {
                        break;
                    };
                    if collected.len() >= limit || raw_page_len < req_limit {
                        break;
                    }
                    if min_lt >= cursor_lt {
                        return Err(CoreError::RpcTransport(
                            "v2 backfill pagination did not advance".to_string(),
                        ));
                    }
                    if page + 1 == MAX_V2_CATCHUP_PAGES {
                        return Err(CoreError::RpcTransport(format!(
                            "v2 backfill pagination exceeded max {MAX_V2_CATCHUP_PAGES} pages"
                        )));
                    }
                    cursor_lt = min_lt;
                    cursor_hash = min_hash;
                }
                let mut sorted = dedupe_sort_transactions(collected);
                if sorted.len() > limit {
                    sorted.drain(..sorted.len() - limit);
                }
                Ok(Some(sorted))
            }
        }
    }

    async fn get_latest_transactions(
        &self,
        address: &TonAddress,
        limit: usize,
    ) -> CoreResult<Vec<TonTransaction>> {
        if !address.is_basechain() {
            return Err(CoreError::Address(format!(
                "Basechain-only (wc=0) required; rejected workchain {}",
                address.workchain
            )));
        }
        if limit == 0 || limit > MAX_TRANSACTIONS_PAGE_SIZE {
            return Err(CoreError::invalid(format!(
                "transactions limit must be in 1..={MAX_TRANSACTIONS_PAGE_SIZE}"
            )));
        }
        match self.config.version {
            ToncenterApiVersion::V3 => {
                let raw_addr = address.to_raw_string();
                let encoded_addr = utf8_percent_encode(&raw_addr, NON_ALPHANUMERIC).to_string();
                // Newest-first seed page (re-sorted ascending by dedupe_sort).
                let url = format!(
                    "{}?account={encoded_addr}&limit={limit}&sort=desc",
                    self.endpoint("transactions")
                );
                let value = self.get_json(url).await?;
                let txs = decode_transaction_page(&value, address, limit, self.config.version)?;
                let mut sorted = dedupe_sort_transactions(txs);
                sorted.truncate(limit);
                Ok(sorted)
            }
            ToncenterApiVersion::V2 => self.get_transactions(address, limit, None, None).await,
        }
    }
}

fn map_tlb_message(msg: ParsedTlbMessage) -> TonMessage {
    TonMessage {
        source: msg.src.filter(TonAddress::is_basechain),
        destination: msg.dest.filter(TonAddress::is_basechain),
        body_boc: msg.body_boc,
        created_lt: msg.created_lt,
    }
}

fn map_tlb_transaction(account: &TonAddress, tx: ParsedTlbTransaction) -> TonTransaction {
    TonTransaction {
        account: *account,
        lt: tx.lt,
        hash: hex::encode(tx.hash),
        now: tx.utime.min(u32::MAX as u64) as u32,
        in_msg: tx.in_msg.map(map_tlb_message),
        out_msgs: tx.out_msgs.into_iter().map(map_tlb_message).collect(),
        success: tx.success,
        aborted: tx.aborted,
    }
}

fn decode_tx_hash_32(raw: &str) -> CoreResult<[u8; 32]> {
    let trimmed = raw.trim();
    if trimmed.len() == 64 {
        if let Ok(bytes) = hex::decode(trimmed) {
            if let Ok(hash) = <[u8; 32]>::try_from(bytes.as_slice()) {
                return Ok(hash);
            }
        }
    }
    let decoded = base64::engine::general_purpose::STANDARD
        .decode(trimmed)
        .or_else(|_| base64::engine::general_purpose::URL_SAFE.decode(trimmed))
        .or_else(|_| base64::engine::general_purpose::STANDARD_NO_PAD.decode(trimmed))
        .or_else(|_| base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(trimmed));
    if let Ok(bytes) = decoded {
        if let Ok(hash) = <[u8; 32]>::try_from(bytes.as_slice()) {
            return Ok(hash);
        }
    }
    Err(CoreError::invalid(
        "before_hash must be a 32-byte hex or base64 transaction hash",
    ))
}

/// Direct ADNL liteserver implementation of [`TonRpcTransport`] backed by a
/// [`LiteClientTrait`] (defaulting to [`LiteClientPool`]).
pub struct AdnlTonRpcTransport<L: LiteClientTrait = LiteClientPool> {
    client: Arc<L>,
}

impl<L: LiteClientTrait> AdnlTonRpcTransport<L> {
    pub fn new(client: Arc<L>) -> Self {
        Self { client }
    }

    pub fn client(&self) -> &Arc<L> {
        &self.client
    }
}

#[async_trait]
impl<L: LiteClientTrait + 'static> TonRpcTransport for AdnlTonRpcTransport<L> {
    async fn run_get_method(
        &self,
        address: &TonAddress,
        method: &str,
        stack: Vec<StackValue>,
    ) -> CoreResult<GetMethodResult> {
        if !address.is_basechain() {
            return Err(CoreError::Address(format!(
                "Basechain-only (wc=0) required; rejected workchain {}",
                address.workchain
            )));
        }
        let method_id = parse_tvm_method_id(method)?;
        let params_boc = encode_vm_stack(&stack)?;
        let mc = self.client.get_masterchain_info().await?;
        self.client
            .run_smc_method(&mc.last, address, method_id, &params_boc)
            .await
    }

    async fn send_boc(&self, boc: &[u8]) -> CoreResult<SendBocResult> {
        let roots = Cell::from_boc(boc)?;
        if roots.len() != 1 {
            return Err(CoreError::invalid(format!(
                "send_boc BOC must contain exactly 1 root, got {}",
                roots.len()
            )));
        }
        let hash_hex = roots
            .first()
            .ok_or_else(|| CoreError::invalid("send_boc BOC must contain exactly 1 root"))?
            .hash_hex()
            .to_ascii_lowercase();
        let status = self.client.send_message(boc).await?;
        if status != 1 {
            return Err(CoreError::RpcTransport(format!(
                "liteserver sendMessage returned non-accepted status {status}"
            )));
        }
        Ok(SendBocResult {
            accepted: true,
            hash: Some(hash_hex),
        })
    }

    async fn get_address_balance(&self, address: &TonAddress) -> CoreResult<Option<u128>> {
        if !address.is_basechain() {
            return Err(CoreError::Address(format!(
                "Basechain-only (wc=0) required; rejected workchain {}",
                address.workchain
            )));
        }
        let mc = self.client.get_masterchain_info().await?;
        match self.client.get_account_state(&mc.last, address).await? {
            VerifiedAccountState::Present { balance_nano, .. } => Ok(Some(balance_nano)),
            VerifiedAccountState::Absent => Ok(Some(0)),
        }
    }

    async fn get_account_active(&self, address: &TonAddress) -> CoreResult<Option<bool>> {
        if !address.is_basechain() {
            return Err(CoreError::Address(format!(
                "Basechain-only (wc=0) required; rejected workchain {}",
                address.workchain
            )));
        }
        let mc = self.client.get_masterchain_info().await?;
        match self.client.get_account_state(&mc.last, address).await? {
            VerifiedAccountState::Absent => Ok(Some(false)),
            VerifiedAccountState::Present { status, .. } => {
                Ok(Some(status == AccountStatusKind::Active))
            }
        }
    }

    async fn get_transactions(
        &self,
        address: &TonAddress,
        limit: usize,
        after_lt: Option<u64>,
        after_hash: Option<&str>,
    ) -> CoreResult<Vec<TonTransaction>> {
        let after_hash_norm = after_hash
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| s.to_ascii_lowercase());
        let hash_matches_cursor = |tx_hash_hex: &str| match &after_hash_norm {
            Some(expected) => tx_hash_hex.eq_ignore_ascii_case(expected),
            None => true,
        };
        if !address.is_basechain() {
            return Err(CoreError::Address(format!(
                "Basechain-only (wc=0) required; rejected workchain {}",
                address.workchain
            )));
        }
        if limit == 0 || limit > MAX_TRANSACTIONS_PAGE_SIZE {
            return Err(CoreError::invalid(format!(
                "transactions limit must be in 1..={MAX_TRANSACTIONS_PAGE_SIZE}"
            )));
        }
        if after_lt == Some(u64::MAX) {
            return Ok(Vec::new());
        }
        let mc = self.client.get_masterchain_info().await?;
        let (mut cursor_lt, mut cursor_hash) =
            match self.client.get_account_state(&mc.last, address).await? {
                VerifiedAccountState::Absent => return Ok(Vec::new()),
                VerifiedAccountState::Present {
                    last_trans_lt,
                    last_trans_hash,
                    ..
                } => {
                    if last_trans_lt == 0
                        || after_lt.is_some_and(|cursor| last_trans_lt <= cursor)
                    {
                        return Ok(Vec::new());
                    }
                    (last_trans_lt, last_trans_hash)
                }
            };

        let mut collected: Vec<TonTransaction> = Vec::new();
        for page in 0..MAX_ADNL_RPC_TX_PAGES {
            let page_count = if after_lt.is_some() {
                MAX_LITESERVER_TX_COUNT
            } else {
                limit
                    .saturating_sub(collected.len())
                    .min(MAX_LITESERVER_TX_COUNT as usize)
                    .max(1) as u32
            };
            let txs = match self
                .client
                .get_transactions(address, page_count, cursor_lt, cursor_hash)
                .await?
            {
                LiteTxResult::HistoryPruned => {
                    if let Some(cursor) = after_lt {
                        return Err(CoreError::CursorTooOld(format!(
                            "ADNL history pruned before reaching requested cursor lt {cursor} (partial pages discarded)"
                        )));
                    }
                    break;
                }
                LiteTxResult::Transactions(txs) => txs,
            };
            if txs.is_empty() {
                break;
            }
            let mut oldest_lt = u64::MAX;
            let mut oldest_prev: Option<(u64, [u8; 32])> = None;
            let mut reached_cursor = false;
            for tx in txs {
                let tx_lt = tx.lt;
                if tx_lt <= oldest_lt {
                    oldest_lt = tx_lt;
                    oldest_prev = Some((tx.prev_trans_lt, tx.prev_trans_hash));
                }
                let tx_hash_hex = hex::encode(tx.hash);
                let boundary_reached = after_lt.is_some_and(|cursor| {
                    tx_lt < cursor
                        || (tx_lt == cursor && hash_matches_cursor(&tx_hash_hex))
                });
                if boundary_reached {
                    reached_cursor = true;
                    break;
                }
                if after_lt.is_some_and(|cursor| tx_lt <= cursor) {
                    continue;
                }
                collected.push(map_tlb_transaction(address, tx));
            }
            if after_lt.is_none() && collected.len() >= limit {
                break;
            }
            if reached_cursor {
                break;
            }
            let Some((prev_lt, prev_hash)) = oldest_prev else {
                break;
            };
            if prev_lt == 0 {
                break;
            }
            if prev_lt >= cursor_lt {
                return Err(CoreError::Protocol(
                    "non-decreasing prev_trans_lt during ADNL pagination".to_string(),
                ));
            }
            if after_lt.is_some_and(|cursor| prev_lt <= cursor) {
                break;
            }
            if page + 1 == MAX_ADNL_RPC_TX_PAGES {
                return Err(CoreError::CursorTooOld(format!(
                    "ADNL transactions catch-up exceeded max {MAX_ADNL_RPC_TX_PAGES} pages"
                )));
            }
            cursor_lt = prev_lt;
            cursor_hash = prev_hash;
        }

        if after_lt.is_none() {
            let mut newest = dedupe_sort_transactions(collected);
            newest.sort_by(|a, b| b.lt.cmp(&a.lt).then_with(|| b.hash.cmp(&a.hash)));
            newest.truncate(limit);
            return Ok(dedupe_sort_transactions(newest));
        }
        let mut sorted = dedupe_sort_transactions(collected);
        sorted.truncate(limit);
        Ok(sorted)
    }

    async fn get_transactions_before(
        &self,
        address: &TonAddress,
        limit: usize,
        before_lt: u64,
        before_hash: &str,
    ) -> CoreResult<Option<Vec<TonTransaction>>> {
        if !address.is_basechain() {
            return Err(CoreError::Address(format!(
                "Basechain-only (wc=0) required; rejected workchain {}",
                address.workchain
            )));
        }
        if limit == 0 || limit > MAX_TRANSACTIONS_PAGE_SIZE {
            return Err(CoreError::invalid(format!(
                "transactions limit must be in 1..={MAX_TRANSACTIONS_PAGE_SIZE}"
            )));
        }
        let hash_bytes = decode_tx_hash_32(before_hash)?;
        if before_lt == 0 {
            return Ok(Some(Vec::new()));
        }
        let mut cursor_lt = before_lt;
        let mut cursor_hash = hash_bytes;
        let mut collected: Vec<TonTransaction> = Vec::new();
        let mut seen: std::collections::HashSet<(u64, [u8; 32])> =
            std::collections::HashSet::new();
        for page in 0..MAX_ADNL_RPC_TX_PAGES {
            let remaining = limit.saturating_sub(collected.len());
            if remaining == 0 {
                break;
            }
            let page_count = if page == 0 {
                remaining
                    .saturating_add(1)
                    .min(MAX_LITESERVER_TX_COUNT as usize)
                    .max(1)
            } else {
                remaining
                    .min(MAX_LITESERVER_TX_COUNT as usize)
                    .max(1)
            } as u32;
            let txs = match self
                .client
                .get_transactions(address, page_count, cursor_lt, cursor_hash)
                .await?
            {
                LiteTxResult::HistoryPruned => break,
                LiteTxResult::Transactions(txs) => txs,
            };
            if txs.is_empty() {
                break;
            }
            let mut oldest_lt = u64::MAX;
            let mut oldest_prev: Option<(u64, [u8; 32])> = None;
            for tx in txs {
                let tx_lt = tx.lt;
                if tx_lt <= oldest_lt {
                    oldest_lt = tx_lt;
                    oldest_prev = Some((tx.prev_trans_lt, tx.prev_trans_hash));
                }
                if tx.lt < before_lt && seen.insert((tx.lt, tx.hash)) {
                    collected.push(map_tlb_transaction(address, tx));
                }
            }
            if collected.len() >= limit {
                break;
            }
            let Some((prev_lt, prev_hash)) = oldest_prev else {
                break;
            };
            if prev_lt == 0 {
                break;
            }
            if prev_lt >= cursor_lt {
                return Err(CoreError::Protocol(
                    "non-decreasing prev_trans_lt during ADNL backfill pagination".to_string(),
                ));
            }
            if page + 1 == MAX_ADNL_RPC_TX_PAGES {
                return Err(CoreError::RpcTransport(format!(
                    "ADNL backfill pagination exceeded max {MAX_ADNL_RPC_TX_PAGES} pages"
                )));
            }
            cursor_lt = prev_lt;
            cursor_hash = prev_hash;
        }
        let mut sorted = dedupe_sort_transactions(collected);
        if sorted.len() > limit {
            sorted.drain(..sorted.len() - limit);
        }
        Ok(Some(sorted))
    }

    async fn get_latest_transactions(
        &self,
        address: &TonAddress,
        limit: usize,
    ) -> CoreResult<Vec<TonTransaction>> {
        self.get_transactions(address, limit, None, None).await
    }
}

/// Base per-endpoint cooldown for HTTP endpoints in [`FailoverTonRpcTransport`].
const BASE_RPC_FAILOVER_COOLDOWN_SECS: u64 = 60;
/// Maximum per-endpoint cooldown for HTTP endpoints in [`FailoverTonRpcTransport`].
const MAX_RPC_FAILOVER_COOLDOWN_SECS: u64 = 1800;
/// Base per-endpoint cooldown for ADNL endpoints in [`FailoverTonRpcTransport`].
const BASE_ADNL_FAILOVER_COOLDOWN_SECS: u64 = 15;
/// Maximum per-endpoint cooldown for ADNL endpoints in [`FailoverTonRpcTransport`].
const MAX_ADNL_FAILOVER_COOLDOWN_SECS: u64 = 120;

#[derive(Clone, Copy)]
struct RpcFailureClass {
    retryable: bool,
    daily_or_midnight: bool,
}

fn classify_http_rpc_failure(error: &CoreError) -> RpcFailureClass {
    match error {
        CoreError::Io(_) | CoreError::Timeout(_) => RpcFailureClass {
            retryable: true,
            daily_or_midnight: false,
        },
        CoreError::RateLimited { .. } => {
            let lower = error.to_string().to_ascii_lowercase();
            RpcFailureClass {
                retryable: true,
                daily_or_midnight: lower.contains("daily") || lower.contains("midnight"),
            }
        }
        CoreError::Http(message) => {
            let lower = message.to_ascii_lowercase();
            RpcFailureClass {
                retryable: true,
                daily_or_midnight: lower.contains("daily") || lower.contains("midnight"),
            }
        }
        CoreError::Protocol(_) => RpcFailureClass {
            retryable: true,
            daily_or_midnight: false,
        },
        CoreError::RpcTransport(message) => {
            let lower = message.to_ascii_lowercase();
            if let Some(rest) = message.strip_prefix("HTTP status ") {
                let code_text: String = rest
                    .chars()
                    .take_while(|c| c.is_ascii_digit())
                    .collect();
                if let Ok(code) = code_text.parse::<u16>() {
                    if matches!(code, 401 | 403 | 408) {
                        return RpcFailureClass {
                            retryable: true,
                            daily_or_midnight: false,
                        };
                    }
                    if code == 429 {
                        return RpcFailureClass {
                            retryable: true,
                            daily_or_midnight: lower.contains("daily")
                                || lower.contains("midnight"),
                        };
                    }
                    if (500..=599).contains(&code) {
                        return RpcFailureClass {
                            retryable: true,
                            daily_or_midnight: false,
                        };
                    }
                    return RpcFailureClass {
                        retryable: false,
                        daily_or_midnight: false,
                    };
                }
            }
            if lower.starts_with("json-rpc error:") {
                const TRANSIENT_NEEDLES: [&str; 8] = [
                    "timeout",
                    "unavailable",
                    "rate limit",
                    "overload",
                    "502",
                    "503",
                    "504",
                    "too many requests",
                ];
                if TRANSIENT_NEEDLES
                    .iter()
                    .any(|needle| lower.contains(needle))
                {
                    return RpcFailureClass {
                        retryable: true,
                        daily_or_midnight: lower.contains("daily")
                            || lower.contains("midnight"),
                    };
                }
            }
            if lower.contains("malformed json response:")
                || lower.contains("response missing")
                || lower.contains("response is not")
                || lower.contains("invalid type")
                || lower.contains("exceeds max")
                || lower.contains("is not an object")
                || lower.contains("missing exit_code")
                || lower.contains("missing stack array")
            {
                return RpcFailureClass {
                    retryable: true,
                    daily_or_midnight: false,
                };
            }
            RpcFailureClass {
                retryable: false,
                daily_or_midnight: false,
            }
        }
        _ => RpcFailureClass {
            retryable: false,
            daily_or_midnight: false,
        },
    }
}

fn classify_rpc_failure_for_kind(error: &CoreError, kind: TransportEndpointKind) -> RpcFailureClass {
    if is_caller_error(error) {
        return RpcFailureClass {
            retryable: false,
            daily_or_midnight: false,
        };
    }
    match kind {
        TransportEndpointKind::Adnl => match error {
            CoreError::Io(_)
            | CoreError::Timeout(_)
            | CoreError::Protocol(_)
            | CoreError::RpcTransport(_)
            | CoreError::RateLimited { .. }
            | CoreError::Http(_) => RpcFailureClass {
                retryable: true,
                daily_or_midnight: false,
            },
            _ => RpcFailureClass {
                retryable: false,
                daily_or_midnight: false,
            },
        },
        TransportEndpointKind::Http => classify_http_rpc_failure(error),
    }
}

static FAILOVER_JITTER_COUNTER: AtomicU64 = AtomicU64::new(0);

#[derive(Default)]
struct EndpointHealth {
    cooldown_until: Option<Instant>,
    strikes: u32,
    last_failure: Option<Instant>,
    probe_in_flight: bool,
}

struct FailoverEndpoint {
    transport: Arc<dyn TonRpcTransport>,
    kind: TransportEndpointKind,
    is_fallback: bool,
    health: Mutex<EndpointHealth>,
}

struct HalfOpenProbeGuard<'a> {
    transport: &'a FailoverTonRpcTransport,
    index: usize,
}

impl Drop for HalfOpenProbeGuard<'_> {
    fn drop(&mut self) {
        self.transport.clear_probe(self.index);
    }
}

/// Multi-endpoint TON RPC transport with per-endpoint cooldown circuit
/// breaking on transient upstream failures, endpoint-aware failover across
/// ADNL and HTTP transports, optional telemetry, and one transient retry when
/// only a single endpoint is configured.
pub struct FailoverTonRpcTransport {
    endpoints: Vec<FailoverEndpoint>,
    telemetry: Option<Arc<TonTransportTelemetry>>,
}

impl FailoverTonRpcTransport {
    /// Wraps a primary HTTP transport plus ordered HTTP fallback transports.
    pub fn new(primary: ToncenterTransport, fallbacks: Vec<ToncenterTransport>) -> Self {
        let mut transports = Vec::with_capacity(1 + fallbacks.len());
        transports.push(primary);
        transports.extend(fallbacks);
        Self::from_transports_unchecked(transports)
    }

    /// Builds a failover transport from a non-empty ordered HTTP endpoint list.
    pub fn from_transports(transports: Vec<ToncenterTransport>) -> CoreResult<Self> {
        if transports.is_empty() {
            return Err(CoreError::Config(
                "FailoverTonRpcTransport requires at least one endpoint".to_string(),
            ));
        }
        Ok(Self::from_transports_unchecked(transports))
    }

    /// Builds a polymorphic failover transport from a non-empty ordered list of
    /// `(transport, kind)` pairs. The first endpoint is marked primary
    /// (`is_fallback = false`) and all remaining endpoints as fallbacks.
    pub fn from_arc_transports(
        endpoints: Vec<(Arc<dyn TonRpcTransport>, TransportEndpointKind)>,
    ) -> CoreResult<Self> {
        if endpoints.is_empty() {
            return Err(CoreError::Config(
                "FailoverTonRpcTransport requires at least one endpoint".to_string(),
            ));
        }
        Ok(Self {
            endpoints: endpoints
                .into_iter()
                .enumerate()
                .map(|(index, (transport, kind))| FailoverEndpoint {
                    transport,
                    kind,
                    is_fallback: index > 0,
                    health: Mutex::new(EndpointHealth::default()),
                })
                .collect(),
            telemetry: None,
        })
    }

    /// Attaches shared telemetry counters for per-endpoint outcome tracking.
    pub fn with_telemetry(mut self, telemetry: Arc<TonTransportTelemetry>) -> Self {
        self.telemetry = Some(telemetry);
        self
    }

    fn from_transports_unchecked(transports: Vec<ToncenterTransport>) -> Self {
        Self {
            endpoints: transports
                .into_iter()
                .enumerate()
                .map(|(index, transport)| FailoverEndpoint {
                    transport: Arc::new(transport),
                    kind: TransportEndpointKind::Http,
                    is_fallback: index > 0,
                    health: Mutex::new(EndpointHealth::default()),
                })
                .collect(),
            telemetry: None,
        }
    }

    pub fn endpoint_count(&self) -> usize {
        self.endpoints.len()
    }

    fn endpoint_in_cooldown(&self, index: usize) -> bool {
        let health = self.endpoints[index]
            .health
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        health
            .cooldown_until
            .is_some_and(|until| until > Instant::now())
    }

    fn clear_probe(&self, index: usize) {
        if let Some(endpoint) = self.endpoints.get(index) {
            let mut health = endpoint
                .health
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            health.probe_in_flight = false;
        }
    }

    /// Selects and reserves a single half-open recovery probe when every
    /// endpoint is in cooldown and the earliest-cooldown eligible endpoint has
    /// been quiet for at least one second since its last failure.
    fn try_acquire_half_open_probe(&self) -> Option<usize> {
        let now = Instant::now();
        let mut healths: Vec<std::sync::MutexGuard<'_, EndpointHealth>> = Vec::with_capacity(
            self.endpoints.len(),
        );
        for endpoint in &self.endpoints {
            healths.push(
                endpoint
                    .health
                    .lock()
                    .unwrap_or_else(|e| e.into_inner()),
            );
        }
        if healths
            .iter()
            .any(|health| !health.cooldown_until.is_some_and(|until| until > now))
        {
            return None;
        }
        if healths.iter().any(|health| health.probe_in_flight) {
            return None;
        }
        let mut best: Option<(usize, Instant)> = None;
        for (index, health) in healths.iter().enumerate() {
            let Some(until) = health.cooldown_until else {
                continue;
            };
            let Some(last_failure) = health.last_failure else {
                continue;
            };
            if now.duration_since(last_failure) < Duration::from_secs(1) {
                continue;
            }
            let better = match best {
                None => true,
                Some((best_index, best_until)) => {
                    until < best_until || (until == best_until && index < best_index)
                }
            };
            if better {
                best = Some((index, until));
            }
        }
        let (index, _) = best?;
        healths[index].probe_in_flight = true;
        Some(index)
    }

    fn record_success(&self, index: usize) {
        let mut health = self.endpoints[index]
            .health
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        health.strikes = 0;
        health.cooldown_until = None;
        health.last_failure = None;
        health.probe_in_flight = false;
    }

    fn record_failure(&self, index: usize, class: RpcFailureClass) {
        let kind = self.endpoints[index].kind;
        let (base_secs, max_secs) = match kind {
            TransportEndpointKind::Adnl => (
                BASE_ADNL_FAILOVER_COOLDOWN_SECS,
                MAX_ADNL_FAILOVER_COOLDOWN_SECS,
            ),
            TransportEndpointKind::Http => (
                BASE_RPC_FAILOVER_COOLDOWN_SECS,
                MAX_RPC_FAILOVER_COOLDOWN_SECS,
            ),
        };
        let now = Instant::now();
        let mut health = self.endpoints[index]
            .health
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        health.strikes = health.strikes.saturating_add(1);
        let secs = if class.daily_or_midnight {
            max_secs
        } else {
            let shift = health.strikes.saturating_sub(1).min(5);
            base_secs.saturating_mul(1u64 << shift).min(max_secs)
        };
        let now_nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos().min(u128::from(u64::MAX)) as u64)
            .unwrap_or(0);
        let counter = FAILOVER_JITTER_COUNTER.fetch_add(1, Ordering::Relaxed);
        let mixed = now_nanos.wrapping_add(counter.wrapping_mul(0x9E37_79B9_7F4A_7C15));
        let mixed = mixed ^ (mixed >> 29);
        let factor_permille = 800u64 + (mixed % 401); // [0.80, 1.20]
        let base_ms = secs.saturating_mul(1000);
        let jittered_ms = base_ms.saturating_mul(factor_permille) / 1000;
        health.cooldown_until = Some(now + Duration::from_millis(jittered_ms.max(1)));
        health.last_failure = Some(now);
        health.probe_in_flight = false;
    }

    fn record_telemetry_ok(&self, index: usize) {
        if let Some(telemetry) = &self.telemetry {
            let ep = &self.endpoints[index];
            telemetry.record_success(ep.kind, ep.is_fallback);
        }
    }

    fn record_telemetry_err(&self, index: usize, error: &CoreError) {
        if !is_caller_error(error) {
            if let Some(telemetry) = &self.telemetry {
                let ep = &self.endpoints[index];
                telemetry.record_error(ep.kind, ep.is_fallback);
            }
        }
    }

    fn min_cooldown_remaining_secs(&self) -> Option<u64> {
        let now = Instant::now();
        self.endpoints
            .iter()
            .filter_map(|endpoint| {
                let health = endpoint
                    .health
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                health.cooldown_until
            })
            .filter(|until| *until > now)
            .map(|until| until.duration_since(now).as_secs().max(1))
            .min()
    }

    async fn execute<T, F>(&self, mut call: F) -> CoreResult<T>
    where
        T: Send,
        F: for<'a> FnMut(
            &'a Arc<dyn TonRpcTransport>,
        ) -> Pin<Box<dyn Future<Output = CoreResult<T>> + Send + 'a>>,
    {
        if self.endpoints.is_empty() {
            return Err(CoreError::Config(
                "FailoverTonRpcTransport requires at least one endpoint".to_string(),
            ));
        }
        if self.endpoints.len() == 1 {
            let mut probe = false;
            if self.endpoint_in_cooldown(0) {
                if self.try_acquire_half_open_probe() != Some(0) {
                    return Err(CoreError::RateLimited {
                        retry_after_sec: self.min_cooldown_remaining_secs().unwrap_or(1).max(1),
                    });
                }
                probe = true;
            }
            let _probe_guard = if probe {
                Some(HalfOpenProbeGuard {
                    transport: self,
                    index: 0,
                })
            } else {
                None
            };
            let kind = self.endpoints[0].kind;
            let transport = &self.endpoints[0].transport;
            let first = call(transport).await;
            match first {
                Ok(value) => {
                    self.record_success(0);
                    self.record_telemetry_ok(0);
                    return Ok(value);
                }
                Err(error) => {
                    self.record_telemetry_err(0, &error);
                    let class = classify_rpc_failure_for_kind(&error, kind);
                    if !class.retryable {
                        self.clear_probe(0);
                        return Err(error);
                    }
                    if probe {
                        self.record_failure(0, class);
                        return Err(error);
                    }
                    let retry = call(transport).await;
                    match retry {
                        Ok(value) => {
                            self.record_success(0);
                            self.record_telemetry_ok(0);
                            return Ok(value);
                        }
                        Err(retry_error) => {
                            self.record_telemetry_err(0, &retry_error);
                            let retry_class =
                                classify_rpc_failure_for_kind(&retry_error, kind);
                            if retry_class.retryable {
                                self.record_failure(0, retry_class);
                            } else {
                                self.clear_probe(0);
                            }
                            return Err(retry_error);
                        }
                    }
                }
            }
        }
        let mut available = Vec::new();
        for index in 0..self.endpoints.len() {
            if !self.endpoint_in_cooldown(index) {
                available.push(index);
            }
        }
        if available.is_empty() {
            if let Some(index) = self.try_acquire_half_open_probe() {
                let _probe_guard = HalfOpenProbeGuard {
                    transport: self,
                    index,
                };
                let kind = self.endpoints[index].kind;
                let transport = &self.endpoints[index].transport;
                let result = call(transport).await;
                match result {
                    Ok(value) => {
                        self.record_success(index);
                        self.record_telemetry_ok(index);
                        return Ok(value);
                    }
                    Err(error) => {
                        self.record_telemetry_err(index, &error);
                        let class = classify_rpc_failure_for_kind(&error, kind);
                        if class.retryable {
                            self.record_failure(index, class);
                        } else {
                            self.clear_probe(index);
                        }
                        return Err(error);
                    }
                }
            }
            return Err(CoreError::RateLimited {
                retry_after_sec: self.min_cooldown_remaining_secs().unwrap_or(1).max(1),
            });
        }
        let mut last_error: Option<CoreError> = None;
        for index in available {
            let kind = self.endpoints[index].kind;
            let transport = &self.endpoints[index].transport;
            match call(transport).await {
                Ok(value) => {
                    self.record_success(index);
                    self.record_telemetry_ok(index);
                    return Ok(value);
                }
                Err(error) => {
                    self.record_telemetry_err(index, &error);
                    let class = classify_rpc_failure_for_kind(&error, kind);
                    if class.retryable {
                        self.record_failure(index, class);
                        last_error = Some(error);
                        continue;
                    }
                    self.clear_probe(index);
                    return Err(error);
                }
            }
        }
        if let Some(error) = last_error {
            Err(error)
        } else {
            Err(CoreError::RateLimited {
                retry_after_sec: self.min_cooldown_remaining_secs().unwrap_or(1).max(1),
            })
        }
    }

    /// Runs exactly one attempt against the first available endpoint (or a
    /// single half-open recovery probe) without retrying or failing over.
    /// Used for state-changing `send_boc` broadcasts where a retry could
    /// double-broadcast a signed message.
    async fn execute_no_retry<T, F>(&self, mut call: F) -> CoreResult<T>
    where
        T: Send,
        F: for<'a> FnMut(
            &'a Arc<dyn TonRpcTransport>,
        ) -> Pin<Box<dyn Future<Output = CoreResult<T>> + Send + 'a>>,
    {
        if self.endpoints.is_empty() {
            return Err(CoreError::Config(
                "FailoverTonRpcTransport requires at least one endpoint".to_string(),
            ));
        }
        let mut first_available: Option<usize> = None;
        for index in 0..self.endpoints.len() {
            if !self.endpoint_in_cooldown(index) {
                first_available = Some(index);
                break;
            }
        }
        let index = match first_available {
            Some(index) => index,
            None => {
                let Some(probe_index) = self.try_acquire_half_open_probe() else {
                    return Err(CoreError::RateLimited {
                        retry_after_sec: self.min_cooldown_remaining_secs().unwrap_or(1).max(1),
                    });
                };
                probe_index
            }
        };
        let _probe_guard = HalfOpenProbeGuard {
            transport: self,
            index,
        };
        let kind = self.endpoints[index].kind;
        let transport = &self.endpoints[index].transport;
        let result = call(transport).await;
        match result {
            Ok(value) => {
                self.record_success(index);
                self.record_telemetry_ok(index);
                Ok(value)
            }
            Err(error) => {
                self.record_telemetry_err(index, &error);
                let class = classify_rpc_failure_for_kind(&error, kind);
                if class.retryable {
                    self.record_failure(index, class);
                } else {
                    self.clear_probe(index);
                }
                Err(error)
            }
        }
    }
}

/// Shared configuration for building a unified ADNL + HTTP fallback TON RPC stack.
#[derive(Clone)]
pub struct TonRpcStackConfig {
    pub source: TonRpcSource,
    pub network: TonNetwork,
    pub rpc_endpoint: Option<String>,
    pub rpc_api_key: Option<String>,
    pub rpc_fallback_endpoints: Vec<String>,
    pub liteserver_config_path: Option<PathBuf>,
    pub adnl_max_connections: usize,
    pub adnl_timeout_ms: u64,
}

impl std::fmt::Debug for TonRpcStackConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TonRpcStackConfig")
            .field("source", &self.source)
            .field("network", &self.network)
            .field("rpc_endpoint", &self.rpc_endpoint)
            .field(
                "rpc_api_key",
                &self.rpc_api_key.as_ref().map(|_| "<redacted>"),
            )
            .field("rpc_fallback_endpoints", &self.rpc_fallback_endpoints)
            .field("liteserver_config_path", &self.liteserver_config_path)
            .field("adnl_max_connections", &self.adnl_max_connections)
            .field("adnl_timeout_ms", &self.adnl_timeout_ms)
            .finish()
    }
}

/// Built unified TON RPC transport plus optional pool handle and shared telemetry.
pub struct BuiltTonRpcStack {
    pub transport: Arc<dyn TonRpcTransport>,
    pub lite_pool: Option<Arc<LiteClientPool>>,
    pub telemetry: Arc<TonTransportTelemetry>,
}

/// Parses `TON_RPC_SOURCE`, defaulting to [`TonRpcSource::AdnlWithHttpFallback`]
/// when unset or blank.
pub fn parse_ton_rpc_source_env(env: &EnvMap) -> CoreResult<TonRpcSource> {
    let raw = env.get("TON_RPC_SOURCE").map(|s| s.trim()).unwrap_or("");
    if raw.is_empty() {
        Ok(TonRpcSource::AdnlWithHttpFallback)
    } else {
        TonRpcSource::parse(raw)
    }
}

fn endpoint_host_network(url_str: &str) -> Option<TonNetwork> {
    let url = Url::parse(url_str.trim()).ok()?;
    let host = url.host_str()?.to_ascii_lowercase();
    let host = host.trim_end_matches('.');
    if host.split('.').any(|label| label == "testnet") {
        return Some(TonNetwork::Testnet);
    }
    if matches!(
        host,
        "toncenter.com" | "mainnet.toncenter.com" | "tonapi.io" | "mainnet.tonapi.io"
    ) {
        return Some(TonNetwork::Mainnet);
    }
    None
}

fn validate_rpc_fallback_endpoint_networks(
    network: TonNetwork,
    rpc_fallback_endpoints: &[String],
) -> CoreResult<()> {
    for fallback in rpc_fallback_endpoints {
        if let Some(endpoint_network) = endpoint_host_network(fallback) {
            if endpoint_network != network {
                return Err(CoreError::Config(format!(
                    "RPC fallback endpoint host network ({}) conflicts with resolved TON network ({})",
                    endpoint_network.as_str(),
                    network.as_str()
                )));
            }
        }
    }
    Ok(())
}

/// Resolves the target [`TonNetwork`] from `TON_NETWORK`, failing closed when
/// an explicit `TON_NETWORK` or `network_id_hint` disagrees with the endpoint
/// host network. Only the parsed URL host is inspected (never path/query).
pub fn resolve_ton_network_env(
    env: &EnvMap,
    network_id_hint: Option<i32>,
    rpc_endpoint_hint: Option<&str>,
) -> CoreResult<TonNetwork> {
    let raw = env.get("TON_NETWORK").map(|s| s.trim()).unwrap_or("");
    let hint_network = network_id_hint.and_then(TonNetwork::from_network_id);
    let endpoint_network = rpc_endpoint_hint.and_then(endpoint_host_network);
    if !raw.is_empty() {
        let parsed = TonNetwork::parse(raw)?;
        if let Some(hint_net) = hint_network {
            if hint_net != parsed {
                return Err(CoreError::Config(format!(
                    "TON_NETWORK ({}) conflicts with network_id ({})",
                    parsed.as_str(),
                    hint_net.as_str()
                )));
            }
        }
        if let Some(endpoint_net) = endpoint_network {
            if endpoint_net != parsed {
                return Err(CoreError::Config(format!(
                    "TON_NETWORK ({}) conflicts with RPC_ENDPOINT host network ({})",
                    parsed.as_str(),
                    endpoint_net.as_str()
                )));
            }
        }
        return Ok(parsed);
    }
    if let Some(hint_net) = hint_network {
        if let Some(endpoint_net) = endpoint_network {
            if endpoint_net != hint_net {
                return Err(CoreError::Config(format!(
                    "network_id ({}) conflicts with RPC_ENDPOINT host network ({})",
                    hint_net.as_str(),
                    endpoint_net.as_str()
                )));
            }
        }
        return Ok(hint_net);
    }
    if let Some(endpoint_net) = endpoint_network {
        return Ok(endpoint_net);
    }
    Ok(TonNetwork::Mainnet)
}

/// Parses comma-separated `RPC_FALLBACK_ENDPOINTS`, accepting HTTPS URLs or
/// loopback HTTP URLs (matching `aegis-indexer` daemon semantics).
pub fn parse_rpc_fallback_endpoints_env(env: &EnvMap) -> CoreResult<Vec<String>> {
    let raw = env
        .get("RPC_FALLBACK_ENDPOINTS")
        .map(|s| s.trim())
        .unwrap_or("");
    let mut endpoints = Vec::new();
    if !raw.is_empty() {
        for part in raw.split(',') {
            let trimmed = part.trim();
            if trimmed.is_empty() {
                continue;
            }
            let url = validate_https_url(trimmed, "RPC_FALLBACK_ENDPOINTS", true)?;
            endpoints.push(url.as_str().trim_end_matches('/').to_string());
        }
    }
    Ok(endpoints)
}

/// Returns the primary `RPC_API_KEY` for a fallback endpoint only when both
/// URLs share the exact same origin: identical scheme, ASCII case-insensitive
/// host, and effective port. Cross-network, third-party, malformed, or
/// missing-key cases return `None` so the primary key is never leaked.
pub fn rpc_fallback_api_key(
    primary_endpoint: &str,
    fallback_endpoint: &str,
    primary_api_key: Option<&str>,
) -> Option<String> {
    let key = primary_api_key?;
    let primary = Url::parse(primary_endpoint).ok()?;
    let fallback = Url::parse(fallback_endpoint).ok()?;
    if primary.scheme() != fallback.scheme() {
        return None;
    }
    let (Some(primary_host), Some(fallback_host)) = (primary.host_str(), fallback.host_str())
    else {
        return None;
    };
    if !primary_host.eq_ignore_ascii_case(fallback_host) {
        return None;
    }
    if primary.port_or_known_default() != fallback.port_or_known_default() {
        return None;
    }
    Some(key.to_string())
}

/// Parses unified TON RPC stack settings from environment variables.
///
/// When `TON_RPC_SOURCE` is unset or blank, defaults to
/// [`TonRpcSource::AdnlWithHttpFallback`] if `rpc_endpoint` is set, and to pure
/// [`TonRpcSource::Adnl`] when `rpc_endpoint` is `None`.
pub fn parse_ton_rpc_stack_config(
    env: &EnvMap,
    rpc_endpoint: Option<String>,
    rpc_api_key: Option<String>,
    rpc_fallback_endpoints: Vec<String>,
    network_id_hint: Option<i32>,
) -> CoreResult<TonRpcStackConfig> {
    let raw_source = env.get("TON_RPC_SOURCE").map(|s| s.trim()).unwrap_or("");
    let source = if raw_source.is_empty() {
        if rpc_endpoint.is_some() {
            TonRpcSource::AdnlWithHttpFallback
        } else {
            TonRpcSource::Adnl
        }
    } else {
        TonRpcSource::parse(raw_source)?
    };
    if source == TonRpcSource::Http && rpc_endpoint.is_none() {
        return Err(CoreError::Config(
            "TON_RPC_SOURCE=http requires RPC_ENDPOINT".to_string(),
        ));
    }
    let network = resolve_ton_network_env(env, network_id_hint, rpc_endpoint.as_deref())?;
    validate_rpc_fallback_endpoint_networks(network, &rpc_fallback_endpoints)?;
    let liteserver_config_path = match env
        .get("TON_LITESERVER_CONFIG_PATH")
        .map(|s| s.trim())
        .unwrap_or("")
    {
        "" => None,
        raw => Some(PathBuf::from(validate_path_env(
            raw,
            "TON_LITESERVER_CONFIG_PATH",
        )?)),
    };
    let adnl_max_connections = parse_u64_env(
        env,
        "TON_ADNL_MAX_CONNECTIONS",
        DEFAULT_TON_ADNL_MAX_CONNECTIONS as u64,
        MIN_TON_ADNL_MAX_CONNECTIONS as u64,
        MAX_TON_ADNL_MAX_CONNECTIONS as u64,
    )? as usize;
    let adnl_timeout_ms = parse_u64_env(
        env,
        "TON_ADNL_TIMEOUT_MS",
        DEFAULT_TON_ADNL_TIMEOUT_MS,
        MIN_TON_ADNL_TIMEOUT_MS,
        MAX_TON_ADNL_TIMEOUT_MS,
    )?;
    Ok(TonRpcStackConfig {
        source,
        network,
        rpc_endpoint,
        rpc_api_key,
        rpc_fallback_endpoints,
        liteserver_config_path,
        adnl_max_connections,
        adnl_timeout_ms,
    })
}

/// Validated daemon TON RPC environment shared by all daemons.
#[derive(Clone)]
pub struct ParsedDaemonRpcEnv {
    pub rpc_endpoint: Option<String>,
    pub rpc_api_key: Option<String>,
    pub rpc_fallback_endpoints: Vec<String>,
    pub explicit_adnl: bool,
    pub stack_config: TonRpcStackConfig,
}

impl std::fmt::Debug for ParsedDaemonRpcEnv {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ParsedDaemonRpcEnv")
            .field("rpc_endpoint", &self.rpc_endpoint)
            .field(
                "rpc_api_key",
                &self.rpc_api_key.as_ref().map(|_| "<redacted>"),
            )
            .field("rpc_fallback_endpoints", &self.rpc_fallback_endpoints)
            .field("explicit_adnl", &self.explicit_adnl)
            .field("stack_config", &self.stack_config)
            .finish()
    }
}

/// Parses and validates all daemon RPC environment variables in one place.
pub fn parse_daemon_rpc_env(
    env: &EnvMap,
    network_id_hint: Option<i32>,
) -> CoreResult<ParsedDaemonRpcEnv> {
    let rpc_endpoint = match env.get("RPC_ENDPOINT").map(|s| s.trim()).unwrap_or("") {
        "" => None,
        raw => {
            let url = validate_https_url(raw, "RPC_ENDPOINT", true)?;
            Some(url.as_str().trim_end_matches('/').to_string())
        }
    };
    let raw_api_key = env.get("RPC_API_KEY").map(|s| s.as_str()).unwrap_or("");
    if raw_api_key
        .chars()
        .any(|c| c == '\r' || c == '\n' || c == '\0')
    {
        return Err(CoreError::Config(
            "RPC_API_KEY is too long or invalid".to_string(),
        ));
    }
    let rpc_api_key = Some(raw_api_key.trim().to_string()).filter(|s| !s.is_empty());
    if let Some(key) = &rpc_api_key {
        if key.len() > 512 {
            return Err(CoreError::Config(
                "RPC_API_KEY is too long or invalid".to_string(),
            ));
        }
    }
    let rpc_fallback_endpoints = parse_rpc_fallback_endpoints_env(env)?;
    let explicit_adnl = env
        .get("TON_RPC_SOURCE")
        .map(|s| s.trim().eq_ignore_ascii_case("adnl"))
        .unwrap_or(false);
    let stack_config = parse_ton_rpc_stack_config(
        env,
        rpc_endpoint.clone(),
        rpc_api_key.clone(),
        rpc_fallback_endpoints.clone(),
        network_id_hint,
    )?;
    Ok(ParsedDaemonRpcEnv {
        rpc_endpoint,
        rpc_api_key,
        rpc_fallback_endpoints,
        explicit_adnl,
        stack_config,
    })
}

fn build_toncenter_transport(
    http: Arc<dyn HttpTransport>,
    endpoint: &str,
    api_key: Option<String>,
) -> CoreResult<ToncenterTransport> {
    let url = validate_https_url(endpoint.trim(), "RPC_ENDPOINT", true)?;
    let path = url.path();
    let is_v3 = path == "/api/v3" || path.starts_with("/api/v3/");
    let cfg = if is_v3 {
        ToncenterConfig::v3(endpoint.to_string(), api_key)?
    } else {
        ToncenterConfig::v2(endpoint.to_string(), api_key)?
    };
    Ok(ToncenterTransport::new(http, cfg))
}

fn build_http_transports(
    config: &TonRpcStackConfig,
    http: Arc<dyn HttpTransport>,
) -> CoreResult<Vec<ToncenterTransport>> {
    validate_rpc_fallback_endpoint_networks(config.network, &config.rpc_fallback_endpoints)?;
    let Some(primary_endpoint) = config.rpc_endpoint.as_deref() else {
        return Ok(Vec::new());
    };
    let mut transports = Vec::with_capacity(1 + config.rpc_fallback_endpoints.len());
    transports.push(build_toncenter_transport(
        http.clone(),
        primary_endpoint,
        config.rpc_api_key.clone(),
    )?);
    for fallback_endpoint in &config.rpc_fallback_endpoints {
        let fallback_api_key = rpc_fallback_api_key(
            primary_endpoint,
            fallback_endpoint,
            config.rpc_api_key.as_deref(),
        );
        transports.push(build_toncenter_transport(
            http.clone(),
            fallback_endpoint,
            fallback_api_key,
        )?);
    }
    Ok(transports)
}

fn build_lite_pool(config: &TonRpcStackConfig) -> CoreResult<Arc<LiteClientPool>> {
    let global_config = match &config.liteserver_config_path {
        Some(path) => {
            let global = GlobalConfig::from_file_bounded(path, false)?;
            global.validate_for_network(config.network)?;
            global
        }
        None => GlobalConfig::default_for_network(config.network)?,
    };
    let mut pool_config = LiteClientPoolConfig::default();
    pool_config.max_active_connections = config.adnl_max_connections;
    pool_config.query_timeout_ms = config.adnl_timeout_ms;
    pool_config.connect_timeout_ms = pool_config.connect_timeout_ms.min(config.adnl_timeout_ms);
    pool_config.handshake_timeout_ms =
        pool_config.handshake_timeout_ms.min(config.adnl_timeout_ms);
    Ok(Arc::new(LiteClientPool::new(global_config, pool_config)?))
}

/// Builds a unified TON RPC transport stack with ADNL liteserver pooling,
/// optional same-origin-isolated HTTP fallbacks, and shared telemetry.
pub fn build_ton_rpc_stack(
    config: &TonRpcStackConfig,
    http: Arc<dyn HttpTransport>,
) -> CoreResult<BuiltTonRpcStack> {
    match config.source {
        TonRpcSource::Adnl => {
            let lite_pool = build_lite_pool(config)?;
            let telemetry = Arc::new(TonTransportTelemetry::new(
                config.source,
                config.network,
                Some(lite_pool.clone()),
            ));
            let adnl: Arc<dyn TonRpcTransport> =
                Arc::new(AdnlTonRpcTransport::new(lite_pool.clone()));
            let transport: Arc<dyn TonRpcTransport> = Arc::new(TelemetryTonRpcTransport {
                inner: adnl,
                kind: TransportEndpointKind::Adnl,
                is_fallback: false,
                telemetry: telemetry.clone(),
            });
            Ok(BuiltTonRpcStack {
                transport,
                lite_pool: Some(lite_pool),
                telemetry,
            })
        }
        TonRpcSource::AdnlWithHttpFallback => {
            let lite_pool = build_lite_pool(config)?;
            let telemetry = Arc::new(TonTransportTelemetry::new(
                config.source,
                config.network,
                Some(lite_pool.clone()),
            ));
            let adnl: Arc<dyn TonRpcTransport> =
                Arc::new(AdnlTonRpcTransport::new(lite_pool.clone()));
            let http_transports = build_http_transports(config, http)?;
            let transport: Arc<dyn TonRpcTransport> = if http_transports.is_empty() {
                Arc::new(TelemetryTonRpcTransport {
                    inner: adnl,
                    kind: TransportEndpointKind::Adnl,
                    is_fallback: false,
                    telemetry: telemetry.clone(),
                })
            } else {
                let mut endpoints: Vec<(Arc<dyn TonRpcTransport>, TransportEndpointKind)> =
                    Vec::with_capacity(1 + http_transports.len());
                endpoints.push((adnl, TransportEndpointKind::Adnl));
                for http_transport in http_transports {
                    endpoints.push((Arc::new(http_transport), TransportEndpointKind::Http));
                }
                Arc::new(
                    FailoverTonRpcTransport::from_arc_transports(endpoints)?
                        .with_telemetry(telemetry.clone()),
                )
            };
            Ok(BuiltTonRpcStack {
                transport,
                lite_pool: Some(lite_pool),
                telemetry,
            })
        }
        TonRpcSource::Http => {
            if config.rpc_endpoint.is_none() {
                return Err(CoreError::Config(
                    "TON_RPC_SOURCE=http requires RPC_ENDPOINT".to_string(),
                ));
            }
            let http_transports = build_http_transports(config, http)?;
            let telemetry = Arc::new(TonTransportTelemetry::new(
                config.source,
                config.network,
                None,
            ));
            let endpoints: Vec<(Arc<dyn TonRpcTransport>, TransportEndpointKind)> = http_transports
                .into_iter()
                .map(|t| (Arc::new(t) as Arc<dyn TonRpcTransport>, TransportEndpointKind::Http))
                .collect();
            let transport: Arc<dyn TonRpcTransport> = Arc::new(
                FailoverTonRpcTransport::from_arc_transports(endpoints)?
                    .with_telemetry(telemetry.clone()),
            );
            Ok(BuiltTonRpcStack {
                transport,
                lite_pool: None,
                telemetry,
            })
        }
    }
}

#[async_trait]
impl TonRpcTransport for FailoverTonRpcTransport {
    async fn run_get_method(
        &self,
        address: &TonAddress,
        method: &str,
        stack: Vec<StackValue>,
    ) -> CoreResult<GetMethodResult> {
        let address = *address;
        let method = method.to_string();
        self.execute(|transport| {
            let method = method.clone();
            let stack = stack.clone();
            Box::pin(async move {
                transport
                    .run_get_method(&address, &method, stack)
                    .await
            })
        })
        .await
    }

    async fn send_boc(&self, boc: &[u8]) -> CoreResult<SendBocResult> {
        let boc = boc.to_vec();
        self.execute_no_retry(|transport| {
            let boc = boc.clone();
            Box::pin(async move { transport.send_boc(&boc).await })
        })
        .await
    }

    async fn get_address_balance(&self, address: &TonAddress) -> CoreResult<Option<u128>> {
        let address = *address;
        self.execute(|transport| {
            Box::pin(async move { transport.get_address_balance(&address).await })
        })
        .await
    }

    async fn get_account_active(&self, address: &TonAddress) -> CoreResult<Option<bool>> {
        let address = *address;
        self.execute(|transport| {
            Box::pin(async move { transport.get_account_active(&address).await })
        })
        .await
    }

    async fn get_transactions(
        &self,
        address: &TonAddress,
        limit: usize,
        after_lt: Option<u64>,
        after_hash: Option<&str>,
    ) -> CoreResult<Vec<TonTransaction>> {
        let address = *address;
        let after_hash = after_hash.map(str::to_string);
        self.execute(|transport| {
            let after_hash = after_hash.clone();
            Box::pin(async move {
                transport
                    .get_transactions(&address, limit, after_lt, after_hash.as_deref())
                    .await
            })
        })
        .await
    }

    async fn get_transactions_before(
        &self,
        address: &TonAddress,
        limit: usize,
        before_lt: u64,
        before_hash: &str,
    ) -> CoreResult<Option<Vec<TonTransaction>>> {
        let address = *address;
        let before_hash = before_hash.to_string();
        self.execute(|transport| {
            let before_hash = before_hash.clone();
            Box::pin(async move {
                transport
                    .get_transactions_before(&address, limit, before_lt, &before_hash)
                    .await
            })
        })
        .await
    }

    async fn get_latest_transactions(
        &self,
        address: &TonAddress,
        limit: usize,
    ) -> CoreResult<Vec<TonTransaction>> {
        let address = *address;
        self.execute(|transport| {
            Box::pin(async move { transport.get_latest_transactions(&address, limit).await })
        })
        .await
    }
}

#[derive(Clone)]
pub struct AegisTonRpc {
    transport: Arc<dyn TonRpcTransport>,
    pool_address: TonAddress,
    oracle_epoch_address: Option<TonAddress>,
    guardian_timelock_address: Option<TonAddress>,
}

impl AegisTonRpc {
    pub fn new(
        transport: Arc<dyn TonRpcTransport>,
        pool_address: TonAddress,
        oracle_epoch_address: Option<TonAddress>,
        guardian_timelock_address: Option<TonAddress>,
    ) -> CoreResult<Self> {
        if !pool_address.is_basechain() {
            return Err(CoreError::Address(
                "pool address must be Basechain (wc=0)".to_string(),
            ));
        }
        if let Some(a) = &oracle_epoch_address {
            if !a.is_basechain() {
                return Err(CoreError::Address(
                    "oracle epoch address must be Basechain (wc=0)".to_string(),
                ));
            }
        }
        if let Some(a) = &guardian_timelock_address {
            if !a.is_basechain() {
                return Err(CoreError::Address(
                    "guardian timelock address must be Basechain (wc=0)".to_string(),
                ));
            }
        }
        Ok(Self {
            transport,
            pool_address,
            oracle_epoch_address,
            guardian_timelock_address,
        })
    }

    pub fn pool_address(&self) -> &TonAddress {
        &self.pool_address
    }

    async fn run_get(&self, address: &TonAddress, method: &str) -> CoreResult<Vec<StackValue>> {
        self.run_get_with_stack(address, method, Vec::new()).await
    }

    async fn run_get_with_stack(
        &self,
        address: &TonAddress,
        method: &str,
        stack: Vec<StackValue>,
    ) -> CoreResult<Vec<StackValue>> {
        if !address.is_basechain() {
            return Err(CoreError::Address(
                "Basechain-only (wc=0) required for contract calls".to_string(),
            ));
        }
        let res = self.transport.run_get_method(address, method, stack).await?;
        if res.exit_code != 0 {
            return Err(CoreError::Rpc {
                method: method.to_string(),
                exit_code: res.exit_code,
            });
        }
        Ok(res.stack)
    }

    pub async fn get_pool_state(&self) -> CoreResult<PoolState> {
        decode_pool_state(&self.run_get(&self.pool_address, "getPoolState").await?)
    }

    pub async fn get_oracle_state(&self) -> CoreResult<PoolOracleState> {
        decode_oracle_state(&self.run_get(&self.pool_address, "getOracleState").await?)
    }

    pub async fn get_irm_state(&self) -> CoreResult<PoolIrmState> {
        decode_irm_state(&self.run_get(&self.pool_address, "getIrmState").await?)
    }

    pub async fn get_circuit_breaker_state(&self) -> CoreResult<PoolCircuitBreakerState> {
        decode_circuit_breaker_state(
            &self
                .run_get(&self.pool_address, "getCircuitBreakerState")
                .await?,
        )
    }

    pub async fn get_escrow_counts(&self) -> CoreResult<PoolEscrowCounts> {
        decode_escrow_counts(&self.run_get(&self.pool_address, "getEscrowCounts").await?)
    }

    /// `IsolatedPool.getRiskParams()` 13-tuple.
    pub async fn get_risk_params(&self, pool: &TonAddress) -> CoreResult<PoolRiskParams> {
        decode_risk_params(&self.run_get(pool, "getRiskParams").await?)
    }

    pub async fn get_position_state(&self, position: &TonAddress) -> CoreResult<PositionState> {
        decode_position_state(&self.run_get(position, "getPositionState").await?)
    }

    pub async fn get_pq_state(&self, position: &TonAddress) -> CoreResult<PqState> {
        decode_pq_state(&self.run_get(position, "getPqState").await?)
    }

    pub async fn get_epoch_state(&self) -> CoreResult<EpochState> {
        let addr = self.oracle_epoch_address.as_ref().ok_or_else(|| {
            CoreError::Config("oracleEpoch address is not configured".to_string())
        })?;
        decode_epoch_state(&self.run_get(addr, "getEpochState").await?)
    }

    pub async fn get_gov_state(&self) -> CoreResult<GovState> {
        let addr = self.guardian_timelock_address.as_ref().ok_or_else(|| {
            CoreError::Config("guardianTimelock address is not configured".to_string())
        })?;
        decode_gov_state(&self.run_get(addr, "getGovState").await?)
    }

    /// Optional supply/collateral cap getter.
    ///
    /// Error semantics (SIM-C1 / SIM-L3):
    ///   - missing getter / transport error / non-zero TVM exit code ->
    ///     `Ok(CapState::default())` for older deployments;
    ///   - malformed successful stack -> `Err` (never silently masked).
    pub async fn get_cap_state(&self) -> CoreResult<CapState> {
        let res = match self
            .transport
            .run_get_method(&self.pool_address, "getCapState", Vec::new())
            .await
        {
            Ok(res) => res,
            Err(_) => return Ok(CapState::default()),
        };
        if res.exit_code != 0 {
            return Ok(CapState::default());
        }
        decode_cap_state(&res.stack).map_err(|e| {
            CoreError::Protocol(format!("getCapState returned malformed stack: {e}"))
        })
    }

    /// Variant of [`Self::get_cap_state`] that preserves transient transport
    /// errors so callers can avoid overwriting previously observed caps:
    ///   - missing getter / non-zero TVM exit code -> `Ok(None)`;
    ///   - transport/RPC error -> `Err`;
    ///   - malformed successful stack -> `Err`.
    pub async fn get_cap_state_optional(&self) -> CoreResult<Option<CapState>> {
        let res = self
            .transport
            .run_get_method(&self.pool_address, "getCapState", Vec::new())
            .await?;
        if res.exit_code != 0 {
            return Ok(None);
        }
        decode_cap_state(&res.stack)
            .map(Some)
            .map_err(|e| {
                CoreError::Protocol(format!("getCapState returned malformed stack: {e}"))
            })
    }

    /// Optional pull-claimable refund balances (`getRefundBalances(ownerHash)`).
    ///
    /// Returns `(refundL, refundC)` where `refundL` is loan-side and `refundC`
    /// is collateral-side. Missing getter / non-zero TVM exit code gracefully
    /// yields `(0, 0)`; transport errors propagate as `Err` so callers can
    /// distinguish a transient outage from a genuine zero balance; a malformed
    /// successful stack is an explicit protocol error.
    pub async fn get_pending_refund(&self, owner_hash: U256) -> CoreResult<(u128, u128)> {
        let stack = vec![StackValue::Int(crate::ton::stack::TonInt::from_u256(
            owner_hash,
        ))];
        let res = self
            .transport
            .run_get_method(&self.pool_address, "getRefundBalances", stack)
            .await?;
        if res.exit_code != 0 {
            return Ok((0, 0));
        }
        decode_refund_balances(&res.stack).map_err(|e| {
            CoreError::Protocol(format!("getRefundBalances returned malformed stack: {e}"))
        })
    }

    /// Convenience alias matching the contract/audit naming.
    pub async fn get_refund_balances(&self, owner_hash: U256) -> CoreResult<(u128, u128)> {
        self.get_pending_refund(owner_hash).await
    }

    /// Optional `IsolatedPool.getSecurityGuards()` getter.
    ///
    /// Error semantics (AUD2-M3):
    ///   - transport/RPC failure -> `Err` (callers MUST NOT weaken on-chain
    ///     guard thresholds during RPC hiccups);
    ///   - non-zero exit code / missing getter (older deployments) -> `Ok(None)`;
    ///   - malformed stack on a successful getter -> `Err`.
    pub async fn get_security_guards_optional(&self) -> CoreResult<Option<SecurityGuards>> {
        let res = self
            .transport
            .run_get_method(&self.pool_address, "getSecurityGuards", Vec::new())
            .await?;
        if res.exit_code != 0 {
            return Ok(None);
        }
        let guards = decode_security_guards(&res.stack).map_err(|e| {
            CoreError::Protocol(format!("getSecurityGuards returned malformed stack: {e}"))
        })?;
        Ok(Some(guards))
    }

    /// Strict getter variant (legacy callers): returns default only when the
    /// getter is absent; transport/decode errors propagate.
    pub async fn get_security_guards(&self) -> CoreResult<SecurityGuards> {
        Ok(self
            .get_security_guards_optional()
            .await?
            .unwrap_or_default())
    }

    /// `ProtocolRegistry.getRegistryInfo()`.
    pub async fn get_registry_info(&self, registry: &TonAddress) -> CoreResult<RegistryInfo> {
        decode_registry_info(&self.run_get(registry, "getRegistryInfo").await?)
    }

    /// `ProtocolRegistry.getMarketVersion(marketId, version)`.
    pub async fn get_market_version(
        &self,
        registry: &TonAddress,
        market_id: u16,
        version: u16,
    ) -> CoreResult<MarketVersion> {
        let stack = vec![
            StackValue::int(market_id as u128),
            StackValue::int(version as u128),
        ];
        decode_market_version(
            market_id,
            version,
            &self
                .run_get_with_stack(registry, "getMarketVersion", stack)
                .await?,
        )
    }

    /// `ProtocolRegistry.getLatestMarketVersion(marketId)`.
    pub async fn get_latest_market_version(
        &self,
        registry: &TonAddress,
        market_id: u16,
    ) -> CoreResult<LatestMarketVersion> {
        let stack = vec![StackValue::int(market_id as u128)];
        decode_latest_market_version(
            market_id,
            &self
                .run_get_with_stack(registry, "getLatestMarketVersion", stack)
                .await?,
        )
    }

    /// Standard TEP-74 `get_jetton_data()` (wTON 1:1 backing verification).
    pub async fn get_jetton_data(&self, master: &TonAddress) -> CoreResult<JettonData> {
        decode_jetton_data(&self.run_get(master, "get_jetton_data").await?)
    }

    pub async fn get_address_balance(&self) -> CoreResult<Option<u128>> {
        self.transport
            .get_address_balance(&self.pool_address)
            .await
    }

    pub async fn send_boc(&self, boc: &[u8]) -> CoreResult<SendBocResult> {
        self.transport.send_boc(boc).await
    }

    pub async fn send_cell(&self, cell: &Cell) -> CoreResult<SendBocResult> {
        self.send_boc(&cell.to_boc()).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::http::{HttpRequest, HttpResponse};
    use crate::ton::cell::CellBuilder;
    use std::sync::Mutex;

    #[derive(Default)]
    struct MockTransport {
        calls: Mutex<Vec<(String, String, Vec<StackValue>)>>,
        responses: Mutex<Vec<CoreResult<GetMethodResult>>>,
        sent: Mutex<Vec<Vec<u8>>>,
    }

    #[async_trait]
    impl TonRpcTransport for MockTransport {
        async fn run_get_method(
            &self,
            address: &TonAddress,
            method: &str,
            stack: Vec<StackValue>,
        ) -> CoreResult<GetMethodResult> {
            self.calls
                .lock()
                .unwrap()
                .push((address.to_raw_string(), method.to_string(), stack));
            let mut responses = self.responses.lock().unwrap();
            if responses.is_empty() {
                return Err(CoreError::RpcTransport("no mock response".to_string()));
            }
            responses.remove(0)
        }

        async fn send_boc(&self, boc: &[u8]) -> CoreResult<SendBocResult> {
            self.sent.lock().unwrap().push(boc.to_vec());
            Ok(SendBocResult {
                accepted: true,
                hash: Some("mock-hash".to_string()),
            })
        }
    }

    fn base_addr() -> TonAddress {
        TonAddress::parse_basechain("EQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAM9c").unwrap()
    }

    #[tokio::test]
    async fn client_decodes_all_nine_getters_over_mock_transport() {
        let mock = Arc::new(MockTransport::default());
        let addr = base_addr();
        let addr_boc = CellBuilder::new()
            .store_address(&addr)
            .unwrap()
            .build()
            .unwrap()
            .to_boc();
        let responses = vec![
            // getPoolState
            Ok(GetMethodResult {
                exit_code: 0,
                stack: vec![
                    StackValue::int(0),
                    StackValue::bool(false),
                    StackValue::bool(false),
                    StackValue::int(100),
                    StackValue::int(200),
                    StackValue::int(30),
                    StackValue::int(40),
                    StackValue::int(5),
                    StackValue::int(0),
                    StackValue::int(500),
                    StackValue::int(600),
                    StackValue::int(7),
                    StackValue::int(8),
                ],
                gas_used: Some(123),
            }),
            // getOracleState
            Ok(GetMethodResult {
                exit_code: 0,
                stack: vec![
                    StackValue::int_u64(9),
                    StackValue::int(1000),
                    StackValue::Int(crate::ton::stack::TonInt::from_u256(
                        crate::u256::U256::from_u64(0xfeed),
                    )),
                ],
                gas_used: None,
            }),
            // getIrmState
            Ok(GetMethodResult {
                exit_code: 0,
                stack: vec![
                    StackValue::int(1000),
                    StackValue::int(1),
                    StackValue::int(2),
                    StackValue::int(3),
                ],
                gas_used: None,
            }),
            // getCircuitBreakerState
            Ok(GetMethodResult {
                exit_code: 0,
                stack: vec![
                    StackValue::int(1),
                    StackValue::int(2),
                    StackValue::int(3),
                    StackValue::int(4),
                    StackValue::int(5),
                    StackValue::int(6),
                ],
                gas_used: None,
            }),
            // getEscrowCounts
            Ok(GetMethodResult {
                exit_code: 0,
                stack: vec![
                    StackValue::int(1),
                    StackValue::int(2),
                    StackValue::int(3),
                    StackValue::int(4),
                    StackValue::int(5),
                ],
                gas_used: None,
            }),
            // getPositionState
            Ok(GetMethodResult {
                exit_code: 0,
                stack: vec![
                    StackValue::bool(true),
                    StackValue::Slice(addr_boc),
                    StackValue::int(42),
                    StackValue::int(1),
                    StackValue::int(2),
                    StackValue::int(3),
                    StackValue::int(4),
                    StackValue::int(5),
                    StackValue::int(6),
                    StackValue::int(0),
                    StackValue::int(7),
                ],
                gas_used: None,
            }),
            // getPqState
            Ok(GetMethodResult {
                exit_code: 0,
                stack: vec![
                    StackValue::int(1),
                    StackValue::int(2),
                    StackValue::int(12),
                    StackValue::int_i64(-239),
                    StackValue::int(3),
                    StackValue::int(0),
                    StackValue::int(0),
                    StackValue::int(0),
                    StackValue::int(0),
                    StackValue::int(0),
                    StackValue::int(0),
                    StackValue::int(0),
                    StackValue::int(0),
                ],
                gas_used: None,
            }),
            // getEpochState
            Ok(GetMethodResult {
                exit_code: 0,
                stack: vec![
                    StackValue::int(10),
                    StackValue::int(1000),
                    StackValue::int(5),
                    StackValue::int(3),
                    StackValue::int(5),
                ],
                gas_used: None,
            }),
            // getGovState
            Ok(GetMethodResult {
                exit_code: 0,
                stack: vec![
                    StackValue::int(2),
                    StackValue::int(3),
                    StackValue::int(86400),
                    StackValue::int(11),
                ],
                gas_used: None,
            }),
        ];
        *mock.responses.lock().unwrap() = responses;
        let rpc = AegisTonRpc::new(mock.clone(), addr, Some(addr), Some(addr)).unwrap();
        assert_eq!(rpc.get_pool_state().await.unwrap().market_id, 0);
        assert_eq!(rpc.get_oracle_state().await.unwrap().epoch_id, 9);
        assert_eq!(rpc.get_irm_state().await.unwrap().utilization_wad, 3);
        assert_eq!(
            rpc.get_circuit_breaker_state()
                .await
                .unwrap()
                .cb_beta_in_wad,
            6
        );
        assert_eq!(rpc.get_escrow_counts().await.unwrap().processed, 5);
        let pos = rpc.get_position_state(&addr).await.unwrap();
        assert_eq!(pos.pool_addr, addr);
        assert_eq!(pos.owner_hash, crate::u256::U256::from_u64(42));
        let pq = rpc.get_pq_state(&addr).await.unwrap();
        assert_eq!(pq.network_id, -239);
        assert_eq!(rpc.get_epoch_state().await.unwrap().threshold, 3);
        assert_eq!(rpc.get_gov_state().await.unwrap().next_tx_id, 11);
        let calls = mock.calls.lock().unwrap();
        assert_eq!(calls.len(), 9);
        assert_eq!(calls[0].0, addr.to_raw_string());
        assert_eq!(calls[0].1, "getPoolState");
        assert_eq!(calls[7].1, "getEpochState");
        assert_eq!(calls[8].1, "getGovState");
    }

    #[tokio::test]
    async fn rejects_non_basechain_addresses_t08() {
        let mock = Arc::new(MockTransport::default());
        let mc = TonAddress::new(-1, [0u8; 32]);
        assert!(AegisTonRpc::new(mock.clone(), mc, None, None).is_err());
        let base = base_addr();
        let rpc = AegisTonRpc::new(mock.clone(), base, Some(base), Some(base)).unwrap();
        assert!(rpc.get_position_state(&mc).await.is_err());
        assert!(rpc.get_pq_state(&mc).await.is_err());
        assert!(mock.calls.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn rpc_exit_code_nonzero_is_an_error() {
        let mock = Arc::new(MockTransport::default());
        *mock.responses.lock().unwrap() = vec![Ok(GetMethodResult {
            exit_code: 11,
            stack: vec![],
            gas_used: None,
        })];
        let base = base_addr();
        let rpc = AegisTonRpc::new(mock, base, None, None).unwrap();
        let err = rpc.get_pool_state().await.unwrap_err();
        assert!(matches!(err, CoreError::Rpc { exit_code: 11, .. }));
    }

    #[tokio::test]
    async fn rpc_decodes_risk_params_via_get_risk_params() {
        let mock = Arc::new(MockTransport::default());
        let stack = vec![
            StackValue::int(9),
            StackValue::int(6),
            StackValue::int(0),
            StackValue::int(1),
            StackValue::int(760_000_000_000_000_000),
            StackValue::int(1_060_000_000_000_000_000),
            StackValue::int(1_000_000_000_000_000_000),
            StackValue::int(1_050_000_000_000_000_000),
            StackValue::int(3_000_000_000_000_000_000),
            StackValue::int(1_000_000_000_000_000),
            StackValue::int(50_000_000_000_000_000),
            StackValue::int(10_000),
            StackValue::int(86_400),
        ];
        *mock.responses.lock().unwrap() = vec![Ok(GetMethodResult {
            exit_code: 0,
            stack,
            gas_used: None,
        })];
        let base = base_addr();
        let other_pool = TonAddress::new(
            0,
            hex::decode("11".repeat(32)).unwrap().try_into().unwrap(),
        );
        let rpc = AegisTonRpc::new(mock.clone(), base, None, None).unwrap();
        let params = rpc.get_risk_params(&other_pool).await.unwrap();
        assert_eq!(params.col_decimals, 9);
        assert_eq!(params.loan_decimals, 6);
        assert_eq!(params.col_feed_id, 0);
        assert_eq!(params.loan_feed_id, 1);
        assert_eq!(params.lltv_wad, 760_000_000_000_000_000);
        assert_eq!(params.hf_target_wad, 1_060_000_000_000_000_000);
        assert_eq!(params.hf_crit_wad, 1_000_000_000_000_000_000);
        assert_eq!(params.lif_min_wad, 1_050_000_000_000_000_000);
        assert_eq!(params.lif_max_wad, 3_000_000_000_000_000_000);
        assert_eq!(params.epsilon_wad, 1_000_000_000_000_000);
        assert_eq!(params.phi_liq_wad, 50_000_000_000_000_000);
        assert_eq!(params.dust_loan_units, 10_000);
        assert_eq!(params.t_lock_sec, 86_400);
        let calls = mock.calls.lock().unwrap();
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].0, other_pool.to_raw_string());
        assert_eq!(calls[0].1, "getRiskParams");
        assert!(calls[0].2.is_empty());
    }

    #[derive(Default)]
    struct MockHttp {
        requests: Mutex<Vec<HttpRequest>>,
        responses: Mutex<Vec<HttpResponse>>,
    }

    #[async_trait]
    impl HttpTransport for MockHttp {
        async fn send(&self, request: HttpRequest) -> CoreResult<HttpResponse> {
            self.requests.lock().unwrap().push(request);
            let mut responses = self.responses.lock().unwrap();
            if responses.is_empty() {
                return Err(CoreError::Http("no mock HTTP response".to_string()));
            }
            Ok(responses.remove(0))
        }
    }

    fn json_response(status: u16, value: Value) -> HttpResponse {
        HttpResponse {
            status,
            body: serde_json::to_vec(&value).unwrap(),
            headers: Vec::new(),
        }
    }

    #[tokio::test]
    async fn toncenter_v2_adapter_request_and_decode() {
        let http = Arc::new(MockHttp::default());
        *http.responses.lock().unwrap() = vec![json_response(
            200,
            json!({
                "jsonrpc": "2.0",
                "id": "1",
                "result": {
                    "exit_code": 0,
                    "stack": [
                        ["num", "0x10"],
                        ["num", "0x20"],
                        ["num", "0x30"]
                    ],
                    "gas_used": 555
                }
            }),
        )];
        let cfg = ToncenterConfig::v2(
            "https://toncenter.example.com/api/v2/jsonRPC",
            Some("test-api-key".to_string()),
        )
        .unwrap();
        let transport = ToncenterTransport::new(http.clone(), cfg);
        let addr = base_addr();
        let res = transport
            .run_get_method(&addr, "getOracleState", vec![])
            .await
            .unwrap();
        assert_eq!(res.exit_code, 0);
        assert_eq!(res.gas_used, Some(555));
        assert_eq!(res.stack.len(), 3);
        let reqs = http.requests.lock().unwrap();
        assert_eq!(reqs.len(), 1);
        assert_eq!(reqs[0].url, "https://toncenter.example.com/api/v2/jsonRPC");
        assert!(reqs[0]
            .headers
            .iter()
            .any(|(k, v)| k == "X-API-Key" && v == "test-api-key"));
        let body: Value = serde_json::from_slice(reqs[0].body.as_ref().unwrap()).unwrap();
        assert_eq!(body["method"], "runGetMethod");
        assert_eq!(body["params"]["address"], addr.to_raw_string());
        assert_eq!(body["params"]["method"], "getOracleState");
    }

    #[tokio::test]
    async fn toncenter_v3_adapter_request_and_send_boc() {
        let http = Arc::new(MockHttp::default());
        *http.responses.lock().unwrap() = vec![
            json_response(
                200,
                json!({
                    "exit_code": 0,
                    "stack": [["num", "0x2a"]],
                    "gas_used": 77
                }),
            ),
            json_response(200, json!({ "message_hash": "abc123" })),
        ];
        let cfg = ToncenterConfig::v3("https://toncenter.example.com", None).unwrap();
        let transport = ToncenterTransport::new(http.clone(), cfg);
        let addr = base_addr();
        let res = transport
            .run_get_method(&addr, "getEscrowCounts", vec![])
            .await
            .unwrap();
        assert_eq!(res.stack, vec![StackValue::int(42)]);
        let sent = transport.send_boc(&[1, 2, 3]).await.unwrap();
        assert!(sent.accepted);
        assert_eq!(sent.hash.as_deref(), Some("abc123"));
        let reqs = http.requests.lock().unwrap();
        assert_eq!(
            reqs[0].url,
            "https://toncenter.example.com/api/v3/runGetMethod"
        );
        assert_eq!(reqs[1].url, "https://toncenter.example.com/api/v3/message");
        let body0: Value = serde_json::from_slice(reqs[0].body.as_ref().unwrap()).unwrap();
        assert_eq!(body0["method"], "getEscrowCounts");
        assert_eq!(body0["address"], addr.to_raw_string());
        let body1: Value = serde_json::from_slice(reqs[1].body.as_ref().unwrap()).unwrap();
        assert_eq!(body1["boc"], "AQID");
    }

    #[tokio::test]
    async fn toncenter_send_boc_rejects_ok_false_without_error_field() {
        let http = Arc::new(MockHttp::default());
        *http.responses.lock().unwrap() = vec![
            json_response(200, json!({ "ok": false })),
            json_response(200, json!({ "ok": false, "result": {} })),
        ];
        let v3 = ToncenterTransport::new(
            http.clone(),
            ToncenterConfig::v3("https://toncenter.example.com", None).unwrap(),
        );
        let err = v3.send_boc(&[1, 2, 3]).await.unwrap_err();
        assert!(
            matches!(&err, CoreError::RpcTransport(msg) if msg.contains("ok=false")),
            "{err:?}"
        );
        let v2 = ToncenterTransport::new(
            http,
            ToncenterConfig::v2("https://toncenter.example.com", None).unwrap(),
        );
        let err = v2.send_boc(&[1, 2, 3]).await.unwrap_err();
        assert!(
            matches!(&err, CoreError::RpcTransport(msg) if msg.contains("ok=false")),
            "{err:?}"
        );
    }
    #[tokio::test]
    async fn balance_polling_parses_v2_and_v3_and_truncates_utf8_errors_safely() {
        let http = Arc::new(MockHttp::default());
        *http.responses.lock().unwrap() = vec![
            json_response(200, json!({"ok": true, "result": "123456789"})),
            json_response(
                200,
                json!({"balance": "987654321", "address": "0:00"}),
            ),
            // Non-UTF8-boundary error payload must not panic when sanitized.
            HttpResponse {
                status: 500,
                body: format!("错误{}", "💥".repeat(400)).into_bytes(),
                headers: Vec::new(),
            },
        ];
        let addr = base_addr();
        let v2 = ToncenterTransport::new(
            http.clone(),
            ToncenterConfig::v2("https://toncenter.example.com/api/v2/jsonRPC", None).unwrap(),
        );
        assert_eq!(v2.get_address_balance(&addr).await.unwrap(), Some(123456789));
        {
            let reqs = http.requests.lock().unwrap();
            assert_eq!(
                reqs[0].url,
                format!(
                    "https://toncenter.example.com/api/v2/getAddressBalance?address={}",
                    utf8_percent_encode(&addr.to_raw_string(), NON_ALPHANUMERIC)
                )
            );
            assert_eq!(reqs[0].method, "GET");
        }
        let v3 = ToncenterTransport::new(
            http.clone(),
            ToncenterConfig::v3("https://toncenter.example.com", None).unwrap(),
        );
        assert_eq!(v3.get_address_balance(&addr).await.unwrap(), Some(987654321));
        {
            let reqs = http.requests.lock().unwrap();
            assert!(reqs[1].url.starts_with(
                "https://toncenter.example.com/api/v3/addressInformation?address="
            ));
        }
        let err = v2.get_address_balance(&addr).await.err().unwrap();
        assert!(err.to_string().chars().count() <= 320);
        // Masterchain address rejected before any HTTP request.
        let mc = TonAddress::new(-1, [0u8; 32]);
        let before = http.requests.lock().unwrap().len();
        assert!(v2.get_address_balance(&mc).await.is_err());
        assert_eq!(http.requests.lock().unwrap().len(), before);
        // Malformed balance payloads rejected.
        *http.responses.lock().unwrap() = vec![
            json_response(200, json!({"result": "-5"})),
            json_response(200, json!({"result": "12x"})),
            json_response(200, json!({"ok": true})),
        ];
        for _ in 0..3 {
            assert!(v2.get_address_balance(&addr).await.is_err());
        }
        // MockTransport transport-method default returns Ok(None) for optional polling.
        let mock = Arc::new(MockTransport::default());
        assert_eq!(mock.get_address_balance(&addr).await.unwrap(), None);
    }

    #[test]
    fn sanitize_error_truncates_on_char_boundaries() {
        let cfg = ToncenterConfig::v2("https://toncenter.example.com/api/v2/jsonRPC", None).unwrap();
        let http = Arc::new(MockHttp::default());
        let transport = ToncenterTransport::new(http, cfg);
        let msg = transport.sanitize_error(&format!("前缀{}", "ü".repeat(500)));
        assert!(msg.chars().count() <= 241);
        assert!(msg.ends_with('…'));
    }

    fn raw_addr(byte: u8) -> String {
        format!("0:{}", hex::encode([byte; 32]))
    }

    fn body_b64(op: u32) -> (Vec<u8>, String) {
        let cell = CellBuilder::new()
            .store_uint_u64(op as u64, 32)
            .unwrap()
            .store_uint_u64(7, 64)
            .unwrap()
            .build()
            .unwrap();
        let boc = cell.to_boc();
        let b64 = base64::engine::general_purpose::STANDARD.encode(&boc);
        (boc, b64)
    }

    #[tokio::test]
    async fn toncenter_v3_get_transactions_decodes_paginates_cursor_and_filters_t08() {
        let pool = TonAddress::new(0, [0x11u8; 32]);
        let user = raw_addr(0x42);
        let (body_boc, body) = body_b64(0xae20_0001);
        let v3_tx = |lt: u64, hash: &str, account: &str, source: &str, dest: &str| {
            json!({
                "@type": "ton.transaction",
                "account": account,
                "hash": hash,
                "lt": lt.to_string(),
                "now": 1_700_000_000u64 + lt,
                "in_msg": {
                    "@type": "ton.message",
                    "source": source,
                    "destination": dest,
                    "message_content": { "body": body }
                },
                "out_msgs": [{
                    "@type": "ton.message",
                    "source": dest,
                    "destination": source,
                    "msg_data": { "@type": "msg.dataRaw", "body": body }
                }]
            })
        };
        let page1 = json!({
            "transactions": [
                v3_tx(10, "h10", &pool.to_raw_string(), &user, &pool.to_raw_string()),
                v3_tx(12, "h12", &pool.to_raw_string(), &user, &pool.to_raw_string()),
                // Non-basechain account entry must be dropped (T-08).
                v3_tx(11, "bad", &format!("-1:{}", "00".repeat(32)), &user, &pool.to_raw_string()),
                // Masterchain message source is rejected/ignored on parse.
                v3_tx(13, "h13", &pool.to_raw_string(), &format!("-1:{}", "01".repeat(32)), &pool.to_raw_string())
            ]
        });
        let page2 = json!({
            "transactions": [
                v3_tx(10, "h10", &pool.to_raw_string(), &user, &pool.to_raw_string()),
                v3_tx(14, "h14", &pool.to_raw_string(), &user, &pool.to_raw_string())
            ]
        });
        let http = Arc::new(MockHttp::default());
        *http.responses.lock().unwrap() = vec![json_response(200, page1), json_response(200, page2)];
        let cfg = ToncenterConfig::v3("https://toncenter.example.com", Some("k".to_string())).unwrap();
        let transport = ToncenterTransport::new(http.clone(), cfg);
        let txs = transport
            .get_transactions(&pool, 2, None, None)
            .await
            .unwrap();
        assert_eq!(txs.len(), 2);
        assert_eq!(txs[0].lt, 10);
        assert_eq!(txs[1].lt, 12);
        assert_eq!(txs[0].account, pool);
        assert_eq!(txs[0].hash, "h10");
        assert_eq!(txs[0].now, 1_700_000_010);
        let in_msg = txs[0].in_msg.as_ref().unwrap();
        assert_eq!(in_msg.source, Some(TonAddress::new(0, [0x42u8; 32])));
        assert_eq!(in_msg.destination, Some(pool));
        assert_eq!(in_msg.body_boc, body_boc);
        assert_eq!(in_msg.created_lt, 0);
        let out = &txs[0].out_msgs[0];
        assert_eq!(out.source, Some(pool));
        assert_eq!(out.destination, Some(TonAddress::new(0, [0x42u8; 32])));
        assert_eq!(out.body_boc, body_boc);
        // Cursor call filters <= cursor and uses start_lt=cursor+1.
        let txs2 = transport
            .get_transactions(&pool, 2, Some(12), Some("h12"))
            .await
            .unwrap();
        assert_eq!(txs2.len(), 1);
        assert_eq!(txs2[0].lt, 14);
        let reqs = http.requests.lock().unwrap();
        assert_eq!(reqs.len(), 2);
        assert!(reqs[0].url.starts_with("https://toncenter.example.com/api/v3/transactions?account="));
        assert!(reqs[0].url.contains("limit=2"));
        assert!(reqs[0].url.contains("sort=desc"));
        assert!(!reqs[0].url.contains("start_lt"));
        assert!(reqs[1].url.contains("start_lt=13"));
        assert!(reqs[1].headers.iter().any(|(k, v)| k == "X-API-Key" && v == "k"));
        assert_eq!(reqs[0].method, "GET");
    }

    #[tokio::test]
    async fn toncenter_v3_fresh_cursor_get_latest_requests_newest_first_sort_desc() {
        let pool = TonAddress::new(0, [0x11u8; 32]);
        let user = raw_addr(0x42);
        let (_, body) = body_b64(0xae20_0001);
        let v3_tx = |lt: u64, hash: &str| {
            json!({
                "@type": "ton.transaction",
                "account": pool.to_raw_string(),
                "hash": hash,
                "lt": lt.to_string(),
                "now": 1_700_000_000u64 + lt,
                "in_msg": {
                    "@type": "ton.message",
                    "source": user.clone(),
                    "destination": pool.to_raw_string(),
                    "message_content": { "body": body }
                },
                "out_msgs": []
            })
        };
        // Toncenter returns newest-first when sort=desc; transport re-sorts
        // ascending for stable cursor processing.
        let page = json!({
            "transactions": [
                v3_tx(500, "h500"),
                v3_tx(450, "h450"),
                v3_tx(400, "h400")
            ]
        });
        let http = Arc::new(MockHttp::default());
        *http.responses.lock().unwrap() = vec![json_response(200, page)];
        let cfg = ToncenterConfig::v3("https://toncenter.example.com", None).unwrap();
        let transport = ToncenterTransport::new(http.clone(), cfg);
        let txs = transport.get_latest_transactions(&pool, 3).await.unwrap();
        assert_eq!(txs.len(), 3);
        assert_eq!(
            txs.iter().map(|t| t.lt).collect::<Vec<_>>(),
            vec![400, 450, 500]
        );
        let reqs = http.requests.lock().unwrap();
        assert_eq!(reqs.len(), 1);
        assert!(reqs[0].url.contains("sort=desc"), "{}", reqs[0].url);
        assert!(reqs[0].url.contains("limit=3"), "{}", reqs[0].url);
        assert!(!reqs[0].url.contains("start_lt"), "{}", reqs[0].url);
    }

    #[tokio::test]
    async fn toncenter_v3_masterchain_message_source_rejected_and_limit_bounds() {
        let pool = TonAddress::new(0, [0x11u8; 32]);
        let (_boc, body) = body_b64(0xae20_0001);
        let http = Arc::new(MockHttp::default());
        *http.responses.lock().unwrap() = vec![json_response(
            200,
            json!({"transactions": [{
                "account": pool.to_raw_string(),
                "hash": "h1",
                "lt": "5",
                "now": 100,
                "in_msg": {
                    "source": format!("-1:{}", "ab".repeat(32)),
                    "destination": pool.to_raw_string(),
                    "body": body
                },
                "out_msgs": []
            }]}),
        )];
        let transport = ToncenterTransport::new(
            http.clone(),
            ToncenterConfig::v3("https://toncenter.example.com", None).unwrap(),
        );
        let txs = transport
            .get_transactions(&pool, 10, None, None)
            .await
            .unwrap();
        assert_eq!(txs.len(), 1);
        assert_eq!(txs[0].in_msg.as_ref().unwrap().source, None);
        assert_eq!(txs[0].in_msg.as_ref().unwrap().destination, Some(pool));
        // Invalid limits and masterchain query addresses rejected before HTTP.
        let before = http.requests.lock().unwrap().len();
        assert!(transport.get_transactions(&pool, 0, None, None).await.is_err());
        assert!(transport
            .get_transactions(&pool, MAX_TRANSACTIONS_PAGE_SIZE + 1, None, None)
            .await
            .is_err());
        let mc = TonAddress::new(-1, [0u8; 32]);
        assert!(transport.get_transactions(&mc, 10, None, None).await.is_err());
        assert_eq!(http.requests.lock().unwrap().len(), before);
    }

    #[tokio::test]
    async fn toncenter_v2_get_transactions_decodes_and_resumes_cursor_with_paging() {
        let pool = TonAddress::new(0, [0x11u8; 32]);
        let (_boc, body) = body_b64(0xae20_0010);
        let v2_tx = |lt: u64, hash: &str| {
            json!({
                "data": "ignored",
                "utime": 1_700_000_000u64 + lt,
                "transaction_id": { "lt": lt.to_string(), "hash": hash },
                "fee": "0",
                "in_msg": {
                    "source": raw_addr(0x55),
                    "destination": pool.to_raw_string(),
                    "value": "1",
                    "fwd_fee": "0",
                    "ihr_fee": "0",
                    "created_lt": "1",
                    "body_hash": "x",
                    "msg_data": { "@type": "msg.dataRaw", "body": body }
                },
                "out_msgs": []
            })
        };
        let http = Arc::new(MockHttp::default());
        *http.responses.lock().unwrap() = vec![
            // Initial latest page (desc order from API): returns 29,30 ascending.
            json_response(200, json!({"ok": true, "result": [v2_tx(30, "h30"), v2_tx(29, "h29")]})),
            // Cursor catch-up: latest page of newer txs (33,32), then older page containing cursor.
            json_response(200, json!({"ok": true, "result": [v2_tx(33, "h33"), v2_tx(32, "h32")]})),
            json_response(
                200,
                json!({"ok": true, "result": [v2_tx(32, "h32"), v2_tx(31, "h31"), v2_tx(30, "h30"), v2_tx(29, "h29")]}),
            ),
        ];
        let transport = ToncenterTransport::new(
            http.clone(),
            ToncenterConfig::v2("https://toncenter.example.com/api/v2/jsonRPC", None).unwrap(),
        );
        let txs = transport.get_transactions(&pool, 2, None, None).await.unwrap();
        assert_eq!(txs.len(), 2);
        assert_eq!(txs[0].lt, 29);
        assert_eq!(txs[1].lt, 30);
        assert_eq!(txs[0].account, pool);
        assert_eq!(txs[0].hash, "h29");
        assert_eq!(txs[0].now, 1_700_000_029);
        let in_msg = txs[0].in_msg.as_ref().unwrap();
        assert_eq!(in_msg.body_boc, Cell::from_boc(&base64::engine::general_purpose::STANDARD.decode(body.clone()).unwrap()).unwrap()[0].to_boc());
        let txs2 = transport
            .get_transactions(&pool, 2, Some(29), Some("h29"))
            .await
            .unwrap();
        assert_eq!(txs2.len(), 2);
        assert_eq!(txs2[0].lt, 30);
        assert_eq!(txs2[1].lt, 31);
        let reqs = http.requests.lock().unwrap();
        assert_eq!(reqs.len(), 3);
        assert!(reqs[0].url.starts_with("https://toncenter.example.com/api/v2/getTransactions?address="));
        assert!(reqs[0].url.contains("limit=2"));
        assert!(reqs[0].url.contains("to_lt=0"));
        assert!(reqs[0].url.contains("archival=true"));
        // Second request (page 1 of cursor catch-up) has no lt/hash; third uses oldest lt/hash.
        assert!(!reqs[1].url.contains("&lt="));
        assert!(reqs[2].url.contains("&lt=32&hash="));
    }

    #[tokio::test]
    async fn toncenter_v2_error_envelopes_and_limits_are_rejected() {
        let pool = TonAddress::new(0, [0x11u8; 32]);
        let http = Arc::new(MockHttp::default());
        *http.responses.lock().unwrap() = vec![
            json_response(200, json!({"ok": false, "error": "boom"})),
            json_response(200, json!({"result": "not-an-array"})),
        ];
        let transport = ToncenterTransport::new(
            http.clone(),
            ToncenterConfig::v2("https://toncenter.example.com/api/v2/jsonRPC", None).unwrap(),
        );
        assert!(transport.get_transactions(&pool, 10, None, None).await.is_err());
        assert!(transport.get_transactions(&pool, 10, None, None).await.is_err());
        assert!(transport.get_transactions(&pool, 0, None, None).await.is_err());
    }

    #[tokio::test]
    async fn authentic_tvm_minus_one_bool_stacks_decode_for_all_getters() {
        use crate::ton::stack::TonInt;
        let mock = Arc::new(MockTransport::default());
        let addr = base_addr();
        let addr_boc = CellBuilder::new()
            .store_address(&addr)
            .unwrap()
            .build()
            .unwrap()
            .to_boc();
        let one = || StackValue::Int(TonInt::parse("-1").unwrap());
        *mock.responses.lock().unwrap() = vec![
            // getPoolState: paused=-1, haltedInsolvent=-1
            Ok(GetMethodResult {
                exit_code: 0,
                stack: vec![
                    StackValue::int(0),
                    one(),
                    one(),
                    StackValue::int(100),
                    StackValue::int(200),
                    StackValue::int(30),
                    StackValue::int(40),
                    StackValue::int(5),
                    StackValue::int(0),
                    StackValue::int(500),
                    StackValue::int(600),
                    StackValue::int(7),
                    StackValue::int(8),
                ],
                gas_used: None,
            }),
            // getPositionState: initialized=-1
            Ok(GetMethodResult {
                exit_code: 0,
                stack: vec![
                    one(),
                    StackValue::Slice(addr_boc),
                    StackValue::int(42),
                    StackValue::int(1),
                    StackValue::int(2),
                    StackValue::int(3),
                    StackValue::int(4),
                    StackValue::int(5),
                    StackValue::int(6),
                    StackValue::int(0),
                    StackValue::int(7),
                ],
                gas_used: None,
            }),
            // getCapState: sunsetMode=-1
            Ok(GetMethodResult {
                exit_code: 0,
                stack: vec![StackValue::int(1_000), StackValue::int(2_000), one()],
                gas_used: None,
            }),
            // malformed getCapState stack -> Err (SIM-L3)
            Ok(GetMethodResult {
                exit_code: 0,
                stack: vec![StackValue::int(1)],
                gas_used: None,
            }),
            // getRefundBalances owner hash -> (refundL, refundC)
            Ok(GetMethodResult {
                exit_code: 0,
                stack: vec![StackValue::int(1_500), StackValue::int(2_500)],
                gas_used: None,
            }),
            // missing getRefundBalances getter (non-zero exit) -> (0,0)
            Ok(GetMethodResult {
                exit_code: 11,
                stack: vec![],
                gas_used: None,
            }),
            // malformed getRefundBalances -> Err
            Ok(GetMethodResult {
                exit_code: 0,
                stack: vec![StackValue::int(1)],
                gas_used: None,
            }),
        ];
        let rpc = AegisTonRpc::new(mock.clone(), addr, None, None).unwrap();
        let pool = rpc.get_pool_state().await.unwrap();
        assert!(pool.paused);
        assert!(pool.halted_insolvent);
        let pos = rpc.get_position_state(&addr).await.unwrap();
        assert!(pos.initialized);
        let cap = rpc.get_cap_state().await.unwrap();
        assert_eq!(cap.max_supply_cap, 1_000);
        assert_eq!(cap.max_col_cap, 2_000);
        assert!(cap.sunset_mode);
        let err = rpc.get_cap_state().await.unwrap_err();
        assert!(err.to_string().contains("malformed stack"), "{err}");
        let refund = rpc
            .get_pending_refund(U256::from_u64(0xabc))
            .await
            .unwrap();
        assert_eq!(refund, (1_500, 2_500));
        assert_eq!(
            rpc.get_pending_refund(U256::from_u64(0xabc)).await.unwrap(),
            (0, 0)
        );
        assert!(rpc.get_pending_refund(U256::from_u64(0xabc)).await.is_err());
    }

    #[tokio::test]
    async fn get_cap_state_decodes_and_falls_back_when_getter_missing() {
        let mock = Arc::new(MockTransport::default());
        let addr = base_addr();
        let rpc = AegisTonRpc::new(mock.clone(), addr, None, None).unwrap();
        *mock.responses.lock().unwrap() = vec![
            Ok(GetMethodResult {
                exit_code: 0,
                stack: vec![
                    StackValue::int(1_000_000_000_000_000_000_000),
                    StackValue::int(500_000_000_000_000_000_000),
                    StackValue::bool(true),
                ],
                gas_used: None,
            }),
            Ok(GetMethodResult {
                exit_code: 11,
                stack: vec![],
                gas_used: None,
            }),
            Err(CoreError::RpcTransport("unknown method".to_string())),
            Ok(GetMethodResult {
                exit_code: 0,
                stack: vec![StackValue::int(1)],
                gas_used: None,
            }),
        ];
        let cap = rpc.get_cap_state().await.unwrap();
        assert_eq!(cap.max_supply_cap, 1_000_000_000_000_000_000_000);
        assert_eq!(cap.max_col_cap, 500_000_000_000_000_000_000);
        assert!(cap.sunset_mode);
        let fallback = rpc.get_cap_state().await.unwrap();
        assert_eq!(fallback, CapState::default());
        let fallback2 = rpc.get_cap_state().await.unwrap();
        assert_eq!(fallback2, CapState::default());
        assert!(rpc.get_cap_state().await.is_err()); // malformed stack never masked
        let calls = mock.calls.lock().unwrap();
        assert_eq!(calls[0].1, "getCapState");
        assert_eq!(calls.len(), 4);
        let _ = decode_cap_state;
    }

    #[tokio::test]
    async fn registry_security_guards_jetton_data_clients_decode_and_fallback() {
        let mock = Arc::new(MockTransport::default());
        let addr = base_addr();
        let rpc = AegisTonRpc::new(mock.clone(), addr, None, None).unwrap();
        let registry = crate::address::TonAddress::new(0, [0x99u8; 32]);
        let pool_v2 = crate::address::TonAddress::new(0, [0x11u8; 32]);
        let pool_v1 = crate::address::TonAddress::new(0, [0x12u8; 32]);
        let guardian = crate::address::TonAddress::new(0, [0x21u8; 32]);
        let oracle = crate::address::TonAddress::new(0, [0x22u8; 32]);
        let wton = crate::address::TonAddress::new(0, [0x23u8; 32]);
        let slice_boc = |a: &crate::address::TonAddress| {
            CellBuilder::new()
                .store_address(a)
                .unwrap()
                .build()
                .unwrap()
                .to_boc()
        };
        let none_boc = CellBuilder::new()
            .store_uint_u64(0, 2)
            .unwrap()
            .build()
            .unwrap()
            .to_boc();
        let content = CellBuilder::new().store_uint_u64(1, 8).unwrap().build().unwrap();
        let wallet_code = CellBuilder::new().store_uint_u64(2, 8).unwrap().build().unwrap();
        *mock.responses.lock().unwrap() = vec![
            // getRegistryInfo
            Ok(GetMethodResult {
                exit_code: 0,
                stack: vec![
                    StackValue::int(2),
                    StackValue::int(1),
                    StackValue::Slice(slice_boc(&guardian)),
                    StackValue::Slice(slice_boc(&oracle)),
                    StackValue::Slice(slice_boc(&wton)),
                    StackValue::int(6),
                ],
                gas_used: None,
            }),
            // getMarketVersion(0, 2)
            Ok(GetMethodResult {
                exit_code: 0,
                stack: vec![
                    StackValue::bool(true),
                    StackValue::Slice(slice_boc(&pool_v2)),
                    StackValue::int(0),
                    StackValue::Slice(none_boc.clone()),
                    StackValue::int(0xabc),
                    StackValue::int(1_700_000_000),
                    StackValue::int(0),
                ],
                gas_used: None,
            }),
            // getLatestMarketVersion(0)
            Ok(GetMethodResult {
                exit_code: 0,
                stack: vec![
                    StackValue::bool(true),
                    StackValue::int(2),
                    StackValue::Slice(slice_boc(&pool_v2)),
                    StackValue::int(1),
                    StackValue::Slice(slice_boc(&pool_v1)),
                    StackValue::int(1_800_000_000),
                ],
                gas_used: None,
            }),
            // get_jetton_data
            Ok(GetMethodResult {
                exit_code: 0,
                stack: vec![
                    StackValue::int(5_000_000_000u128),
                    StackValue::Int(crate::ton::stack::TonInt::from_i64(-1)),
                    StackValue::Slice(slice_boc(&crate::address::TonAddress::zero())),
                    StackValue::Cell(content.to_boc()),
                    StackValue::Cell(wallet_code.to_boc()),
                ],
                gas_used: None,
            }),
            // getSecurityGuards present
            Ok(GetMethodResult {
                exit_code: 0,
                stack: vec![
                    StackValue::int(1500),
                    StackValue::int(1_000_000),
                    StackValue::int(2_000_000),
                    StackValue::int(10_000),
                    StackValue::int(20_000),
                    StackValue::int(500),
                ],
                gas_used: None,
            }),
            // getSecurityGuards absent (non-zero exit)
            Ok(GetMethodResult {
                exit_code: 11,
                stack: vec![],
                gas_used: None,
            }),
            // getSecurityGuards absent (transport error)
            Err(CoreError::RpcTransport("unknown getter".to_string())),
            // getSecurityGuards malformed stack -> graceful fallback
            Ok(GetMethodResult {
                exit_code: 0,
                stack: vec![StackValue::int(1)],
                gas_used: None,
            }),
        ];
        let info = rpc.get_registry_info(&registry).await.unwrap();
        assert_eq!(info.protocol_version, 2);
        assert_eq!(info.min_client_version, 1);
        assert_eq!(info.guardian_addr, guardian);
        assert_eq!(info.oracle_addr, oracle);
        assert_eq!(info.wton_master_addr, wton);
        assert_eq!(info.entry_count, 6);
        let mv = rpc.get_market_version(&registry, 0, 2).await.unwrap();
        assert!(mv.found);
        assert_eq!(mv.pool_addr, pool_v2);
        assert_eq!(mv.status, crate::ton::registry::MarketStatus::Active);
        assert_eq!(mv.successor_addr, None);
        assert_eq!(mv.code_hash, crate::u256::U256::from_u64(0xabc));
        let latest = rpc.get_latest_market_version(&registry, 0).await.unwrap();
        assert_eq!(latest.active_version, 2);
        assert_eq!(latest.active_pool_addr, pool_v2);
        assert_eq!(latest.sunset_version, 1);
        assert_eq!(latest.sunset_pool_addr, Some(pool_v1));
        let jd = rpc.get_jetton_data(&wton).await.unwrap();
        assert_eq!(jd.total_supply, 5_000_000_000);
        assert!(jd.mintable);
        assert_eq!(jd.admin_addr, Some(crate::address::TonAddress::zero()));
        assert_eq!(jd.content, content);
        assert_eq!(jd.wallet_code.as_ref(), Some(&wallet_code));
        let guards = rpc.get_security_guards_optional().await.unwrap().unwrap();
        assert_eq!(guards.max_price_jump_bps, 1500);
        assert_eq!(guards.anchor_col_price_wad, 1_000_000);
        assert_eq!(guards.bad_debt_auto_pause_bps, 500);
        // Non-zero exit code (getter not deployed) -> Ok(None).
        assert_eq!(rpc.get_security_guards_optional().await.unwrap(), None);
        // Transport/RPC error and malformed getter stack propagate (AUD2-M3).
        assert!(rpc.get_security_guards_optional().await.is_err());
        assert!(rpc.get_security_guards_optional().await.is_err());
        assert!(rpc.get_security_guards().await.is_err());
        // T-08: masterchain addresses rejected before any transport call.
        let before = mock.calls.lock().unwrap().len();
        let mc = crate::address::TonAddress::new(-1, [0u8; 32]);
        assert!(rpc.get_registry_info(&mc).await.is_err());
        assert!(rpc.get_jetton_data(&mc).await.is_err());
        assert!(rpc.get_market_version(&mc, 0, 2).await.is_err());
        assert_eq!(mock.calls.lock().unwrap().len(), before);
        let calls = mock.calls.lock().unwrap();
        assert_eq!(calls[0].1, "getRegistryInfo");
        assert_eq!(calls[1].1, "getMarketVersion");
        assert_eq!(calls[1].2.len(), 2);
        assert_eq!(calls[2].1, "getLatestMarketVersion");
        assert_eq!(calls[2].2.len(), 1);
        assert_eq!(calls[3].1, "get_jetton_data");
        assert_eq!(calls[4].1, "getSecurityGuards");
    }

    struct FailoverHttp {
        responses: Mutex<std::collections::VecDeque<CoreResult<HttpResponse>>>,
        requests: Mutex<Vec<HttpRequest>>,
    }

    impl FailoverHttp {
        fn new(responses: Vec<CoreResult<HttpResponse>>) -> Self {
            Self {
                responses: Mutex::new(responses.into()),
                requests: Mutex::new(Vec::new()),
            }
        }

        fn request_count(&self) -> usize {
            self.requests.lock().unwrap().len()
        }
    }

    #[async_trait]
    impl HttpTransport for FailoverHttp {
        async fn send(&self, request: HttpRequest) -> CoreResult<HttpResponse> {
            self.requests.lock().unwrap().push(request);
            let mut responses = self.responses.lock().unwrap();
            responses
                .pop_front()
                .unwrap_or_else(|| Err(CoreError::Http("no failover mock response".to_string())))
        }
    }

    fn ok_v3_get_method_response() -> CoreResult<HttpResponse> {
        Ok(json_response(
            200,
            json!({"exit_code": 0, "stack": [["num", "0x2a"]]}),
        ))
    }

    fn v3_error_response(status: u16) -> CoreResult<HttpResponse> {
        Ok(HttpResponse {
            status,
            body: b"upstream unavailable".to_vec(),
            headers: Vec::new(),
        })
    }

    fn failing_over_transport(
        primary: Arc<FailoverHttp>,
        fallback: Arc<FailoverHttp>,
    ) -> FailoverTonRpcTransport {
        let primary = ToncenterTransport::new(
            primary,
            ToncenterConfig::v3("https://primary.example.com", None).unwrap(),
        );
        let fallback = ToncenterTransport::new(
            fallback,
            ToncenterConfig::v3("https://fallback.example.com", None).unwrap(),
        );
        FailoverTonRpcTransport::new(primary, vec![fallback])
    }

    fn single_endpoint_transport(http: Arc<FailoverHttp>) -> FailoverTonRpcTransport {
        let transport = ToncenterTransport::new(
            http,
            ToncenterConfig::v3("https://single.example.com", None).unwrap(),
        );
        FailoverTonRpcTransport::new(transport, vec![])
    }

    #[tokio::test]
    async fn failover_transport_switches_to_fallback_on_503() {
        let primary = Arc::new(FailoverHttp::new(vec![v3_error_response(503)]));
        let fallback = Arc::new(FailoverHttp::new(vec![ok_v3_get_method_response()]));
        let transport = failing_over_transport(primary.clone(), fallback.clone());
        let addr = base_addr();
        let res = transport
            .run_get_method(&addr, "getEscrowCounts", vec![])
            .await
            .unwrap();
        assert_eq!(res.stack, vec![StackValue::int(42)]);
        assert_eq!(primary.request_count(), 1);
        assert_eq!(fallback.request_count(), 1);
    }

    #[tokio::test]
    async fn failover_transport_skips_cooled_down_primary_on_next_call() {
        let primary = Arc::new(FailoverHttp::new(vec![v3_error_response(429)]));
        let fallback = Arc::new(FailoverHttp::new(vec![
            ok_v3_get_method_response(),
            ok_v3_get_method_response(),
        ]));
        let transport = failing_over_transport(primary.clone(), fallback.clone());
        let addr = base_addr();
        assert!(transport
            .run_get_method(&addr, "getEscrowCounts", vec![])
            .await
            .is_ok());
        assert_eq!(primary.request_count(), 1);
        assert_eq!(fallback.request_count(), 1);
        assert!(transport
            .run_get_method(&addr, "getEscrowCounts", vec![])
            .await
            .is_ok());
        assert_eq!(primary.request_count(), 1);
        assert_eq!(fallback.request_count(), 2);
    }

    #[tokio::test]
    async fn failover_transport_single_endpoint_retries_transient_failure_once() {
        let http = Arc::new(FailoverHttp::new(vec![
            v3_error_response(503),
            ok_v3_get_method_response(),
        ]));
        let transport = single_endpoint_transport(http.clone());
        let addr = base_addr();
        let res = transport
            .run_get_method(&addr, "getEscrowCounts", vec![])
            .await
            .unwrap();
        assert_eq!(res.stack, vec![StackValue::int(42)]);
        assert_eq!(http.request_count(), 2);

        let timeout_http = Arc::new(FailoverHttp::new(vec![
            Err(CoreError::Timeout("request timed out".to_string())),
            ok_v3_get_method_response(),
        ]));
        let timeout_transport = single_endpoint_transport(timeout_http.clone());
        assert!(timeout_transport
            .run_get_method(&addr, "getEscrowCounts", vec![])
            .await
            .is_ok());
        assert_eq!(timeout_http.request_count(), 2);
    }

    #[tokio::test]
    async fn failover_transport_single_endpoint_cooldown_after_exhausted_retry() {
        let http = Arc::new(FailoverHttp::new(vec![
            v3_error_response(503),
            v3_error_response(503),
        ]));
        let transport = single_endpoint_transport(http.clone());
        let addr = base_addr();
        let err = transport
            .run_get_method(&addr, "getEscrowCounts", vec![])
            .await
            .unwrap_err();
        assert!(err.to_string().contains("HTTP status 503"), "{err}");
        assert_eq!(http.request_count(), 2);
        let cooled = transport
            .run_get_method(&addr, "getEscrowCounts", vec![])
            .await
            .unwrap_err();
        assert!(matches!(cooled, CoreError::RateLimited { .. }), "{cooled:?}");
        assert_eq!(http.request_count(), 2);
    }

    type TxCall = (TonAddress, u32, u64, [u8; 32]);

    struct MockLiteClient {
        mc_info: crate::ton::tl::MasterchainInfo,
        account_state: Mutex<CoreResult<VerifiedAccountState>>,
        tx_pages: Mutex<std::collections::VecDeque<CoreResult<LiteTxResult>>>,
        tx_calls: Mutex<Vec<TxCall>>,
        run_method_calls: Mutex<Vec<(TonAddress, i64, Vec<u8>)>>,
        run_method_result: Mutex<CoreResult<GetMethodResult>>,
        send_calls: Mutex<Vec<Vec<u8>>>,
        send_result: Mutex<CoreResult<i32>>,
    }

    impl MockLiteClient {
        fn new(account_state: VerifiedAccountState) -> Self {
            let mc_info = crate::ton::tl::MasterchainInfo {
                last: crate::ton::tl::BlockIdExt {
                    workchain: -1,
                    shard: i64::MIN,
                    seqno: 123,
                    root_hash: [0x11; 32],
                    file_hash: [0x22; 32],
                },
                state_root_hash: [0x33; 32],
                init: crate::ton::tl::ZeroStateIdExt {
                    workchain: -1,
                    root_hash: [0x44; 32],
                    file_hash: [0x55; 32],
                },
            };
            Self {
                mc_info,
                account_state: Mutex::new(Ok(account_state)),
                tx_pages: Mutex::new(std::collections::VecDeque::new()),
                tx_calls: Mutex::new(Vec::new()),
                run_method_calls: Mutex::new(Vec::new()),
                run_method_result: Mutex::new(Ok(GetMethodResult {
                    exit_code: 0,
                    stack: vec![StackValue::int(99)],
                    gas_used: None,
                })),
                send_calls: Mutex::new(Vec::new()),
                send_result: Mutex::new(Ok(1)),
            }
        }
    }

    #[async_trait]
    impl LiteClientTrait for MockLiteClient {
        async fn get_time(&self) -> CoreResult<u32> {
            Ok(1_700_000_000)
        }

        async fn get_masterchain_info(&self) -> CoreResult<crate::ton::tl::MasterchainInfo> {
            Ok(self.mc_info.clone())
        }

        async fn get_account_state(
            &self,
            _block: &crate::ton::tl::BlockIdExt,
            _account: &TonAddress,
        ) -> CoreResult<VerifiedAccountState> {
            self.account_state.lock().unwrap().clone()
        }

        async fn get_transactions(
            &self,
            account: &TonAddress,
            count: u32,
            lt: u64,
            hash: [u8; 32],
        ) -> CoreResult<LiteTxResult> {
            self.tx_calls
                .lock()
                .unwrap()
                .push((*account, count, lt, hash));
            self.tx_pages
                .lock()
                .unwrap()
                .pop_front()
                .unwrap_or(Ok(LiteTxResult::Transactions(Vec::new())))
        }

        async fn send_message(&self, body_boc: &[u8]) -> CoreResult<i32> {
            self.send_calls.lock().unwrap().push(body_boc.to_vec());
            self.send_result.lock().unwrap().clone()
        }

        async fn run_smc_method(
            &self,
            _block: &crate::ton::tl::BlockIdExt,
            account: &TonAddress,
            method_id: i64,
            params_boc: &[u8],
        ) -> CoreResult<GetMethodResult> {
            self.run_method_calls
                .lock()
                .unwrap()
                .push((*account, method_id, params_boc.to_vec()));
            self.run_method_result.lock().unwrap().clone()
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn make_tlb_tx(
        hash_byte: u8,
        lt: u64,
        prev_lt: u64,
        prev_hash_byte: u8,
        utime: u64,
        src: Option<TonAddress>,
        dest: Option<TonAddress>,
        body_boc: Vec<u8>,
    ) -> ParsedTlbTransaction {
        ParsedTlbTransaction {
            hash: [hash_byte; 32],
            account_addr: [0xaa; 32],
            lt,
            prev_trans_hash: [prev_hash_byte; 32],
            prev_trans_lt: prev_lt,
            utime,
            outmsg_cnt: 0,
            orig_status: "active",
            end_status: "active",
            aborted: false,
            compute_phase: None,
            action_phase: None,
            success: true,
            in_msg: Some(ParsedTlbMessage {
                msg_type: "int_msg",
                bounced: false,
                src,
                dest,
                created_lt: lt.saturating_sub(1),
                body_boc: body_boc.clone(),
            }),
            out_msgs: vec![ParsedTlbMessage {
                msg_type: "int_msg",
                bounced: false,
                src: dest,
                dest: src,
                created_lt: lt,
                body_boc,
            }],
        }
    }

    #[tokio::test]
    async fn adnl_transport_run_get_method_send_boc_and_balance() {
        let addr = base_addr();
        let mc = TonAddress::new(-1, [0x01; 32]);
        let addr_boc = CellBuilder::new()
            .store_address(&addr)
            .unwrap()
            .build()
            .unwrap()
            .to_boc();
        let client = Arc::new(MockLiteClient::new(VerifiedAccountState::Present {
            last_trans_lt: 100,
            last_trans_hash: [0x10; 32],
            balance_nano: 7_500_000_000,
            status: crate::ton::boc_proof::AccountStatusKind::Active,
        }));
        let transport = AdnlTonRpcTransport::new(client.clone());

        let stack = vec![StackValue::Slice(addr_boc.clone()), StackValue::int(42)];
        let res = transport
            .run_get_method(&addr, "getPoolState", stack.clone())
            .await
            .unwrap();
        assert_eq!(res.exit_code, 0);
        assert_eq!(res.stack, vec![StackValue::int(99)]);
        {
            let calls = client.run_method_calls.lock().unwrap();
            assert_eq!(calls.len(), 1);
            assert_eq!(calls[0].0, addr);
            assert_eq!(calls[0].1, parse_tvm_method_id("getPoolState").unwrap());
            let decoded = crate::ton::stack::decode_vm_stack(&calls[0].2).unwrap();
            assert_eq!(decoded, stack);
        }
        assert!(transport.run_get_method(&mc, "getPoolState", vec![]).await.is_err());

        // send_boc returns lowercase root hash and rejects invalid BOC.
        let cell = CellBuilder::new().store_uint_u64(0xdead, 32).unwrap().build().unwrap();
        let boc = cell.to_boc();
        let expected_hash = cell.hash_hex().to_ascii_lowercase();
        let sent = transport.send_boc(&boc).await.unwrap();
        assert!(sent.accepted);
        assert_eq!(sent.hash.as_deref(), Some(expected_hash.as_str()));
        assert_eq!(client.send_calls.lock().unwrap().len(), 1);
        assert!(transport.send_boc(b"not-a-boc").await.is_err());
        assert_eq!(client.send_calls.lock().unwrap().len(), 1);

        // Balance: Present -> balance_nano, Absent -> 0, masterchain -> Err.
        assert_eq!(
            transport.get_address_balance(&addr).await.unwrap(),
            Some(7_500_000_000)
        );
        *client.account_state.lock().unwrap() = Ok(VerifiedAccountState::Absent);
        assert_eq!(transport.get_address_balance(&addr).await.unwrap(), Some(0));
        assert!(transport.get_address_balance(&mc).await.is_err());
    }

    #[tokio::test]
    async fn adnl_transport_get_transactions_fast_paths_and_pagination() {
        let addr = base_addr();
        let mc = TonAddress::new(-1, [0x99; 32]);
        let peer = TonAddress::new(0, [0x42; 32]);
        let (body_boc, _) = body_b64(0x1234_5678);

        // 0-tx-call fast path: Absent
        let absent = Arc::new(MockLiteClient::new(VerifiedAccountState::Absent));
        let t_absent = AdnlTonRpcTransport::new(absent.clone());
        assert!(t_absent.get_transactions(&addr, 10, None, None).await.unwrap().is_empty());
        assert!(absent.tx_calls.lock().unwrap().is_empty());

        // 0-tx-call fast path: last_trans_lt == 0
        let zero_lt = Arc::new(MockLiteClient::new(VerifiedAccountState::Present {
            last_trans_lt: 0,
            last_trans_hash: [0u8; 32],
            balance_nano: 0,
            status: crate::ton::boc_proof::AccountStatusKind::Uninit,
        }));
        let t_zero = AdnlTonRpcTransport::new(zero_lt.clone());
        assert!(t_zero.get_transactions(&addr, 10, None, None).await.unwrap().is_empty());
        assert!(zero_lt.tx_calls.lock().unwrap().is_empty());

        // 0-tx-call fast path: last_trans_lt <= after_lt and after_lt == u64::MAX
        let behind = Arc::new(MockLiteClient::new(VerifiedAccountState::Present {
            last_trans_lt: 50,
            last_trans_hash: [0x01; 32],
            balance_nano: 1,
            status: crate::ton::boc_proof::AccountStatusKind::Active,
        }));
        let t_behind = AdnlTonRpcTransport::new(behind.clone());
        assert!(t_behind.get_transactions(&addr, 10, Some(50), None).await.unwrap().is_empty());
        assert!(t_behind.get_transactions(&addr, 10, Some(u64::MAX), None).await.unwrap().is_empty());
        assert!(behind.tx_calls.lock().unwrap().is_empty());

        // Multi-page newest-first pagination stopping at after_lt + Basechain-only peer mapping
        let client = Arc::new(MockLiteClient::new(VerifiedAccountState::Present {
            last_trans_lt: 100,
            last_trans_hash: [0x10; 32],
            balance_nano: 10,
            status: crate::ton::boc_proof::AccountStatusKind::Active,
        }));
        *client.tx_pages.lock().unwrap() = vec![
            Ok(LiteTxResult::Transactions(vec![
                make_tlb_tx(0x10, 100, 90, 0x09, 1000, Some(mc), Some(addr), body_boc.clone()),
                make_tlb_tx(0x09, 90, 80, 0x08, 990, Some(peer), Some(addr), body_boc.clone()),
            ])),
            Ok(LiteTxResult::Transactions(vec![
                make_tlb_tx(0x08, 80, 70, 0x07, 980, Some(peer), Some(addr), body_boc.clone()),
                make_tlb_tx(0x07, 70, 60, 0x06, 970, Some(peer), Some(addr), body_boc.clone()),
            ])),
        ]
        .into();
        let transport = AdnlTonRpcTransport::new(client.clone());
        let txs = transport
            .get_transactions(&addr, 10, Some(70), None)
            .await
            .unwrap();
        assert_eq!(txs.iter().map(|t| t.lt).collect::<Vec<_>>(), vec![80, 90, 100]);
        assert_eq!(txs[2].hash, hex::encode([0x10u8; 32]));
        assert_eq!(txs[2].in_msg.as_ref().unwrap().source, None); // masterchain dropped
        assert_eq!(txs[2].in_msg.as_ref().unwrap().destination, Some(addr));
        assert_eq!(txs[1].in_msg.as_ref().unwrap().source, Some(peer));
        assert_eq!(client.tx_calls.lock().unwrap().len(), 2);

        // Dedupe, ascending sort, and truncate on latest transactions
        let latest_client = Arc::new(MockLiteClient::new(VerifiedAccountState::Present {
            last_trans_lt: 40,
            last_trans_hash: [0x04; 32],
            balance_nano: 10,
            status: crate::ton::boc_proof::AccountStatusKind::Active,
        }));
        *latest_client.tx_pages.lock().unwrap() = vec![Ok(LiteTxResult::Transactions(vec![
            make_tlb_tx(0x04, 40, 30, 0x03, 400, Some(peer), Some(addr), body_boc.clone()),
            make_tlb_tx(0x04, 40, 30, 0x03, 400, Some(peer), Some(addr), body_boc.clone()),
            make_tlb_tx(0x03, 30, 0, 0x00, 300, Some(peer), Some(addr), body_boc.clone()),
        ]))]
        .into();
        let latest_txs = AdnlTonRpcTransport::new(latest_client)
            .get_latest_transactions(&addr, 2)
            .await
            .unwrap();
        assert_eq!(latest_txs.iter().map(|t| t.lt).collect::<Vec<_>>(), vec![30, 40]);

        // HistoryPruned while catching up an explicit cursor MUST surface
        // CursorTooOld (never silently return a partial empty page).
        let pruned_client = Arc::new(MockLiteClient::new(VerifiedAccountState::Present {
            last_trans_lt: 40,
            last_trans_hash: [0x04; 32],
            balance_nano: 10,
            status: crate::ton::boc_proof::AccountStatusKind::Active,
        }));
        *pruned_client.tx_pages.lock().unwrap() = vec![Ok(LiteTxResult::HistoryPruned)].into();
        let err = AdnlTonRpcTransport::new(pruned_client)
            .get_transactions(&addr, 5, Some(10), None)
            .await
            .unwrap_err();
        assert!(matches!(err, CoreError::CursorTooOld(_)), "{err:?}");
        // Latest (cursorless) fetch still stops cleanly on HistoryPruned.
        let latest_pruned_client = Arc::new(MockLiteClient::new(VerifiedAccountState::Present {
            last_trans_lt: 40,
            last_trans_hash: [0x04; 32],
            balance_nano: 10,
            status: crate::ton::boc_proof::AccountStatusKind::Active,
        }));
        *latest_pruned_client.tx_pages.lock().unwrap() =
            vec![Ok(LiteTxResult::HistoryPruned)].into();
        assert!(AdnlTonRpcTransport::new(latest_pruned_client)
            .get_transactions(&addr, 5, None, None)
            .await
            .unwrap()
            .is_empty());

        // Partial pages then HistoryPruned before cursor => CursorTooOld.
        let partial_pruned_client = Arc::new(MockLiteClient::new(
            VerifiedAccountState::Present {
                last_trans_lt: 40,
                last_trans_hash: [0x04; 32],
                balance_nano: 10,
                status: crate::ton::boc_proof::AccountStatusKind::Active,
            },
        ));
        *partial_pruned_client.tx_pages.lock().unwrap() = vec![
            Ok(LiteTxResult::Transactions(vec![make_tlb_tx(
                0x04,
                40,
                20,
                0x02,
                400,
                Some(peer),
                Some(addr),
                body_boc.clone(),
            )])),
            Ok(LiteTxResult::HistoryPruned),
        ]
        .into();
        let err = AdnlTonRpcTransport::new(partial_pruned_client)
            .get_transactions(&addr, 5, Some(10), None)
            .await
            .unwrap_err();
        assert!(
            matches!(err, CoreError::CursorTooOld(ref m) if m.contains("cursor lt 10")),
            "{err:?}"
        );

        // Non-decreasing prev_trans_lt rejected
        let bad_cursor_client = Arc::new(MockLiteClient::new(VerifiedAccountState::Present {
            last_trans_lt: 40,
            last_trans_hash: [0x04; 32],
            balance_nano: 10,
            status: crate::ton::boc_proof::AccountStatusKind::Active,
        }));
        *bad_cursor_client.tx_pages.lock().unwrap() = vec![Ok(LiteTxResult::Transactions(vec![
            make_tlb_tx(0x04, 40, 40, 0x04, 400, Some(peer), Some(addr), body_boc.clone()),
        ]))]
        .into();
        let err = AdnlTonRpcTransport::new(bad_cursor_client)
            .get_transactions(&addr, 5, Some(10), None)
            .await
            .unwrap_err();
        assert!(matches!(err, CoreError::Protocol(_)), "{err:?}");

        // Catch-up exceeding MAX_ADNL_RPC_TX_PAGES (128) fails loudly
        let endless_client = Arc::new(MockLiteClient::new(VerifiedAccountState::Present {
            last_trans_lt: 1_000,
            last_trans_hash: [0x01; 32],
            balance_nano: 10,
            status: crate::ton::boc_proof::AccountStatusKind::Active,
        }));
        let mut pages = std::collections::VecDeque::new();
        for i in 0..MAX_ADNL_RPC_TX_PAGES {
            let lt = 1_000 - i as u64;
            pages.push_back(Ok(LiteTxResult::Transactions(vec![make_tlb_tx(
                (i as u8).wrapping_add(1),
                lt,
                lt - 1,
                (i as u8).wrapping_add(2),
                1_000,
                Some(peer),
                Some(addr),
                body_boc.clone(),
            )])));
        }
        *endless_client.tx_pages.lock().unwrap() = pages;
        let err = AdnlTonRpcTransport::new(endless_client)
            .get_transactions(&addr, 5, Some(1), None)
            .await
            .unwrap_err();
        assert!(
            matches!(err, CoreError::CursorTooOld(ref msg) if msg.contains("128 pages")),
            "{err:?}"
        );
    }

    struct StaticErrorTransport {
        error: CoreError,
        calls: Mutex<usize>,
    }

    #[async_trait]
    impl TonRpcTransport for StaticErrorTransport {
        async fn run_get_method(
            &self,
            _address: &TonAddress,
            _method: &str,
            _stack: Vec<StackValue>,
        ) -> CoreResult<GetMethodResult> {
            *self.calls.lock().unwrap() += 1;
            Err(self.error.clone())
        }

        async fn send_boc(&self, _boc: &[u8]) -> CoreResult<SendBocResult> {
            *self.calls.lock().unwrap() += 1;
            Err(self.error.clone())
        }
    }

    #[tokio::test]
    async fn polymorphic_failover_adnl_to_http_and_non_retryable_stop() {
        let addr = base_addr();
        for err in [
            CoreError::Timeout("adnl timeout".to_string()),
            CoreError::Io("conn reset".to_string()),
            CoreError::Protocol("bad tl".to_string()),
        ] {
            let adnl = Arc::new(StaticErrorTransport {
                error: err,
                calls: Mutex::new(0),
            });
            let http = Arc::new(FailoverHttp::new(vec![ok_v3_get_method_response()]));
            let tc = Arc::new(ToncenterTransport::new(
                http.clone(),
                ToncenterConfig::v3("https://toncenter.example.com", None).unwrap(),
            ));
            let telemetry = Arc::new(TonTransportTelemetry::new(
                TonRpcSource::AdnlWithHttpFallback,
                TonNetwork::Mainnet,
                None,
            ));
            let failover = FailoverTonRpcTransport::from_arc_transports(vec![
                (adnl.clone(), TransportEndpointKind::Adnl),
                (tc, TransportEndpointKind::Http),
            ])
            .unwrap()
            .with_telemetry(telemetry.clone());

            let res = failover
                .run_get_method(&addr, "getEscrowCounts", vec![])
                .await
                .unwrap();
            assert_eq!(res.stack, vec![StackValue::int(42)]);
            assert_eq!(*adnl.calls.lock().unwrap(), 1);
            assert_eq!(http.request_count(), 1);
            let snap = telemetry.snapshot();
            assert_eq!(snap.adnl_err, 1);
            assert_eq!(snap.adnl_ok, 0);
            assert_eq!(snap.http_fallback_ok, 1);
            assert_eq!(snap.http_fallback_err, 0);
            assert_eq!(snap.http_primary_ok, 0);
        }

        // Caller errors and TVM exit_code errors never fail over.
        for err in [
            CoreError::Address("bad addr".to_string()),
            CoreError::InvalidInput("bad input".to_string()),
            CoreError::Config("bad cfg".to_string()),
            CoreError::Rpc {
                method: "getPoolState".to_string(),
                exit_code: 11,
            },
        ] {
            let adnl = Arc::new(StaticErrorTransport {
                error: err,
                calls: Mutex::new(0),
            });
            let http = Arc::new(FailoverHttp::new(vec![ok_v3_get_method_response()]));
            let tc = Arc::new(ToncenterTransport::new(
                http.clone(),
                ToncenterConfig::v3("https://toncenter.example.com", None).unwrap(),
            ));
            let telemetry = Arc::new(TonTransportTelemetry::new(
                TonRpcSource::AdnlWithHttpFallback,
                TonNetwork::Mainnet,
                None,
            ));
            let failover = FailoverTonRpcTransport::from_arc_transports(vec![
                (adnl.clone(), TransportEndpointKind::Adnl),
                (tc, TransportEndpointKind::Http),
            ])
            .unwrap()
            .with_telemetry(telemetry.clone());

            assert!(failover
                .run_get_method(&addr, "getPoolState", vec![])
                .await
                .is_err());
            assert_eq!(*adnl.calls.lock().unwrap(), 1);
            assert_eq!(http.request_count(), 0);
            let snap = telemetry.snapshot();
            assert_eq!(snap.adnl_err, 0);
            assert_eq!(snap.http_fallback_ok, 0);
        }
    }

    #[tokio::test]
    async fn toncenter_v3_run_get_method_uses_v3_stack_json_schema() {
        let http = Arc::new(MockHttp::default());
        *http.responses.lock().unwrap() = vec![json_response(
            200,
            json!({ "exit_code": 0, "stack": [] }),
        )];
        let cfg = ToncenterConfig::v3("https://toncenter.example.com", None).unwrap();
        let transport = ToncenterTransport::new(http.clone(), cfg);
        let addr = base_addr();
        transport
            .run_get_method(&addr, "getMarketVersion", vec![StackValue::int(7)])
            .await
            .unwrap();
        let reqs = http.requests.lock().unwrap();
        let body: Value = serde_json::from_slice(reqs[0].body.as_ref().unwrap()).unwrap();
        assert_eq!(body["stack"], json!([{ "type": "num", "value": "7" }]));
    }

    #[test]
    fn rpc_source_network_config_and_factory_semantics() {
        assert_eq!(TonRpcSource::parse("  ADNL ").unwrap(), TonRpcSource::Adnl);
        assert_eq!(
            TonRpcSource::parse("adnl_with_http_fallback").unwrap(),
            TonRpcSource::AdnlWithHttpFallback
        );
        assert_eq!(TonRpcSource::parse("Http").unwrap(), TonRpcSource::Http);
        assert!(matches!(
            TonRpcSource::parse("invalid"),
            Err(CoreError::Config(_))
        ));

        let mut env = EnvMap::new();
        assert_eq!(
            resolve_ton_network_env(&env, None, None).unwrap(),
            TonNetwork::Mainnet
        );
        assert_eq!(
            resolve_ton_network_env(&env, Some(-3), None).unwrap(),
            TonNetwork::Testnet
        );
        assert_eq!(
            resolve_ton_network_env(&env, None, Some("https://testnet.toncenter.com/api/v3"))
                .unwrap(),
            TonNetwork::Testnet
        );
        env.insert("TON_NETWORK".to_string(), "mainnet".to_string());
        assert_eq!(
            resolve_ton_network_env(&env, Some(-239), None).unwrap(),
            TonNetwork::Mainnet
        );
        assert!(matches!(
            resolve_ton_network_env(&env, Some(-3), None),
            Err(CoreError::Config(_))
        ));

        // Default source depends on RPC_ENDPOINT presence.
        let empty = EnvMap::new();
        let cfg_no_http =
            parse_ton_rpc_stack_config(&empty, None, None, Vec::new(), None).unwrap();
        assert_eq!(cfg_no_http.source, TonRpcSource::Adnl);
        assert_eq!(cfg_no_http.adnl_max_connections, DEFAULT_TON_ADNL_MAX_CONNECTIONS);
        assert_eq!(cfg_no_http.adnl_timeout_ms, DEFAULT_TON_ADNL_TIMEOUT_MS);

        let cfg_with_http = parse_ton_rpc_stack_config(
            &empty,
            Some("https://toncenter.com/api/v3".to_string()),
            Some("super-secret-api-key".to_string()),
            Vec::new(),
            None,
        )
        .unwrap();
        assert_eq!(cfg_with_http.source, TonRpcSource::AdnlWithHttpFallback);
        let dbg = format!("{cfg_with_http:?}");
        assert!(!dbg.contains("super-secret-api-key"));
        assert!(dbg.contains("<redacted>"));

        let mut bad_bounds = EnvMap::new();
        bad_bounds.insert("TON_ADNL_MAX_CONNECTIONS".to_string(), "21".to_string());
        assert!(parse_ton_rpc_stack_config(&bad_bounds, None, None, Vec::new(), None).is_err());
        let mut bad_timeout = EnvMap::new();
        bad_timeout.insert("TON_ADNL_TIMEOUT_MS".to_string(), "500".to_string());
        assert!(parse_ton_rpc_stack_config(&bad_timeout, None, None, Vec::new(), None).is_err());

        // Same-origin API key forwarding
        assert_eq!(
            rpc_fallback_api_key(
                "https://toncenter.com/api/v2/jsonRPC",
                "https://TONCENTER.COM/api/v3",
                Some("k")
            ),
            Some("k".to_string())
        );
        assert_eq!(
            rpc_fallback_api_key(
                "https://toncenter.com/api/v2/jsonRPC",
                "https://other.example/api/v3",
                Some("k")
            ),
            None
        );
        assert_eq!(
            rpc_fallback_api_key(
                "https://toncenter.com/api/v2/jsonRPC",
                "http://toncenter.com/api/v3",
                Some("k")
            ),
            None
        );
        assert_eq!(
            rpc_fallback_api_key(
                "https://toncenter.com/api/v2/jsonRPC",
                "https://toncenter.com:8443/api/v3",
                Some("k")
            ),
            None
        );

        // Factory tests
        let http: Arc<dyn HttpTransport> = Arc::new(MockHttp::default());
        let built_adnl = build_ton_rpc_stack(&cfg_no_http, http.clone()).unwrap();
        assert!(built_adnl.lite_pool.is_some());
        assert_eq!(built_adnl.telemetry.source(), TonRpcSource::Adnl);

        let built_tandem = build_ton_rpc_stack(&cfg_with_http, http.clone()).unwrap();
        assert!(built_tandem.lite_pool.is_some());
        assert_eq!(
            built_tandem.telemetry.source(),
            TonRpcSource::AdnlWithHttpFallback
        );
        let snap = built_tandem.telemetry.snapshot();
        assert_eq!(snap.source, "adnl_with_http_fallback");
        assert_eq!(snap.network, "mainnet");
        assert!(snap.lite_pool.is_some());

        let mut http_only_env = EnvMap::new();
        http_only_env.insert("TON_RPC_SOURCE".to_string(), "http".to_string());
        assert!(parse_ton_rpc_stack_config(&http_only_env, None, None, Vec::new(), None).is_err());
        let http_only_cfg = parse_ton_rpc_stack_config(
            &http_only_env,
            Some("https://testnet.toncenter.com/api/v3".to_string()),
            None,
            Vec::new(),
            None,
        )
        .unwrap();
        let built_http = build_ton_rpc_stack(&http_only_cfg, http).unwrap();
        assert!(built_http.lite_pool.is_none());
        assert_eq!(built_http.telemetry.network(), TonNetwork::Testnet);
    }

    // ------------------------------------------------------------------
    // Wave 6A PoC regression tests
    // ------------------------------------------------------------------

    #[test]
    fn network_resolution_rejects_conflicts_and_ignores_non_host_testnet() {
        let mut testnet_env = EnvMap::new();
        testnet_env.insert("TON_NETWORK".to_string(), "testnet".to_string());
        assert!(matches!(
            resolve_ton_network_env(
                &testnet_env,
                None,
                Some("https://toncenter.com/api/v2/jsonRPC")
            ),
            Err(CoreError::Config(_))
        ));
        let mut mainnet_env = EnvMap::new();
        mainnet_env.insert("TON_NETWORK".to_string(), "mainnet".to_string());
        assert!(matches!(
            resolve_ton_network_env(
                &mainnet_env,
                None,
                Some("https://testnet.toncenter.com/api/v2/jsonRPC")
            ),
            Err(CoreError::Config(_))
        ));
        assert_eq!(
            resolve_ton_network_env(
                &mainnet_env,
                None,
                Some("https://toncenter.com/api/v3")
            )
            .unwrap(),
            TonNetwork::Mainnet
        );

        let empty = EnvMap::new();
        for endpoint in [
            "https://toncenter.com/api/v2/jsonRPC?network=testnet",
            "https://toncenter.com/testnet/api/v2/jsonRPC",
            "https://testnet@toncenter.com/api/v2/jsonRPC",
            "https://toncenter.com/api/v2/jsonRPC?next=https://testnet.toncenter.com/api/v3",
            "https://not-testnet.example.com/api/v2/jsonRPC",
        ] {
            assert_eq!(
                resolve_ton_network_env(&empty, None, Some(endpoint)).unwrap(),
                TonNetwork::Mainnet,
                "endpoint {endpoint} must not be inferred as testnet"
            );
        }
        for endpoint in [
            "https://testnet.toncenter.com/api/v3",
            "https://foo.testnet.example/api/v2/jsonRPC",
            "https://MAINNET.TONAPI.IO/api/v3",
        ] {
            let expected = if endpoint.contains("MAINNET") {
                TonNetwork::Mainnet
            } else {
                TonNetwork::Testnet
            };
            assert_eq!(
                resolve_ton_network_env(&empty, None, Some(endpoint)).unwrap(),
                expected,
                "endpoint {endpoint}"
            );
        }
    }

    #[test]
    fn toncenter_v3_detection_uses_url_path_only() {
        let http: Arc<dyn HttpTransport> = Arc::new(MockHttp::default());
        let v2_query = build_toncenter_transport(
            http.clone(),
            "https://toncenter.example.com/api/v2/jsonRPC?next=/api/v3",
            None,
        )
        .unwrap();
        assert_eq!(v2_query.config().version, ToncenterApiVersion::V2);
        let v2_root_query = build_toncenter_transport(
            http.clone(),
            "https://toncenter.example.com/?path=/api/v3",
            None,
        )
        .unwrap();
        assert_eq!(v2_root_query.config().version, ToncenterApiVersion::V2);
        let v3 = build_toncenter_transport(
            http.clone(),
            "https://toncenter.example.com/api/v3",
            None,
        )
        .unwrap();
        assert_eq!(v3.config().version, ToncenterApiVersion::V3);
        let v3_subpath = build_toncenter_transport(
            http.clone(),
            "https://toncenter.example.com/api/v3/runGetMethod?foo=bar",
            None,
        )
        .unwrap();
        assert_eq!(v3_subpath.config().version, ToncenterApiVersion::V3);
        let v2 = build_toncenter_transport(
            http,
            "https://toncenter.example.com/api/v2/jsonRPC",
            None,
        )
        .unwrap();
        assert_eq!(v2.config().version, ToncenterApiVersion::V2);
    }

    #[test]
    fn custom_liteserver_config_path_enforces_network_zero_state() {
        use std::io::Write as _;

        let cfg_for = |path: std::path::PathBuf| TonRpcStackConfig {
            source: TonRpcSource::Adnl,
            network: TonNetwork::Mainnet,
            rpc_endpoint: None,
            rpc_api_key: None,
            rpc_fallback_endpoints: Vec::new(),
            liteserver_config_path: Some(path),
            adnl_max_connections: DEFAULT_TON_ADNL_MAX_CONNECTIONS,
            adnl_timeout_ms: DEFAULT_TON_ADNL_TIMEOUT_MS,
        };
        let http: Arc<dyn HttpTransport> = Arc::new(MockHttp::default());

        let mut good_file = tempfile::NamedTempFile::new().unwrap();
        good_file
            .write_all(
                crate::ton::lite::DEFAULT_MAINNET_GLOBAL_CONFIG_JSON.as_bytes(),
            )
            .unwrap();
        let good_cfg = cfg_for(good_file.path().to_path_buf());
        let built = build_ton_rpc_stack(&good_cfg, http.clone()).unwrap();
        assert!(built.lite_pool.is_some());
        drop(built);

        let mut value: Value =
            serde_json::from_str(crate::ton::lite::DEFAULT_MAINNET_GLOBAL_CONFIG_JSON).unwrap();
        value.as_object_mut().unwrap().remove("validator");
        let mut missing_file = tempfile::NamedTempFile::new().unwrap();
        missing_file
            .write_all(serde_json::to_string(&value).unwrap().as_bytes())
            .unwrap();
        let missing_cfg = cfg_for(missing_file.path().to_path_buf());
        let err = build_ton_rpc_stack(&missing_cfg, http.clone()).err().unwrap();
        assert!(
            matches!(err, CoreError::Config(ref msg) if msg.contains("zero_state")),
            "expected zero_state config error, got {err:?}"
        );

        let mut wrong_file = tempfile::NamedTempFile::new().unwrap();
        wrong_file
            .write_all(
                crate::ton::lite::DEFAULT_TESTNET_GLOBAL_CONFIG_JSON.as_bytes(),
            )
            .unwrap();
        let wrong_cfg = cfg_for(wrong_file.path().to_path_buf());
        let err = build_ton_rpc_stack(&wrong_cfg, http).err().unwrap();
        assert!(
            matches!(err, CoreError::Config(ref msg) if msg.contains("zero_state")),
            "expected zero_state config error, got {err:?}"
        );
    }

    #[tokio::test]
    async fn adnl_send_boc_rejects_non_accepted_status() {
        let addr = base_addr();
        let _ = addr;
        let client = Arc::new(MockLiteClient::new(VerifiedAccountState::Absent));
        *client.send_result.lock().unwrap() = Ok(0);
        let transport = AdnlTonRpcTransport::new(client.clone());
        let cell = CellBuilder::new()
            .store_uint_u64(0xdead, 32)
            .unwrap()
            .build()
            .unwrap();
        let err = transport.send_boc(&cell.to_boc()).await.unwrap_err();
        assert!(
            matches!(err, CoreError::RpcTransport(ref msg) if msg.contains("non-accepted status 0")),
            "got {err:?}"
        );
        assert_eq!(client.send_calls.lock().unwrap().len(), 1);
    }

    #[test]
    fn ton_transaction_outcome_metadata_is_truthful_for_tlb_and_http() {
        let addr = base_addr();
        let mut tlb = make_tlb_tx(
            0x01,
            100,
            90,
            0x02,
            1_000,
            None,
            None,
            Vec::new(),
        );
        tlb.success = false;
        tlb.aborted = true;
        let mapped = map_tlb_transaction(&addr, tlb);
        assert!(!mapped.success);
        assert!(mapped.aborted);
        let mut tlb_ok = make_tlb_tx(
            0x01,
            101,
            100,
            0x01,
            1_001,
            None,
            None,
            Vec::new(),
        );
        tlb_ok.success = true;
        tlb_ok.aborted = false;
        let mapped_ok = map_tlb_transaction(&addr, tlb_ok);
        assert!(mapped_ok.success);
        assert!(!mapped_ok.aborted);

        let raw = addr.to_raw_string();
        let parse_with_desc = |description: Option<Value>,
                               version: ToncenterApiVersion|
         -> CoreResult<TonTransaction> {
            let mut value = json!({
                "account": raw,
                "transaction_id": { "lt": "10", "hash": "h10" },
                "now": 1_700_000_000u64,
                "in_msg": null,
                "out_msgs": []
            });
            if let Some(desc) = description {
                value["description"] = desc;
            }
            parse_ton_transaction(&value, None, version)
        };
        let good_compute = json!({"type": "vm", "success": true, "exit_code": 0});
        let good_action = json!({"success": true, "valid": true, "no_funds": false});

        // Missing description and raw data fails closed on every API version.
        let legacy = parse_with_desc(None, ToncenterApiVersion::V2).unwrap();
        assert!(!legacy.success);
        assert!(!legacy.aborted);
        let missing_v3 = parse_with_desc(None, ToncenterApiVersion::V3).unwrap();
        assert!(!missing_v3.success);
        assert!(!missing_v3.aborted);

        // v2 keeps legacy defaults for missing compute_ph/action.success.
        let ok = parse_with_desc(
            Some(json!({
                "aborted": false,
                "compute_ph": good_compute,
                "action": good_action
            })),
            ToncenterApiVersion::V2,
        )
        .unwrap();
        assert!(ok.success);
        assert!(!ok.aborted);

        let aborted = parse_with_desc(
            Some(json!({
                "aborted": true,
                "compute_ph": good_compute,
                "action": good_action
            })),
            ToncenterApiVersion::V3,
        )
        .unwrap();
        assert!(!aborted.success);
        assert!(aborted.aborted);

        let compute_failed = parse_with_desc(
            Some(json!({
                "aborted": false,
                "compute_ph": {"type": "vm", "success": false, "exit_code": "0"},
                "action": good_action
            })),
            ToncenterApiVersion::V3,
        )
        .unwrap();
        assert!(!compute_failed.success);
        assert!(!compute_failed.aborted);

        let compute_exit = parse_with_desc(
            Some(json!({
                "aborted": false,
                "compute_ph": {"type": "vm", "success": true, "exit_code": "1"},
                "action": good_action
            })),
            ToncenterApiVersion::V3,
        )
        .unwrap();
        assert!(!compute_exit.success);

        let compute_skipped = parse_with_desc(
            Some(json!({
                "aborted": false,
                "compute_ph": {"type": "tr_phase_compute_skipped", "success": false, "exit_code": 1},
                "action": good_action
            })),
            ToncenterApiVersion::V3,
        )
        .unwrap();
        assert!(compute_skipped.success);
        assert!(!compute_skipped.aborted);

        let action_invalid = parse_with_desc(
            Some(json!({
                "aborted": false,
                "compute_ph": good_compute,
                "action": {"success": true, "valid": false, "no_funds": false}
            })),
            ToncenterApiVersion::V3,
        )
        .unwrap();
        assert!(!action_invalid.success);

        let action_no_funds = parse_with_desc(
            Some(json!({
                "aborted": false,
                "compute_ph": good_compute,
                "action": {"success": true, "valid": true, "no_funds": true}
            })),
            ToncenterApiVersion::V3,
        )
        .unwrap();
        assert!(!action_no_funds.success);

        // v3 fails closed when compute_ph is missing or action.success is absent.
        let v3_missing_compute = parse_with_desc(
            Some(json!({"aborted": false, "action": good_action})),
            ToncenterApiVersion::V3,
        )
        .unwrap();
        assert!(!v3_missing_compute.success);
        assert!(!v3_missing_compute.aborted);

        let v3_missing_action_success = parse_with_desc(
            Some(json!({
                "aborted": false,
                "compute_ph": good_compute,
                "action": {"valid": true, "no_funds": false}
            })),
            ToncenterApiVersion::V3,
        )
        .unwrap();
        assert!(!v3_missing_action_success.success);
        assert!(!v3_missing_action_success.aborted);

        // v2 raw transaction `data` BOC yields truthful success/aborted outcome.
        for (aborted_flag, expected_success, expected_aborted) in
            [(false, true, false), (true, false, true)]
        {
            let raw_boc = build_raw_tx_boc(aborted_flag);
            let b64 = base64::engine::general_purpose::STANDARD.encode(&raw_boc);
            let hex_boc = hex::encode(&raw_boc);
            for data in [b64, hex_boc] {
                let value = json!({
                    "account": raw,
                    "transaction_id": { "lt": "10", "hash": "h10" },
                    "now": 1_700_000_000u64,
                    "data": data,
                    "in_msg": null,
                    "out_msgs": []
                });
                let tx = parse_ton_transaction(&value, None, ToncenterApiVersion::V2).unwrap();
                assert_eq!(tx.success, expected_success);
                assert_eq!(tx.aborted, expected_aborted);
            }
        }
        // v3 missing description and missing raw data fails closed.
        let v3_no_desc = parse_ton_transaction(
            &json!({
                "account": raw,
                "transaction_id": { "lt": "10", "hash": "h10" },
                "now": 1_700_000_000u64,
                "in_msg": null,
                "out_msgs": []
            }),
            None,
            ToncenterApiVersion::V3,
        )
        .unwrap();
        assert!(!v3_no_desc.success);
        assert!(!v3_no_desc.aborted);
    }

    fn build_raw_tx_boc(aborted: bool) -> Vec<u8> {
        let detail = {
            let mut d = CellBuilder::new();
            d.store_uint_u64(0, 3).unwrap(); // gas_used VarUInteger 7 len 0
            d.store_uint_u64(0, 3).unwrap(); // gas_limit VarUInteger 7 len 0
            d.store_bit(false).unwrap(); // gas_credit None
            d.store_int_i64(0, 8).unwrap(); // mode
            d.store_int_i64(0, 32).unwrap(); // exit_code
            d.store_bit(false).unwrap(); // exit_arg None
            d.store_uint_u64(1, 32).unwrap(); // vm_steps
            d.store_bytes(&[0u8; 32]).unwrap(); // vm_init_state_hash
            d.store_bytes(&[0u8; 32]).unwrap(); // vm_final_state_hash
            d.build().unwrap()
        };
        let action = {
            let mut a = CellBuilder::new();
            a.store_bit(true).unwrap(); // success
            a.store_bit(true).unwrap(); // valid
            a.store_bit(false).unwrap(); // no_funds
            a.store_bit(false).unwrap(); // status_change
            a.store_bit(false).unwrap(); // total_fwd_fees None
            a.store_bit(false).unwrap(); // total_action_fees None
            a.store_int_i64(0, 32).unwrap(); // result_code
            a.store_bit(false).unwrap(); // result_arg None
            a.store_uint_u64(1, 16).unwrap(); // tot_actions
            a.store_uint_u64(0, 16).unwrap(); // spec_actions
            a.store_uint_u64(0, 16).unwrap(); // skipped_actions
            a.store_uint_u64(0, 16).unwrap(); // msgs_created
            a.store_bytes(&[0u8; 32]).unwrap(); // action_list_hash
            a.store_uint_u64(0, 3).unwrap(); // tot_msg_size.cells len 0
            a.store_uint_u64(0, 3).unwrap(); // tot_msg_size.bits len 0
            a.build().unwrap()
        };
        let descr = {
            let mut b = CellBuilder::new();
            b.store_uint_u64(0b0000, 4).unwrap(); // trans_ord
            b.store_bit(true).unwrap(); // credit_first
            b.store_bit(false).unwrap(); // storage_ph None
            b.store_bit(false).unwrap(); // credit_ph None
            b.store_bit(true).unwrap(); // compute vm
            b.store_bit(true).unwrap(); // success
            b.store_bit(false).unwrap(); // msg_state_used
            b.store_bit(true).unwrap(); // account_activated
            b.store_coins(0).unwrap(); // gas_fees
            b.store_ref(detail).unwrap();
            b.store_bit(true).unwrap(); // action Some
            b.store_ref(action).unwrap();
            b.store_bit(aborted).unwrap(); // aborted
            b.store_bit(false).unwrap(); // bounce None
            b.store_bit(false).unwrap(); // destroyed
            b.build().unwrap()
        };
        let state_update = {
            let mut b = CellBuilder::new();
            b.store_uint_u64(0x72, 8).unwrap(); // HASH_UPDATE#72
            b.store_bytes(&[0x5A; 64]).unwrap();
            b.build().unwrap()
        };
        let r1 = {
            let mut b = CellBuilder::new();
            b.store_bit(false).unwrap(); // in_msg None
            b.store_bit(false).unwrap(); // out_msgs empty
            b.build().unwrap()
        };
        let mut root = CellBuilder::new();
        root.store_uint_u64(0b0111, 4).unwrap();
        root.store_bytes(&[0xAB; 32]).unwrap(); // account
        root.store_uint_u64(10, 64).unwrap(); // lt
        root.store_bytes(&[0u8; 32]).unwrap(); // prev_trans_hash
        root.store_uint_u64(9, 64).unwrap(); // prev_trans_lt
        root.store_uint_u64(1_700_000_000, 32).unwrap(); // utime
        root.store_uint_u64(0, 15).unwrap(); // outmsg_cnt
        root.store_uint_u64(2, 2).unwrap(); // orig_status active
        root.store_uint_u64(2, 2).unwrap(); // end_status active
        root.store_ref(r1).unwrap();
        root.store_coins(0).unwrap(); // total_fees
        root.store_bit(false).unwrap(); // other currencies None
        root.store_ref(state_update).unwrap();
        root.store_ref(descr).unwrap();
        root.build().unwrap().to_boc()
    }

    #[tokio::test]
    async fn adnl_get_transactions_honors_after_hash_and_long_catchup() {
        let addr = base_addr();
        let peer = TonAddress::new(0, [0x42; 32]);
        let (_body_boc, _) = body_b64(0x1234_5678);

        // after_hash boundary normalization (uppercase hex matches lowercase tx hash).
        let boundary_client = Arc::new(MockLiteClient::new(VerifiedAccountState::Present {
            last_trans_lt: 100,
            last_trans_hash: [0x10; 32],
            balance_nano: 10,
            status: crate::ton::boc_proof::AccountStatusKind::Active,
        }));
        *boundary_client.tx_pages.lock().unwrap() = vec![Ok(LiteTxResult::Transactions(vec![
            make_tlb_tx(0x10, 100, 90, 0xab, 1_000, Some(peer), Some(addr), Vec::new()),
            make_tlb_tx(0xab, 90, 80, 0x08, 900, Some(peer), Some(addr), Vec::new()),
            make_tlb_tx(0x08, 80, 70, 0x07, 800, Some(peer), Some(addr), Vec::new()),
        ]))]
        .into();
        let upper_hash = "AB".repeat(32);
        let txs = AdnlTonRpcTransport::new(boundary_client.clone())
            .get_transactions(&addr, 10, Some(90), Some(&upper_hash))
            .await
            .unwrap();
        assert_eq!(txs.iter().map(|t| t.lt).collect::<Vec<_>>(), vec![100]);
        assert_eq!(boundary_client.tx_calls.lock().unwrap().len(), 1);

        // >512 tx catch-up succeeds within 128 pages (640 txs across 40 pages).
        let long_client = Arc::new(MockLiteClient::new(VerifiedAccountState::Present {
            last_trans_lt: 640,
            last_trans_hash: [0x40; 32],
            balance_nano: 10,
            status: crate::ton::boc_proof::AccountStatusKind::Active,
        }));
        let mut pages = std::collections::VecDeque::new();
        let mut lt = 640u64;
        for _ in 0..40 {
            let mut page = Vec::new();
            for _ in 0..16 {
                page.push(make_tlb_tx(
                    (lt % 251) as u8,
                    lt,
                    lt - 1,
                    ((lt - 1) % 251) as u8,
                    lt,
                    Some(peer),
                    Some(addr),
                    Vec::new(),
                ));
                lt -= 1;
            }
            pages.push_back(Ok(LiteTxResult::Transactions(page)));
        }
        *long_client.tx_pages.lock().unwrap() = pages;
        let txs = AdnlTonRpcTransport::new(long_client.clone())
            .get_transactions(&addr, MAX_TRANSACTIONS_PAGE_SIZE, Some(10), None)
            .await
            .unwrap();
        assert_eq!(txs.len(), MAX_TRANSACTIONS_PAGE_SIZE);
        assert_eq!(txs.first().map(|t| t.lt), Some(11));
        assert_eq!(txs.last().map(|t| t.lt), Some(266));
        assert_eq!(long_client.tx_calls.lock().unwrap().len(), 40);
    }

    #[tokio::test]
    async fn adnl_get_transactions_before_paginates_multi_page_history_without_gaps() {
        let addr = base_addr();
        let hash_byte = |lt: u64| -> u8 { ((lt % 251) + 1) as u8 };
        let chain_tx = |lt: u64| -> ParsedTlbTransaction {
            let prev_lt = lt.saturating_sub(1);
            make_tlb_tx(
                hash_byte(lt),
                lt,
                prev_lt,
                if prev_lt == 0 { 0 } else { hash_byte(prev_lt) },
                lt,
                Some(addr),
                Some(addr),
                Vec::new(),
            )
        };

        // Build liteserver pages of at most 16 txs including the anchor tx.
        let mut pages = std::collections::VecDeque::new();
        let mut next_cursor = 1000u64;
        let mut remaining_need = 100usize;
        let mut page_idx = 0usize;
        while remaining_need > 0 {
            let count = if page_idx == 0 {
                MAX_LITESERVER_TX_COUNT as usize
            } else {
                remaining_need
                    .min(MAX_LITESERVER_TX_COUNT as usize)
                    .max(1)
            };
            let page_txs: Vec<ParsedTlbTransaction> = (0..count)
                .map(|i| chain_tx(next_cursor - i as u64))
                .collect();
            let collected_this = if page_idx == 0 { count - 1 } else { count };
            remaining_need -= collected_this;
            let oldest_lt = next_cursor - (count as u64 - 1);
            next_cursor = oldest_lt - 1;
            pages.push_back(Ok(LiteTxResult::Transactions(page_txs)));
            page_idx += 1;
        }
        assert_eq!(page_idx, 7);

        let client = Arc::new(MockLiteClient::new(VerifiedAccountState::Present {
            last_trans_lt: 1000,
            last_trans_hash: [hash_byte(1000); 32],
            balance_nano: 10,
            status: crate::ton::boc_proof::AccountStatusKind::Active,
        }));
        *client.tx_pages.lock().unwrap() = pages;
        let transport = AdnlTonRpcTransport::new(client.clone());
        let before_hash = hex::encode([hash_byte(1000); 32]);
        let txs = transport
            .get_transactions_before(&addr, 100, 1000, &before_hash)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(txs.len(), 100);
        assert_eq!(
            txs.iter().map(|t| t.lt).collect::<Vec<_>>(),
            (900..=999).collect::<Vec<_>>()
        );
        assert!(txs.windows(2).all(|w| w[0].lt < w[1].lt));
        assert!(txs.iter().all(|t| t.lt < 1000));
        {
            let calls = client.tx_calls.lock().unwrap();
            assert_eq!(calls.len(), 7, "must paginate past 16 txs/call");
            assert_eq!(
                calls.iter().map(|c| c.1).collect::<Vec<_>>(),
                vec![16, 16, 16, 16, 16, 16, 5]
            );
            assert_eq!(
                calls.iter().map(|c| c.2).collect::<Vec<_>>(),
                vec![1000, 984, 968, 952, 936, 920, 904]
            );
            assert!(calls.iter().all(|c| c.1 <= MAX_LITESERVER_TX_COUNT));
            assert!(calls.iter().all(|c| c.0 == addr));
        }

        // HistoryPruned mid-backfill returns already-collected strictly-older txs.
        let pruned_client = Arc::new(MockLiteClient::new(VerifiedAccountState::Present {
            last_trans_lt: 50,
            last_trans_hash: [hash_byte(50); 32],
            balance_nano: 10,
            status: crate::ton::boc_proof::AccountStatusKind::Active,
        }));
        *pruned_client.tx_pages.lock().unwrap() = vec![
            Ok(LiteTxResult::Transactions(vec![
                chain_tx(50),
                chain_tx(49),
                chain_tx(48),
            ])),
            Ok(LiteTxResult::HistoryPruned),
        ]
        .into();
        let transport = AdnlTonRpcTransport::new(pruned_client.clone());
        let pruned = transport
            .get_transactions_before(&addr, 10, 50, &hex::encode([hash_byte(50); 32]))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            pruned.iter().map(|t| t.lt).collect::<Vec<_>>(),
            vec![48, 49]
        );
        assert_eq!(pruned_client.tx_calls.lock().unwrap().len(), 2);

        // prev_trans_lt == 0 reaches genesis and stops cleanly.
        let genesis_client = Arc::new(MockLiteClient::new(VerifiedAccountState::Present {
            last_trans_lt: 3,
            last_trans_hash: [hash_byte(3); 32],
            balance_nano: 10,
            status: crate::ton::boc_proof::AccountStatusKind::Active,
        }));
        *genesis_client.tx_pages.lock().unwrap() = vec![Ok(LiteTxResult::Transactions(vec![
            chain_tx(3),
            chain_tx(2),
            chain_tx(1),
        ]))]
        .into();
        let transport = AdnlTonRpcTransport::new(genesis_client.clone());
        let genesis = transport
            .get_transactions_before(&addr, 10, 3, &hex::encode([hash_byte(3); 32]))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            genesis.iter().map(|t| t.lt).collect::<Vec<_>>(),
            vec![1, 2]
        );
        assert_eq!(genesis_client.tx_calls.lock().unwrap().len(), 1);

        // before_lt == 0 fast path and validation.
        assert!(transport
            .get_transactions_before(&addr, 10, 0, &hex::encode([hash_byte(0); 32]))
            .await
            .unwrap()
            .unwrap()
            .is_empty());
        assert_eq!(genesis_client.tx_calls.lock().unwrap().len(), 1);
        assert!(transport
            .get_transactions_before(&addr, 0, 3, &hex::encode([hash_byte(3); 32]))
            .await
            .is_err());
        assert!(transport
            .get_transactions_before(&addr, 10, 3, "not-a-32-byte-hash")
            .await
            .is_err());
    }

    #[tokio::test]
    async fn adnl_get_transactions_before_rejects_non_decreasing_prev_lt() {
        let addr = base_addr();
        let client = Arc::new(MockLiteClient::new(VerifiedAccountState::Present {
            last_trans_lt: 40,
            last_trans_hash: [0x04; 32],
            balance_nano: 10,
            status: crate::ton::boc_proof::AccountStatusKind::Active,
        }));
        *client.tx_pages.lock().unwrap() = vec![Ok(LiteTxResult::Transactions(vec![
            make_tlb_tx(
                0x04,
                100,
                100,
                0x04,
                100,
                Some(addr),
                Some(addr),
                Vec::new(),
            ),
        ]))]
        .into();
        let err = AdnlTonRpcTransport::new(client)
            .get_transactions_before(&addr, 5, 100, &hex::encode([0x04u8; 32]))
            .await
            .unwrap_err();
        assert!(
            matches!(err, CoreError::Protocol(ref msg) if msg.contains("non-decreasing prev_trans_lt")),
            "{err:?}"
        );
    }

    #[tokio::test]
    async fn failover_single_endpoint_telemetry_counts_each_attempt_once() {
        let addr = base_addr();
        let http = Arc::new(FailoverHttp::new(vec![
            v3_error_response(503),
            v3_error_response(503),
        ]));
        let telemetry = Arc::new(TonTransportTelemetry::new(
            TonRpcSource::Http,
            TonNetwork::Mainnet,
            None,
        ));
        let transport =
            single_endpoint_transport(http.clone()).with_telemetry(telemetry.clone());
        assert!(transport
            .run_get_method(&addr, "getEscrowCounts", vec![])
            .await
            .is_err());
        assert_eq!(http.request_count(), 2);
        let snap = telemetry.snapshot();
        assert_eq!(snap.http_primary_err, 2);
        assert_eq!(snap.http_primary_ok, 0);

        let http = Arc::new(FailoverHttp::new(vec![
            v3_error_response(503),
            ok_v3_get_method_response(),
        ]));
        let telemetry = Arc::new(TonTransportTelemetry::new(
            TonRpcSource::Http,
            TonNetwork::Mainnet,
            None,
        ));
        let transport =
            single_endpoint_transport(http.clone()).with_telemetry(telemetry.clone());
        assert!(transport
            .run_get_method(&addr, "getEscrowCounts", vec![])
            .await
            .is_ok());
        assert_eq!(http.request_count(), 2);
        let snap = telemetry.snapshot();
        assert_eq!(snap.http_primary_err, 1);
        assert_eq!(snap.http_primary_ok, 1);
    }

    #[tokio::test]
    async fn http_io_and_transient_json_rpc_errors_fail_over() {
        let addr = base_addr();

        let primary = Arc::new(FailoverHttp::new(vec![Err(CoreError::Io(
            "connection reset by peer".to_string(),
        ))]));
        let fallback = Arc::new(FailoverHttp::new(vec![ok_v3_get_method_response()]));
        let transport = failing_over_transport(primary.clone(), fallback.clone());
        let res = transport
            .run_get_method(&addr, "getEscrowCounts", vec![])
            .await
            .unwrap();
        assert_eq!(res.stack, vec![StackValue::int(42)]);
        assert_eq!(primary.request_count(), 1);
        assert_eq!(fallback.request_count(), 1);

        let primary = Arc::new(FailoverHttp::new(vec![Ok(json_response(
            200,
            json!({"error": "service temporarily unavailable, try again"}),
        ))]));
        let fallback = Arc::new(FailoverHttp::new(vec![ok_v3_get_method_response()]));
        let transport = failing_over_transport(primary.clone(), fallback.clone());
        let res = transport
            .run_get_method(&addr, "getEscrowCounts", vec![])
            .await
            .unwrap();
        assert_eq!(res.stack, vec![StackValue::int(42)]);
        assert_eq!(primary.request_count(), 1);
        assert_eq!(fallback.request_count(), 1);
    }

    #[tokio::test]
    async fn all_cooled_half_open_probe_recovers_earliest_endpoint() {
        let addr = base_addr();
        let primary = Arc::new(FailoverHttp::new(vec![ok_v3_get_method_response()]));
        let fallback = Arc::new(FailoverHttp::new(vec![ok_v3_get_method_response()]));
        let transport = failing_over_transport(primary.clone(), fallback.clone());
        let now = Instant::now();
        {
            let mut h0 = transport.endpoints[0].health.lock().unwrap();
            h0.cooldown_until = Some(now + Duration::from_secs(60));
            h0.last_failure = Some(now - Duration::from_secs(2));
            h0.probe_in_flight = false;
            let mut h1 = transport.endpoints[1].health.lock().unwrap();
            h1.cooldown_until = Some(now + Duration::from_secs(30));
            h1.last_failure = Some(now - Duration::from_secs(2));
            h1.probe_in_flight = false;
        }
        let res = transport
            .run_get_method(&addr, "getEscrowCounts", vec![])
            .await
            .unwrap();
        assert_eq!(res.stack, vec![StackValue::int(42)]);
        assert_eq!(primary.request_count(), 0);
        assert_eq!(fallback.request_count(), 1);
        assert!(!transport.endpoint_in_cooldown(1));

        // A recent failure (<1s) is not eligible for a half-open probe.
        let primary = Arc::new(FailoverHttp::new(vec![ok_v3_get_method_response()]));
        let fallback = Arc::new(FailoverHttp::new(vec![ok_v3_get_method_response()]));
        let transport = failing_over_transport(primary.clone(), fallback.clone());
        let now = Instant::now();
        for endpoint in &transport.endpoints {
            let mut health = endpoint.health.lock().unwrap();
            health.cooldown_until = Some(now + Duration::from_secs(60));
            health.last_failure = Some(now);
            health.probe_in_flight = false;
        }
        let err = transport
            .run_get_method(&addr, "getEscrowCounts", vec![])
            .await
            .unwrap_err();
        assert!(matches!(err, CoreError::RateLimited { .. }), "{err:?}");
        assert_eq!(primary.request_count(), 0);
        assert_eq!(fallback.request_count(), 0);
    }

    #[test]
    fn parse_daemon_rpc_env_validates_redacts_and_parses_fields() {
        let mut env = EnvMap::new();
        env.insert(
            "RPC_ENDPOINT".to_string(),
            "https://toncenter.com/api/v3/".to_string(),
        );
        env.insert(
            "RPC_API_KEY".to_string(),
            "secret-daemon-key".to_string(),
        );
        env.insert(
            "RPC_FALLBACK_ENDPOINTS".to_string(),
            "https://toncenter.com/api/v2/jsonRPC, ,https://tonapi.io/api/v3/".to_string(),
        );
        env.insert("TON_RPC_SOURCE".to_string(), " ADNL ".to_string());
        let parsed = parse_daemon_rpc_env(&env, None).unwrap();
        assert_eq!(
            parsed.rpc_endpoint.as_deref(),
            Some("https://toncenter.com/api/v3")
        );
        assert_eq!(parsed.rpc_api_key.as_deref(), Some("secret-daemon-key"));
        assert_eq!(
            parsed.rpc_fallback_endpoints,
            vec![
                "https://toncenter.com/api/v2/jsonRPC".to_string(),
                "https://tonapi.io/api/v3".to_string()
            ]
        );
        assert!(parsed.explicit_adnl);
        assert_eq!(parsed.stack_config.source, TonRpcSource::Adnl);
        assert_eq!(parsed.stack_config.network, TonNetwork::Mainnet);
        let dbg = format!("{parsed:?}");
        assert!(!dbg.contains("secret-daemon-key"));
        assert!(dbg.contains("<redacted>"));

        for bad_endpoint in [
            "not a url",
            "http://toncenter.com/api/v3",
            "https://user:pass@toncenter.com/api/v3",
        ] {
            let mut bad = EnvMap::new();
            bad.insert("RPC_ENDPOINT".to_string(), bad_endpoint.to_string());
            assert!(
                matches!(parse_daemon_rpc_env(&bad, None), Err(CoreError::Config(_))),
                "expected rejection for {bad_endpoint}"
            );
        }

        let mut too_long = EnvMap::new();
        too_long.insert("RPC_API_KEY".to_string(), "x".repeat(513));
        assert!(matches!(
            parse_daemon_rpc_env(&too_long, None),
            Err(CoreError::Config(_))
        ));
        for bad_key in ["key\nvalue", "key\rvalue", "key\0value", "key\n"] {
            let mut bad = EnvMap::new();
            bad.insert("RPC_API_KEY".to_string(), bad_key.to_string());
            assert!(
                matches!(parse_daemon_rpc_env(&bad, None), Err(CoreError::Config(_))),
                "expected rejection for control chars"
            );
        }
        let mut max_key = EnvMap::new();
        max_key.insert("RPC_API_KEY".to_string(), "x".repeat(512));
        assert_eq!(
            parse_daemon_rpc_env(&max_key, None)
                .unwrap()
                .rpc_api_key
                .unwrap()
                .len(),
            512
        );

        let mut bad_fallback = EnvMap::new();
        bad_fallback.insert(
            "RPC_FALLBACK_ENDPOINTS".to_string(),
            "http://example.com/api/v2/jsonRPC".to_string(),
        );
        assert!(matches!(
            parse_daemon_rpc_env(&bad_fallback, None),
            Err(CoreError::Config(_))
        ));

        let mut no_adnl = EnvMap::new();
        no_adnl.insert(
            "TON_RPC_SOURCE".to_string(),
            "adnl_with_http_fallback".to_string(),
        );
        let parsed_no_adnl = parse_daemon_rpc_env(&no_adnl, Some(-3)).unwrap();
        assert!(!parsed_no_adnl.explicit_adnl);
        assert_eq!(parsed_no_adnl.rpc_endpoint, None);
        assert_eq!(parsed_no_adnl.stack_config.network, TonNetwork::Testnet);
    }

    #[test]
    fn fallback_endpoint_network_validation_rejects_conflicts() {
        let env = EnvMap::new();
        // mainnet primary + testnet fallback
        assert!(matches!(
            parse_ton_rpc_stack_config(
                &env,
                Some("https://toncenter.com/api/v3".to_string()),
                None,
                vec!["https://testnet.toncenter.com/api/v3".to_string()],
                None,
            ),
            Err(CoreError::Config(_))
        ));
        // testnet primary + mainnet fallback
        assert!(matches!(
            parse_ton_rpc_stack_config(
                &env,
                Some("https://testnet.toncenter.com/api/v3".to_string()),
                None,
                vec!["https://toncenter.com/api/v3".to_string()],
                None,
            ),
            Err(CoreError::Config(_))
        ));
        // explicit TON_NETWORK + conflicting fallback
        let mut explicit = EnvMap::new();
        explicit.insert("TON_NETWORK".to_string(), "mainnet".to_string());
        assert!(matches!(
            parse_ton_rpc_stack_config(
                &explicit,
                Some("https://rpc.example.com/api/v3".to_string()),
                None,
                vec!["https://testnet.tonapi.io/api/v3".to_string()],
                None,
            ),
            Err(CoreError::Config(_))
        ));
        // neutral custom fallback accepted
        let cfg = parse_ton_rpc_stack_config(
            &env,
            Some("https://testnet.toncenter.com/api/v3".to_string()),
            None,
            vec!["https://rpc.example.com/api/v3".to_string()],
            None,
        )
        .unwrap();
        assert_eq!(cfg.network, TonNetwork::Testnet);
        assert_eq!(cfg.rpc_fallback_endpoints.len(), 1);

        // build_http_transports independently enforces resolved network parity.
        let mismatched = TonRpcStackConfig {
            source: TonRpcSource::Http,
            network: TonNetwork::Mainnet,
            rpc_endpoint: Some("https://rpc.example.com/api/v3".to_string()),
            rpc_api_key: None,
            rpc_fallback_endpoints: vec!["https://testnet.toncenter.com/api/v3".to_string()],
            liteserver_config_path: None,
            adnl_max_connections: DEFAULT_TON_ADNL_MAX_CONNECTIONS,
            adnl_timeout_ms: DEFAULT_TON_ADNL_TIMEOUT_MS,
        };
        let http: Arc<dyn HttpTransport> = Arc::new(MockHttp::default());
        assert!(matches!(
            build_http_transports(&mismatched, http),
            Err(CoreError::Config(_))
        ));
    }

    #[test]
    fn transaction_hash_normalization_handles_base64_and_hex_v2_v3() {
        let mut hash = [0u8; 32];
        hash[0] = 0xfb;
        hash[1] = 0xff;
        hash[2] = 0xfe;
        for (i, b) in hash.iter_mut().enumerate().skip(3) {
            *b = (i as u8).wrapping_mul(7).wrapping_add(3);
        }
        let expected = hex::encode(hash);
        let upper = expected.to_ascii_uppercase();
        let std_b64 = base64::engine::general_purpose::STANDARD.encode(hash);
        let std_nopad = base64::engine::general_purpose::STANDARD_NO_PAD.encode(hash);
        let url_b64 = base64::engine::general_purpose::URL_SAFE.encode(hash);
        let url_nopad = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(hash);
        for version in [ToncenterApiVersion::V2, ToncenterApiVersion::V3] {
            for raw_hash in [
                std_b64.as_str(),
                std_nopad.as_str(),
                url_b64.as_str(),
                url_nopad.as_str(),
                expected.as_str(),
                upper.as_str(),
            ] {
                let value = json!({
                    "account": base_addr().to_raw_string(),
                    "transaction_id": { "lt": "42", "hash": raw_hash },
                    "now": 1_700_000_000u64,
                    "in_msg": null,
                    "out_msgs": []
                });
                let tx = parse_ton_transaction(&value, None, version).unwrap();
                assert_eq!(tx.hash, expected);
            }
            let synthetic = json!({
                "account": base_addr().to_raw_string(),
                "transaction_id": { "lt": "42", "hash": "h10" },
                "now": 1_700_000_000u64,
                "in_msg": null,
                "out_msgs": []
            });
            let tx = parse_ton_transaction(&synthetic, None, version).unwrap();
            assert_eq!(tx.hash, "h10");
        }
    }

    #[tokio::test]
    async fn toncenter_v3_get_transactions_without_cursor_requests_desc_and_sorts_ascending() {
        let pool = TonAddress::new(0, [0x11u8; 32]);
        let v3_tx = |lt: u64, hash: &str| {
            json!({
                "account": pool.to_raw_string(),
                "hash": hash,
                "lt": lt.to_string(),
                "now": 1_700_000_000u64,
                "in_msg": null,
                "out_msgs": []
            })
        };
        let http = Arc::new(MockHttp::default());
        *http.responses.lock().unwrap() = vec![json_response(
            200,
            json!({
                "transactions": [
                    v3_tx(30, "h30"),
                    v3_tx(20, "h20"),
                    v3_tx(10, "h10")
                ]
            }),
        )];
        let transport = ToncenterTransport::new(
            http.clone(),
            ToncenterConfig::v3("https://toncenter.example.com", None).unwrap(),
        );
        let txs = transport
            .get_transactions(&pool, 3, None, None)
            .await
            .unwrap();
        assert_eq!(
            txs.iter().map(|t| t.lt).collect::<Vec<_>>(),
            vec![10, 20, 30]
        );
        let reqs = http.requests.lock().unwrap();
        assert_eq!(reqs.len(), 1);
        assert!(reqs[0].url.contains("sort=desc"), "{}", reqs[0].url);
        assert!(!reqs[0].url.contains("start_lt"), "{}", reqs[0].url);
    }

    #[tokio::test]
    async fn toncenter_v2_catchup_overflow_returns_cursor_too_old() {
        let pool = TonAddress::new(0, [0x11u8; 32]);
        let v2_tx = |lt: u64, hash: &str| {
            json!({
                "utime": 1_700_000_000u64 + lt,
                "transaction_id": { "lt": lt.to_string(), "hash": hash },
                "in_msg": null,
                "out_msgs": []
            })
        };
        let mut responses = Vec::new();
        for page in 0..MAX_V2_CATCHUP_PAGES {
            let base = 200u64 - page as u64 * 10;
            responses.push(json_response(
                200,
                json!({
                    "ok": true,
                    "result": [
                        v2_tx(base, &format!("h{base}")),
                        v2_tx(base - 1, &format!("h{}", base - 1))
                    ]
                }),
            ));
        }
        let http = Arc::new(MockHttp::default());
        *http.responses.lock().unwrap() = responses;
        let transport = ToncenterTransport::new(
            http.clone(),
            ToncenterConfig::v2("https://toncenter.example.com/api/v2/jsonRPC", None).unwrap(),
        );
        let err = transport
            .get_transactions(&pool, 2, Some(1), None)
            .await
            .unwrap_err();
        assert!(matches!(err, CoreError::CursorTooOld(_)), "{err:?}");
        assert_eq!(http.requests.lock().unwrap().len(), MAX_V2_CATCHUP_PAGES);
        assert!(!classify_rpc_failure_for_kind(&err, TransportEndpointKind::Http).retryable);
        assert!(!classify_http_rpc_failure(&err).retryable);
    }

    #[tokio::test]
    async fn balance_treats_inactive_statuses_with_null_or_missing_balance_as_zero() {
        let http = Arc::new(MockHttp::default());
        let transport = ToncenterTransport::new(
            http.clone(),
            ToncenterConfig::v3("https://toncenter.example.com", None).unwrap(),
        );
        let addr = base_addr();
        for status in ["uninit", "nonexist", "frozen"] {
            for payload in [
                json!({"result": {"status": status, "balance": null}}),
                json!({"result": {"status": status}}),
                json!({"status": status, "balance": null}),
                json!({"status": status}),
            ] {
                *http.responses.lock().unwrap() = vec![json_response(200, payload)];
                assert_eq!(transport.get_address_balance(&addr).await.unwrap(), Some(0));
            }
        }
        for payload in [
            json!({"result": {"status": "active", "balance": null}}),
            json!({"result": {"status": "active"}}),
        ] {
            *http.responses.lock().unwrap() = vec![json_response(200, payload)];
            assert!(transport.get_address_balance(&addr).await.is_err());
        }
    }

    #[tokio::test]
    async fn failover_send_boc_never_retries_or_falls_back() {
        let adnl = Arc::new(StaticErrorTransport {
            error: CoreError::Timeout("adnl send timeout".to_string()),
            calls: Mutex::new(0),
        });
        let http_fallback = Arc::new(FailoverHttp::new(vec![]));
        let http_tc = Arc::new(ToncenterTransport::new(
            http_fallback.clone(),
            ToncenterConfig::v3("https://fallback.example.com", None).unwrap(),
        ));
        let failover = FailoverTonRpcTransport::from_arc_transports(vec![
            (adnl.clone(), TransportEndpointKind::Adnl),
            (http_tc, TransportEndpointKind::Http),
        ])
        .unwrap();
        let err = failover.send_boc(&[1, 2, 3]).await.unwrap_err();
        assert!(matches!(err, CoreError::Timeout(_)), "{err:?}");
        assert_eq!(*adnl.calls.lock().unwrap(), 1);
        assert_eq!(http_fallback.request_count(), 0);
        assert!(failover.endpoint_in_cooldown(0));

        let http = Arc::new(FailoverHttp::new(vec![
            v3_error_response(503),
            Ok(json_response(
                200,
                json!({"message_hash": "should-not-be-used"}),
            )),
        ]));
        let single = single_endpoint_transport(http.clone());
        let err = single.send_boc(&[1, 2, 3]).await.unwrap_err();
        assert!(err.to_string().contains("HTTP status 503"), "{err}");
        assert_eq!(http.request_count(), 1);
    }

    #[tokio::test]
    async fn failover_retries_auth_and_malformed_json_http_errors_and_stops_on_caller_errors() {
        let addr = base_addr();
        for status in [401u16, 403u16] {
            let primary = Arc::new(FailoverHttp::new(vec![v3_error_response(status)]));
            let fallback = Arc::new(FailoverHttp::new(vec![ok_v3_get_method_response()]));
            let transport = failing_over_transport(primary.clone(), fallback.clone());
            let res = transport
                .run_get_method(&addr, "getEscrowCounts", vec![])
                .await
                .unwrap();
            assert_eq!(res.stack, vec![StackValue::int(42)]);
            assert_eq!(primary.request_count(), 1);
            assert_eq!(fallback.request_count(), 1);
        }

        let malformed = Ok(HttpResponse {
            status: 200,
            body: b"{not-json".to_vec(),
            headers: Vec::new(),
        });
        let primary = Arc::new(FailoverHttp::new(vec![malformed]));
        let fallback = Arc::new(FailoverHttp::new(vec![ok_v3_get_method_response()]));
        let transport = failing_over_transport(primary.clone(), fallback.clone());
        let res = transport
            .run_get_method(&addr, "getEscrowCounts", vec![])
            .await
            .unwrap();
        assert_eq!(res.stack, vec![StackValue::int(42)]);
        assert_eq!(primary.request_count(), 1);
        assert_eq!(fallback.request_count(), 1);

        for status in [400u16, 404u16, 422u16] {
            let primary = Arc::new(FailoverHttp::new(vec![v3_error_response(status)]));
            let fallback = Arc::new(FailoverHttp::new(vec![ok_v3_get_method_response()]));
            let transport = failing_over_transport(primary.clone(), fallback.clone());
            let err = transport
                .run_get_method(&addr, "getEscrowCounts", vec![])
                .await
                .unwrap_err();
            assert!(
                err.to_string().contains(&format!("HTTP status {status}")),
                "{err}"
            );
            assert_eq!(primary.request_count(), 1);
            assert_eq!(fallback.request_count(), 0);
        }

        for err in [
            CoreError::Protocol("bad schema".to_string()),
            CoreError::RpcTransport("malformed JSON response: x".to_string()),
            CoreError::RpcTransport("response missing exit_code".to_string()),
            CoreError::RpcTransport("runGetMethod result is not an object".to_string()),
            CoreError::RpcTransport("transaction account has invalid type".to_string()),
            CoreError::RpcTransport("stack array exceeds max 1024 entries".to_string()),
        ] {
            assert!(
                classify_rpc_failure_for_kind(&err, TransportEndpointKind::Http).retryable,
                "expected retryable for {err:?}"
            );
        }
        for err in [
            CoreError::InvalidInput("bad".to_string()),
            CoreError::Address("bad".to_string()),
            CoreError::Config("bad".to_string()),
            CoreError::Rpc {
                method: "m".to_string(),
                exit_code: 1,
            },
            CoreError::CursorTooOld("stale".to_string()),
        ] {
            assert!(
                !classify_rpc_failure_for_kind(&err, TransportEndpointKind::Http).retryable,
                "expected non-retryable for {err:?}"
            );
        }
    }


    struct TxBeforeErrorTransport {
        error: CoreError,
        calls: Mutex<usize>,
    }

    #[async_trait]
    impl TonRpcTransport for TxBeforeErrorTransport {
        async fn run_get_method(
            &self,
            _address: &TonAddress,
            _method: &str,
            _stack: Vec<StackValue>,
        ) -> CoreResult<GetMethodResult> {
            Err(CoreError::RpcTransport("unused".to_string()))
        }

        async fn send_boc(&self, _boc: &[u8]) -> CoreResult<SendBocResult> {
            Err(CoreError::RpcTransport("unused".to_string()))
        }

        async fn get_transactions_before(
            &self,
            _address: &TonAddress,
            _limit: usize,
            _before_lt: u64,
            _before_hash: &str,
        ) -> CoreResult<Option<Vec<TonTransaction>>> {
            *self.calls.lock().unwrap() += 1;
            Err(self.error.clone())
        }
    }

    #[tokio::test]
    async fn toncenter_v3_get_transactions_before_uses_end_lt_and_drains_front() {
        let pool = TonAddress::new(0, [0x11u8; 32]);
        let v3_tx = |lt: u64, hash: &str| {
            json!({
                "account": pool.to_raw_string(),
                "hash": hash,
                "lt": lt.to_string(),
                "now": 1_700_000_000u64,
                "in_msg": null,
                "out_msgs": []
            })
        };
        let http = Arc::new(MockHttp::default());
        *http.responses.lock().unwrap() = vec![json_response(
            200,
            json!({
                "transactions": [
                    v3_tx(100, "h100"),
                    v3_tx(99, "h99"),
                    v3_tx(98, "h98"),
                    v3_tx(97, "h97")
                ]
            }),
        )];
        let transport = ToncenterTransport::new(
            http.clone(),
            ToncenterConfig::v3("https://toncenter.example.com", None).unwrap(),
        );
        let txs = transport
            .get_transactions_before(&pool, 2, 100, "ignored")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            txs.iter().map(|t| t.lt).collect::<Vec<_>>(),
            vec![98, 99]
        );
        {
            let reqs = http.requests.lock().unwrap();
            assert_eq!(reqs.len(), 1);
            assert!(reqs[0].url.contains("limit=2"), "{}", reqs[0].url);
            assert!(reqs[0].url.contains("sort=desc"), "{}", reqs[0].url);
            assert!(reqs[0].url.contains("end_lt=99"), "{}", reqs[0].url);
        }
        assert!(transport
            .get_transactions_before(&pool, 2, 0, "ignored")
            .await
            .unwrap()
            .unwrap()
            .is_empty());
        assert_eq!(http.requests.lock().unwrap().len(), 1);
        assert!(transport
            .get_transactions_before(&pool, 0, 100, "ignored")
            .await
            .is_err());
        assert!(transport
            .get_transactions_before(&TonAddress::new(-1, [0x01; 32]), 2, 100, "ignored")
            .await
            .is_err());
    }

    #[tokio::test]
    async fn toncenter_v2_get_transactions_before_excludes_anchor_and_paginates() {
        let pool = TonAddress::new(0, [0x11u8; 32]);
        let v2_tx = |lt: u64| {
            json!({
                "utime": 1_700_000_000u64 + lt,
                "transaction_id": { "lt": lt.to_string(), "hash": format!("{lt:064x}") },
                "in_msg": null,
                "out_msgs": []
            })
        };
        let http = Arc::new(MockHttp::default());
        let transport = ToncenterTransport::new(
            http.clone(),
            ToncenterConfig::v2(
                "https://toncenter.example.com/api/v2/jsonRPC",
                None,
            )
            .unwrap(),
        );

        let err = transport
            .get_transactions_before(&pool, 1, 100, "   ")
            .await
            .unwrap_err();
        assert!(matches!(err, CoreError::InvalidInput(_)), "{err:?}");
        assert!(http.requests.lock().unwrap().is_empty());

        // Full max-size page including the anchor, then a second call for the
        // last older tx (req_limit = 2 including the page-2 anchor).
        let mut page1 = vec![v2_tx(1000)];
        for lt in (745..=999).rev() {
            page1.push(v2_tx(lt));
        }
        assert_eq!(page1.len(), MAX_TRANSACTIONS_PAGE_SIZE);
        let page2 = vec![v2_tx(745), v2_tx(744)];
        *http.responses.lock().unwrap() = vec![
            json_response(200, json!({ "ok": true, "result": page1 })),
            json_response(200, json!({ "ok": true, "result": page2 })),
        ];
        let before_hash = "AB".repeat(32);
        let txs = transport
            .get_transactions_before(&pool, MAX_TRANSACTIONS_PAGE_SIZE, 1000, &before_hash)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(txs.len(), MAX_TRANSACTIONS_PAGE_SIZE);
        assert_eq!(
            txs.iter().map(|t| t.lt).collect::<Vec<_>>(),
            (744..=999).collect::<Vec<_>>()
        );
        assert!(txs.iter().all(|t| t.lt < 1000));
        let reqs = http.requests.lock().unwrap();
        assert_eq!(reqs.len(), 2);
        assert!(
            reqs[0].url.contains("limit=256")
                && reqs[0].url.contains("to_lt=0")
                && reqs[0].url.contains("archival=true")
                && reqs[0].url.contains("lt=1000")
                && reqs[0].url.contains(&format!("hash={}", "ab".repeat(32))),
            "{}",
            reqs[0].url
        );
        assert!(
            reqs[1].url.contains("limit=2")
                && reqs[1].url.contains("lt=745")
                && reqs[1].url.contains(&format!("hash={:064x}", 745u64)),
            "{}",
            reqs[1].url
        );
    }

    #[tokio::test]
    async fn failover_get_transactions_before_falls_back_from_adnl_error_to_toncenter() {
        let addr = base_addr();
        let adnl = Arc::new(TxBeforeErrorTransport {
            error: CoreError::Timeout("adnl timeout".to_string()),
            calls: Mutex::new(0),
        });
        let v3_tx = |lt: u64, hash: &str| {
            json!({
                "account": addr.to_raw_string(),
                "hash": hash,
                "lt": lt.to_string(),
                "now": 1_700_000_000u64,
                "in_msg": null,
                "out_msgs": []
            })
        };
        let http = Arc::new(FailoverHttp::new(vec![Ok(json_response(
            200,
            json!({
                "transactions": [
                    v3_tx(49, "h49"),
                    v3_tx(48, "h48"),
                    v3_tx(47, "h47")
                ]
            }),
        ))]));
        let tc = Arc::new(ToncenterTransport::new(
            http.clone(),
            ToncenterConfig::v3("https://fallback.example.com", None).unwrap(),
        ));
        let failover = FailoverTonRpcTransport::from_arc_transports(vec![
            (adnl.clone(), TransportEndpointKind::Adnl),
            (tc, TransportEndpointKind::Http),
        ])
        .unwrap();
        let txs = failover
            .get_transactions_before(&addr, 2, 50, &"11".repeat(32))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            txs.iter().map(|t| t.lt).collect::<Vec<_>>(),
            vec![48, 49]
        );
        assert_eq!(*adnl.calls.lock().unwrap(), 1);
        assert_eq!(http.request_count(), 1);
        let reqs = http.requests.lock().unwrap();
        assert!(reqs[0].url.contains("end_lt=49"), "{}", reqs[0].url);
    }
}
