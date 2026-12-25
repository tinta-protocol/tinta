//! Toncenter v2/v3 HTTP-RPC adapter with an injectable async transport trait
//! and typed wrappers for all 9 Aegis contract getters.

use async_trait::async_trait;
use base64::Engine;
use percent_encoding::{utf8_percent_encode, NON_ALPHANUMERIC};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use crate::address::TonAddress;
use crate::alerts::truncate_chars;
use crate::error::{CoreError, CoreResult};
use crate::http::{redact_secret, validate_https_url, HttpRequest, HttpTransport};
use crate::ton::cell::Cell;
use crate::u256::U256;
use crate::ton::registry::{
    decode_jetton_data, decode_latest_market_version, decode_market_version,
    decode_registry_info, decode_security_guards, JettonData, LatestMarketVersion,
    MarketVersion, RegistryInfo, SecurityGuards,
};
use crate::ton::stack::{
    decode_cap_state, decode_circuit_breaker_state, decode_epoch_state, decode_escrow_counts,
    decode_gov_state, decode_irm_state, decode_oracle_state, decode_pool_state,
    decode_position_state, decode_pq_state, decode_refund_balances, parse_stack_json, CapState,
    EpochState,
    GetMethodResult, GovState, PoolCircuitBreakerState, PoolEscrowCounts, PoolIrmState,
    PoolOracleState, PoolState, PositionState, PqState, SendBocResult, StackValue,
};

/// Maximum page size accepted by the transaction discovery transport.
pub const MAX_TRANSACTIONS_PAGE_SIZE: usize = 256;
/// Hard cap on pages fetched while catching up a v2 transaction cursor.
const MAX_V2_CATCHUP_PAGES: usize = 8;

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
    if !hexpart.is_empty() && hexpart.len() % 2 == 0 && hexpart.chars().all(|c| c.is_ascii_hexdigit()) {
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

fn parse_ton_transaction(
    v: &Value,
    requested_address: Option<&TonAddress>,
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
    let hash = tx_id
        .and_then(|t| t.get("hash"))
        .or_else(|| obj.get("hash"))
        .and_then(|x| x.as_str())
        .unwrap_or("")
        .to_string();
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
    Ok(TonTransaction {
        account,
        lt,
        hash,
        now,
        in_msg,
        out_msgs,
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
) -> CoreResult<Vec<TonTransaction>> {
    let arr = extract_transactions_array(value)?;
    if arr.len() > 2048 {
        return Err(CoreError::RpcTransport(
            "transactions page exceeds max 2048 entries".to_string(),
        ));
    }
    let mut txs = Vec::with_capacity(arr.len().min(limit.saturating_mul(2).max(16)));
    for item in arr {
        match parse_ton_transaction(item, Some(address)) {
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
        let stack_json: Vec<Value> = stack.iter().map(StackValue::to_request_json).collect();
        let (url, body) = match self.config.version {
            ToncenterApiVersion::V2 => (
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
            ),
            ToncenterApiVersion::V3 => (
                self.endpoint("runGetMethod"),
                json!({
                    "address": raw_addr,
                    "method": method,
                    "stack": stack_json
                }),
            ),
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
        let result = resp.get("result").unwrap_or(&resp);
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
        if let Some(err) = value.get("error") {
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
            .or_else(|| value.get("balance"))
            .ok_or_else(|| CoreError::RpcTransport("balance response missing result".to_string()))?;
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
                return Err(CoreError::RpcTransport(
                    "balance response has invalid type".to_string(),
                ))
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
                        "{}?account={encoded_addr}&limit={limit}&sort=asc",
                        self.endpoint("transactions")
                    )
                };
                let value = self.get_json(url).await?;
                let txs = decode_transaction_page(&value, address, limit)?;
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
                    let txs = decode_transaction_page(&value, address, limit)?;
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
                    let page_txs = decode_transaction_page(&value, address, limit)?;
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
                        return Err(CoreError::RpcTransport(format!(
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
                let txs = decode_transaction_page(&value, address, limit)?;
                let mut sorted = dedupe_sort_transactions(txs);
                sorted.truncate(limit);
                Ok(sorted)
            }
            ToncenterApiVersion::V2 => self.get_transactions(address, limit, None, None).await,
        }
    }
}

/// Base per-endpoint cooldown for [`FailoverTonRpcTransport`].
const BASE_RPC_FAILOVER_COOLDOWN_SECS: u64 = 60;
/// Maximum per-endpoint cooldown for [`FailoverTonRpcTransport`].
const MAX_RPC_FAILOVER_COOLDOWN_SECS: u64 = 1800;

#[derive(Clone, Copy)]
struct RpcFailureClass {
    retryable: bool,
    daily_or_midnight: bool,
}

fn classify_rpc_failure(error: &CoreError) -> RpcFailureClass {
    match error {
        CoreError::Timeout(_) => RpcFailureClass {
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
        CoreError::RpcTransport(message) => {
            let lower = message.to_ascii_lowercase();
            if let Some(rest) = message.strip_prefix("HTTP status ") {
                let code_text: String = rest
                    .chars()
                    .take_while(|c| c.is_ascii_digit())
                    .collect();
                if let Ok(code) = code_text.parse::<u16>() {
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

#[derive(Default)]
struct EndpointHealth {
    cooldown_until: Option<Instant>,
    strikes: u32,
}

struct FailoverEndpoint {
    transport: ToncenterTransport,
    health: Mutex<EndpointHealth>,
}

/// Multi-endpoint TON RPC transport with per-endpoint cooldown circuit
/// breaking on `429`/`5xx`/timeout, failover to the next healthy endpoint,
/// and one clean transient retry when only a single endpoint is configured.
pub struct FailoverTonRpcTransport {
    endpoints: Vec<FailoverEndpoint>,
}

impl FailoverTonRpcTransport {
    /// Wraps a primary transport plus ordered fallback transports.
    pub fn new(primary: ToncenterTransport, fallbacks: Vec<ToncenterTransport>) -> Self {
        let mut transports = Vec::with_capacity(1 + fallbacks.len());
        transports.push(primary);
        transports.extend(fallbacks);
        Self::from_transports_unchecked(transports)
    }

    /// Builds a failover transport from a non-empty ordered endpoint list.
    pub fn from_transports(transports: Vec<ToncenterTransport>) -> CoreResult<Self> {
        if transports.is_empty() {
            return Err(CoreError::Config(
                "FailoverTonRpcTransport requires at least one endpoint".to_string(),
            ));
        }
        Ok(Self::from_transports_unchecked(transports))
    }

    fn from_transports_unchecked(transports: Vec<ToncenterTransport>) -> Self {
        Self {
            endpoints: transports
                .into_iter()
                .map(|transport| FailoverEndpoint {
                    transport,
                    health: Mutex::new(EndpointHealth::default()),
                })
                .collect(),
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

    fn record_success(&self, index: usize) {
        let mut health = self.endpoints[index]
            .health
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        health.strikes = 0;
        health.cooldown_until = None;
    }

    fn record_failure(&self, index: usize, class: RpcFailureClass) {
        let mut health = self.endpoints[index]
            .health
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        health.strikes = health.strikes.saturating_add(1);
        let secs = if class.daily_or_midnight {
            MAX_RPC_FAILOVER_COOLDOWN_SECS
        } else {
            let shift = health.strikes.saturating_sub(1).min(5);
            BASE_RPC_FAILOVER_COOLDOWN_SECS
                .saturating_mul(1u64 << shift)
                .min(MAX_RPC_FAILOVER_COOLDOWN_SECS)
        };
        health.cooldown_until = Some(Instant::now() + Duration::from_secs(secs));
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
            &'a ToncenterTransport,
        ) -> Pin<Box<dyn Future<Output = CoreResult<T>> + Send + 'a>>,
    {
        if self.endpoints.is_empty() {
            return Err(CoreError::Config(
                "FailoverTonRpcTransport requires at least one endpoint".to_string(),
            ));
        }
        if self.endpoints.len() == 1 {
            if self.endpoint_in_cooldown(0) {
                return Err(CoreError::RateLimited {
                    retry_after_sec: self.min_cooldown_remaining_secs().unwrap_or(1).max(1),
                });
            }
            let transport = &self.endpoints[0].transport;
            let mut result = call(transport).await;
            if let Err(error) = &result {
                if classify_rpc_failure(error).retryable {
                    result = call(transport).await;
                }
            }
            match &result {
                Ok(_) => self.record_success(0),
                Err(error) => {
                    let class = classify_rpc_failure(error);
                    if class.retryable {
                        self.record_failure(0, class);
                    }
                }
            }
            return result;
        }
        let mut last_error: Option<CoreError> = None;
        for index in 0..self.endpoints.len() {
            if self.endpoint_in_cooldown(index) {
                continue;
            }
            let transport = &self.endpoints[index].transport;
            match call(transport).await {
                Ok(value) => {
                    self.record_success(index);
                    return Ok(value);
                }
                Err(error) => {
                    let class = classify_rpc_failure(&error);
                    if class.retryable {
                        self.record_failure(index, class);
                        last_error = Some(error);
                        continue;
                    }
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
            let address = address;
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
        self.execute(|transport| {
            let boc = boc.clone();
            Box::pin(async move { transport.send_boc(&boc).await })
        })
        .await
    }

    async fn get_address_balance(&self, address: &TonAddress) -> CoreResult<Option<u128>> {
        let address = *address;
        self.execute(|transport| {
            let address = address;
            Box::pin(async move { transport.get_address_balance(&address).await })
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
            let address = address;
            let after_hash = after_hash.clone();
            Box::pin(async move {
                transport
                    .get_transactions(&address, limit, after_lt, after_hash.as_deref())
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
            let address = address;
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

    /// Optional pull-claimable refund balances (`getRefundBalances(ownerHash)`).
    ///
    /// Returns `(refundL, refundC)` where `refundL` is loan-side and `refundC`
    /// is collateral-side. Missing getter / transport error / non-zero TVM exit
    /// code gracefully yields `(0, 0)`; a malformed successful stack is an
    /// explicit protocol error.
    pub async fn get_pending_refund(&self, owner_hash: U256) -> CoreResult<(u128, u128)> {
        let stack = vec![StackValue::Int(crate::ton::stack::TonInt::from_u256(
            owner_hash,
        ))];
        let res = match self
            .transport
            .run_get_method(&self.pool_address, "getRefundBalances", stack)
            .await
        {
            Ok(res) => res,
            Err(_) => return Ok((0, 0)),
        };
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
        assert!(reqs[0].url.contains("sort=asc"));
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
        assert_eq!(jd.wallet_code, wallet_code);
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
}
