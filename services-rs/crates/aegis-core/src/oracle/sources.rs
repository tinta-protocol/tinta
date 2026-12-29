//! Live HTTPS price source adapters (Pyth Hermes, Binance, OKX, Kraken,
//! Coinbase, STON.fi, DeDust, Tonstakers) with injectable HTTP transport,
//! strict timeouts, strict schema validation and zero hardcoded peg fallbacks
//! (I-23).

use async_trait::async_trait;
use futures::future::join_all;
use percent_encoding::{utf8_percent_encode, NON_ALPHANUMERIC};
use serde_json::{Map, Value};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use crate::error::{CoreError, CoreResult};
use crate::http::{
    redact_secret, validate_https_url, DEDUST_POOLS_MAX_RESPONSE_BYTES, HttpRequest,
    HttpTransport, MAX_RESPONSE_BYTES_HARD_CAP,
};
use crate::math::WAD;
use crate::oracle::aggregator::PriceQuote;
use crate::u256::{mul_div_floor_u128, U256};

pub const MAX_U128: u128 = u128::MAX;
pub const DEFAULT_TIMEOUT_MS: u64 = 5_000;
pub const DEFAULT_MAX_AGE_SEC: u64 = 60;
pub const DEFAULT_FUTURE_SKEW_SEC: u64 = 5;
pub const DEFAULT_MAX_RESPONSE_BYTES: usize = 4_000_000;
/// Dedicated bounded cap for DeDust `/v2/pools` catalog responses.
pub const DEDUST_MAX_RESPONSE_BYTES: usize = DEDUST_POOLS_MAX_RESPONSE_BYTES;
pub const DEFAULT_PYTH_TON_PRICE_ID: &str =
    "0x8963217838ab4cf5cadc172203c1f0b763fbaa45f346d8ee50ba994bbcac3026";
pub const DEFAULT_PYTH_USDT_PRICE_ID: &str =
    "0x2b89b9dc8fdf9f34709a5b106b472f0f39bb6ca9ce04b0fd7f2e971688e2e53b";
pub const DEFAULT_DEFILLAMA_BASE_URL: &str = "https://coins.llama.fi";
pub const MAX_DEFILLAMA_COIN_ID_LEN: usize = 128;

pub fn system_now_sec() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[derive(Clone, Debug)]
pub struct AdapterOptions {
    pub source_id: String,
    pub timeout_ms: u64,
    pub max_response_bytes: usize,
    pub max_age_sec: u64,
    pub future_skew_sec: u64,
    pub now_ts: Option<u64>,
}

impl AdapterOptions {
    pub fn new(source_id: impl Into<String>) -> Self {
        Self {
            source_id: source_id.into(),
            timeout_ms: DEFAULT_TIMEOUT_MS,
            max_response_bytes: DEFAULT_MAX_RESPONSE_BYTES,
            max_age_sec: DEFAULT_MAX_AGE_SEC,
            future_skew_sec: DEFAULT_FUTURE_SKEW_SEC,
            now_ts: None,
        }
    }

    pub fn with_now_ts(mut self, now_ts: u64) -> Self {
        self.now_ts = Some(now_ts);
        self
    }

    pub fn with_timeout_ms(mut self, timeout_ms: u64) -> Self {
        self.timeout_ms = timeout_ms;
        self
    }

    pub fn with_max_age_sec(mut self, max_age_sec: u64) -> Self {
        self.max_age_sec = max_age_sec;
        self
    }

    pub fn with_future_skew_sec(mut self, future_skew_sec: u64) -> Self {
        self.future_skew_sec = future_skew_sec;
        self
    }

    pub fn with_max_response_bytes(mut self, max: usize) -> Self {
        self.max_response_bytes = max;
        self
    }

    pub fn validate(&self) -> CoreResult<()> {
        if self.source_id.trim().is_empty() || self.source_id.len() > 128 {
            return Err(CoreError::Config("invalid sourceId".to_string()));
        }
        if self.timeout_ms == 0 || self.timeout_ms > 120_000 {
            return Err(CoreError::Config(
                "timeoutMs must be in (0, 120000]".to_string(),
            ));
        }
        if self.max_age_sec > 86_400 * 365 {
            return Err(CoreError::Config(
                "maxAgeSec must be a reasonable non-negative limit".to_string(),
            ));
        }
        if self.future_skew_sec > 86_400 {
            return Err(CoreError::Config(
                "futureSkewSec must be a non-negative limit".to_string(),
            ));
        }
        if self.max_response_bytes == 0
            || self.max_response_bytes > MAX_RESPONSE_BYTES_HARD_CAP
        {
            return Err(CoreError::Config(format!(
                "maxResponseBytes must be in 1..={MAX_RESPONSE_BYTES_HARD_CAP}"
            )));
        }
        Ok(())
    }

    pub fn resolve_now(&self) -> u64 {
        self.now_ts.unwrap_or_else(system_now_sec)
    }

    pub fn resolve_now_u32(&self) -> CoreResult<u32> {
        let now = self.resolve_now();
        if now > u32::MAX as u64 {
            return Err(CoreError::invalid("observation timestamp out of u32 range"));
        }
        Ok(now as u32)
    }
}

/// Currency in which an adapter's quote price is denominated.
///
/// `Usdt` quotes must be normalized by the canonical USDT/USD aggregate before
/// being aggregated into USD-denominated feeds (TON/USD, tsTON/USD). `Usdc`
/// marks proxy quotes on the USDT/USD feed derived from a USDC cross (e.g.
/// inverted `USDCUSDT` or `USDT-USDC`) so a USDC depeg cannot masquerade as a
/// USDT depeg when correlated crosses are collapsed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum QuoteCurrency {
    Usd,
    Usdt,
    Usdc,
}

/// Returns true when `symbol` is a USDT-quoted pair (ends with `USDT`).
pub fn is_usdt_quoted_symbol(symbol: &str) -> bool {
    symbol.trim().to_ascii_uppercase().ends_with("USDT")
}

/// Stablecoin bases accepted for inverted `*USDT` pairs (e.g. `USDCUSDT`).
const INVERTED_USDT_STABLE_BASES: &[&str] = &["USDC", "FDUSD", "TUSD", "DAI", "USDP"];

/// Returns true when `symbol` is an allowlisted stablecoin-quoted inverted
/// USDT pair (e.g. `USDCUSDT`, `FDUSDUSDT`, `TUSDUSDT`, `DAIUSDT`,
/// `USDPUSDT`) that must be inverted to obtain USDT/USD.
pub fn is_inverted_usdt_symbol(symbol: &str) -> bool {
    let s = symbol.trim().to_ascii_uppercase();
    s.strip_suffix("USDT")
        .is_some_and(|base| INVERTED_USDT_STABLE_BASES.contains(&base))
}

/// Returns true when `inst_id` is a USDT-quoted OKX instrument (ends `-USDT`).
pub fn is_usdt_quoted_inst_id(inst_id: &str) -> bool {
    inst_id
        .trim()
        .to_ascii_uppercase()
        .ends_with("-USDT")
}

/// Returns true when `inst_id` is an OKX instrument quoted in USDC
/// (ends `-USDC`), e.g. `USDT-USDC`.
pub fn is_usdc_quoted_inst_id(inst_id: &str) -> bool {
    inst_id
        .trim()
        .to_ascii_uppercase()
        .ends_with("-USDC")
}

#[async_trait]
pub trait PriceSourceAdapter: Send + Sync {
    fn source_id(&self) -> &str;
    fn quote_currency(&self) -> QuoteCurrency {
        QuoteCurrency::Usd
    }
    async fn fetch_quote(&self) -> CoreResult<PriceQuote>;
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QuoteFailure {
    pub source_id: String,
    pub error: String,
}

#[derive(Clone, Debug, Default)]
pub struct QuoteCollection {
    pub quotes: Vec<PriceQuote>,
    pub failures: Vec<QuoteFailure>,
}

// ============================================================================
// Strict parsing helpers
// ============================================================================

fn is_record(v: &Value) -> Option<&Map<String, Value>> {
    v.as_object()
}

pub fn parse_decimal_to_wad(raw: &Value, field: &str) -> CoreResult<u128> {
    let s: String = match raw {
        Value::String(s) => s.trim().to_string(),
        Value::Number(n) => {
            let f = n
                .as_f64()
                .ok_or_else(|| CoreError::invalid(format!("{field}: non-finite number")))?;
            if !f.is_finite() {
                return Err(CoreError::invalid(format!("{field}: non-finite number")));
            }
            n.to_string()
        }
        _ => {
            return Err(CoreError::invalid(format!(
                "{field}: expected decimal string or finite number"
            )))
        }
    };
    let (whole_s, frac_s) = match s.split_once('.') {
        Some((a, b)) => (a, Some(b)),
        None => (s.as_str(), None),
    };
    if whole_s.is_empty() || !whole_s.chars().all(|c| c.is_ascii_digit()) {
        return Err(CoreError::invalid(format!(
            "{field}: malformed non-negative decimal"
        )));
    }
    if let Some(f) = frac_s {
        if f.is_empty() || !f.chars().all(|c| c.is_ascii_digit()) {
            return Err(CoreError::invalid(format!(
                "{field}: malformed non-negative decimal"
            )));
        }
    }
    let whole: u128 = whole_s
        .parse()
        .map_err(|_| CoreError::invalid(format!("{field}: decimal overflows u128")))?;
    let mut frac_digits: String = frac_s.unwrap_or("").chars().take(18).collect();
    while frac_digits.len() < 18 {
        frac_digits.push('0');
    }
    let frac: u128 = if frac_digits.is_empty() {
        0
    } else {
        frac_digits
            .parse()
            .map_err(|_| CoreError::invalid(format!("{field}: malformed fraction")))?
    };
    let whole_wad = whole
        .checked_mul(WAD)
        .ok_or_else(|| CoreError::invalid(format!("{field}: value overflows WAD")))?;
    whole_wad
        .checked_add(frac)
        .ok_or_else(|| CoreError::invalid(format!("{field}: value overflows WAD")))
}

pub fn parse_positive_decimal_to_wad(raw: &Value, field: &str) -> CoreResult<u128> {
    let wad = parse_decimal_to_wad(raw, field)?;
    if wad == 0 {
        return Err(CoreError::invalid(format!(
            "{field}: must be strictly positive"
        )));
    }
    Ok(wad)
}

pub fn parse_uint_string(raw: &Value, field: &str) -> CoreResult<u128> {
    let s: String = match raw {
        Value::String(s) => s.trim().to_string(),
        Value::Number(n) => {
            if let Some(u) = n.as_u64() {
                u.to_string()
            } else if let Some(i) = n.as_i64() {
                if i < 0 {
                    return Err(CoreError::invalid(format!(
                        "{field}: expected unsigned integer"
                    )));
                }
                (i as u64).to_string()
            } else {
                return Err(CoreError::invalid(format!(
                    "{field}: expected unsigned integer"
                )));
            }
        }
        _ => {
            return Err(CoreError::invalid(format!(
                "{field}: expected unsigned integer"
            )))
        }
    };
    if s.is_empty() || !s.chars().all(|c| c.is_ascii_digit()) {
        return Err(CoreError::invalid(format!(
            "{field}: malformed unsigned integer"
        )));
    }
    s.parse::<u128>()
        .map_err(|_| CoreError::invalid(format!("{field}: unsigned integer overflows u128")))
}

pub fn parse_timestamp_sec(raw: &Value, field: &str) -> CoreResult<u32> {
    let n = parse_uint_string(raw, field)?;
    if n > u32::MAX as u128 {
        return Err(CoreError::invalid(format!(
            "{field}: timestamp out of range"
        )));
    }
    Ok(n as u32)
}

pub fn parse_timestamp_ms_to_sec(raw: &Value, field: &str) -> CoreResult<u32> {
    let ms = parse_uint_string(raw, field)?;
    if ms == 0 {
        return Err(CoreError::invalid(format!(
            "{field}: timestamp must be positive"
        )));
    }
    let sec = ms / 1000;
    if sec > u32::MAX as u128 {
        return Err(CoreError::invalid(format!(
            "{field}: timestamp out of range"
        )));
    }
    Ok(sec as u32)
}

fn parse_expo(raw: &Value, field: &str) -> CoreResult<i32> {
    let n = raw
        .as_i64()
        .ok_or_else(|| CoreError::invalid(format!("{field}: exponent must be an integer")))?;
    if !(-18..=18).contains(&n) {
        return Err(CoreError::invalid(format!(
            "{field}: exponent out of supported range"
        )));
    }
    Ok(n as i32)
}

fn scale_int_to_wad(value: u128, expo: i32, field: &str) -> CoreResult<u128> {
    let shift = 18 + expo;
    if shift >= 0 {
        let factor = crate::math::pow10(shift as u32)?;
        value
            .checked_mul(factor)
            .ok_or_else(|| CoreError::invalid(format!("{field}: scaled value overflows u128")))
    } else {
        let div = crate::math::pow10((-shift) as u32)?;
        Ok(value / div)
    }
}

fn parse_timestamped_number_to_sec(raw: &Value, field: &str) -> CoreResult<u32> {
    let value = match raw {
        Value::Number(n) => n
            .as_f64()
            .ok_or_else(|| CoreError::invalid(format!("{field}: invalid timestamp")))?,
        Value::String(s) => {
            let t = s.trim();
            if t.is_empty() || !t.chars().all(|c| c.is_ascii_digit()) {
                return Err(CoreError::invalid(format!("{field}: invalid timestamp")));
            }
            t.parse::<f64>()
                .map_err(|_| CoreError::invalid(format!("{field}: invalid timestamp")))?
        }
        _ => return Err(CoreError::invalid(format!("{field}: invalid timestamp"))),
    };
    if !value.is_finite() || value <= 0.0 {
        return Err(CoreError::invalid(format!(
            "{field}: timestamp must be positive and finite"
        )));
    }
    let secs = if value >= 1_000_000_000_000.0 {
        value / 1000.0
    } else {
        value
    };
    if secs > u32::MAX as f64 {
        return Err(CoreError::invalid(format!(
            "{field}: timestamp out of range"
        )));
    }
    Ok(secs.trunc() as u32)
}

fn extract_optional_timestamp_sec(
    obj: &Map<String, Value>,
    field: &str,
) -> CoreResult<Option<u32>> {
    for key in ["timestamp", "ts", "updatedAt", "updated_at", "fetched_at"] {
        if let Some(v) = obj.get(key) {
            let raw: u128 = if let Some(n) = v.as_u64() {
                n as u128
            } else if let Some(s) = v.as_str() {
                let t = s.trim();
                if t.is_empty() || !t.chars().all(|c| c.is_ascii_digit()) {
                    return Err(CoreError::invalid(format!(
                        "{field}: invalid timestamp field {key}"
                    )));
                }
                t.parse::<u128>().map_err(|_| {
                    CoreError::invalid(format!("{field}: invalid timestamp field {key}"))
                })?
            } else {
                return Err(CoreError::invalid(format!(
                    "{field}: invalid timestamp field {key}"
                )));
            };
            let secs = if raw > 1_000_000_000_000 {
                raw / 1000
            } else {
                raw
            };
            if secs > u32::MAX as u128 {
                return Err(CoreError::invalid(format!(
                    "{field}: timestamp out of range"
                )));
            }
            return Ok(Some(secs as u32));
        }
    }
    Ok(None)
}

fn pow10_decimals(decimals: u32, field: &str) -> CoreResult<u128> {
    if decimals > 18 {
        return Err(CoreError::invalid(format!(
            "{field}: decimals must be an integer in [0, 18]"
        )));
    }
    crate::math::pow10(decimals)
}

fn ratio_to_wad(
    reserve_base: u128,
    reserve_quote: u128,
    base_decimals: u32,
    quote_decimals: u32,
    source_id: &str,
) -> CoreResult<u128> {
    if reserve_base == 0 || reserve_quote == 0 {
        return Err(CoreError::invalid(format!(
            "{source_id}: pool has zero/negative reserves"
        )));
    }
    let base_scale = pow10_decimals(base_decimals, &format!("{source_id}.baseDecimals"))?;
    let quote_scale = pow10_decimals(quote_decimals, &format!("{source_id}.quoteDecimals"))?;
    let numerator = U256::from_u128(reserve_quote)
        .checked_mul(U256::from_u128(base_scale))
        .and_then(|v| v.checked_mul(U256::from_u128(WAD)))
        .map_err(|_| CoreError::overflow(format!("{source_id}: ratio numerator overflow")))?;
    let denominator = U256::from_u128(reserve_base)
        .checked_mul(U256::from_u128(quote_scale))
        .map_err(|_| CoreError::overflow(format!("{source_id}: ratio denominator overflow")))?;
    let (q, _) = numerator.div_rem(denominator)?;
    let price_wad = q.to_u128().map_err(|_| {
        CoreError::invalid(format!("{source_id}: computed spot price exceeds uint128"))
    })?;
    if price_wad == 0 {
        return Err(CoreError::invalid(format!(
            "{source_id}: computed spot price is zero"
        )));
    }
    Ok(price_wad)
}

pub fn assert_quote_fresh(
    sample_ts: u32,
    now_ts: u64,
    max_age_sec: u64,
    future_skew_sec: u64,
    source_id: &str,
) -> CoreResult<()> {
    let limit = now_ts
        .checked_add(future_skew_sec)
        .ok_or_else(|| CoreError::overflow("nowTs + futureSkew overflow"))?;
    if sample_ts as u64 > limit {
        return Err(CoreError::invalid(format!(
            "{source_id}: sample timestamp is in the future"
        )));
    }
    if now_ts > sample_ts as u64 && now_ts - sample_ts as u64 > max_age_sec {
        return Err(CoreError::invalid(format!(
            "{source_id}: stale quote (age {}s > maxAge {}s)",
            now_ts - sample_ts as u64,
            max_age_sec
        )));
    }
    Ok(())
}

fn finalize_quote(
    source_id: &str,
    price_wad: u128,
    sigma_wad: u128,
    sample_ts: u32,
    opts: &AdapterOptions,
) -> CoreResult<PriceQuote> {
    opts.validate()?;
    if price_wad == 0 {
        return Err(CoreError::invalid(format!(
            "{source_id}: price must be a positive uint128"
        )));
    }
    let now_ts = opts.resolve_now();
    assert_quote_fresh(
        sample_ts,
        now_ts,
        opts.max_age_sec,
        opts.future_skew_sec,
        source_id,
    )?;
    Ok(PriceQuote {
        source_id: source_id.to_string(),
        price_wad,
        sigma_wad,
        sample_ts,
    })
}

async fn fetch_json_inner(
    http: &Arc<dyn HttpTransport>,
    url: &str,
    opts: &AdapterOptions,
    extra_headers: Vec<(String, String)>,
    max_bytes_override: Option<usize>,
    dedust_catalog_host: Option<&str>,
) -> CoreResult<Value> {
    opts.validate()?;
    let dedust_pools_catalog = dedust_catalog_host.is_some();
    let hard_cap = if dedust_pools_catalog {
        DEDUST_POOLS_MAX_RESPONSE_BYTES
    } else {
        MAX_RESPONSE_BYTES_HARD_CAP
    };
    let max_bytes = max_bytes_override.unwrap_or(
        if dedust_pools_catalog && opts.max_response_bytes == DEFAULT_MAX_RESPONSE_BYTES {
            DEDUST_POOLS_MAX_RESPONSE_BYTES
        } else {
            opts.max_response_bytes
        },
    );
    if max_bytes == 0 || max_bytes > hard_cap {
        return Err(CoreError::Config(format!(
            "maxResponseBytes must be in 1..={hard_cap}"
        )));
    }
    let mut req = HttpRequest::get(url, opts.timeout_ms);
    if dedust_pools_catalog {
        req = req.with_dedust_catalog_host_cap(max_bytes, dedust_catalog_host);
    } else {
        req.max_response_bytes = max_bytes;
    }
    req.headers
        .push(("accept".to_string(), "application/json".to_string()));
    req.headers.extend(extra_headers);
    let resp = http.send(req).await?;
    if resp.status < 200 || resp.status >= 300 {
        return Err(CoreError::Http(format!("HTTP status {}", resp.status)));
    }
    if resp.body.len() > max_bytes {
        return Err(CoreError::Http(format!(
            "Response exceeds max byte cap ({max_bytes})"
        )));
    }
    serde_json::from_slice::<Value>(&resp.body)
        .map_err(|_| CoreError::Http("Malformed JSON response".to_string()))
}

async fn fetch_json(
    http: &Arc<dyn HttpTransport>,
    url: &str,
    opts: &AdapterOptions,
    extra_headers: Vec<(String, String)>,
    max_bytes_override: Option<usize>,
) -> CoreResult<Value> {
    fetch_json_inner(
        http,
        url,
        opts,
        extra_headers,
        max_bytes_override,
        None,
    )
    .await
}

fn validate_base_url(raw: &str, field: &str) -> CoreResult<String> {
    let url = validate_https_url(raw.trim(), field, true)?;
    if url.query().is_some() || url.fragment().is_some() {
        return Err(CoreError::Config(format!(
            "{field}: base URL must not contain a query string or fragment"
        )));
    }
    Ok(url.as_str().trim_end_matches('/').to_string())
}

// ============================================================================
// Pyth Hermes
// ============================================================================

pub struct PythHermesAdapter {
    http: Arc<dyn HttpTransport>,
    opts: AdapterOptions,
    price_id: String,
    base_url: String,
    api_key: Option<String>,
}

impl PythHermesAdapter {
    pub fn new(
        http: Arc<dyn HttpTransport>,
        opts: AdapterOptions,
        price_id: &str,
        base_url: Option<&str>,
        api_key: Option<String>,
    ) -> CoreResult<Self> {
        opts.validate()?;
        let trimmed = price_id.trim().to_ascii_lowercase();
        let hexpart = trimmed.strip_prefix("0x").unwrap_or(&trimmed);
        if hexpart.len() != 64 || !hexpart.chars().all(|c| c.is_ascii_hexdigit()) {
            return Err(CoreError::Config(
                "Invalid Pyth priceId (expected 32-byte hex)".to_string(),
            ));
        }
        let price_id = format!("0x{hexpart}");
        let base_url = validate_base_url(
            base_url.unwrap_or("https://hermes.pyth.network"),
            "PYTH_HERMES_URL",
        )?;
        let api_key = api_key.and_then(|k| {
            let t = k.trim().to_string();
            if t.is_empty() {
                None
            } else {
                Some(t)
            }
        });
        if let Some(k) = &api_key {
            if k.len() > 512 || k.chars().any(|c| c == '\r' || c == '\n' || c == '\0') {
                return Err(CoreError::Config(
                    "PYTH_HERMES_API_KEY is invalid".to_string(),
                ));
            }
        }
        Ok(Self {
            http,
            opts,
            price_id,
            base_url,
            api_key,
        })
    }
}

#[async_trait]
impl PriceSourceAdapter for PythHermesAdapter {
    fn source_id(&self) -> &str {
        &self.opts.source_id
    }

    async fn fetch_quote(&self) -> CoreResult<PriceQuote> {
        let source_id = self.opts.source_id.clone();
        let url = format!(
            "{}/v2/updates/price/latest?ids[]={}",
            self.base_url,
            utf8_percent_encode(&self.price_id, NON_ALPHANUMERIC)
        );
        let headers = match &self.api_key {
            Some(k) => vec![("Authorization".to_string(), format!("Bearer {k}"))],
            None => Vec::new(),
        };
        let json = fetch_json(&self.http, &url, &self.opts, headers, None)
            .await
            .map_err(|e| {
                let msg = match &self.api_key {
                    Some(k) => redact_secret(&e.to_string(), k),
                    None => e.to_string(),
                };
                CoreError::Http(format!("{source_id}: {msg}"))
            })?;
        let obj = is_record(&json)
            .ok_or_else(|| CoreError::invalid(format!("{source_id}: malformed response")))?;
        let parsed = obj
            .get("parsed")
            .and_then(|v| v.as_array())
            .filter(|a| !a.is_empty())
            .ok_or_else(|| {
                CoreError::invalid(format!("{source_id}: missing parsed price feeds"))
            })?;
        let wanted = self.price_id.trim_start_matches("0x");
        let entry = parsed
            .iter()
            .filter_map(is_record)
            .find(|e| {
                e.get("id")
                    .and_then(|v| v.as_str())
                    .map(|id| {
                        let t = id.trim().to_ascii_lowercase();
                        t.strip_prefix("0x").unwrap_or(&t) == wanted
                    })
                    .unwrap_or(false)
            })
            .ok_or_else(|| {
                CoreError::invalid(format!("{source_id}: requested price id not found"))
            })?;
        let price_obj = entry
            .get("price")
            .and_then(is_record)
            .ok_or_else(|| CoreError::invalid(format!("{source_id}: missing price object")))?;
        let raw_price = price_obj
            .get("price")
            .and_then(|v| v.as_str())
            .ok_or_else(|| CoreError::invalid(format!("{source_id}: invalid integer price")))?;
        let raw_conf = price_obj
            .get("conf")
            .and_then(|v| v.as_str())
            .ok_or_else(|| CoreError::invalid(format!("{source_id}: invalid confidence value")))?;
        let (neg, digits) = match raw_price.strip_prefix('-') {
            Some(d) => (true, d),
            None => (false, raw_price),
        };
        if digits.is_empty() || !digits.chars().all(|c| c.is_ascii_digit()) {
            return Err(CoreError::invalid(format!(
                "{source_id}: invalid integer price"
            )));
        }
        if neg || digits.chars().all(|c| c == '0') {
            return Err(CoreError::invalid(format!(
                "{source_id}: price must be positive"
            )));
        }
        if raw_conf.is_empty() || !raw_conf.chars().all(|c| c.is_ascii_digit()) {
            return Err(CoreError::invalid(format!(
                "{source_id}: invalid confidence value"
            )));
        }
        let raw_price_u: u128 = digits
            .parse()
            .map_err(|_| CoreError::invalid(format!("{source_id}: price overflows u128")))?;
        let raw_conf_u: u128 = raw_conf
            .parse()
            .map_err(|_| CoreError::invalid(format!("{source_id}: confidence overflows u128")))?;
        let expo_val = price_obj
            .get("expo")
            .ok_or_else(|| CoreError::invalid(format!("{source_id}: missing expo")))?;
        let expo = parse_expo(expo_val, &format!("{source_id}.price.expo"))?;
        let price_wad = scale_int_to_wad(raw_price_u, expo, &format!("{source_id}.price"))?;
        let sigma_wad = scale_int_to_wad(raw_conf_u, expo, &format!("{source_id}.conf"))?;
        if price_wad == 0 {
            return Err(CoreError::invalid(format!(
                "{source_id}: scaled price is zero"
            )));
        }
        let publish_time = price_obj
            .get("publish_time")
            .ok_or_else(|| CoreError::invalid(format!("{source_id}: missing publish_time")))?;
        let sample_ts = parse_timestamp_sec(publish_time, &format!("{source_id}.publish_time"))?;
        finalize_quote(&source_id, price_wad, sigma_wad, sample_ts, &self.opts)
    }
}

// ============================================================================
// Binance
// ============================================================================

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BinancePriceField {
    LastPrice,
    WeightedAvgPrice,
    Price,
}

impl BinancePriceField {
    fn as_str(self) -> &'static str {
        match self {
            BinancePriceField::LastPrice => "lastPrice",
            BinancePriceField::WeightedAvgPrice => "weightedAvgPrice",
            BinancePriceField::Price => "price",
        }
    }
}

pub struct BinanceAdapter {
    http: Arc<dyn HttpTransport>,
    opts: AdapterOptions,
    symbol: String,
    base_url: String,
    price_field: BinancePriceField,
    invert: bool,
    quote_currency: QuoteCurrency,
}

impl BinanceAdapter {
    pub fn new(
        http: Arc<dyn HttpTransport>,
        opts: AdapterOptions,
        symbol: &str,
        base_url: Option<&str>,
        price_field: BinancePriceField,
    ) -> CoreResult<Self> {
        opts.validate()?;
        let symbol = symbol.trim().to_ascii_uppercase();
        if symbol.len() < 4
            || symbol.len() > 24
            || !symbol
                .chars()
                .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit())
        {
            return Err(CoreError::Config("Invalid Binance symbol".to_string()));
        }
        let base_url = validate_base_url(
            base_url.unwrap_or("https://api.binance.com"),
            "BINANCE_BASE_URL",
        )?;
        Ok(Self {
            http,
            opts,
            symbol,
            base_url,
            price_field,
            invert: false,
            quote_currency: QuoteCurrency::Usd,
        })
    }

    /// Inverts the parsed price (`WAD^2 / raw`) for pairs such as `USDCUSDT`
    /// that price USDT rather than a USD asset.
    pub fn with_invert(mut self, invert: bool) -> Self {
        self.invert = invert;
        self
    }

    pub fn with_quote_currency(mut self, quote_currency: QuoteCurrency) -> Self {
        self.quote_currency = quote_currency;
        self
    }
}

#[async_trait]
impl PriceSourceAdapter for BinanceAdapter {
    fn source_id(&self) -> &str {
        &self.opts.source_id
    }

    fn quote_currency(&self) -> QuoteCurrency {
        self.quote_currency
    }

    async fn fetch_quote(&self) -> CoreResult<PriceQuote> {
        let source_id = self.opts.source_id.clone();
        let url = format!(
            "{}/api/v3/ticker/24hr?symbol={}",
            self.base_url,
            utf8_percent_encode(&self.symbol, NON_ALPHANUMERIC)
        );
        let json = fetch_json(&self.http, &url, &self.opts, Vec::new(), None).await?;
        let obj = is_record(&json)
            .ok_or_else(|| CoreError::invalid(format!("{source_id}: malformed ticker payload")))?;
        let sym = obj
            .get("symbol")
            .and_then(|v| v.as_str())
            .ok_or_else(|| CoreError::invalid(format!("{source_id}: symbol mismatch")))?;
        if sym.to_ascii_uppercase() != self.symbol {
            return Err(CoreError::invalid(format!("{source_id}: symbol mismatch")));
        }
        let raw_price = obj
            .get(self.price_field.as_str())
            .ok_or_else(|| CoreError::invalid(format!("{source_id}: missing price field")))?;
        let raw_price_wad = parse_positive_decimal_to_wad(raw_price, &source_id)?;
        let price_wad = if self.invert {
            if raw_price_wad == 0 {
                return Err(CoreError::invalid(format!(
                    "{source_id}: raw price is zero"
                )));
            }
            let inverted = mul_div_floor_u128(WAD, WAD, raw_price_wad)?;
            if inverted == 0 {
                return Err(CoreError::invalid(format!(
                    "{source_id}: inverted price is zero"
                )));
            }
            inverted
        } else {
            raw_price_wad
        };
        let close_time = obj
            .get("closeTime")
            .ok_or_else(|| CoreError::invalid(format!("{source_id}: missing closeTime")))?;
        let sample_ts = parse_timestamp_ms_to_sec(close_time, &format!("{source_id}.closeTime"))?;
        finalize_quote(&source_id, price_wad, 0, sample_ts, &self.opts)
    }
}

// ============================================================================
// OKX
// ============================================================================

pub struct OkxAdapter {
    http: Arc<dyn HttpTransport>,
    opts: AdapterOptions,
    inst_id: String,
    base_url: String,
    quote_currency: QuoteCurrency,
}

impl OkxAdapter {
    pub fn new(
        http: Arc<dyn HttpTransport>,
        opts: AdapterOptions,
        inst_id: &str,
        base_url: Option<&str>,
    ) -> CoreResult<Self> {
        opts.validate()?;
        let inst_id = inst_id.trim().to_ascii_uppercase();
        let parts: Vec<&str> = inst_id.split('-').collect();
        if parts.len() != 2
            || parts.iter().any(|p| {
                p.is_empty()
                    || !p
                        .chars()
                        .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit())
            })
        {
            return Err(CoreError::Config("Invalid OKX instId".to_string()));
        }
        let base_url =
            validate_base_url(base_url.unwrap_or("https://www.okx.com"), "OKX_BASE_URL")?;
        Ok(Self {
            http,
            opts,
            inst_id,
            base_url,
            quote_currency: QuoteCurrency::Usd,
        })
    }

    pub fn with_quote_currency(mut self, quote_currency: QuoteCurrency) -> Self {
        self.quote_currency = quote_currency;
        self
    }
}

#[async_trait]
impl PriceSourceAdapter for OkxAdapter {
    fn source_id(&self) -> &str {
        &self.opts.source_id
    }

    fn quote_currency(&self) -> QuoteCurrency {
        self.quote_currency
    }

    async fn fetch_quote(&self) -> CoreResult<PriceQuote> {
        let source_id = self.opts.source_id.clone();
        let url = format!(
            "{}/api/v5/market/ticker?instId={}",
            self.base_url,
            utf8_percent_encode(&self.inst_id, NON_ALPHANUMERIC)
        );
        let json = fetch_json(&self.http, &url, &self.opts, Vec::new(), None).await?;
        let obj = is_record(&json)
            .ok_or_else(|| CoreError::invalid(format!("{source_id}: malformed ticker payload")))?;
        let code_ok = match obj.get("code") {
            Some(Value::String(s)) => s == "0",
            Some(Value::Number(n)) => n.as_i64() == Some(0),
            _ => false,
        };
        if !code_ok {
            return Err(CoreError::invalid(format!(
                "{source_id}: OKX error code {}",
                obj.get("code").map(|v| v.to_string()).unwrap_or_default()
            )));
        }
        let data = obj
            .get("data")
            .and_then(|v| v.as_array())
            .filter(|a| !a.is_empty())
            .ok_or_else(|| CoreError::invalid(format!("{source_id}: empty data")))?;
        let entry = data
            .iter()
            .filter_map(is_record)
            .find(|e| {
                e.get("instId")
                    .and_then(|v| v.as_str())
                    .map(|s| s.to_ascii_uppercase() == self.inst_id)
                    .unwrap_or(false)
            })
            .ok_or_else(|| {
                CoreError::invalid(format!(
                    "{source_id}: instrument {} not found",
                    self.inst_id
                ))
            })?;
        let last = entry
            .get("last")
            .ok_or_else(|| CoreError::invalid(format!("{source_id}: missing last")))?;
        let price_wad = parse_positive_decimal_to_wad(last, &format!("{source_id}.last"))?;
        let ts = entry
            .get("ts")
            .ok_or_else(|| CoreError::invalid(format!("{source_id}: missing ts")))?;
        let sample_ts = parse_timestamp_ms_to_sec(ts, &format!("{source_id}.ts"))?;
        finalize_quote(&source_id, price_wad, 0, sample_ts, &self.opts)
    }
}

// ============================================================================
// STON.fi / DeDust DEX spot
// ============================================================================

fn stonfi_is_stableswap_pool(pool: &Map<String, Value>) -> bool {
    let looks_stable = |s: &str| {
        let lower = s.trim().to_ascii_lowercase();
        lower.contains("stableswap") || lower.contains("stable_swap")
    };
    for key in ["pool_type", "poolType", "type", "kind"] {
        if let Some(v) = pool.get(key).and_then(|v| v.as_str()) {
            if looks_stable(v) {
                return true;
            }
        }
    }
    if let Some(tags) = pool.get("tags").and_then(|v| v.as_array()) {
        for tag in tags.iter().filter_map(|v| v.as_str()) {
            let lower = tag.trim().to_ascii_lowercase();
            if lower.starts_with("pool:type:") {
                if looks_stable(lower.trim_start_matches("pool:type:")) {
                    return true;
                }
            } else if looks_stable(&lower) {
                return true;
            }
        }
    }
    false
}

fn stonfi_usd_tvl(pool: &Map<String, Value>) -> Option<u128> {
    let raw = pool.get("lp_total_supply_usd")?;
    parse_decimal_to_wad(raw, "lp_total_supply_usd")
        .ok()
        .filter(|v| *v > 0)
}

fn stonfi_reserve_depth(pool: &Map<String, Value>) -> Option<U256> {
    let r0 = parse_uint_string(pool.get("reserve0")?, "reserve0").ok()?;
    let r1 = parse_uint_string(pool.get("reserve1")?, "reserve1").ok()?;
    if r0 == 0 || r1 == 0 {
        return None;
    }
    U256::from_u128(r0)
        .checked_mul(U256::from_u128(r1))
        .ok()
        .filter(|p| !p.is_zero())
}

fn stonfi_matches_pair_order(
    pool: &Map<String, Value>,
    base_asset: &str,
    quote_asset: &str,
) -> bool {
    let token0 = pool
        .get("token0_address")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim();
    let token1 = pool
        .get("token1_address")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim();
    (token0 == base_asset && token1 == quote_asset)
        || (token1 == base_asset && token0 == quote_asset)
}

fn stonfi_has_valid_positive_reserves(pool: &Map<String, Value>) -> bool {
    let Some(r0) = pool
        .get("reserve0")
        .and_then(|v| parse_uint_string(v, "reserve0").ok())
    else {
        return false;
    };
    let Some(r1) = pool
        .get("reserve1")
        .and_then(|v| parse_uint_string(v, "reserve1").ok())
    else {
        return false;
    };
    r0 > 0 && r1 > 0
}

fn select_deepest_stonfi_pool<'a>(
    candidates: &[&'a Map<String, Value>],
) -> Option<&'a Map<String, Value>> {
    if candidates.len() <= 1 {
        return candidates.first().copied();
    }
    let any_usd = candidates
        .iter()
        .any(|p| stonfi_usd_tvl(p).is_some());
    let mut best: Option<(&'a Map<String, Value>, U256)> = None;
    for pool in candidates {
        let score = if any_usd {
            U256::from_u128(stonfi_usd_tvl(pool).unwrap_or(0))
        } else {
            stonfi_reserve_depth(pool).unwrap_or(U256::ZERO)
        };
        if best
            .map(|(_, best_score)| score > best_score)
            .unwrap_or(true)
        {
            best = Some((*pool, score));
        }
    }
    best.map(|(pool, _)| pool)
        .or_else(|| candidates.first().copied())
}

pub struct StonFiSpotAdapter {
    http: Arc<dyn HttpTransport>,
    opts: AdapterOptions,
    base_asset: String,
    quote_asset: String,
    base_decimals: u32,
    quote_decimals: u32,
    pool_address: Option<String>,
    allow_stableswap: bool,
    base_url: String,
    quote_currency: QuoteCurrency,
}

impl StonFiSpotAdapter {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        http: Arc<dyn HttpTransport>,
        opts: AdapterOptions,
        base_asset: &str,
        quote_asset: &str,
        base_decimals: u32,
        quote_decimals: u32,
        pool_address: Option<&str>,
        base_url: Option<&str>,
    ) -> CoreResult<Self> {
        opts.validate()?;
        let base_asset = base_asset.trim().to_string();
        let quote_asset = quote_asset.trim().to_string();
        if base_asset.is_empty() || quote_asset.is_empty() || base_asset == quote_asset {
            return Err(CoreError::Config(
                "STON.fi adapter requires two distinct asset addresses".to_string(),
            ));
        }
        pow10_decimals(base_decimals, "baseDecimals")?;
        pow10_decimals(quote_decimals, "quoteDecimals")?;
        let base_url =
            validate_base_url(base_url.unwrap_or("https://api.ston.fi"), "STONFI_BASE_URL")?;
        Ok(Self {
            http,
            opts,
            base_asset,
            quote_asset,
            base_decimals,
            quote_decimals,
            pool_address: pool_address
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty()),
            allow_stableswap: false,
            base_url,
            quote_currency: QuoteCurrency::Usd,
        })
    }

    /// Explicitly opt in to stableswap/weighted_stableswap pool selection when
    /// `pool_address` is not pinned. Off by default because reserve ratio is
    /// not the marginal price for stableswap pools.
    pub fn with_allow_stableswap(mut self, allow: bool) -> Self {
        self.allow_stableswap = allow;
        self
    }

    /// Alias for `with_allow_stableswap`.
    pub fn with_allow_stable_swap(self, allow: bool) -> Self {
        self.with_allow_stableswap(allow)
    }

    pub fn with_quote_currency(mut self, quote_currency: QuoteCurrency) -> Self {
        self.quote_currency = quote_currency;
        self
    }
}

#[async_trait]
impl PriceSourceAdapter for StonFiSpotAdapter {
    fn source_id(&self) -> &str {
        &self.opts.source_id
    }

    fn quote_currency(&self) -> QuoteCurrency {
        self.quote_currency
    }

    async fn fetch_quote(&self) -> CoreResult<PriceQuote> {
        let source_id = self.opts.source_id.clone();
        let url = format!(
            "{}/v1/pools/by_market/{}/{}",
            self.base_url,
            utf8_percent_encode(&self.base_asset, NON_ALPHANUMERIC),
            utf8_percent_encode(&self.quote_asset, NON_ALPHANUMERIC)
        );
        let json = fetch_json(&self.http, &url, &self.opts, Vec::new(), None).await?;
        let obj = is_record(&json)
            .ok_or_else(|| CoreError::invalid(format!("{source_id}: missing pool_list")))?;
        let pools = obj
            .get("pool_list")
            .and_then(|v| v.as_array())
            .ok_or_else(|| CoreError::invalid(format!("{source_id}: missing pool_list")))?;
        let pinned_pool = self.pool_address.is_some();
        let candidates: Vec<&Map<String, Value>> = pools
            .iter()
            .filter_map(is_record)
            .filter(|e| {
                let locked = e
                    .get("is_locked")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);
                let deprecated = e
                    .get("deprecated")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);
                let addr_ok = match &self.pool_address {
                    Some(a) => e.get("address").and_then(|v| v.as_str()) == Some(a.as_str()),
                    None => true,
                };
                let type_ok = pinned_pool
                    || self.allow_stableswap
                    || !stonfi_is_stableswap_pool(e);
                let pair_and_reserves_ok = pinned_pool
                    || (stonfi_matches_pair_order(e, &self.base_asset, &self.quote_asset)
                        && stonfi_has_valid_positive_reserves(e));
                !locked && !deprecated && addr_ok && type_ok && pair_and_reserves_ok
            })
            .collect();
        if candidates.is_empty() {
            return Err(CoreError::invalid(format!(
                "{source_id}: no matching STON.fi pool"
            )));
        }
        let pool = if pinned_pool {
            candidates[0]
        } else {
            select_deepest_stonfi_pool(&candidates).unwrap_or(candidates[0])
        };
        let token0 = pool
            .get("token0_address")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .trim();
        let token1 = pool
            .get("token1_address")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .trim();
        let base_idx = if token0 == self.base_asset && token1 == self.quote_asset {
            0
        } else if token1 == self.base_asset && token0 == self.quote_asset {
            1
        } else {
            return Err(CoreError::invalid(format!(
                "{source_id}: pool token order does not match configured pair"
            )));
        };
        let r0 = parse_uint_string(
            pool.get("reserve0")
                .ok_or_else(|| CoreError::invalid(format!("{source_id}: missing reserve0")))?,
            &format!("{source_id}.reserve0"),
        )?;
        let r1 = parse_uint_string(
            pool.get("reserve1")
                .ok_or_else(|| CoreError::invalid(format!("{source_id}: missing reserve1")))?,
            &format!("{source_id}.reserve1"),
        )?;
        let (reserve_base, reserve_quote) = if base_idx == 0 { (r0, r1) } else { (r1, r0) };
        let price_wad = ratio_to_wad(
            reserve_base,
            reserve_quote,
            self.base_decimals,
            self.quote_decimals,
            &source_id,
        )?;
        let embedded_ts = match extract_optional_timestamp_sec(pool, &source_id)? {
            Some(ts) => Some(ts),
            None => extract_optional_timestamp_sec(obj, &source_id)?,
        };
        let sample_ts = match embedded_ts {
            Some(ts) => ts,
            None => self.opts.resolve_now_u32()?,
        };
        finalize_quote(&source_id, price_wad, 0, sample_ts, &self.opts)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DeDustAssetRef {
    Native,
    Jetton { address: String },
}

impl DeDustAssetRef {
    fn matches(&self, asset: &Value) -> bool {
        let Some(obj) = asset.as_object() else {
            return false;
        };
        match self {
            DeDustAssetRef::Native => obj.get("type").and_then(|v| v.as_str()) == Some("native"),
            DeDustAssetRef::Jetton { address } => {
                obj.get("type").and_then(|v| v.as_str()) == Some("jetton")
                    && obj
                        .get("address")
                        .and_then(|v| v.as_str())
                        .map(|s| s.trim() == address.trim())
                        .unwrap_or(false)
            }
        }
    }
}

pub struct DeDustSpotAdapter {
    http: Arc<dyn HttpTransport>,
    opts: AdapterOptions,
    base_asset: DeDustAssetRef,
    quote_asset: DeDustAssetRef,
    base_decimals: u32,
    quote_decimals: u32,
    pool_address: Option<String>,
    base_url: String,
    catalog_host: String,
    quote_currency: QuoteCurrency,
}

impl DeDustSpotAdapter {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        http: Arc<dyn HttpTransport>,
        opts: AdapterOptions,
        base_asset: DeDustAssetRef,
        quote_asset: DeDustAssetRef,
        base_decimals: u32,
        quote_decimals: u32,
        pool_address: Option<&str>,
        base_url: Option<&str>,
    ) -> CoreResult<Self> {
        opts.validate()?;
        pow10_decimals(base_decimals, "baseDecimals")?;
        pow10_decimals(quote_decimals, "quoteDecimals")?;
        if let DeDustAssetRef::Jetton { address } = &base_asset {
            if address.trim().is_empty() {
                return Err(CoreError::Config(
                    "DeDust base jetton address is required".to_string(),
                ));
            }
        }
        if let DeDustAssetRef::Jetton { address } = &quote_asset {
            if address.trim().is_empty() {
                return Err(CoreError::Config(
                    "DeDust quote jetton address is required".to_string(),
                ));
            }
        }
        let base_url = validate_base_url(
            base_url.unwrap_or("https://api.dedust.io"),
            "DEDUST_BASE_URL",
        )?;
        // The dedicated catalog cap is strictly scoped to `/v2/pools`; reject
        // base URLs carrying a path/prefix so the request path can never widen
        // beyond the validated origin.
        let parsed_base = validate_https_url(&base_url, "DEDUST_BASE_URL", true)?;
        if !matches!(parsed_base.path(), "" | "/") {
            return Err(CoreError::Config(
                "DEDUST_BASE_URL must not contain a path prefix".to_string(),
            ));
        }
        let catalog_host = parsed_base
            .host_str()
            .map(|h| h.to_ascii_lowercase())
            .filter(|h| !h.is_empty())
            .ok_or_else(|| CoreError::Config("DEDUST_BASE_URL must include a host".to_string()))?;
        Ok(Self {
            http,
            opts,
            base_asset,
            quote_asset,
            base_decimals,
            quote_decimals,
            pool_address: pool_address.map(|s| s.trim().to_string()),
            base_url,
            catalog_host,
            quote_currency: QuoteCurrency::Usd,
        })
    }

    pub fn with_quote_currency(mut self, quote_currency: QuoteCurrency) -> Self {
        self.quote_currency = quote_currency;
        self
    }
}

#[async_trait]
impl PriceSourceAdapter for DeDustSpotAdapter {
    fn source_id(&self) -> &str {
        &self.opts.source_id
    }

    fn quote_currency(&self) -> QuoteCurrency {
        self.quote_currency
    }

    async fn fetch_quote(&self) -> CoreResult<PriceQuote> {
        let source_id = self.opts.source_id.clone();
        let url = format!("{}/v2/pools", self.base_url);
        let json = fetch_json_inner(
            &self.http,
            &url,
            &self.opts,
            Vec::new(),
            None,
            Some(self.catalog_host.as_str()),
        )
        .await?;
        let pools = json
            .as_array()
            .ok_or_else(|| CoreError::invalid(format!("{source_id}: malformed pool array")))?;
        let pinned_pool = self.pool_address.is_some();
        let matching_pools: Vec<&Map<String, Value>> = pools
            .iter()
            .filter_map(is_record)
            .filter(|entry| {
                if let Some(addr) = &self.pool_address {
                    if entry.get("address").and_then(|v| v.as_str()) != Some(addr.as_str()) {
                        return false;
                    }
                }
                let Some(assets) = entry.get("assets").and_then(|v| v.as_array()) else {
                    return false;
                };
                if assets.len() != 2 {
                    return false;
                }
                let Some(base_idx) = assets.iter().position(|a| self.base_asset.matches(a)) else {
                    return false;
                };
                let Some(quote_idx) = assets.iter().position(|a| self.quote_asset.matches(a)) else {
                    return false;
                };
                base_idx != quote_idx
            })
            .collect();
        let pool = if pinned_pool {
            matching_pools.first().copied()
        } else {
            let mut best: Option<(&Map<String, Value>, U256)> = None;
            for entry in matching_pools {
                let Some(reserves) = entry
                    .get("reserves")
                    .and_then(|v| v.as_array())
                    .filter(|r| r.len() == 2)
                else {
                    continue;
                };
                let Ok(r0) = parse_uint_string(&reserves[0], "reserve0") else {
                    continue;
                };
                let Ok(r1) = parse_uint_string(&reserves[1], "reserve1") else {
                    continue;
                };
                if r0 == 0 || r1 == 0 {
                    continue;
                }
                let Ok(depth) = U256::from_u128(r0).checked_mul(U256::from_u128(r1)) else {
                    continue;
                };
                if best.map(|(_, b)| depth > b).unwrap_or(true) {
                    best = Some((entry, depth));
                }
            }
            best.map(|(entry, _)| entry)
        }
        .ok_or_else(|| CoreError::invalid(format!("{source_id}: no matching DeDust pool")))?;
        let assets = pool
            .get("assets")
            .and_then(|v| v.as_array())
            .ok_or_else(|| CoreError::invalid(format!("{source_id}: missing assets")))?;
        let base_idx = assets
            .iter()
            .position(|a| self.base_asset.matches(a))
            .ok_or_else(|| CoreError::invalid(format!("{source_id}: pool asset mismatch")))?;
        let quote_idx = assets
            .iter()
            .position(|a| self.quote_asset.matches(a))
            .ok_or_else(|| CoreError::invalid(format!("{source_id}: pool asset mismatch")))?;
        if base_idx == quote_idx {
            return Err(CoreError::invalid(format!(
                "{source_id}: pool asset mismatch"
            )));
        }
        let reserves = pool
            .get("reserves")
            .and_then(|v| v.as_array())
            .filter(|r| r.len() == 2)
            .ok_or_else(|| CoreError::invalid(format!("{source_id}: malformed reserves")))?;
        let reserve_base =
            parse_uint_string(&reserves[base_idx], &format!("{source_id}.reserveBase"))?;
        let reserve_quote =
            parse_uint_string(&reserves[quote_idx], &format!("{source_id}.reserveQuote"))?;
        let price_wad = ratio_to_wad(
            reserve_base,
            reserve_quote,
            self.base_decimals,
            self.quote_decimals,
            &source_id,
        )?;
        let embedded_ts = extract_optional_timestamp_sec(pool, &source_id)?;
        let sample_ts = match embedded_ts {
            Some(ts) => ts,
            None => self.opts.resolve_now_u32()?,
        };
        finalize_quote(&source_id, price_wad, 0, sample_ts, &self.opts)
    }
}

// ============================================================================
// Tonstakers tsTON/TON exchange rate
// ============================================================================

pub struct TonstakersAdapter {
    http: Arc<dyn HttpTransport>,
    opts: AdapterOptions,
    base_url: String,
}

impl TonstakersAdapter {
    pub fn new(
        http: Arc<dyn HttpTransport>,
        opts: AdapterOptions,
        base_url: Option<&str>,
    ) -> CoreResult<Self> {
        opts.validate()?;
        let base_url = validate_base_url(
            base_url.unwrap_or("https://api.tonstakers.com"),
            "TONSTAKERS_BASE_URL",
        )?;
        Ok(Self {
            http,
            opts,
            base_url,
        })
    }
}

#[async_trait]
impl PriceSourceAdapter for TonstakersAdapter {
    fn source_id(&self) -> &str {
        &self.opts.source_id
    }

    async fn fetch_quote(&self) -> CoreResult<PriceQuote> {
        let source_id = self.opts.source_id.clone();
        let url = format!("{}/cache/v1/blockchain/staking", self.base_url);
        let json = fetch_json(&self.http, &url, &self.opts, Vec::new(), None).await?;
        let obj = is_record(&json)
            .ok_or_else(|| CoreError::invalid(format!("{source_id}: malformed response")))?;
        let status_ok = obj.get("status").and_then(|v| v.as_i64()) == Some(0);
        if !status_ok {
            return Err(CoreError::invalid(format!(
                "{source_id}: non-zero Tonstakers status"
            )));
        }
        let data = obj
            .get("data")
            .and_then(is_record)
            .ok_or_else(|| CoreError::invalid(format!("{source_id}: missing data")))?;
        let staking_data = data
            .get("staking_data")
            .and_then(is_record)
            .ok_or_else(|| CoreError::invalid(format!("{source_id}: missing staking_data")))?;
        let fetched_at = data
            .get("fetched_at")
            .and_then(is_record)
            .ok_or_else(|| CoreError::invalid(format!("{source_id}: missing fetched_at")))?;
        let price_raw = staking_data
            .get("tsTONPrice")
            .ok_or_else(|| CoreError::invalid(format!("{source_id}: missing tsTONPrice")))?;
        let price_wad =
            parse_positive_decimal_to_wad(price_raw, &format!("{source_id}.tsTONPrice"))?;
        let ts_raw = fetched_at.get("staking_data").ok_or_else(|| {
            CoreError::invalid(format!("{source_id}: missing fetched_at.staking_data"))
        })?;
        let sample_ts = parse_timestamped_number_to_sec(
            ts_raw,
            &format!("{source_id}.fetched_at.staking_data"),
        )?;
        finalize_quote(&source_id, price_wad, 0, sample_ts, &self.opts)
    }
}

// ============================================================================
// DefiLlama current coins price
// ============================================================================

/// Validates a DefiLlama coin id (`chain:address` / `coingecko:slug` style):
/// non-empty, at most 128 bytes, restricted to `[A-Za-z0-9:._-]`.
pub fn validate_defillama_coin_id(raw: &str) -> CoreResult<String> {
    if raw.is_empty()
        || raw.len() > MAX_DEFILLAMA_COIN_ID_LEN
        || !raw
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b':' | b'.' | b'_' | b'-'))
    {
        return Err(CoreError::Config(format!(
            "Invalid DefiLlama coinId (expected 1..={MAX_DEFILLAMA_COIN_ID_LEN} chars in [A-Za-z0-9:._-])"
        )));
    }
    Ok(raw.to_string())
}

fn parse_defillama_confidence(raw: &Value, field: &str) -> CoreResult<()> {
    let confidence = match raw {
        Value::Number(n) => n.as_f64(),
        Value::String(s) => s.trim().parse::<f64>().ok(),
        _ => None,
    }
    .ok_or_else(|| CoreError::invalid(format!("{field}: invalid confidence")))?;
    if !confidence.is_finite() || confidence < 0.0 {
        return Err(CoreError::invalid(format!(
            "{field}: confidence must be finite and non-negative"
        )));
    }
    if confidence < 0.5 {
        return Err(CoreError::invalid(format!(
            "{field}: confidence {confidence} below minimum 0.5"
        )));
    }
    Ok(())
}

pub struct DefiLlamaAdapter {
    http: Arc<dyn HttpTransport>,
    opts: AdapterOptions,
    coin_id: String,
    base_url: String,
}

impl DefiLlamaAdapter {
    pub fn new(
        http: Arc<dyn HttpTransport>,
        opts: AdapterOptions,
        coin_id: &str,
        base_url: Option<&str>,
    ) -> CoreResult<Self> {
        opts.validate()?;
        let coin_id = validate_defillama_coin_id(coin_id)?;
        let base_url = validate_base_url(
            base_url.unwrap_or(DEFAULT_DEFILLAMA_BASE_URL),
            "DEFILLAMA_BASE_URL",
        )?;
        Ok(Self {
            http,
            opts,
            coin_id,
            base_url,
        })
    }
}

#[async_trait]
impl PriceSourceAdapter for DefiLlamaAdapter {
    fn source_id(&self) -> &str {
        &self.opts.source_id
    }

    async fn fetch_quote(&self) -> CoreResult<PriceQuote> {
        let source_id = self.opts.source_id.clone();
        let encoded = utf8_percent_encode(&self.coin_id, NON_ALPHANUMERIC);
        let url = format!("{}/prices/current/{}", self.base_url, encoded);
        let json = fetch_json(&self.http, &url, &self.opts, Vec::new(), None).await?;
        let obj = is_record(&json)
            .ok_or_else(|| CoreError::invalid(format!("{source_id}: malformed response")))?;
        let coins = obj
            .get("coins")
            .and_then(is_record)
            .ok_or_else(|| CoreError::invalid(format!("{source_id}: missing coins object")))?;
        let coin = coins
            .get(&self.coin_id)
            .and_then(is_record)
            .ok_or_else(|| {
                CoreError::invalid(format!("{source_id}: missing coin {}", self.coin_id))
            })?;
        let price_raw = coin
            .get("price")
            .ok_or_else(|| CoreError::invalid(format!("{source_id}: missing price")))?;
        let price_wad =
            parse_positive_decimal_to_wad(price_raw, &format!("{source_id}.price"))?;
        let ts_raw = coin
            .get("timestamp")
            .ok_or_else(|| CoreError::invalid(format!("{source_id}: missing timestamp")))?;
        let sample_ts =
            parse_timestamped_number_to_sec(ts_raw, &format!("{source_id}.timestamp"))?;
        if let Some(confidence) = coin.get("confidence") {
            parse_defillama_confidence(confidence, &format!("{source_id}.confidence"))?;
        }
        finalize_quote(&source_id, price_wad, 0, sample_ts, &self.opts)
    }
}

// ============================================================================
// Kraken public ticker
// ============================================================================

pub struct KrakenAdapter {
    http: Arc<dyn HttpTransport>,
    opts: AdapterOptions,
    pair: String,
    base_url: String,
}

impl KrakenAdapter {
    pub fn new(
        http: Arc<dyn HttpTransport>,
        opts: AdapterOptions,
        pair: &str,
        base_url: Option<&str>,
    ) -> CoreResult<Self> {
        opts.validate()?;
        let pair = pair.trim().to_ascii_uppercase();
        if pair.len() < 4
            || pair.len() > 24
            || !pair
                .chars()
                .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit())
        {
            return Err(CoreError::Config("Invalid Kraken pair".to_string()));
        }
        let base_url = validate_base_url(
            base_url.unwrap_or("https://api.kraken.com"),
            "KRAKEN_BASE_URL",
        )?;
        Ok(Self {
            http,
            opts,
            pair,
            base_url,
        })
    }
}

#[async_trait]
impl PriceSourceAdapter for KrakenAdapter {
    fn source_id(&self) -> &str {
        &self.opts.source_id
    }

    async fn fetch_quote(&self) -> CoreResult<PriceQuote> {
        let source_id = self.opts.source_id.clone();
        let url = format!(
            "{}/0/public/Ticker?pair={}",
            self.base_url,
            utf8_percent_encode(&self.pair, NON_ALPHANUMERIC)
        );
        let json = fetch_json(&self.http, &url, &self.opts, Vec::new(), None).await?;
        let obj = is_record(&json)
            .ok_or_else(|| CoreError::invalid(format!("{source_id}: malformed ticker payload")))?;
        let error_items = obj
            .get("error")
            .and_then(|v| v.as_array())
            .ok_or_else(|| CoreError::invalid(format!("{source_id}: missing or malformed error")))?;
        if !error_items.is_empty() {
            let detail = error_items
                .iter()
                .map(|v| v.as_str().unwrap_or("").to_string())
                .collect::<Vec<_>>()
                .join(", ");
            return Err(CoreError::invalid(format!(
                "{source_id}: Kraken error {detail}"
            )));
        }
        let result = obj
            .get("result")
            .and_then(is_record)
            .filter(|r| !r.is_empty())
            .ok_or_else(|| CoreError::invalid(format!("{source_id}: empty ticker result")))?;
        let exact = result
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(&self.pair))
            .map(|(_, v)| v);
        let single = if result.len() == 1 {
            result.values().next()
        } else {
            None
        };
        let entry = exact.or(single).ok_or_else(|| {
            CoreError::invalid(format!(
                "{source_id}: ambiguous or missing Kraken ticker result"
            ))
        })?;
        let ticker = entry.as_object().ok_or_else(|| {
            CoreError::invalid(format!("{source_id}: malformed Kraken ticker entry"))
        })?;
        let close = ticker
            .get("c")
            .and_then(|v| v.as_array())
            .and_then(|a| a.first())
            .ok_or_else(|| CoreError::invalid(format!("{source_id}: missing c[0] close price")))?;
        let price_wad = parse_positive_decimal_to_wad(close, &format!("{source_id}.c[0]"))?;
        // Kraken's Ticker payload carries no timestamp; pin sample time to the
        // observation clock (mirroring STON.fi / DeDust spot adapters).
        let sample_ts = self.opts.resolve_now_u32()?;
        finalize_quote(&source_id, price_wad, 0, sample_ts, &self.opts)
    }
}

// ============================================================================
// Coinbase public Exchange Ticker (true-USD anchor for USDT/USD)
// ============================================================================

pub const DEFAULT_COINBASE_BASE_URL: &str = "https://api.exchange.coinbase.com";
pub const DEFAULT_COINBASE_USDT_PRODUCT_ID: &str = "USDT-USD";

/// Validates and normalizes a Coinbase product id (`BASE-QUOTE`, e.g.
/// `USDT-USD`) against `^[A-Z0-9]{2,12}-[A-Z0-9]{2,12}$`.
pub fn normalize_coinbase_product_id(raw: &str) -> CoreResult<String> {
    let product = raw.trim().to_ascii_uppercase();
    let parts: Vec<&str> = product.split('-').collect();
    let valid = parts.len() == 2
        && parts.iter().all(|p| {
            (2..=12).contains(&p.len())
                && p.chars().all(|c| c.is_ascii_uppercase() || c.is_ascii_digit())
        });
    if !valid {
        return Err(CoreError::Config(
            "Invalid Coinbase productId (expected BASE-QUOTE, e.g. USDT-USD)".to_string(),
        ));
    }
    Ok(product)
}

fn parse_fixed_digits(bytes: &[u8], field: &str) -> CoreResult<u64> {
    if bytes.is_empty() || !bytes.iter().all(|b| b.is_ascii_digit()) {
        return Err(CoreError::invalid(format!(
            "{field}: malformed RFC3339 UTC timestamp"
        )));
    }
    let mut value = 0u64;
    for b in bytes {
        value = value * 10 + (b - b'0') as u64;
    }
    Ok(value)
}

/// Strict zero-dependency UTC RFC3339 parser accepting
/// `YYYY-MM-DDTHH:MM:SS(.fraction)?Z` and returning Unix seconds.
pub fn parse_rfc3339_utc_sec(raw: &Value, field: &str) -> CoreResult<u32> {
    let s = raw.as_str().ok_or_else(|| {
        CoreError::invalid(format!("{field}: expected RFC3339 UTC timestamp string"))
    })?;
    let b = s.trim().as_bytes();
    let malformed = || CoreError::invalid(format!("{field}: malformed RFC3339 UTC timestamp"));
    if b.len() < 20
        || b[4] != b'-'
        || b[7] != b'-'
        || b[10] != b'T'
        || b[13] != b':'
        || b[16] != b':'
        || b[b.len() - 1] != b'Z'
    {
        return Err(malformed());
    }
    if b.len() > 20
        && (b[19] != b'.'
            || b.len() < 22
            || !b[20..b.len() - 1].iter().all(|c| c.is_ascii_digit()))
    {
        return Err(malformed());
    }
    let year = parse_fixed_digits(&b[0..4], field)?;
    let month = parse_fixed_digits(&b[5..7], field)?;
    let day = parse_fixed_digits(&b[8..10], field)?;
    let hour = parse_fixed_digits(&b[11..13], field)?;
    let minute = parse_fixed_digits(&b[14..16], field)?;
    let second = parse_fixed_digits(&b[17..19], field)?;
    if year == 0
        || !(1..=12).contains(&month)
        || hour > 23
        || minute > 59
        || second > 60
    {
        return Err(malformed());
    }
    let leap = (year % 4 == 0 && year % 100 != 0) || year % 400 == 0;
    let days_in_month = [
        31,
        if leap { 29 } else { 28 },
        31,
        30,
        31,
        30,
        31,
        31,
        30,
        31,
        30,
        31,
    ];
    if day == 0 || day > days_in_month[(month - 1) as usize] {
        return Err(malformed());
    }
    // Howard Hinnant days_from_civil (days since 1970-01-01).
    let year_i = year as i64;
    let y = if month <= 2 { year_i - 1 } else { year_i };
    let era = if y >= 0 { y / 400 } else { (y - 399) / 400 };
    let yoe = y - era * 400;
    let mp = (month as i64 + 9) % 12;
    let doy = (153 * mp + 2) / 5 + day as i64 - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    let secs = days * 86_400
        + hour as i64 * 3_600
        + minute as i64 * 60
        + second as i64;
    if !(0..=u32::MAX as i64).contains(&secs) {
        return Err(CoreError::invalid(format!(
            "{field}: timestamp out of range"
        )));
    }
    Ok(secs as u32)
}

pub struct CoinbaseAdapter {
    http: Arc<dyn HttpTransport>,
    opts: AdapterOptions,
    product_id: String,
    base_url: String,
}

impl CoinbaseAdapter {
    pub fn new(
        http: Arc<dyn HttpTransport>,
        opts: AdapterOptions,
        product_id: &str,
        base_url: Option<&str>,
    ) -> CoreResult<Self> {
        opts.validate()?;
        let product_id = normalize_coinbase_product_id(product_id)?;
        let base_url = validate_base_url(
            base_url.unwrap_or(DEFAULT_COINBASE_BASE_URL),
            "COINBASE_BASE_URL",
        )?;
        Ok(Self {
            http,
            opts,
            product_id,
            base_url,
        })
    }
}

#[async_trait]
impl PriceSourceAdapter for CoinbaseAdapter {
    fn source_id(&self) -> &str {
        &self.opts.source_id
    }

    async fn fetch_quote(&self) -> CoreResult<PriceQuote> {
        let source_id = self.opts.source_id.clone();
        let url = format!("{}/products/{}/ticker", self.base_url, self.product_id);
        let json = fetch_json(&self.http, &url, &self.opts, Vec::new(), None).await?;
        let obj = is_record(&json)
            .ok_or_else(|| CoreError::invalid(format!("{source_id}: malformed ticker payload")))?;
        let raw_price = obj
            .get("price")
            .ok_or_else(|| CoreError::invalid(format!("{source_id}: missing price")))?;
        let price_wad = parse_positive_decimal_to_wad(raw_price, &format!("{source_id}.price"))?;
        let sample_ts = match obj.get("time") {
            Some(raw_time) => parse_rfc3339_utc_sec(raw_time, &format!("{source_id}.time"))?,
            None => self.opts.resolve_now_u32()?,
        };
        finalize_quote(&source_id, price_wad, 0, sample_ts, &self.opts)
    }
}

// ============================================================================
// Product adapter + multi-source collection
// ============================================================================

pub struct ProductPriceAdapter {
    source_id: String,
    first: Arc<dyn PriceSourceAdapter>,
    second: Arc<dyn PriceSourceAdapter>,
    opts: AdapterOptions,
}

impl ProductPriceAdapter {
    pub fn new(
        source_id: &str,
        first: Arc<dyn PriceSourceAdapter>,
        second: Arc<dyn PriceSourceAdapter>,
        opts: AdapterOptions,
    ) -> CoreResult<Self> {
        let mut opts = opts;
        opts.source_id = source_id.to_string();
        opts.validate()?;
        Ok(Self {
            source_id: source_id.to_string(),
            first,
            second,
            opts,
        })
    }
}

#[async_trait]
impl PriceSourceAdapter for ProductPriceAdapter {
    fn source_id(&self) -> &str {
        &self.source_id
    }

    fn quote_currency(&self) -> QuoteCurrency {
        if self.first.quote_currency() == QuoteCurrency::Usdt
            || self.second.quote_currency() == QuoteCurrency::Usdt
        {
            QuoteCurrency::Usdt
        } else if self.first.quote_currency() == QuoteCurrency::Usdc
            || self.second.quote_currency() == QuoteCurrency::Usdc
        {
            QuoteCurrency::Usdc
        } else {
            QuoteCurrency::Usd
        }
    }

    async fn fetch_quote(&self) -> CoreResult<PriceQuote> {
        let (a, b) = tokio::join!(self.first.fetch_quote(), self.second.fetch_quote());
        let a = a?;
        let b = b?;
        let price_wad = mul_div_floor_u128(a.price_wad, b.price_wad, WAD)?;
        if price_wad == 0 {
            return Err(CoreError::invalid(format!(
                "{}: product price out of range",
                self.source_id
            )));
        }
        let sigma_ab = mul_div_floor_u128(a.price_wad, b.sigma_wad, WAD)?;
        let sigma_ba = mul_div_floor_u128(a.sigma_wad, b.price_wad, WAD)?;
        let sigma_wad = sigma_ab.saturating_add(sigma_ba);
        let sample_ts = a.sample_ts.min(b.sample_ts);
        finalize_quote(&self.source_id, price_wad, sigma_wad, sample_ts, &self.opts)
    }
}

fn median_u128(values: &[u128]) -> Option<u128> {
    if values.is_empty() {
        return None;
    }
    let mut sorted = values.to_vec();
    sorted.sort_unstable();
    let mid = sorted.len() >> 1;
    if sorted.len() & 1 == 1 {
        Some(sorted[mid])
    } else {
        let a = sorted[mid - 1];
        let b = sorted[mid];
        Some(a + (b - a) / 2)
    }
}

/// Collapses correlated USDC-cross quotes on the USDT/USD feed into a single
/// composite vote whenever >= 1 true-USD anchor is present, the true-USD
/// anchors agree, and ALL USDC crosses diverge from them (the signature of a
/// USDC depeg). With 1 true-USD anchor left online and 2 diverging USDC
/// crosses, collapsing to 1 composite vote causes the feed to fail closed
/// instead of letting correlated USDC crosses outvote the lone USD anchor.
///
/// Must only be invoked on `FEED_ID_USDT` before `aggregate_feed`.
pub fn collapse_correlated_usdc_crosses(
    quotes: Vec<PriceQuote>,
    adapters: &[Arc<dyn PriceSourceAdapter>],
    sigma_floor_wad: u128,
    outlier_k: u128,
) -> Vec<PriceQuote> {
    let currencies: std::collections::HashMap<String, QuoteCurrency> = adapters
        .iter()
        .map(|a| (a.source_id().to_string(), a.quote_currency()))
        .collect();
    let currency_of = |q: &PriceQuote| {
        currencies
            .get(&q.source_id)
            .copied()
            .unwrap_or(QuoteCurrency::Usd)
    };
    let usd_prices: Vec<u128> = quotes
        .iter()
        .filter(|q| currency_of(q) == QuoteCurrency::Usd)
        .map(|q| q.price_wad)
        .collect();
    let usdc_quotes: Vec<&PriceQuote> = quotes
        .iter()
        .filter(|q| currency_of(q) == QuoteCurrency::Usdc)
        .collect();
    if usd_prices.is_empty() || usdc_quotes.len() < 2 {
        return quotes;
    }
    let Some(usd_median) = median_u128(&usd_prices) else {
        return quotes;
    };
    let usd_min = *usd_prices.iter().min().unwrap_or(&usd_median);
    let usd_max = *usd_prices.iter().max().unwrap_or(&usd_median);
    let usd_spread = usd_max.saturating_sub(usd_min);
    let Ok(usd_floor_abs) = mul_div_floor_u128(usd_median, sigma_floor_wad, WAD) else {
        return quotes;
    };
    let usd_tol = outlier_k.saturating_mul(usd_floor_abs);
    if usd_spread > usd_tol {
        // True-USD anchors disagree (e.g. a Byzantine true-USD source): leave
        // every quote intact so MAD outlier rejection can arbitrate.
        return quotes;
    }
    let all_crosses_diverge = usdc_quotes
        .iter()
        .all(|q| q.price_wad.abs_diff(usd_median) > usd_tol);
    if !all_crosses_diverge {
        return quotes;
    }
    let usdc_prices: Vec<u128> = usdc_quotes.iter().map(|q| q.price_wad).collect();
    let Some(composite_price) = median_u128(&usdc_prices) else {
        return quotes;
    };
    let composite_sigma = usdc_quotes.iter().map(|q| q.sigma_wad).max().unwrap_or(0);
    let composite_ts = usdc_quotes
        .iter()
        .map(|q| q.sample_ts)
        .min()
        .unwrap_or(0);
    let composite = PriceQuote {
        source_id: "usdc-cross-composite".to_string(),
        price_wad: composite_price,
        sigma_wad: composite_sigma,
        sample_ts: composite_ts,
    };
    let mut out: Vec<PriceQuote> = Vec::with_capacity(quotes.len());
    let mut inserted = false;
    for q in quotes {
        if currency_of(&q) == QuoteCurrency::Usdc {
            if !inserted {
                out.push(composite.clone());
                inserted = true;
            }
        } else {
            out.push(q);
        }
    }
    out
}

pub async fn collect_quotes(adapters: &[Arc<dyn PriceSourceAdapter>]) -> QuoteCollection {
    let futures = adapters.iter().map(|adapter| {
        let adapter = adapter.clone();
        async move {
            let source_id = adapter.source_id().to_string();
            match adapter.fetch_quote().await {
                Ok(mut quote) => {
                    quote.source_id = source_id;
                    Ok(quote)
                }
                Err(err) => Err(QuoteFailure {
                    source_id,
                    error: err.to_string(),
                }),
            }
        }
    });
    let settled = join_all(futures).await;
    let mut quotes = Vec::new();
    let mut failures = Vec::new();
    for res in settled {
        match res {
            Ok(q) => quotes.push(q),
            Err(f) => failures.push(f),
        }
    }
    QuoteCollection { quotes, failures }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::http::{HttpRequest, HttpResponse};
    use std::sync::Mutex;

    #[derive(Default)]
    struct MockHttp {
        requests: Mutex<Vec<HttpRequest>>,
        responses: Mutex<Vec<CoreResult<HttpResponse>>>,
    }

    impl MockHttp {
        fn push_json(&self, status: u16, value: Value) {
            self.responses.lock().unwrap().push(Ok(HttpResponse {
                status,
                body: serde_json::to_vec(&value).unwrap(),
                headers: Vec::new(),
            }));
        }
        fn push_raw(&self, status: u16, body: &str) {
            self.responses.lock().unwrap().push(Ok(HttpResponse {
                status,
                body: body.as_bytes().to_vec(),
                headers: Vec::new(),
            }));
        }
        fn push_err(&self, err: CoreError) {
            self.responses.lock().unwrap().push(Err(err));
        }
        fn last_request(&self) -> HttpRequest {
            self.requests.lock().unwrap().last().cloned().unwrap()
        }
    }

    #[async_trait]
    impl HttpTransport for MockHttp {
        async fn send(&self, request: HttpRequest) -> CoreResult<HttpResponse> {
            self.requests.lock().unwrap().push(request);
            let mut responses = self.responses.lock().unwrap();
            if responses.is_empty() {
                return Err(CoreError::Http("no mock response".to_string()));
            }
            responses.remove(0)
        }
    }

    fn opts(source: &str, now: u64) -> AdapterOptions {
        AdapterOptions::new(source).with_now_ts(now)
    }

    #[test]
    fn decimal_and_timestamp_parsers_are_strict() {
        assert_eq!(
            parse_decimal_to_wad(&Value::String("2.5".to_string()), "p").unwrap(),
            2_500_000_000_000_000_000
        );
        assert_eq!(
            parse_decimal_to_wad(&Value::String("0.000000000000000001".to_string()), "p").unwrap(),
            1
        );
        assert_eq!(
            parse_decimal_to_wad(
                &Value::Number(serde_json::Number::from_f64(1.25).unwrap()),
                "p"
            )
            .unwrap(),
            1_250_000_000_000_000_000
        );
        for bad in ["-1", "NaN", "Infinity", "1e3", "1.", ".5", "", "abc"] {
            assert!(
                parse_decimal_to_wad(&Value::String(bad.to_string()), "p").is_err(),
                "expected reject for {bad:?}"
            );
        }
        assert!(parse_positive_decimal_to_wad(&Value::String("0".to_string()), "p").is_err());
        assert_eq!(
            parse_uint_string(&Value::String("123".to_string()), "u").unwrap(),
            123
        );
        assert_eq!(
            parse_timestamp_ms_to_sec(&Value::String("1700000000000".to_string()), "t").unwrap(),
            1_700_000_000
        );
        assert!(parse_timestamp_ms_to_sec(&Value::String("0".to_string()), "t").is_err());
        assert!(parse_timestamp_sec(&Value::String("4294967296".to_string()), "t").is_err());
        assert_eq!(
            scale_int_to_wad(250, -2, "x").unwrap(),
            2_500_000_000_000_000_000
        );
        assert_eq!(
            scale_int_to_wad(2, -2, "x").unwrap(),
            20_000_000_000_000_000
        );
    }

    #[tokio::test]
    async fn pyth_hermes_adapter_parses_price_and_sets_bearer() {
        let http = Arc::new(MockHttp::default());
        let price_id = DEFAULT_PYTH_TON_PRICE_ID;
        let hex = price_id.trim_start_matches("0x");
        http.push_json(
            200,
            serde_json::json!({
                "parsed": [{
                    "id": hex,
                    "price": {
                        "price": "250000000",
                        "conf": "5000000",
                        "expo": -8,
                        "publish_time": 1700000000u64
                    }
                }]
            }),
        );
        let adapter = PythHermesAdapter::new(
            http.clone(),
            opts("pyth-ton-usd", 1_700_000_010),
            price_id,
            None,
            Some("secret-key".to_string()),
        )
        .unwrap();
        let quote = adapter.fetch_quote().await.unwrap();
        assert_eq!(quote.price_wad, 2_500_000_000_000_000_000);
        assert_eq!(quote.sigma_wad, 50_000_000_000_000_000);
        assert_eq!(quote.sample_ts, 1_700_000_000);
        let req = http.last_request();
        assert!(req
            .url
            .starts_with("https://hermes.pyth.network/v2/updates/price/latest?ids[]=0x"));
        assert!(req
            .headers
            .iter()
            .any(|(k, v)| k == "Authorization" && v == "Bearer secret-key"));
    }

    #[tokio::test]
    async fn pyth_adapter_rejects_negative_zero_and_missing_id() {
        let http = Arc::new(MockHttp::default());
        let price_id = DEFAULT_PYTH_USDT_PRICE_ID;
        let hex = price_id.trim_start_matches("0x");
        let bad_price = |p: &str| {
            serde_json::json!({
                "parsed": [{"id": hex, "price": {"price": p, "conf": "1", "expo": -8, "publish_time": 1700000000u64}}]
            })
        };
        http.push_json(200, bad_price("-100"));
        http.push_json(200, bad_price("0"));
        http.push_json(200, serde_json::json!({"parsed": [{"id": "00", "price": {"price": "1", "conf": "1", "expo": -8, "publish_time": 1700000000u64}}]}));
        let adapter = PythHermesAdapter::new(
            http.clone(),
            opts("pyth-usdt-usd", 1_700_000_010),
            price_id,
            None,
            None,
        )
        .unwrap();
        assert!(adapter.fetch_quote().await.is_err());
        assert!(adapter.fetch_quote().await.is_err());
        assert!(adapter.fetch_quote().await.is_err());
    }

    #[tokio::test]
    async fn binance_and_okx_adapters_parse_and_validate_symbols() {
        let http = Arc::new(MockHttp::default());
        http.push_json(
            200,
            serde_json::json!({
                "symbol": "TONUSDT",
                "lastPrice": "2.50000000",
                "closeTime": 1700000000000u64
            }),
        );
        let binance = BinanceAdapter::new(
            http.clone(),
            opts("binance-ton-usd", 1_700_000_010),
            "TONUSDT",
            None,
            BinancePriceField::LastPrice,
        )
        .unwrap();
        let q = binance.fetch_quote().await.unwrap();
        assert_eq!(q.price_wad, 2_500_000_000_000_000_000);
        assert_eq!(q.sample_ts, 1_700_000_000);
        assert!(q.sigma_wad == 0);
        assert_eq!(
            http.last_request().url,
            "https://api.binance.com/api/v3/ticker/24hr?symbol=TONUSDT"
        );
        // symbol mismatch
        http.push_json(200, serde_json::json!({"symbol": "BTCUSDT", "lastPrice": "1", "closeTime": 1700000000000u64}));
        assert!(binance.fetch_quote().await.is_err());
        // stale
        http.push_json(200, serde_json::json!({"symbol": "TONUSDT", "lastPrice": "1", "closeTime": 1600000000000u64}));
        assert!(binance.fetch_quote().await.is_err());

        http.push_json(
            200,
            serde_json::json!({
                "code": "0",
                "data": [{"instId": "TON-USDT", "last": "2.49", "ts": "1700000000000"}]
            }),
        );
        let okx = OkxAdapter::new(
            http.clone(),
            opts("okx-ton-usd", 1_700_000_010),
            "TON-USDT",
            None,
        )
        .unwrap();
        let q = okx.fetch_quote().await.unwrap();
        assert_eq!(q.price_wad, 2_490_000_000_000_000_000);
        // bad OKX code
        http.push_json(200, serde_json::json!({"code": "50001", "data": []}));
        assert!(okx.fetch_quote().await.is_err());
        assert!(OkxAdapter::new(http.clone(), opts("x", 1), "bad", None).is_err());
        assert!(BinanceAdapter::new(
            http.clone(),
            opts("x", 1),
            "BAD SYMBOL",
            None,
            BinancePriceField::LastPrice
        )
        .is_err());
    }

    #[tokio::test]
    async fn stonfi_and_dedust_adapters_compute_ratio_and_respect_order() {
        let http = Arc::new(MockHttp::default());
        let ton = "EQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAM9c";
        let usdt = "EQCxE6mUtQJKFnGfaROTKOt1lZbDiiX1kCixRv7Nw2Id_sDs";
        http.push_json(
            200,
            serde_json::json!({
                "pool_list": [
                    {"address": "p0", "is_locked": true, "token0_address": ton, "token1_address": usdt, "reserve0": "1", "reserve1": "1"},
                    {"address": "p1", "token0_address": usdt, "token1_address": ton, "reserve0": "2500000000", "reserve1": "1000000000000", "timestamp": 1700000000u64}
                ]
            }),
        );
        let ston = StonFiSpotAdapter::new(
            http.clone(),
            opts("stonfi-ton-usd", 1_700_000_010),
            ton,
            usdt,
            9,
            6,
            None,
            None,
        )
        .unwrap();
        let q = ston.fetch_quote().await.unwrap();
        // reserveQuote=2.5e9 (USDT 6dec), reserveBase=1e12 (TON 9dec) => 2.5e9*1e9*1e18/(1e12*1e6) = 2.5e18
        assert_eq!(q.price_wad, 2_500_000_000_000_000_000);
        assert_eq!(q.sample_ts, 1_700_000_000);

        http.push_json(
            200,
            serde_json::json!([
                {
                    "address": "dedust-pool",
                    "assets": [{"type": "native"}, {"type": "jetton", "address": usdt}],
                    "reserves": ["1000000000000", "2500000000"]
                }
            ]),
        );
        let dedust = DeDustSpotAdapter::new(
            http.clone(),
            opts("dedust-ton-usd", 1_700_000_010),
            DeDustAssetRef::Native,
            DeDustAssetRef::Jetton {
                address: usdt.to_string(),
            },
            9,
            6,
            Some("dedust-pool"),
            None,
        )
        .unwrap();
        let q = dedust.fetch_quote().await.unwrap();
        assert_eq!(q.price_wad, 2_500_000_000_000_000_000);
        // No timestamp => uses observation clock
        assert_eq!(q.sample_ts, 1_700_000_010);
    }

    #[tokio::test]
    async fn tonstakers_adapter_and_product_adapter() {
        let http = Arc::new(MockHttp::default());
        http.push_json(
            200,
            serde_json::json!({
                "status": 0,
                "data": {
                    "staking_data": {"tsTONPrice": "1.05"},
                    "fetched_at": {"staking_data": 1700000000u64}
                }
            }),
        );
        // ProductPriceAdapter re-fetches its children; queue another response.
        http.push_json(
            200,
            serde_json::json!({
                "status": 0,
                "data": {
                    "staking_data": {"tsTONPrice": "1.05"},
                    "fetched_at": {"staking_data": 1700000000u64}
                }
            }),
        );
        let tston = Arc::new(
            TonstakersAdapter::new(
                http.clone(),
                opts("tonstakers-tston-ton", 1_700_000_010),
                None,
            )
            .unwrap(),
        );
        let q = tston.fetch_quote().await.unwrap();
        assert_eq!(q.price_wad, 1_050_000_000_000_000_000);
        // Product with a fixed TON/USD quote adapter.
        struct FixedQuote {
            id: String,
            price: u128,
            ts: u32,
        }
        #[async_trait]
        impl PriceSourceAdapter for FixedQuote {
            fn source_id(&self) -> &str {
                &self.id
            }
            async fn fetch_quote(&self) -> CoreResult<PriceQuote> {
                Ok(PriceQuote {
                    source_id: self.id.clone(),
                    price_wad: self.price,
                    sigma_wad: 0,
                    sample_ts: self.ts,
                })
            }
        }
        let ton = Arc::new(FixedQuote {
            id: "ton".to_string(),
            price: 2_500_000_000_000_000_000,
            ts: 1_700_000_000,
        });
        let product = ProductPriceAdapter::new(
            "tonstakers-x-ton",
            tston.clone(),
            ton,
            opts("unused", 1_700_000_010),
        )
        .unwrap();
        let q = product.fetch_quote().await.unwrap();
        assert_eq!(q.price_wad, 2_625_000_000_000_000_000);
        assert_eq!(q.sample_ts, 1_700_000_000);
        assert_eq!(q.source_id, "tonstakers-x-ton");
    }

    #[tokio::test]
    async fn adapters_reject_http_errors_oversize_and_future_quotes() {
        let http = Arc::new(MockHttp::default());
        http.push_json(500, serde_json::json!({"error": "boom"}));
        let adapter = BinanceAdapter::new(
            http.clone(),
            opts("binance-ton-usd", 1_700_000_010),
            "TONUSDT",
            None,
            BinancePriceField::LastPrice,
        )
        .unwrap();
        assert!(adapter.fetch_quote().await.is_err());
        // Future timestamp beyond skew
        http.push_json(
            200,
            serde_json::json!({"symbol": "TONUSDT", "lastPrice": "2", "closeTime": 1700000020000u64}),
        );
        assert!(adapter.fetch_quote().await.is_err());
        // Oversized response
        http.push_raw(200, &"x".repeat(64));
        let small = BinanceAdapter::new(
            http.clone(),
            opts("binance-ton-usd", 1_700_000_010).with_max_response_bytes(16),
            "TONUSDT",
            None,
            BinancePriceField::LastPrice,
        )
        .unwrap();
        assert!(small.fetch_quote().await.is_err());
        // Transport error
        http.push_err(CoreError::Timeout("timed out".to_string()));
        assert!(adapter.fetch_quote().await.is_err());
    }

    #[tokio::test]
    async fn collect_quotes_captures_individual_failures() {
        struct Failing;
        #[async_trait]
        impl PriceSourceAdapter for Failing {
            fn source_id(&self) -> &str {
                "failing"
            }
            async fn fetch_quote(&self) -> CoreResult<PriceQuote> {
                Err(CoreError::Http("HTTP status 503".to_string()))
            }
        }
        struct Good;
        #[async_trait]
        impl PriceSourceAdapter for Good {
            fn source_id(&self) -> &str {
                "good"
            }
            async fn fetch_quote(&self) -> CoreResult<PriceQuote> {
                Ok(PriceQuote {
                    source_id: "wrong".to_string(),
                    price_wad: WAD,
                    sigma_wad: 0,
                    sample_ts: 1,
                })
            }
        }
        let adapters: Vec<Arc<dyn PriceSourceAdapter>> = vec![Arc::new(Failing), Arc::new(Good)];
        let col = collect_quotes(&adapters).await;
        assert_eq!(col.quotes.len(), 1);
        assert_eq!(col.quotes[0].source_id, "good");
        assert_eq!(col.failures.len(), 1);
        assert_eq!(col.failures[0].source_id, "failing");
    }
    #[tokio::test]
    async fn stonfi_selects_deepest_constant_product_pool_and_excludes_stableswap_by_default() {
        let http = Arc::new(MockHttp::default());
        let ton = "EQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAM9c";
        let usdt = "EQCxE6mUtQJKFnGfaROTKOt1lZbDiiX1kCixRv7Nw2Id_sDs";
        // Candidate order deliberately puts a shallow constant-product pool and
        // a deep stableswap pool before the deepest constant-product pool.
        http.push_json(
            200,
            serde_json::json!({
                "pool_list": [
                    {
                        "address": "shallow-cp",
                        "token0_address": ton,
                        "token1_address": usdt,
                        "reserve0": "100000000000",
                        "reserve1": "100000000",
                        "lp_total_supply_usd": "100.0",
                        "tags": ["pool:type:constant_product"]
                    },
                    {
                        "address": "deep-stable",
                        "token0_address": ton,
                        "token1_address": usdt,
                        "reserve0": "5000000000000",
                        "reserve1": "5000000000000",
                        "lp_total_supply_usd": "9999999.0",
                        "tags": ["pool:type:weighted_stableswap"]
                    },
                    {
                        "address": "deep-cp",
                        "token0_address": usdt,
                        "token1_address": ton,
                        "reserve0": "2500000000",
                        "reserve1": "1000000000000",
                        "lp_total_supply_usd": "2500000.5",
                        "tags": ["pool:type:constant_product"]
                    }
                ]
            }),
        );
        let ston = StonFiSpotAdapter::new(
            http.clone(),
            opts("stonfi-ton-usd", 1_700_000_010),
            ton,
            usdt,
            9,
            6,
            None,
            None,
        )
        .unwrap();
        let q = ston.fetch_quote().await.unwrap();
        // deep-cp: 2500 USDT (6dec) / 1000 TON (9dec) => 2.5 USD.
        assert_eq!(q.price_wad, 2_500_000_000_000_000_000);

        // Geometric reserve depth fallback when lp_total_supply_usd is absent.
        http.push_json(
            200,
            serde_json::json!({
                "pool_list": [
                    {"address": "small", "token0_address": ton, "token1_address": usdt, "reserve0": "1000", "reserve1": "1000"},
                    {"address": "big", "token0_address": ton, "token1_address": usdt, "reserve0": "1000000000000", "reserve1": "2500000000"}
                ]
            }),
        );
        let q2 = ston.fetch_quote().await.unwrap();
        assert_eq!(q2.price_wad, 2_500_000_000_000_000_000);

        // Explicit opt-in allows stableswap selection by USD TVL.
        http.push_json(
            200,
            serde_json::json!({
                "pool_list": [
                    {"address": "cp", "token0_address": ton, "token1_address": usdt, "reserve0": "1000000000000", "reserve1": "1000000000", "lp_total_supply_usd": "10.0", "pool_type": "constant_product"},
                    {"address": "st", "token0_address": ton, "token1_address": usdt, "reserve0": "1000000000000", "reserve1": "2000000000", "lp_total_supply_usd": "1000.0", "pool_type": "stableswap"}
                ]
            }),
        );
        let stable_opt_in = StonFiSpotAdapter::new(
            http.clone(),
            opts("stonfi-ton-usd", 1_700_000_010),
            ton,
            usdt,
            9,
            6,
            None,
            None,
        )
        .unwrap()
        .with_allow_stableswap(true);
        let q3 = stable_opt_in.fetch_quote().await.unwrap();
        assert_eq!(q3.price_wad, 2_000_000_000_000_000_000);

        // Pinned pool address bypasses stableswap exclusion.
        http.push_json(
            200,
            serde_json::json!({
                "pool_list": [
                    {"address": "st-pinned", "token0_address": ton, "token1_address": usdt, "reserve0": "1000000000000", "reserve1": "2000000000", "tags": ["pool:type:stableswap"]}
                ]
            }),
        );
        let pinned = StonFiSpotAdapter::new(
            http.clone(),
            opts("stonfi-ton-usd", 1_700_000_010),
            ton,
            usdt,
            9,
            6,
            Some("st-pinned"),
            None,
        )
        .unwrap();
        assert_eq!(
            pinned.fetch_quote().await.unwrap().price_wad,
            2_000_000_000_000_000_000
        );
    }

    #[tokio::test]
    async fn m4_stonfi_skips_zero_reserve_and_mismatched_pair_before_scoring() {
        let http = Arc::new(MockHttp::default());
        let ton = "EQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAM9c";
        let usdt = "EQCxE6mUtQJKFnGfaROTKOt1lZbDiiX1kCixRv7Nw2Id_sDs";
        let other = "EQC98_qAmNEptUtPc7W6xdHh_ZHrBUFpw5Ft_IzNU20QAJav";
        http.push_json(
            200,
            serde_json::json!({
                "pool_list": [
                    {"address": "zero-huge", "token0_address": ton, "token1_address": usdt, "reserve0": "0", "reserve1": "5000000000", "lp_total_supply_usd": "99999999.0"},
                    {"address": "wrong-pair-huge", "token0_address": ton, "token1_address": other, "reserve0": "1000000000000", "reserve1": "5000000000", "lp_total_supply_usd": "88888888.0"},
                    {"address": "valid-low-tvl", "token0_address": ton, "token1_address": usdt, "reserve0": "1000000000000", "reserve1": "2500000000", "lp_total_supply_usd": "1000.0"}
                ]
            }),
        );
        let ston = StonFiSpotAdapter::new(
            http.clone(),
            opts("stonfi-ton-usd", 1_700_000_010),
            ton,
            usdt,
            9,
            6,
            None,
            None,
        )
        .unwrap();
        assert_eq!(
            ston.fetch_quote().await.unwrap().price_wad,
            2_500_000_000_000_000_000
        );

        // No valid unpinned candidates -> explicit error.
        http.push_json(
            200,
            serde_json::json!({
                "pool_list": [
                    {"address": "zero", "token0_address": ton, "token1_address": usdt, "reserve0": "1000", "reserve1": "0", "lp_total_supply_usd": "10000.0"},
                    {"address": "wrong", "token0_address": ton, "token1_address": other, "reserve0": "1000", "reserve1": "2000", "lp_total_supply_usd": "10000.0"}
                ]
            }),
        );
        let err = ston.fetch_quote().await.unwrap_err();
        assert!(err.to_string().contains("no matching STON.fi pool"), "{err}");

        // Pinned mismatched pool still validates token order directly.
        http.push_json(
            200,
            serde_json::json!({
                "pool_list": [
                    {"address": "pinned-bad", "token0_address": ton, "token1_address": other, "reserve0": "1000000000000", "reserve1": "2500000000"}
                ]
            }),
        );
        let pinned = StonFiSpotAdapter::new(
            http,
            opts("stonfi-ton-usd", 1_700_000_010),
            ton,
            usdt,
            9,
            6,
            Some("pinned-bad"),
            None,
        )
        .unwrap();
        let err = pinned.fetch_quote().await.unwrap_err();
        assert!(err.to_string().contains("token order"), "{err}");
    }

    #[tokio::test]
    async fn m5_dedust_skips_malformed_first_and_selects_deepest_by_u256_product() {
        let http = Arc::new(MockHttp::default());
        let usdt = "EQCxE6mUtQJKFnGfaROTKOt1lZbDiiX1kCixRv7Nw2Id_sDs";
        http.push_json(
            200,
            serde_json::json!([
                {
                    "address": "malformed-first",
                    "assets": [{"type": "native"}, {"type": "jetton", "address": usdt}],
                    "reserves": ["not-a-number", "1000"]
                },
                {
                    "address": "zero-reserve",
                    "assets": [{"type": "native"}, {"type": "jetton", "address": usdt}],
                    "reserves": ["0", "999999999"]
                },
                {
                    "address": "overflow-u128",
                    "assets": [{"type": "native"}, {"type": "jetton", "address": usdt}],
                    "reserves": ["340282366920938463463374607431768211456", "1000"]
                },
                {
                    "address": "shallow-valid",
                    "assets": [{"type": "native"}, {"type": "jetton", "address": usdt}],
                    "reserves": ["1000000000000", "1000000000"]
                },
                {
                    "address": "deep-valid",
                    "assets": [{"type": "native"}, {"type": "jetton", "address": usdt}],
                    "reserves": ["5000000000000", "15000000000"]
                }
            ]),
        );
        let adapter = DeDustSpotAdapter::new(
            http.clone(),
            opts("dedust-ton-usd", 1_700_000_010),
            DeDustAssetRef::Native,
            DeDustAssetRef::Jetton {
                address: usdt.to_string(),
            },
            9,
            6,
            None,
            None,
        )
        .unwrap();
        assert_eq!(
            adapter.fetch_quote().await.unwrap().price_wad,
            3_000_000_000_000_000_000
        );

        // Pinned malformed pool still validates directly.
        http.push_json(
            200,
            serde_json::json!([
                {
                    "address": "pinned-malformed",
                    "assets": [{"type": "native"}, {"type": "jetton", "address": usdt}],
                    "reserves": ["bad", "1000"]
                }
            ]),
        );
        let pinned = DeDustSpotAdapter::new(
            http,
            opts("dedust-ton-usd", 1_700_000_010),
            DeDustAssetRef::Native,
            DeDustAssetRef::Jetton {
                address: usdt.to_string(),
            },
            9,
            6,
            Some("pinned-malformed"),
            None,
        )
        .unwrap();
        assert!(pinned.fetch_quote().await.is_err());
    }

    #[tokio::test]
    async fn dedust_catalog_uses_dedicated_bounded_cap_path() {
        let http = Arc::new(MockHttp::default());
        let usdt = "EQCxE6mUtQJKFnGfaROTKOt1lZbDiiX1kCixRv7Nw2Id_sDs";
        http.push_json(
            200,
            serde_json::json!([
                {
                    "address": "dedust-pool",
                    "assets": [{"type": "native"}, {"type": "jetton", "address": usdt}],
                    "reserves": ["1000000000000", "2500000000"]
                }
            ]),
        );
        let adapter = DeDustSpotAdapter::new(
            http.clone(),
            opts("dedust-ton-usd", 1_700_000_010),
            DeDustAssetRef::Native,
            DeDustAssetRef::Jetton {
                address: usdt.to_string(),
            },
            9,
            6,
            Some("dedust-pool"),
            None,
        )
        .unwrap();
        let q = adapter.fetch_quote().await.unwrap();
        assert_eq!(q.price_wad, 2_500_000_000_000_000_000);
        let req = http.last_request();
        assert!(req.dedust_pools_catalog);
        assert_eq!(req.max_response_bytes, DEDUST_MAX_RESPONSE_BYTES);
        assert_eq!(req.max_response_bytes, DEDUST_POOLS_MAX_RESPONSE_BYTES);

        // Explicit smaller caller cap is still honored on the catalog path.
        http.push_json(
            200,
            serde_json::json!([
                {
                    "address": "dedust-pool",
                    "assets": [{"type": "native"}, {"type": "jetton", "address": usdt}],
                    "reserves": ["1000000000000", "2500000000"]
                }
            ]),
        );
        let small = DeDustSpotAdapter::new(
            http.clone(),
            opts("dedust-ton-usd", 1_700_000_010).with_max_response_bytes(1024),
            DeDustAssetRef::Native,
            DeDustAssetRef::Jetton {
                address: usdt.to_string(),
            },
            9,
            6,
            Some("dedust-pool"),
            None,
        )
        .unwrap();
        small.fetch_quote().await.unwrap();
        let req = http.last_request();
        assert!(req.dedust_pools_catalog);
        assert_eq!(req.max_response_bytes, 1024);
    }

    #[test]
    fn usdt_symbol_helpers_classify_inversion_and_quote_currency() {
        assert!(is_inverted_usdt_symbol("USDCUSDT"));
        assert!(is_inverted_usdt_symbol("  usdcusdt "));
        assert!(is_inverted_usdt_symbol("FDUSDUSDT"));
        assert!(is_inverted_usdt_symbol("TUSDUSDT"));
        assert!(is_inverted_usdt_symbol("DAIUSDT"));
        assert!(is_inverted_usdt_symbol("USDPUSDT"));
        assert!(!is_inverted_usdt_symbol("TONUSDT"));
        assert!(!is_inverted_usdt_symbol("BTCUSDT"));
        assert!(!is_inverted_usdt_symbol("XXXUSDT"));
        assert!(!is_inverted_usdt_symbol("USDT"));
        assert!(!is_inverted_usdt_symbol("USDTUSDC"));
        assert!(!is_inverted_usdt_symbol("USDTUSD"));
        assert!(!is_inverted_usdt_symbol("TONUSD"));
        assert!(is_usdt_quoted_symbol("GRAMUSDT"));
        assert!(is_usdt_quoted_symbol("usdcusdt"));
        assert!(!is_usdt_quoted_symbol("TONUSD"));
        assert!(is_usdt_quoted_inst_id("GRAM-USDT"));
        assert!(!is_usdt_quoted_inst_id("USDT-USDC"));
    }

    #[tokio::test]
    async fn binance_adapter_inverts_prices_and_carries_quote_currency() {
        let http = Arc::new(MockHttp::default());
        http.push_json(
            200,
            serde_json::json!({
                "symbol": "USDCUSDT",
                "lastPrice": "2.0",
                "closeTime": 1700000000000u64
            }),
        );
        let adapter = BinanceAdapter::new(
            http.clone(),
            opts("binance-usdt-usd", 1_700_000_010),
            "USDCUSDT",
            None,
            BinancePriceField::LastPrice,
        )
        .unwrap()
        .with_invert(true)
        .with_quote_currency(QuoteCurrency::Usdt);
        assert_eq!(adapter.quote_currency(), QuoteCurrency::Usdt);
        let q = adapter.fetch_quote().await.unwrap();
        assert_eq!(q.price_wad, 500_000_000_000_000_000);
        // Tiny inverted result (WAD^2 / raw floors to zero) is rejected.
        http.push_json(
            200,
            serde_json::json!({
                "symbol": "USDCUSDT",
                "lastPrice": "2000000000000000000",
                "closeTime": 1700000000000u64
            }),
        );
        let err = adapter.fetch_quote().await.unwrap_err();
        assert!(err.to_string().contains("inverted price is zero"), "{err}");
        // Non-inverted default keeps the raw price and defaults to USD quote.
        http.push_json(
            200,
            serde_json::json!({
                "symbol": "USDCUSDT",
                "lastPrice": "2.0",
                "closeTime": 1700000000000u64
            }),
        );
        let plain = BinanceAdapter::new(
            http.clone(),
            opts("binance-usdt-usd", 1_700_000_010),
            "USDCUSDT",
            None,
            BinancePriceField::LastPrice,
        )
        .unwrap();
        assert_eq!(plain.quote_currency(), QuoteCurrency::Usd);
        assert_eq!(
            plain.fetch_quote().await.unwrap().price_wad,
            2_000_000_000_000_000_000
        );
    }

    #[tokio::test]
    async fn adapters_default_to_usd_quote_and_product_propagates_any_usdt_leg() {
        let http = Arc::new(MockHttp::default());
        let okx = OkxAdapter::new(
            http.clone(),
            opts("okx", 1_700_000_010),
            "TON-USDT",
            None,
        )
        .unwrap();
        assert_eq!(okx.quote_currency(), QuoteCurrency::Usd);
        let okx_usdt = OkxAdapter::new(
            http.clone(),
            opts("okx", 1_700_000_010),
            "TON-USDT",
            None,
        )
        .unwrap()
        .with_quote_currency(QuoteCurrency::Usdt);
        assert_eq!(okx_usdt.quote_currency(), QuoteCurrency::Usdt);

        struct FixedCurrency(QuoteCurrency);
        #[async_trait]
        impl PriceSourceAdapter for FixedCurrency {
            fn source_id(&self) -> &str {
                "fixed"
            }
            fn quote_currency(&self) -> QuoteCurrency {
                self.0
            }
            async fn fetch_quote(&self) -> CoreResult<PriceQuote> {
                Ok(PriceQuote {
                    source_id: "fixed".to_string(),
                    price_wad: WAD,
                    sigma_wad: 0,
                    sample_ts: 1_700_000_000,
                })
            }
        }
        let mk = |currency: QuoteCurrency| -> Arc<dyn PriceSourceAdapter> {
            Arc::new(FixedCurrency(currency))
        };
        let usd_leg = mk(QuoteCurrency::Usd);
        let usdt_leg = mk(QuoteCurrency::Usdt);
        let p_uu = ProductPriceAdapter::new(
            "p-uu",
            usd_leg.clone(),
            usd_leg.clone(),
            opts("p-uu", 1_700_000_010),
        )
        .unwrap();
        assert_eq!(p_uu.quote_currency(), QuoteCurrency::Usd);
        let p_tu = ProductPriceAdapter::new(
            "p-tu",
            usdt_leg.clone(),
            usd_leg.clone(),
            opts("p-tu", 1_700_000_010),
        )
        .unwrap();
        assert_eq!(p_tu.quote_currency(), QuoteCurrency::Usdt);
        let p_ut = ProductPriceAdapter::new(
            "p-ut",
            usd_leg,
            usdt_leg,
            opts("p-ut", 1_700_000_010),
        )
        .unwrap();
        assert_eq!(p_ut.quote_currency(), QuoteCurrency::Usdt);
    }

    #[tokio::test]
    async fn kraken_adapter_parses_exact_and_canonical_single_result_keys() {
        let http = Arc::new(MockHttp::default());
        http.push_json(
            200,
            serde_json::json!({
                "error": [],
                "result": {
                    "USDTUSD": {"c": ["1.0002", "1.0001"]}
                }
            }),
        );
        let adapter = KrakenAdapter::new(
            http.clone(),
            opts("kraken-usdt-usd", 1_700_000_010),
            "usdtusd",
            None,
        )
        .unwrap();
        let q = adapter.fetch_quote().await.unwrap();
        assert_eq!(q.price_wad, 1_000_200_000_000_000_000);
        assert_eq!(q.sample_ts, 1_700_000_010);
        assert_eq!(
            http.last_request().url,
            "https://api.kraken.com/0/public/Ticker?pair=USDTUSD"
        );
        // Kraken may return the canonical key (e.g. USDTZUSD) with one entry.
        http.push_json(
            200,
            serde_json::json!({
                "error": [],
                "result": {
                    "USDTZUSD": {"c": ["0.9998", "0.9999"]}
                }
            }),
        );
        let q2 = adapter.fetch_quote().await.unwrap();
        assert_eq!(q2.price_wad, 999_800_000_000_000_000);
        // Non-empty error array rejected.
        http.push_json(
            200,
            serde_json::json!({"error": ["EGeneral:Invalid arguments"], "result": {}}),
        );
        assert!(adapter.fetch_quote().await.is_err());
        // Missing / non-array error rejected.
        http.push_json(200, serde_json::json!({"result": {}}));
        assert!(adapter.fetch_quote().await.is_err());
        http.push_json(200, serde_json::json!({"error": "oops", "result": {}}));
        assert!(adapter.fetch_quote().await.is_err());
        // Ambiguous result without an exact key is rejected; empty rejected.
        http.push_json(
            200,
            serde_json::json!({
                "error": [],
                "result": {
                    "XXBTZUSD": {"c": ["1"]},
                    "USDTZUSD": {"c": ["1"]}
                }
            }),
        );
        assert!(adapter.fetch_quote().await.is_err());
        http.push_json(200, serde_json::json!({"error": [], "result": {}}));
        assert!(adapter.fetch_quote().await.is_err());
        // Missing / malformed c[0] rejected.
        http.push_json(
            200,
            serde_json::json!({"error": [], "result": {"USDTUSD": {"c": []}}}),
        );
        assert!(adapter.fetch_quote().await.is_err());
        // HTTPS base URL and pair validation.
        assert!(KrakenAdapter::new(
            http.clone(),
            opts("kraken-usdt-usd", 1_700_000_010),
            "USDTUSD",
            Some("http://api.kraken.com"),
        )
        .is_err());
        assert!(KrakenAdapter::new(
            http,
            opts("kraken-usdt-usd", 1_700_000_010),
            "usdt/usd",
            None,
        )
        .is_err());
    }

    #[test]
    fn rfc3339_utc_parser_is_strict_and_handles_fractional_seconds() {
        assert_eq!(
            parse_rfc3339_utc_sec(
                &Value::String("2023-11-14T22:13:30Z".to_string()),
                "t"
            )
            .unwrap(),
            1_700_000_010
        );
        assert_eq!(
            parse_rfc3339_utc_sec(
                &Value::String("2023-11-14T22:13:30.123456Z".to_string()),
                "t"
            )
            .unwrap(),
            1_700_000_010
        );
        assert_eq!(
            parse_rfc3339_utc_sec(&Value::String("2024-02-29T00:00:00Z".to_string()), "t")
                .unwrap(),
            1_709_164_800
        );
        for bad in [
            "2023-02-29T00:00:00Z",
            "2023-13-01T00:00:00Z",
            "2023-11-14T24:00:00Z",
            "2023-11-14T22:13:30",
            "2023-11-14T22:13:30+00:00",
            "2023-11-14T22:13:30.Z",
            "0000-01-01T00:00:00Z",
            "not-a-date",
            "",
        ] {
            assert!(
                parse_rfc3339_utc_sec(&Value::String(bad.to_string()), "t").is_err(),
                "expected reject for {bad:?}"
            );
        }
        assert!(parse_rfc3339_utc_sec(&Value::Number(1_700_000_010u64.into()), "t").is_err());
    }

    #[tokio::test]
    async fn coinbase_adapter_parses_price_time_and_validates_config() {
        let http = Arc::new(MockHttp::default());
        http.push_json(
            200,
            serde_json::json!({
                "price": "1.0002",
                "bid": "1.0001",
                "time": "2023-11-14T22:13:28Z"
            }),
        );
        let adapter = CoinbaseAdapter::new(
            http.clone(),
            opts("coinbase-usdt-usd", 1_700_000_010),
            "usdt-usd",
            None,
        )
        .unwrap();
        assert_eq!(adapter.quote_currency(), QuoteCurrency::Usd);
        let q = adapter.fetch_quote().await.unwrap();
        assert_eq!(q.price_wad, 1_000_200_000_000_000_000);
        assert_eq!(q.sample_ts, 1_700_000_008);
        assert_eq!(q.sigma_wad, 0);
        assert_eq!(
            http.last_request().url,
            "https://api.exchange.coinbase.com/products/USDT-USD/ticker"
        );
        // Missing time falls back to the observation clock.
        http.push_json(200, serde_json::json!({"price": "1.0"}));
        assert_eq!(adapter.fetch_quote().await.unwrap().sample_ts, 1_700_000_010);
        // Malformed present time and malformed/zero prices are rejected.
        http.push_json(200, serde_json::json!({"price": "1.0", "time": "bad"}));
        assert!(adapter.fetch_quote().await.is_err());
        http.push_json(
            200,
            serde_json::json!({"price": "0", "time": "2023-11-14T22:13:28Z"}),
        );
        assert!(adapter.fetch_quote().await.is_err());
        http.push_json(200, serde_json::json!({"time": "2023-11-14T22:13:28Z"}));
        assert!(adapter.fetch_quote().await.is_err());
        // Invalid product ids and non-HTTPS / query-injected base URLs rejected.
        assert!(CoinbaseAdapter::new(http.clone(), opts("x", 1), "USDTUSD", None).is_err());
        assert!(
            CoinbaseAdapter::new(http.clone(), opts("x", 1), "USDT-USD-EXTRA", None).is_err()
        );
        assert!(CoinbaseAdapter::new(
            http.clone(),
            opts("x", 1),
            "USDT-USD",
            Some("http://api.exchange.coinbase.com")
        )
        .is_err());
        assert!(CoinbaseAdapter::new(
            http,
            opts("x", 1),
            "USDT-USD",
            Some("https://api.exchange.coinbase.com?x=1")
        )
        .is_err());
    }

    #[tokio::test]
    async fn collapse_correlated_usdc_crosses_collapses_only_on_depeg_signature() {
        struct CurrencyAdapter {
            id: String,
            currency: QuoteCurrency,
        }
        #[async_trait]
        impl PriceSourceAdapter for CurrencyAdapter {
            fn source_id(&self) -> &str {
                &self.id
            }
            fn quote_currency(&self) -> QuoteCurrency {
                self.currency
            }
            async fn fetch_quote(&self) -> CoreResult<PriceQuote> {
                Err(CoreError::invalid("unused"))
            }
        }
        let mk_adapter = |id: &str, currency: QuoteCurrency| -> Arc<dyn PriceSourceAdapter> {
            Arc::new(CurrencyAdapter {
                id: id.to_string(),
                currency,
            })
        };
        let adapters = vec![
            mk_adapter("pyth", QuoteCurrency::Usd),
            mk_adapter("kraken", QuoteCurrency::Usd),
            mk_adapter("coinbase", QuoteCurrency::Usd),
            mk_adapter("binance", QuoteCurrency::Usdc),
            mk_adapter("okx", QuoteCurrency::Usdc),
        ];
        let mk = |id: &str, price: u128, sigma: u128, ts: u32| PriceQuote {
            source_id: id.to_string(),
            price_wad: price,
            sigma_wad: sigma,
            sample_ts: ts,
        };
        let floor = 1_000_000_000_000_000u128;
        // USDC depeg to $0.87: true-USD anchors at 1.00, USDC crosses at 1.149.
        let depeg = vec![
            mk("pyth", WAD, 0, 100),
            mk("kraken", WAD, 0, 99),
            mk("coinbase", WAD, 0, 98),
            mk("binance", 1_149_000_000_000_000_000, 10, 97),
            mk("okx", 1_149_000_000_000_000_000, 20, 96),
        ];
        let out = collapse_correlated_usdc_crosses(depeg, &adapters, floor, 3);
        assert_eq!(out.len(), 4);
        let comp = out
            .iter()
            .find(|q| q.source_id == "usdc-cross-composite")
            .unwrap();
        assert_eq!(comp.price_wad, 1_149_000_000_000_000_000);
        assert_eq!(comp.sigma_wad, 20);
        assert_eq!(comp.sample_ts, 96);
        assert!(out
            .iter()
            .all(|q| q.source_id != "binance" && q.source_id != "okx"));
        // Normal market (all agree) -> no collapse, all 5 pass through.
        let normal = vec![
            mk("pyth", WAD, 0, 100),
            mk("kraken", WAD, 0, 100),
            mk("coinbase", WAD, 0, 100),
            mk("binance", WAD, 0, 100),
            mk("okx", WAD, 0, 100),
        ];
        assert_eq!(
            collapse_correlated_usdc_crosses(normal, &adapters, floor, 3).len(),
            5
        );
        // Byzantine true-USD anchor (1.50) -> usd_spread > usd_tol -> no collapse.
        let byzantine = vec![
            mk("pyth", WAD, 0, 100),
            mk("kraken", 1_500_000_000_000_000_000, 0, 99),
            mk("coinbase", WAD, 0, 98),
            mk("binance", WAD, 0, 97),
            mk("okx", WAD, 0, 96),
        ];
        assert_eq!(
            collapse_correlated_usdc_crosses(byzantine, &adapters, floor, 3).len(),
            5
        );
        // MEDIUM-1: lone true-USD anchor + 2 diverging USDC crosses during a USDC
        // depeg must collapse to 2 quotes (1 USD + 1 composite) so aggregation
        // fails closed rather than letting correlated USDC crosses outvote USD.
        let lone_usd_depeg = vec![
            mk("pyth", WAD, 0, 100),
            mk("binance", 1_149_000_000_000_000_000, 10, 97),
            mk("okx", 1_149_000_000_000_000_000, 20, 96),
        ];
        let collapsed_lone = collapse_correlated_usdc_crosses(lone_usd_depeg, &adapters, floor, 3);
        assert_eq!(collapsed_lone.len(), 2);
        assert!(collapsed_lone
            .iter()
            .any(|q| q.source_id == "usdc-cross-composite"));
        // Real USDT depeg with 1 true-USD anchor + 2 agreeing USDC crosses: no collapse (stays 3).
        let lone_usd_real_usdt_depeg = vec![
            mk("pyth", 900_000_000_000_000_000, 0, 100),
            mk("binance", 900_000_000_000_000_000, 0, 97),
            mk("okx", 900_000_000_000_000_000, 0, 96),
        ];
        assert_eq!(
            collapse_correlated_usdc_crosses(lone_usd_real_usdt_depeg, &adapters, floor, 3).len(),
            3
        );
    }

    #[test]
    fn options_and_base_urls_reject_oversize_cap_and_query_injection() {
        let bad_opts = opts("binance-ton-usd", 1_700_000_010)
            .with_max_response_bytes(MAX_RESPONSE_BYTES_HARD_CAP + 1);
        assert!(bad_opts.validate().is_err());
        let http = Arc::new(MockHttp::default());
        let err = BinanceAdapter::new(
            http.clone(),
            opts("binance-ton-usd", 1_700_000_010),
            "TONUSDT",
            Some("https://api.binance.com?redirect=evil"),
            BinancePriceField::LastPrice,
        )
        .err()
        .unwrap();
        assert!(err.to_string().contains("query"));
        let err = BinanceAdapter::new(
            http,
            opts("binance-ton-usd", 1_700_000_010),
            "TONUSDT",
            Some("https://api.binance.com#frag"),
            BinancePriceField::LastPrice,
        )
        .err()
        .unwrap();
        assert!(err.to_string().contains("fragment"));
    }

    #[test]
    fn timestamped_number_parser_accepts_float_seconds_and_milliseconds() {
        assert_eq!(
            parse_timestamped_number_to_sec(
                &Value::Number(serde_json::Number::from_f64(1798580027.0).unwrap()),
                "ts"
            )
            .unwrap(),
            1_798_580_027
        );
        assert_eq!(
            parse_timestamped_number_to_sec(&serde_json::json!(1798580027), "ts").unwrap(),
            1_798_580_027
        );
        assert_eq!(
            parse_timestamped_number_to_sec(&serde_json::json!(1798580027000u64), "ts").unwrap(),
            1_798_580_027
        );
        assert_eq!(
            parse_timestamped_number_to_sec(
                &Value::Number(serde_json::Number::from_f64(1798580027000.0).unwrap()),
                "ts"
            )
            .unwrap(),
            1_798_580_027
        );
        assert_eq!(
            parse_timestamped_number_to_sec(
                &Value::Number(serde_json::Number::from_f64(1798580027.9).unwrap()),
                "ts"
            )
            .unwrap(),
            1_798_580_027
        );
        assert_eq!(
            parse_timestamped_number_to_sec(&Value::String("1700000000".to_string()), "ts")
                .unwrap(),
            1_700_000_000
        );
        for bad in [
            serde_json::json!(0),
            serde_json::json!(-1),
            serde_json::json!(-1.5),
            serde_json::json!(4_294_967_296u64),
            serde_json::json!(4_294_967_295_999u64),
            Value::String("0".to_string()),
            Value::String("-5".to_string()),
            Value::String("NaN".to_string()),
            Value::String("Infinity".to_string()),
            Value::String("1e30".to_string()),
            Value::String("".to_string()),
            Value::Null,
        ] {
            assert!(
                parse_timestamped_number_to_sec(&bad, "ts").is_err(),
                "expected reject for {bad:?}"
            );
        }
    }

    #[tokio::test]
    async fn defillama_adapter_parses_price_timestamp_and_confidence() {
        let http = Arc::new(MockHttp::default());
        let coin_id = "ton:EQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAM9c";
        http.push_json(
            200,
            serde_json::json!({
                "coins": {
                    coin_id: {
                        "price": 2.5,
                        "timestamp": 1798580027.0,
                        "confidence": 0.99
                    }
                }
            }),
        );
        let adapter = DefiLlamaAdapter::new(
            http.clone(),
            opts("defillama-ton-usd", 1_798_580_037),
            coin_id,
            None,
        )
        .unwrap();
        let q = adapter.fetch_quote().await.unwrap();
        assert_eq!(q.price_wad, 2_500_000_000_000_000_000);
        assert_eq!(q.sample_ts, 1_798_580_027);
        assert_eq!(q.sigma_wad, 0);
        let req = http.last_request();
        assert!(req.url.starts_with("https://coins.llama.fi/prices/current/"));
        assert!(req.url.contains("ton%3AEQ"));
        assert!(!req.url.contains("ton:EQ"));

        // Missing confidence is allowed; confidence at the 0.5 floor is allowed.
        http.push_json(
            200,
            serde_json::json!({
                "coins": { coin_id: { "price": "2.25", "timestamp": 1798580027u64, "confidence": 0.5 } }
            }),
        );
        let q = adapter.fetch_quote().await.unwrap();
        assert_eq!(q.price_wad, 2_250_000_000_000_000_000);

        // Low, negative, non-finite or malformed confidence is rejected.
        for confidence in [serde_json::json!(0.49), serde_json::json!(-0.1), serde_json::json!("NaN"), serde_json::json!("oops"), serde_json::json!(null)] {
            http.push_json(
                200,
                serde_json::json!({
                    "coins": { coin_id: { "price": 2.5, "timestamp": 1798580027u64, "confidence": confidence } }
                }),
            );
            assert!(adapter.fetch_quote().await.is_err());
        }

        // Missing coin entry / price / timestamp and malformed timestamps are rejected.
        for body in [
            serde_json::json!({"coins": {}}),
            serde_json::json!({"coins": {coin_id: {"timestamp": 1798580027u64}}}),
            serde_json::json!({"coins": {coin_id: {"price": 2.5}}}),
            serde_json::json!({"coins": {coin_id: {"price": 0, "timestamp": 1798580027u64}}}),
            serde_json::json!({"coins": {coin_id: {"price": 2.5, "timestamp": 0}}}),
            serde_json::json!({"coins": {coin_id: {"price": 2.5, "timestamp": 99999999999999999u64}}}),
            serde_json::json!({}),
        ] {
            http.push_json(200, body);
            assert!(adapter.fetch_quote().await.is_err());
        }
    }

    #[test]
    fn defillama_adapter_validates_coin_id_and_base_url() {
        let http = Arc::new(MockHttp::default());
        for bad in [
            "",
            " ",
            "ton:has space",
            "ton/Bad",
            "ton:evil?x=1",
            "ton:evil#frag",
            &"a".repeat(MAX_DEFILLAMA_COIN_ID_LEN + 1),
        ] {
            assert!(
                DefiLlamaAdapter::new(http.clone(), opts("llama", 1_700_000_010), bad, None)
                    .is_err(),
                "expected reject for {bad:?}"
            );
        }
        assert!(
            DefiLlamaAdapter::new(
                http.clone(),
                opts("llama", 1_700_000_010),
                "ton:EQAAA",
                Some("http://coins.llama.fi"),
            )
            .is_err()
        );
        assert!(
            DefiLlamaAdapter::new(
                http,
                opts("llama", 1_700_000_010),
                "ton:EQAAA",
                Some("https://coins.llama.fi?x=1"),
            )
            .is_err()
        );
    }

    #[test]
    fn kraken_accepts_tonusd_and_coinbase_accepts_ton_usd() {
        let http = Arc::new(MockHttp::default());
        let kraken = KrakenAdapter::new(
            http.clone(),
            opts("kraken-ton-usd", 1_700_000_010),
            "TONUSD",
            None,
        )
        .unwrap();
        assert_eq!(kraken.source_id(), "kraken-ton-usd");
        let coinbase = CoinbaseAdapter::new(
            http.clone(),
            opts("coinbase-ton-usd", 1_700_000_010),
            "TON-USD",
            None,
        )
        .unwrap();
        assert_eq!(coinbase.source_id(), "coinbase-ton-usd");
        assert_eq!(
            normalize_coinbase_product_id("ton-usd").unwrap(),
            "TON-USD"
        );
    }
}
