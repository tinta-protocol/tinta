//! Live HTTPS price source adapters (Pyth Hermes, Binance, OKX, STON.fi,
//! DeDust, Tonstakers) with injectable HTTP transport, strict timeouts,
//! strict schema validation and zero hardcoded peg fallbacks (I-23).

use async_trait::async_trait;
use futures::future::join_all;
use percent_encoding::{utf8_percent_encode, NON_ALPHANUMERIC};
use serde_json::{Map, Value};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use crate::error::{CoreError, CoreResult};
use crate::http::{
    redact_secret, validate_https_url, HttpRequest, HttpTransport,
    MAX_RESPONSE_BYTES_HARD_CAP,
};
use crate::math::WAD;
use crate::oracle::aggregator::PriceQuote;
use crate::u256::{mul_div_floor_u128, U256};

pub const MAX_U128: u128 = u128::MAX;
pub const DEFAULT_TIMEOUT_MS: u64 = 5_000;
pub const DEFAULT_MAX_AGE_SEC: u64 = 60;
pub const DEFAULT_FUTURE_SKEW_SEC: u64 = 5;
pub const DEFAULT_MAX_RESPONSE_BYTES: usize = 4_000_000;
pub const DEDUST_MAX_RESPONSE_BYTES: usize = MAX_RESPONSE_BYTES_HARD_CAP;
pub const DEFAULT_PYTH_TON_PRICE_ID: &str =
    "0x8963217838ab4cf5cadc172203c1f0b763fbaa45f346d8ee50ba994bbcac3026";
pub const DEFAULT_PYTH_USDT_PRICE_ID: &str =
    "0x2b89b9dc8fdf9f34709a5b106b472f0f39bb6ca9ce04b0fd7f2e971688e2e53b";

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

#[async_trait]
pub trait PriceSourceAdapter: Send + Sync {
    fn source_id(&self) -> &str;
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
    if wad > MAX_U128 {
        return Err(CoreError::invalid(format!("{field}: exceeds uint128")));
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
    if let Some(n) = raw.as_u64() {
        if n > u32::MAX as u64 {
            return Err(CoreError::invalid(format!(
                "{field}: timestamp out of range"
            )));
        }
        return Ok(n as u32);
    }
    if let Some(s) = raw.as_str() {
        let t = s.trim();
        if !t.is_empty() && t.chars().all(|c| c.is_ascii_digit()) {
            let n: u128 = t
                .parse()
                .map_err(|_| CoreError::invalid(format!("{field}: invalid timestamp")))?;
            if n > u32::MAX as u128 {
                return Err(CoreError::invalid(format!(
                    "{field}: timestamp out of range"
                )));
            }
            return Ok(n as u32);
        }
    }
    Err(CoreError::invalid(format!("{field}: invalid timestamp")))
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
    if price_wad == 0 || price_wad > MAX_U128 {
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

async fn fetch_json(
    http: &Arc<dyn HttpTransport>,
    url: &str,
    opts: &AdapterOptions,
    extra_headers: Vec<(String, String)>,
    max_bytes_override: Option<usize>,
) -> CoreResult<Value> {
    opts.validate()?;
    let max_bytes = max_bytes_override.unwrap_or(opts.max_response_bytes);
    if max_bytes == 0 || max_bytes > MAX_RESPONSE_BYTES_HARD_CAP {
        return Err(CoreError::Config(format!(
            "maxResponseBytes must be in 1..={MAX_RESPONSE_BYTES_HARD_CAP}"
        )));
    }
    let mut req = HttpRequest::get(url, opts.timeout_ms);
    req.max_response_bytes = max_bytes;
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
        })
    }
}

#[async_trait]
impl PriceSourceAdapter for BinanceAdapter {
    fn source_id(&self) -> &str {
        &self.opts.source_id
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
        let price_wad = parse_positive_decimal_to_wad(raw_price, &source_id)?;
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
        })
    }
}

#[async_trait]
impl PriceSourceAdapter for OkxAdapter {
    fn source_id(&self) -> &str {
        &self.opts.source_id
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

pub struct StonFiSpotAdapter {
    http: Arc<dyn HttpTransport>,
    opts: AdapterOptions,
    base_asset: String,
    quote_asset: String,
    base_decimals: u32,
    quote_decimals: u32,
    pool_address: Option<String>,
    base_url: String,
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
            pool_address: pool_address.map(|s| s.trim().to_string()),
            base_url,
        })
    }
}

#[async_trait]
impl PriceSourceAdapter for StonFiSpotAdapter {
    fn source_id(&self) -> &str {
        &self.opts.source_id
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
                !locked && !deprecated && addr_ok
            })
            .collect();
        if candidates.is_empty() {
            return Err(CoreError::invalid(format!(
                "{source_id}: no matching STON.fi pool"
            )));
        }
        let pool = candidates[0];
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
}

impl DeDustSpotAdapter {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        http: Arc<dyn HttpTransport>,
        mut opts: AdapterOptions,
        base_asset: DeDustAssetRef,
        quote_asset: DeDustAssetRef,
        base_decimals: u32,
        quote_decimals: u32,
        pool_address: Option<&str>,
        base_url: Option<&str>,
    ) -> CoreResult<Self> {
        if opts.max_response_bytes == DEFAULT_MAX_RESPONSE_BYTES {
            opts.max_response_bytes = DEDUST_MAX_RESPONSE_BYTES;
        }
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
        Ok(Self {
            http,
            opts,
            base_asset,
            quote_asset,
            base_decimals,
            quote_decimals,
            pool_address: pool_address.map(|s| s.trim().to_string()),
            base_url,
        })
    }
}

#[async_trait]
impl PriceSourceAdapter for DeDustSpotAdapter {
    fn source_id(&self) -> &str {
        &self.opts.source_id
    }

    async fn fetch_quote(&self) -> CoreResult<PriceQuote> {
        let source_id = self.opts.source_id.clone();
        let url = format!("{}/v2/pools", self.base_url);
        let json = fetch_json(&self.http, &url, &self.opts, Vec::new(), None).await?;
        let pools = json
            .as_array()
            .ok_or_else(|| CoreError::invalid(format!("{source_id}: malformed pool array")))?;
        let pool = pools
            .iter()
            .filter_map(is_record)
            .find(|entry| {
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
                let has_base = assets.iter().any(|a| self.base_asset.matches(a));
                let has_quote = assets.iter().any(|a| self.quote_asset.matches(a));
                has_base && has_quote
            })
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

    async fn fetch_quote(&self) -> CoreResult<PriceQuote> {
        let (a, b) = tokio::join!(self.first.fetch_quote(), self.second.fetch_quote());
        let a = a?;
        let b = b?;
        let price_wad = mul_div_floor_u128(a.price_wad, b.price_wad, WAD)?;
        if price_wad == 0 || price_wad > MAX_U128 {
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

}
