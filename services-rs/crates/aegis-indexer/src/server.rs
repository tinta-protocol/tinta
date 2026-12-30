//! Hardened axum HTTP server for the indexer:
//! - strict CORS allowlist (wildcard `*` rejected)
//! - per-IP bounded token-bucket rate limiter (429 + Retry-After)
//! - strict security headers on every response
//! - `/health`, `/livez`, `/metrics`, `/api/v1/markets`, `/api/v1/markets/:id`,
//!   `/api/v1/markets/:id/positions`, `/api/v1/markets/:id/history`,
//!   `/api/v1/positions/:owner`, `/api/v1/kyt/screen/:address`

use std::collections::hash_map::Entry;
use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use axum::body::Body;
use axum::extract::{ConnectInfo, DefaultBodyLimit, Request, State};
use axum::http::{header, HeaderMap, HeaderName, HeaderValue, Method, StatusCode, Uri};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use percent_encoding::percent_decode_str;
use serde_json::json;
use tokio::sync::Semaphore;
use url::Url;

use aegis_core::address::canonicalize_basechain;
use aegis_core::error::{CoreError, CoreResult};
use aegis_core::kyt::{KytFailMode, KytGateway};
use aegis_core::oracle::sources::system_now_sec;
use aegis_core::ton::rpc::TonTransportTelemetry;
use aegis_ohlcv::Timeframe;

use crate::ohlcv::OhlcvRuntime;
use crate::state::{
    IndexerState, MarketHistoryPoint, OracleProofTelemetry, UserPositionRecord,
};
use crate::ton_gateway::{
    CacheMetricsSnapshot, GatewayError, GatewayErrorKind, TonReadGateway, WalletMasterQuery,
    MARKET_ACTIVITY_DEFAULT_LIMIT, MARKET_ACTIVITY_FETCH_LIMIT,
};

pub const CSP_HEADER: &str =
    "default-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'";
pub const MAX_URL_LENGTH: usize = 2048;
/// Strict cap on inbound HTTP request bodies (API is GET/HEAD/OPTIONS only).
pub const MAX_REQUEST_BODY_BYTES: usize = 16 * 1024;
/// Hard cap on concurrent in-flight HTTP requests before 503 shedding (F1).
pub const MAX_INFLIGHT_HTTP_REQUESTS: usize = 256;
/// Maximum time allowed to read an inbound request body before 408 (F1).
const REQUEST_BODY_READ_TIMEOUT: Duration = Duration::from_secs(2);
/// Maximum time allowed for downstream request handling before 504 (F1).
const REQUEST_HANDLING_TIMEOUT: Duration = Duration::from_secs(15);
/// Static JSON error body for concurrency-shed 503 responses.
const ERROR_BODY_SERVER_OVERLOADED: &str = "{\"error\":\"server_overloaded\"}";
/// Static JSON error body for slow-body 408 responses.
const ERROR_BODY_REQUEST_TIMEOUT: &str = "{\"error\":\"request_timeout\"}";
/// Static JSON error body for downstream 504 responses.
const ERROR_BODY_GATEWAY_TIMEOUT: &str = "{\"error\":\"gateway_timeout\"}";
/// IPv6 /64 prefix mask used to aggregate v6 rate-limit keys (F2).
const IPV6_PREFIX_64_MASK: u128 = 0xffff_ffff_ffff_ffff_0000_0000_0000_0000;
/// Accurate `Allow` header advertised on every 405 response (API-M-01).
pub const ALLOW_METHODS_HEADER: &str = "GET, HEAD, OPTIONS";
/// Public cache policy for `/api/v1/ohlcv/:market_id` success/304 responses.
pub const OHLCV_CACHE_CONTROL: &str = "public, max-age=30, stale-while-revalidate=60";
const DEFAULT_OHLCV_LIMIT: usize = 256;
const MAX_OHLCV_LIMIT: usize = 1_000;

// ============================================================================
// CORS allowlist
// ============================================================================

#[derive(Clone, Debug)]
pub struct CorsConfig {
    allowed_origins: Vec<String>,
    allow_credentials: bool,
}

fn normalize_origin(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed == "*" {
        return None;
    }
    let url = Url::parse(trimmed).ok()?;
    if !url.username().is_empty() || url.password().is_some() {
        return None;
    }
    if !url.query().unwrap_or("").is_empty() || url.fragment().is_some() {
        return None;
    }
    let path = url.path();
    if !path.is_empty() && path != "/" {
        return None;
    }
    let host = url.host_str()?;
    let loopback = host == "localhost" || host == "127.0.0.1" || host == "::1" || host == "[::1]";
    match url.scheme() {
        "https" => Some(url.origin().ascii_serialization()),
        "http" if loopback => Some(url.origin().ascii_serialization()),
        _ => None,
    }
}

impl CorsConfig {
    pub fn new<I, S>(origins: I, allow_credentials: bool) -> CoreResult<Self>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let mut allowed = Vec::new();
        for raw in origins {
            let raw = raw.as_ref().trim();
            if raw == "*" {
                return Err(CoreError::Config(
                    "CORS wildcard '*' is forbidden (strict allowlist required)".to_string(),
                ));
            }
            let normalized = normalize_origin(raw).ok_or_else(|| {
                CoreError::Config(format!("CORS origin {raw:?} is not a valid HTTPS origin"))
            })?;
            if !allowed.contains(&normalized) {
                allowed.push(normalized);
            }
        }
        if allowed.is_empty() {
            return Err(CoreError::Config(
                "CORS allowlist must contain at least one origin".to_string(),
            ));
        }
        Ok(Self {
            allowed_origins: allowed,
            allow_credentials,
        })
    }

    pub fn allowed_origins(&self) -> &[String] {
        &self.allowed_origins
    }

    pub fn allow_credentials(&self) -> bool {
        self.allow_credentials
    }

    pub fn is_allowed(&self, origin: &str) -> bool {
        self.canonical_origin(origin).is_some()
    }

    /// Returns the canonical allowlist entry matching `origin`, so responses
    /// echo a normalized origin rather than raw untrusted client casing/ports.
    pub fn canonical_origin(&self, origin: &str) -> Option<&str> {
        let normalized = normalize_origin(origin)?;
        self.allowed_origins
            .iter()
            .find(|allowed| **allowed == normalized)
            .map(|allowed| allowed.as_str())
    }
}

// ============================================================================
// Bounded per-IP token-bucket rate limiter
// ============================================================================

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct RateLimitDecision {
    pub allowed: bool,
    pub retry_after_sec: u64,
    pub remaining: u32,
}

/// Aggregates IPv6 rate-limit keys by /64 prefix (F2) so an attacker rotating
/// addresses inside one delegated prefix cannot bypass the per-IP bucket.
/// IPv4 stays untouched, and IPv4-mapped IPv6 (`::ffff:a.b.c.d`) is unmapped
/// to its distinct IPv4 bucket rather than collapsing all mapped addresses
/// into a single shared /64 bucket.
pub fn normalize_rate_limit_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V4(v4) => IpAddr::V4(v4),
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(Ipv6Addr::from(u128::from(v6) & IPV6_PREFIX_64_MASK)),
        },
    }
}

#[derive(Clone, Copy, Debug)]
struct Bucket {
    tokens: f64,
    last_refill: f64,
    last_seen: f64,
}

/// Periodic full-sweep cadence for the per-IP bucket map (R-H2). Sweeping
/// `retain()` on every request is O(N) and dominated the rate-limiter hot
/// path; instead run the time-based sweep at most once per ~10 seconds, and
/// request-count sweeps only after N calls once the map is non-trivial.
const RATE_LIMIT_SWEEP_EVERY_REQUESTS: u64 = 256;
const RATE_LIMIT_SWEEP_INTERVAL_SECS: f64 = 10.0;
const RATE_LIMIT_SWEEP_MIN_BUCKETS: usize = 64;

struct RateLimiterInner {
    buckets: HashMap<IpAddr, Bucket>,
    allow_since_sweep: u64,
    last_sweep_secs: f64,
}

pub struct RateLimiter {
    rate_per_sec: f64,
    burst: f64,
    max_ips: usize,
    inner: Mutex<RateLimiterInner>,
}

impl RateLimiter {
    pub fn new(rate_per_sec: f64, burst: f64, max_ips: usize) -> CoreResult<Self> {
        if !rate_per_sec.is_finite() || rate_per_sec <= 0.0 {
            return Err(CoreError::Config(
                "RATE_LIMIT_PER_SEC must be a positive finite number".to_string(),
            ));
        }
        if !burst.is_finite() || burst < 1.0 || burst > 1_000_000.0 {
            return Err(CoreError::Config(
                "RATE_LIMIT_BURST must be in [1, 1000000]".to_string(),
            ));
        }
        if max_ips == 0 || max_ips > 1_000_000 {
            return Err(CoreError::Config(
                "RATE_LIMIT_MAX_IPS must be in [1, 1000000]".to_string(),
            ));
        }
        Ok(Self {
            rate_per_sec,
            burst,
            max_ips,
            inner: Mutex::new(RateLimiterInner {
                buckets: HashMap::new(),
                allow_since_sweep: 0,
                last_sweep_secs: 0.0,
            }),
        })
    }

    pub fn max_ips(&self) -> usize {
        self.max_ips
    }

    pub fn bucket_count(&self) -> usize {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .buckets
            .len()
    }

    pub fn allow(&self, ip: IpAddr, now_secs: f64) -> RateLimitDecision {
        if !now_secs.is_finite() || now_secs < 0.0 {
            return RateLimitDecision {
                allowed: false,
                retry_after_sec: 1,
                remaining: 0,
            };
        }
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let stale_after = (self.burst / self.rate_per_sec).max(60.0) * 2.0;
        // R-H2: prune idle buckets periodically instead of running an O(N)
        // retain() scan on every request.
        inner.allow_since_sweep = inner.allow_since_sweep.saturating_add(1);
        let time_due = now_secs - inner.last_sweep_secs >= RATE_LIMIT_SWEEP_INTERVAL_SECS;
        let count_due = inner.allow_since_sweep >= RATE_LIMIT_SWEEP_EVERY_REQUESTS
            && inner.buckets.len() > RATE_LIMIT_SWEEP_MIN_BUCKETS;
        if time_due || count_due {
            inner
                .buckets
                .retain(|_, b| now_secs - b.last_seen <= stale_after);
            inner.allow_since_sweep = 0;
            inner.last_sweep_secs = now_secs;
        }
        // A3: never linearly scan/evict active buckets under the global lock.
        // If the map is still full after the periodic stale sweep, fail closed
        // for unseen IPs instead of resetting an active IP's token bucket.
        let at_capacity = inner.buckets.len() >= self.max_ips;
        match inner.buckets.entry(ip) {
            Entry::Occupied(mut occupied) => {
                let bucket = occupied.get_mut();
                let elapsed = (now_secs - bucket.last_refill).max(0.0);
                bucket.tokens = (bucket.tokens + elapsed * self.rate_per_sec).min(self.burst);
                bucket.last_refill = now_secs;
                bucket.last_seen = now_secs;
                if bucket.tokens >= 1.0 {
                    bucket.tokens -= 1.0;
                    RateLimitDecision {
                        allowed: true,
                        retry_after_sec: 0,
                        remaining: bucket.tokens.floor() as u32,
                    }
                } else {
                    let retry = ((1.0 - bucket.tokens) / self.rate_per_sec).ceil();
                    let retry_after_sec = if retry.is_finite() && retry >= 1.0 {
                        retry as u64
                    } else {
                        1
                    };
                    RateLimitDecision {
                        allowed: false,
                        retry_after_sec,
                        remaining: 0,
                    }
                }
            }
            Entry::Vacant(vacant) => {
                if at_capacity {
                    return RateLimitDecision {
                        allowed: false,
                        retry_after_sec: 1,
                        remaining: 0,
                    };
                }
                let tokens_after = self.burst - 1.0;
                let remaining = tokens_after.floor().max(0.0) as u32;
                vacant.insert(Bucket {
                    tokens: tokens_after,
                    last_refill: now_secs,
                    last_seen: now_secs,
                });
                RateLimitDecision {
                    allowed: true,
                    retry_after_sec: 0,
                    remaining,
                }
            }
        }
    }
}

// ============================================================================
// Metrics and server state
// ============================================================================

pub struct Metrics {
    requests_total: AtomicU64,
    rate_limited_total: AtomicU64,
    errors_total: AtomicU64,
    started_at: Instant,
}

impl Metrics {
    pub fn new() -> Self {
        Self {
            requests_total: AtomicU64::new(0),
            rate_limited_total: AtomicU64::new(0),
            errors_total: AtomicU64::new(0),
            started_at: Instant::now(),
        }
    }

    pub fn uptime_sec(&self) -> u64 {
        self.started_at.elapsed().as_secs()
    }

    pub fn requests_total(&self) -> u64 {
        self.requests_total.load(Ordering::Relaxed)
    }

    pub fn rate_limited_total(&self) -> u64 {
        self.rate_limited_total.load(Ordering::Relaxed)
    }

    pub fn errors_total(&self) -> u64 {
        self.errors_total.load(Ordering::Relaxed)
    }
}

impl Default for Metrics {
    fn default() -> Self {
        Self::new()
    }
}

pub struct IndexerServerState {
    pub state: Arc<RwLock<IndexerState>>,
    pub cors: Arc<CorsConfig>,
    pub rate_limiter: Arc<RateLimiter>,
    pub metrics: Arc<Metrics>,
    /// Global in-flight HTTP concurrency semaphore (F1 slowloris/DoS cap).
    pub http_inflight: Arc<Semaphore>,
    pub trust_proxy: bool,
    pub trust_cloudflare_header: bool,
    pub trusted_proxy_hops: usize,
    pub max_url_length: usize,
    pub kyt: Arc<KytGateway>,
    pub oracle_proofs: Arc<RwLock<std::collections::BTreeMap<u16, OracleProofTelemetry>>>,
    pub ticks_completed: Arc<AtomicU64>,
    pub ready: Arc<AtomicBool>,
    pub epoch_max_age_sec: u64,
    pub require_fresh_oracle: bool,
    pub ohlcv: Option<Arc<OhlcvRuntime>>,
    pub ton_telemetry: Option<Arc<TonTransportTelemetry>>,
    pub ton_gateway: Option<Arc<TonReadGateway>>,
}

impl IndexerServerState {
    pub fn new(
        state: Arc<RwLock<IndexerState>>,
        cors: Arc<CorsConfig>,
        rate_limiter: Arc<RateLimiter>,
        trust_proxy: bool,
        trusted_proxy_hops: usize,
        max_url_length: usize,
    ) -> Self {
        Self {
            state,
            cors,
            rate_limiter,
            metrics: Arc::new(Metrics::new()),
            http_inflight: Arc::new(Semaphore::new(MAX_INFLIGHT_HTTP_REQUESTS)),
            trust_proxy,
            trust_cloudflare_header: false,
            trusted_proxy_hops: trusted_proxy_hops.max(1),
            max_url_length,
            kyt: Arc::new(KytGateway::offline_empty()),
            oracle_proofs: Arc::new(RwLock::new(std::collections::BTreeMap::new())),
            // Standalone/router-only construction defaults to ready after its
            // fixture state is loaded; live IndexerDaemon overrides these with
            // shared counters starting at 0 / ready=false (SIM-H6).
            ticks_completed: Arc::new(AtomicU64::new(1)),
            ready: Arc::new(AtomicBool::new(true)),
            epoch_max_age_sec: 120,
            require_fresh_oracle: false,
            ohlcv: None,
            ton_telemetry: None,
            ton_gateway: None,
        }
    }

    /// Opts into trusting `CF-Connecting-IP` (in addition to `TRUST_PROXY`).
    /// Defaults to false so direct reverse-proxy deployments ignore client-
    /// supplied Cloudflare headers.
    pub fn with_trust_cloudflare_header(mut self, trust: bool) -> Self {
        self.trust_cloudflare_header = trust;
        self
    }

    /// Installs the configured KYT gateway (built from `KytConfig` + HTTP
    /// transport). Default construction uses the offline empty denylist.
    pub fn with_kyt(mut self, kyt: Arc<KytGateway>) -> Self {
        self.kyt = kyt;
        self
    }

    pub fn with_oracle_proofs(
        mut self,
        proofs: Arc<RwLock<std::collections::BTreeMap<u16, OracleProofTelemetry>>>,
    ) -> Self {
        self.oracle_proofs = proofs;
        self
    }

    pub fn with_live_health(mut self, ticks: Arc<AtomicU64>, ready: Arc<AtomicBool>) -> Self {
        self.ticks_completed = ticks;
        self.ready = ready;
        self
    }

    /// Configures oracle-freshness telemetry/degradation policy for `/health`.
    pub fn with_health_policy(
        mut self,
        epoch_max_age_sec: u64,
        require_fresh_oracle: bool,
    ) -> Self {
        self.epoch_max_age_sec = epoch_max_age_sec.max(1);
        self.require_fresh_oracle = require_fresh_oracle;
        self
    }

    /// Attaches the OHLCV runtime used by `/api/v1/ohlcv/:market_id`.
    pub fn with_ohlcv(mut self, ohlcv: impl Into<Option<Arc<OhlcvRuntime>>>) -> Self {
        self.ohlcv = ohlcv.into();
        self
    }

    /// Attaches shared TON RPC transport telemetry for `/health` and `/metrics`.
    pub fn with_ton_telemetry(
        mut self,
        telemetry: impl Into<Option<Arc<TonTransportTelemetry>>>,
    ) -> Self {
        self.ton_telemetry = telemetry.into();
        self
    }

    /// Attaches the cached singleflight TON read-only gateway.
    pub fn with_ton_gateway(
        mut self,
        gateway: impl Into<Option<Arc<TonReadGateway>>>,
    ) -> Self {
        self.ton_gateway = gateway.into();
        self
    }
}

// ============================================================================
// Response helpers and middleware
// ============================================================================

fn json_response(status: StatusCode, body: serde_json::Value) -> Response {
    let mut resp = (status, Json(body)).into_response();
    resp.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json; charset=utf-8"),
    );
    resp
}

fn json_response_ref(status: StatusCode, body: &serde_json::Value) -> Response {
    let mut resp = (status, Json(body)).into_response();
    resp.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json; charset=utf-8"),
    );
    resp
}

fn error_json(status: StatusCode, code: &str) -> Response {
    json_response(status, json!({ "error": code }))
}

fn static_json_error_response(status: StatusCode, body: &'static str) -> Response {
    let mut resp = Response::new(Body::from(body));
    *resp.status_mut() = status;
    resp.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json; charset=utf-8"),
    );
    resp
}

fn attach_security_headers(resp: &mut Response) {
    let headers = resp.headers_mut();
    headers.insert(
        HeaderName::from_static("content-security-policy"),
        HeaderValue::from_static(CSP_HEADER),
    );
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    headers.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    headers.entry(header::CACHE_CONTROL).or_insert(HeaderValue::from_static("no-store"));
    headers.insert(
        HeaderName::from_static("strict-transport-security"),
        HeaderValue::from_static("max-age=31536000; includeSubDomains"),
    );
    headers.insert(
        HeaderName::from_static("permissions-policy"),
        HeaderValue::from_static("camera=(), microphone=(), geolocation=()"),
    );
    headers.insert(header::VARY, HeaderValue::from_static("Origin"));
}

fn attach_cors_headers(resp: &mut Response, _cors: &CorsConfig, origin: &str) {
    if let Ok(value) = HeaderValue::from_str(origin) {
        resp.headers_mut()
            .insert(header::ACCESS_CONTROL_ALLOW_ORIGIN, value);
    }
    // Non-cookie public API: never emit `Access-Control-Allow-Credentials`.
}

fn finalize_response(
    mut resp: Response,
    cors: &CorsConfig,
    allowed_origin: Option<&str>,
) -> Response {
    attach_security_headers(&mut resp);
    if let Some(origin) = allowed_origin {
        attach_cors_headers(&mut resp, cors, origin);
    }
    resp
}

/// Strictly parses a comma-separated `X-Forwarded-For` chain: every element
/// must be a valid IP (max 32 hops), otherwise the whole header is ignored.
/// Selects the rightmost untrusted hop (`len - trusted_proxy_hops`) so a
/// leftmost attacker-supplied spoof cannot control the rate-limit key (AUD2-M4).
fn parse_forwarded_for(value: &str, trusted_proxy_hops: usize) -> Option<IpAddr> {
    let mut parsed: Vec<IpAddr> = Vec::new();
    for part in value.split(',') {
        if parsed.len() >= 32 {
            return None;
        }
        let ip = part.trim().parse::<IpAddr>().ok()?;
        parsed.push(ip);
    }
    if parsed.is_empty() {
        return None;
    }
    let hops = trusted_proxy_hops.max(1);
    // R-H2: a chain shorter than the configured trusted proxy hops cannot be
    // trusted. Never fall back to `parsed[0]` (attacker-controlled); reject
    // the header so `client_ip` uses the validated ConnectInfo peer IP.
    if parsed.len() < hops {
        return None;
    }
    let index = parsed.len() - hops;
    parsed.get(index).copied()
}

/// Parses a single strict `CF-Connecting-IP` value. Multiple headers or any
/// malformed/non-IP value are rejected so callers fall through to the standard
/// forwarded chain / connection peer.
fn parse_cf_connecting_ip(req: &Request) -> Option<IpAddr> {
    let mut values = req.headers().get_all("cf-connecting-ip").iter();
    let first = values.next()?;
    if values.next().is_some() {
        return None;
    }
    let raw = first.to_str().ok()?.trim();
    if raw.is_empty() {
        return None;
    }
    raw.parse::<IpAddr>().ok()
}

fn client_ip(
    req: &Request,
    trust_proxy: bool,
    trust_cloudflare_header: bool,
    trusted_proxy_hops: usize,
) -> IpAddr {
    // NEVER trust CF-Connecting-IP / X-Forwarded-For / X-Real-IP unless the
    // operator explicitly enabled TRUST_PROXY (the proxy must overwrite/strip
    // client headers).
    if trust_proxy {
        // Cloudflare -> Caddy/Nginx deployments must ALSO opt into
        // CF-Connecting-IP trust separately (`TRUST_CLOUDFLARE_HEADER=true`);
        // direct proxy deployments strip the client-supplied header and must
        // not let a rotating CF-Connecting-IP bypass rate limiting.
        if trust_cloudflare_header {
            if let Some(ip) = parse_cf_connecting_ip(req) {
                return ip;
            }
        }
        let mut xff_values = req.headers().get_all("x-forwarded-for").iter();
        let first_value = xff_values.next();
        let multiple = xff_values.next().is_some();
        if !multiple {
            if let Some(v) = first_value {
                if let Ok(s) = v.to_str() {
                    if let Some(ip) = parse_forwarded_for(s, trusted_proxy_hops) {
                        return ip;
                    }
                }
            }
        }
        // Only fall back to X-Real-IP when there is no XFF header at all; a
        // malformed/ambiguous XFF header must not silently select another header.
        if !req.headers().contains_key("x-forwarded-for") {
            let mut real_values = req.headers().get_all("x-real-ip").iter();
            if let Some(v) = real_values.next() {
                if real_values.next().is_none() {
                    if let Ok(s) = v.to_str() {
                        if let Ok(ip) = s.trim().parse::<IpAddr>() {
                            return ip;
                        }
                    }
                }
            }
        }
    }
    if let Some(ConnectInfo(addr)) = req.extensions().get::<ConnectInfo<SocketAddr>>() {
        return addr.ip();
    }
    IpAddr::from([0, 0, 0, 0])
}

#[derive(Debug)]
enum OriginHeaderState {
    Absent,
    Allowed(String),
    Disallowed,
    Invalid,
    Duplicate,
}

fn classify_origin(cors: &CorsConfig, req: &Request) -> OriginHeaderState {
    let mut values = req.headers().get_all(header::ORIGIN).iter();
    let Some(first) = values.next() else {
        return OriginHeaderState::Absent;
    };
    // API-L-08: reject ambiguous duplicate Origin headers conservatively.
    if values.next().is_some() {
        return OriginHeaderState::Duplicate;
    }
    let Ok(raw) = first.to_str() else {
        return OriginHeaderState::Invalid;
    };
    match cors.canonical_origin(raw.trim()) {
        Some(canonical) => OriginHeaderState::Allowed(canonical.to_string()),
        None => OriginHeaderState::Disallowed,
    }
}

fn is_ops_path(path: &str) -> bool {
    matches!(path, "/health" | "/livez" | "/metrics")
}

type MetricFamilySpec = (&'static str, &'static str, fn(&CacheMetricsSnapshot) -> u64);

fn insert_allow_header(resp: &mut Response) {
    resp.headers_mut().insert(
        header::ALLOW,
        HeaderValue::from_static(ALLOW_METHODS_HEADER),
    );
}

/// Exact byte length of `Uri`'s `Display` output (scheme, authority, path,
/// query) without allocating a `String`. `http::Uri` has no fragment
/// component; any fragment bytes would be part of path/query.
fn uri_display_byte_len(uri: &Uri) -> usize {
    let mut len = 0usize;
    if let Some(scheme) = uri.scheme_str() {
        len = len.saturating_add(scheme.len()).saturating_add(3);
    }
    if let Some(authority) = uri.authority() {
        len = len.saturating_add(authority.as_str().len());
    }
    len = len.saturating_add(uri.path().len());
    if let Some(query) = uri.query() {
        len = len.saturating_add(1).saturating_add(query.len());
    }
    len
}

async fn hardening_middleware(
    State(app): State<Arc<IndexerServerState>>,
    req: Request,
    next: Next,
) -> Response {
    app.metrics.requests_total.fetch_add(1, Ordering::Relaxed);
    // Classify Origin up front so early 414/429 responses still carry CORS
    // headers for a single allowed origin (duplicates are never echoed).
    let origin_state = classify_origin(&app.cors, &req);
    let early_cors_origin = match &origin_state {
        OriginHeaderState::Allowed(origin) => Some(origin.as_str()),
        _ => None,
    };
    // F1: bounded global in-flight request cap; permit drops on return or
    // cancellation, and saturation sheds immediately with 503 + Retry-After.
    let Ok(_inflight_permit) = app.http_inflight.clone().try_acquire_owned() else {
        app.metrics.errors_total.fetch_add(1, Ordering::Relaxed);
        let mut resp = static_json_error_response(
            StatusCode::SERVICE_UNAVAILABLE,
            ERROR_BODY_SERVER_OVERLOADED,
        );
        resp.headers_mut()
            .insert(header::RETRY_AFTER, HeaderValue::from_static("1"));
        return finalize_response(resp, &app.cors, early_cors_origin);
    };
    // A1: compute the exact URI length without allocating. Oversized URIs
    // still consume per-IP rate-limit tokens (including oversized ops paths)
    // so a 414 flood cannot bypass the public bucket.
    let uri_len = uri_display_byte_len(req.uri());
    let uri_too_long = uri_len > app.max_url_length;
    // API-M-03: ops/probe routes are exempt from the public per-IP bucket;
    // every other route consumes a token before 414/method/body-cap/CORS
    // rejects so POST/OPTIONS/405/413/414 floods cannot bypass rate
    // accounting.
    let is_ops = !uri_too_long && is_ops_path(req.uri().path());
    if !is_ops {
        let now_secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs_f64())
            .unwrap_or(0.0);
        let ip = normalize_rate_limit_ip(client_ip(
            &req,
            app.trust_proxy,
            app.trust_cloudflare_header,
            app.trusted_proxy_hops,
        ));
        let decision = app.rate_limiter.allow(ip, now_secs);
        if !decision.allowed {
            app.metrics
                .rate_limited_total
                .fetch_add(1, Ordering::Relaxed);
            app.metrics.errors_total.fetch_add(1, Ordering::Relaxed);
            let mut resp = error_json(StatusCode::TOO_MANY_REQUESTS, "rate_limited");
            if let Ok(v) = HeaderValue::from_str(&decision.retry_after_sec.to_string()) {
                resp.headers_mut().insert(header::RETRY_AFTER, v);
            }
            return finalize_response(resp, &app.cors, early_cors_origin);
        }
    }
    if uri_too_long {
        app.metrics.errors_total.fetch_add(1, Ordering::Relaxed);
        let resp = error_json(StatusCode::URI_TOO_LONG, "uri_too_long");
        return finalize_response(resp, &app.cors, early_cors_origin);
    }
    let allowed_origin = match origin_state {
        OriginHeaderState::Absent => None,
        OriginHeaderState::Allowed(origin) => Some(origin),
        OriginHeaderState::Duplicate
        | OriginHeaderState::Disallowed
        | OriginHeaderState::Invalid => {
            app.metrics.errors_total.fetch_add(1, Ordering::Relaxed);
            let resp = error_json(StatusCode::FORBIDDEN, "cors_origin_not_allowed");
            return finalize_response(resp, &app.cors, None);
        }
    };
    let cors_origin = allowed_origin.as_deref();

    // Reject declared oversized/malformed Content-Length cheaply; actual
    // streamed body bytes are enforced via Limited/to_bytes below (API-L-02).
    let (content_length, body_too_large) = match req.headers().get(header::CONTENT_LENGTH) {
        Some(v) => match v.to_str().ok().and_then(|s| s.trim().parse::<u64>().ok()) {
            Some(n) => (Some(n), n > MAX_REQUEST_BODY_BYTES as u64),
            None => (None, true),
        },
        None => (None, false),
    };
    if body_too_large {
        app.metrics.errors_total.fetch_add(1, Ordering::Relaxed);
        let resp = error_json(StatusCode::PAYLOAD_TOO_LARGE, "request_body_too_large");
        return finalize_response(resp, &app.cors, cors_origin);
    }
    // F1: GET/HEAD/OPTIONS carry no body on this API. Reject Transfer-Encoding
    // or positive Content-Length from the headers alone, before awaiting any
    // body drain, so slow/chunked bodies cannot pin a request slot.
    let has_transfer_encoding = req.headers().contains_key(header::TRANSFER_ENCODING);
    let has_positive_content_length = content_length.is_some_and(|n| n > 0);
    let method = req.method().clone();
    if matches!(method, Method::GET | Method::HEAD | Method::OPTIONS)
        && (has_transfer_encoding || has_positive_content_length)
    {
        app.metrics.errors_total.fetch_add(1, Ordering::Relaxed);
        let resp = error_json(StatusCode::PAYLOAD_TOO_LARGE, "request_body_too_large");
        return finalize_response(resp, &app.cors, cors_origin);
    }
    let (parts, body) = req.into_parts();
    let body_bytes = match tokio::time::timeout(
        REQUEST_BODY_READ_TIMEOUT,
        axum::body::to_bytes(body, MAX_REQUEST_BODY_BYTES),
    )
    .await
    {
        Ok(Ok(bytes)) => bytes,
        Ok(Err(err)) => {
            let is_too_large = err
                .into_inner()
                .downcast_ref::<http_body_util::LengthLimitError>()
                .is_some();
            app.metrics.errors_total.fetch_add(1, Ordering::Relaxed);
            let resp = if is_too_large {
                error_json(StatusCode::PAYLOAD_TOO_LARGE, "request_body_too_large")
            } else {
                error_json(StatusCode::BAD_REQUEST, "invalid_request_body")
            };
            return finalize_response(resp, &app.cors, cors_origin);
        }
        Err(_) => {
            app.metrics.errors_total.fetch_add(1, Ordering::Relaxed);
            let resp = static_json_error_response(
                StatusCode::REQUEST_TIMEOUT,
                ERROR_BODY_REQUEST_TIMEOUT,
            );
            return finalize_response(resp, &app.cors, cors_origin);
        }
    };
    let req = Request::from_parts(parts, Body::from(body_bytes));

    if method == Method::OPTIONS {
        if cors_origin.is_none() {
            app.metrics.errors_total.fetch_add(1, Ordering::Relaxed);
            let resp = error_json(StatusCode::FORBIDDEN, "cors_origin_not_allowed");
            return finalize_response(resp, &app.cors, None);
        }
        let mut resp = StatusCode::NO_CONTENT.into_response();
        insert_allow_header(&mut resp);
        resp.headers_mut().insert(
            header::ACCESS_CONTROL_ALLOW_METHODS,
            HeaderValue::from_static(ALLOW_METHODS_HEADER),
        );
        resp.headers_mut().insert(
            header::ACCESS_CONTROL_ALLOW_HEADERS,
            HeaderValue::from_static("Content-Type, Authorization"),
        );
        resp.headers_mut().insert(
            header::ACCESS_CONTROL_MAX_AGE,
            HeaderValue::from_static("600"),
        );
        return finalize_response(resp, &app.cors, cors_origin);
    }
    if method != Method::GET && method != Method::HEAD {
        app.metrics.errors_total.fetch_add(1, Ordering::Relaxed);
        let mut resp = error_json(StatusCode::METHOD_NOT_ALLOWED, "method_not_allowed");
        insert_allow_header(&mut resp);
        return finalize_response(resp, &app.cors, cors_origin);
    }
    let resp = match tokio::time::timeout(REQUEST_HANDLING_TIMEOUT, next.run(req)).await {
        Ok(resp) => resp,
        Err(_) => {
            app.metrics.errors_total.fetch_add(1, Ordering::Relaxed);
            let resp = static_json_error_response(
                StatusCode::GATEWAY_TIMEOUT,
                ERROR_BODY_GATEWAY_TIMEOUT,
            );
            return finalize_response(resp, &app.cors, cors_origin);
        }
    };
    if resp.status().is_client_error() || resp.status().is_server_error() {
        app.metrics.errors_total.fetch_add(1, Ordering::Relaxed);
    }
    finalize_response(resp, &app.cors, cors_origin)
}

// ============================================================================
// Handlers
// ============================================================================

async fn health_handler(State(app): State<Arc<IndexerServerState>>) -> Response {
    // R-H1: borrow only the scalar health fields under the read guard; never
    // clone the entire IndexerState (up to 100k accounts) per probe.
    let (markets_count, epoch_id, epoch_ts, epoch_root_hex) = {
        let state = app.state.read().unwrap_or_else(|e| e.into_inner());
        (
            state.markets.len(),
            state.epoch_id.clone(),
            state.epoch_ts,
            state.epoch_root_hex.clone(),
        )
    };
    let ticks_completed = app.ticks_completed.load(Ordering::SeqCst);
    let base_ready = app.ready.load(Ordering::SeqCst) && ticks_completed > 0;
    let now_ts = system_now_sec();
    let oracle_age_sec = if epoch_ts == 0 {
        None
    } else {
        Some(now_ts.saturating_sub(epoch_ts))
    };
    let oracle_fresh = oracle_age_sec
        .map(|age| age <= app.epoch_max_age_sec)
        .unwrap_or(false);
    let kyt_enabled = app.kyt.is_enabled();
    let kyt_ready = app.kyt.is_ready();
    let kyt_fail_closed = app.kyt.config().fail_mode == KytFailMode::Closed;
    let kyt_gates_readiness = kyt_enabled && kyt_fail_closed && !kyt_ready;
    let oracle_gates_readiness = app.require_fresh_oracle && !oracle_fresh;
    let ready = base_ready && !kyt_gates_readiness && !oracle_gates_readiness;
    let ton_transport_snapshot = app
        .ton_telemetry
        .as_ref()
        .map(|telemetry| telemetry.snapshot());

    let mut degraded_reasons: Vec<&str> = Vec::new();
    if !app.ready.load(Ordering::SeqCst) {
        degraded_reasons.push("not_ready");
    }
    if ticks_completed == 0 {
        degraded_reasons.push("ticks_not_completed");
    }
    if kyt_enabled && !kyt_ready {
        degraded_reasons.push("kyt_not_ready");
    }
    if !oracle_fresh {
        degraded_reasons.push(if epoch_ts == 0 {
            "oracle_missing"
        } else {
            "oracle_stale"
        });
    }
    if let Some(snap) = &ton_transport_snapshot {
        if snap.source == "adnl"
            && snap
                .lite_pool
                .as_ref()
                .is_some_and(|pool| pool.healthy_nodes == 0)
        {
            degraded_reasons.push("ton_adnl_no_healthy_nodes");
        }
    }
    let degraded = !degraded_reasons.is_empty();
    // API-H-01: readiness endpoint returns 503 until a tick completes (and
    // while required KYT/oracle readiness gates fail) so Docker/LB readiness
    // probes fail while degraded; `/livez` stays 200.
    let status = if ready {
        StatusCode::OK
    } else {
        StatusCode::SERVICE_UNAVAILABLE
    };
    let mut payload = json!({
        "status": if ready { "ok" } else { "degraded" },
        "ready": ready,
        "degraded": degraded,
        "degradedReasons": degraded_reasons,
        "oracleFresh": oracle_fresh,
        "oracleAgeSec": oracle_age_sec,
        "ticksCompleted": ticks_completed,
        "uptimeSec": app.metrics.uptime_sec(),
        "pqTlsRecommended": "X25519MLKEM768",
        "marketsCount": markets_count,
        "epochId": epoch_id,
        "epochTs": epoch_ts,
        "epochRootHex": epoch_root_hex,
        "kytEnabled": kyt_enabled,
        "kytProvider": app.kyt.provider_name(),
        "kytDenylistEntries": app.kyt.denylist_entry_count(),
        "kytReady": kyt_ready
    });
    if let Some(snap) = &ton_transport_snapshot {
        if let Some(obj) = payload.as_object_mut() {
            if let Ok(value) = serde_json::to_value(snap) {
                obj.insert("tonTransport".to_string(), value);
            }
        }
    }
    json_response(status, payload)
}

async fn livez_handler() -> Response {
    json_response(StatusCode::OK, json!({ "status": "alive" }))
}

async fn metrics_handler(State(app): State<Arc<IndexerServerState>>) -> Response {
    // R-H1: O(1) scrape reads only scalar counters/epoch under the read guard.
    let (markets_count, epoch_id) = {
        let state = app.state.read().unwrap_or_else(|e| e.into_inner());
        (state.markets.len(), state.epoch_id.parse::<u64>().unwrap_or(0))
    };
    let mut body = format!(
        "# HELP aegis_indexer_requests_total Total HTTP requests handled\n\
         # TYPE aegis_indexer_requests_total counter\n\
         aegis_indexer_requests_total {}\n\
         # HELP aegis_indexer_rate_limited_total Total requests rejected by rate limiter\n\
         # TYPE aegis_indexer_rate_limited_total counter\n\
         aegis_indexer_rate_limited_total {}\n\
         # HELP aegis_indexer_errors_total Total error responses\n\
         # TYPE aegis_indexer_errors_total counter\n\
         aegis_indexer_errors_total {}\n\
         # HELP aegis_indexer_uptime_seconds Process uptime in seconds\n\
         # TYPE aegis_indexer_uptime_seconds gauge\n\
         aegis_indexer_uptime_seconds {}\n\
         # HELP aegis_indexer_markets Number of tracked markets\n\
         # TYPE aegis_indexer_markets gauge\n\
         aegis_indexer_markets {}\n\
         # HELP aegis_indexer_epoch_id Latest observed oracle epoch id\n\
         # TYPE aegis_indexer_epoch_id gauge\n\
         aegis_indexer_epoch_id {}\n",
        app.metrics.requests_total(),
        app.metrics.rate_limited_total(),
        app.metrics.errors_total(),
        app.metrics.uptime_sec(),
        markets_count,
        epoch_id,
    );
    if let Some(telemetry) = &app.ton_telemetry {
        let snap = telemetry.snapshot();
        body.push_str(&format!(
            "# HELP aegis_indexer_ton_transport_adnl_ok_total Total successful ADNL TON RPC calls\n\
             # TYPE aegis_indexer_ton_transport_adnl_ok_total counter\n\
             aegis_indexer_ton_transport_adnl_ok_total {}\n\
             # HELP aegis_indexer_ton_transport_adnl_err_total Total failed ADNL TON RPC calls\n\
             # TYPE aegis_indexer_ton_transport_adnl_err_total counter\n\
             aegis_indexer_ton_transport_adnl_err_total {}\n\
             # HELP aegis_indexer_ton_transport_http_fallback_ok_total Total successful HTTP fallback TON RPC calls\n\
             # TYPE aegis_indexer_ton_transport_http_fallback_ok_total counter\n\
             aegis_indexer_ton_transport_http_fallback_ok_total {}\n\
             # HELP aegis_indexer_ton_transport_http_fallback_err_total Total failed HTTP fallback TON RPC calls\n\
             # TYPE aegis_indexer_ton_transport_http_fallback_err_total counter\n\
             aegis_indexer_ton_transport_http_fallback_err_total {}\n\
             # HELP aegis_indexer_ton_transport_http_primary_ok_total Total successful primary HTTP TON RPC calls\n\
             # TYPE aegis_indexer_ton_transport_http_primary_ok_total counter\n\
             aegis_indexer_ton_transport_http_primary_ok_total {}\n\
             # HELP aegis_indexer_ton_transport_http_primary_err_total Total failed primary HTTP TON RPC calls\n\
             # TYPE aegis_indexer_ton_transport_http_primary_err_total counter\n\
             aegis_indexer_ton_transport_http_primary_err_total {}\n",
            snap.adnl_ok,
            snap.adnl_err,
            snap.http_fallback_ok,
            snap.http_fallback_err,
            snap.http_primary_ok,
            snap.http_primary_err,
        ));
        if let Some(pool) = snap.lite_pool {
            body.push_str(&format!(
                "# HELP aegis_indexer_ton_adnl_nodes_configured Configured ADNL liteserver nodes\n\
                 # TYPE aegis_indexer_ton_adnl_nodes_configured gauge\n\
                 aegis_indexer_ton_adnl_nodes_configured {}\n\
                 # HELP aegis_indexer_ton_adnl_nodes_connected Connected ADNL liteserver nodes\n\
                 # TYPE aegis_indexer_ton_adnl_nodes_connected gauge\n\
                 aegis_indexer_ton_adnl_nodes_connected {}\n\
                 # HELP aegis_indexer_ton_adnl_nodes_healthy Healthy ADNL liteserver nodes\n\
                 # TYPE aegis_indexer_ton_adnl_nodes_healthy gauge\n\
                 aegis_indexer_ton_adnl_nodes_healthy {}\n\
                 # HELP aegis_indexer_ton_adnl_nodes_cooldown Cooldown ADNL liteserver nodes\n\
                 # TYPE aegis_indexer_ton_adnl_nodes_cooldown gauge\n\
                 aegis_indexer_ton_adnl_nodes_cooldown {}\n",
                pool.total_nodes,
                pool.connected_nodes,
                pool.healthy_nodes,
                pool.cooldown_nodes,
            ));
        }
    }
    if let Some(gateway) = &app.ton_gateway {
        let snap = gateway.metrics_snapshot();
        // Static compile-time cache labels only; never attacker-controlled.
        let per_cache = [
            ("pq_state", snap.pq_state),
            ("wallet_balances", snap.wallet_balances),
            ("jetton_wallet_addr", snap.jetton_wallet_addr),
            ("market_activity", snap.market_activity),
        ];
        let metric_families: [MetricFamilySpec; 4] = [
            ("cache_hits", "Total TON gateway cache hits", |m| m.cache_hits),
            (
                "cache_misses",
                "Total TON gateway cache misses",
                |m| m.cache_misses,
            ),
            (
                "coalesced_waits",
                "Total TON gateway singleflight coalesced waits",
                |m| m.coalesced_waits,
            ),
            (
                "upstream_errors",
                "Total TON gateway upstream errors",
                |m| m.upstream_errors,
            ),
        ];
        for (metric, help, value_of) in metric_families {
            body.push_str(&format!(
                "# HELP aegis_indexer_ton_gateway_{metric}_total {help}\n\
                 # TYPE aegis_indexer_ton_gateway_{metric}_total counter\n"
            ));
            for (cache, metrics) in &per_cache {
                body.push_str(&format!(
                    "aegis_indexer_ton_gateway_{metric}_total{{cache=\"{cache}\"}} {}\n",
                    value_of(metrics)
                ));
            }
        }
    }
    let mut resp = (StatusCode::OK, body).into_response();
    resp.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/plain; version=0.0.4; charset=utf-8"),
    );
    resp
}

async fn markets_handler(State(app): State<Arc<IndexerServerState>>) -> Response {
    // R-H1: clone only the small markets DTO + epoch metadata under the guard.
    let (epoch_id, epoch_ts, epoch_root_hex, markets) = {
        let state = app.state.read().unwrap_or_else(|e| e.into_inner());
        (
            state.epoch_id.clone(),
            state.epoch_ts,
            state.epoch_root_hex.clone(),
            state.markets.clone(),
        )
    };
    json_response(
        StatusCode::OK,
        json!({
            "epochId": epoch_id,
            "epochTs": epoch_ts,
            "epochRootHex": epoch_root_hex,
            "markets": markets
        }),
    )
}

/// Shared strict market-ID parser (API-L-07): ASCII digits only, no
/// whitespace, no `+`/`-`, no leading zeros (`00`, `01`), bounded to u16.
fn parse_market_id(raw: &str) -> Option<u16> {
    if raw.is_empty() || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    if raw.len() > 1 && raw.starts_with('0') {
        return None;
    }
    raw.parse::<u16>().ok()
}

/// Decodes a raw (percent-encoded) path parameter from the original URI,
/// mapping invalid UTF-8 (e.g. `%FF`, `%C3%28`) to `None` so handlers return
/// their JSON error envelope instead of Axum's plain-text `Path` rejection
/// (API-L-01).
fn decode_path_param(uri: &Uri, prefix: &str, suffix: &str) -> Option<String> {
    let raw = uri.path().strip_prefix(prefix)?.strip_suffix(suffix)?;
    if raw.is_empty() || raw.contains('/') {
        return None;
    }
    percent_decode_str(raw)
        .decode_utf8()
        .ok()
        .map(|decoded| decoded.into_owned())
}

fn decode_query_component(raw: &str) -> Option<String> {
    // application/x-www-form-urlencoded: literal `+` means space before
    // percent-decoding (`%2B` remains a literal plus).
    let replaced = raw.replace('+', " ");
    percent_decode_str(&replaced)
        .decode_utf8()
        .ok()
        .map(|decoded| decoded.into_owned())
}

#[derive(Clone, Copy, Debug)]
struct MarketPositionsQuery {
    limit: usize,
    offset: usize,
    liquidatable_only: bool,
}

fn parse_decimal_usize(raw: &str) -> Option<usize> {
    if raw.is_empty() || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    raw.parse::<usize>().ok()
}

/// Strict query parser for `/api/v1/markets/:id/positions` (API-L-04):
/// unknown keys, duplicate keys and malformed UTF-8 are rejected.
fn parse_market_positions_query(raw_query: &str) -> Result<MarketPositionsQuery, &'static str> {
    let mut query = MarketPositionsQuery {
        limit: 50,
        offset: 0,
        liquidatable_only: false,
    };
    if raw_query.is_empty() {
        return Ok(query);
    }
    let mut pairs: Vec<(String, String)> = Vec::new();
    for pair in raw_query.split('&') {
        let (raw_key, raw_value) = match pair.split_once('=') {
            Some((key, value)) => (key, value),
            None => (pair, ""),
        };
        let key = decode_query_component(raw_key).ok_or("invalid_query")?;
        if !matches!(key.as_str(), "limit" | "offset" | "liquidatable_only") {
            return Err("invalid_query");
        }
        if pairs.iter().any(|(existing, _)| existing == &key) {
            return Err("invalid_query");
        }
        let invalid_code = match key.as_str() {
            "limit" => "invalid_limit",
            "offset" => "invalid_offset",
            _ => "invalid_liquidatable_only",
        };
        let value = decode_query_component(raw_value).ok_or(invalid_code)?;
        pairs.push((key, value));
    }
    for (key, value) in pairs {
        match key.as_str() {
            "limit" => {
                query.limit = match parse_decimal_usize(&value) {
                    Some(v) if (1..=200).contains(&v) => v,
                    _ => return Err("invalid_limit"),
                };
            }
            "offset" => {
                query.offset = match parse_decimal_usize(&value) {
                    Some(v) if v <= 1_000_000 => v,
                    _ => return Err("invalid_offset"),
                };
            }
            "liquidatable_only" => {
                query.liquidatable_only = match value.trim().to_ascii_lowercase().as_str() {
                    "true" | "1" => true,
                    "false" | "0" => false,
                    _ => return Err("invalid_liquidatable_only"),
                };
            }
            _ => return Err("invalid_query"),
        }
    }
    Ok(query)
}

async fn market_handler(
    State(app): State<Arc<IndexerServerState>>,
    req: Request,
) -> Response {
    let raw_id = match decode_path_param(req.uri(), "/api/v1/markets/", "") {
        Some(id) => id,
        None => return error_json(StatusCode::BAD_REQUEST, "invalid_market_id"),
    };
    let market_id = match parse_market_id(&raw_id) {
        Some(v) => v,
        None => return error_json(StatusCode::BAD_REQUEST, "invalid_market_id"),
    };
    // R-H1: clone only the single requested MarketTelemetry under the guard.
    let market = {
        let state = app.state.read().unwrap_or_else(|e| e.into_inner());
        state
            .markets
            .iter()
            .find(|m| m.market_id == market_id)
            .cloned()
    };
    match market {
        Some(m) => json_response(StatusCode::OK, serde_json::to_value(&m).unwrap_or(json!({}))),
        None => error_json(StatusCode::NOT_FOUND, "market_not_found"),
    }
}

fn minimal_position_record(
    market_id: u16,
    market_name: &str,
    position_address: &str,
    pool_address: &str,
    is_sunset: bool,
) -> UserPositionRecord {
    UserPositionRecord {
        market_id,
        market_name: market_name.to_string(),
        col_amount: "0".to_string(),
        sup_amount: "0".to_string(),
        debt_amount: "0".to_string(),
        health_factor: 0.0,
        pending_wd_col: "0".to_string(),
        pending_wd_sup: "0".to_string(),
        health_factor_wad: "0".to_string(),
        effective_col_shares: "0".to_string(),
        col_shares: "0".to_string(),
        supply_shares: "0".to_string(),
        debt_shares: "0".to_string(),
        is_liquidatable: false,
        position_address: position_address.to_string(),
        pool_address: pool_address.to_string(),
        is_sunset,
        refund_l: "0".to_string(),
        refund_c: "0".to_string(),
        pq_initialized: None,
    }
}

/// Classifies `pool_address` against the registry's active/sunset pools for
/// `market_id`: `Some(true)` for a sunset pool, `Some(false)` for the active
/// pool, or `None` when the registry/market does not recognize the pool.
fn registry_pool_sunset_flag(
    registry: Option<&crate::state::RegistryTelemetry>,
    market_id: u16,
    pool_address: &str,
) -> Option<bool> {
    let reg = registry?;
    let pool = pool_address.trim();
    if pool.is_empty() {
        return None;
    }
    let market = reg.markets.iter().find(|m| m.market_id == market_id)?;
    if market.active_pool_addr.trim() == pool {
        return Some(false);
    }
    if market.sunset_pool_addr.as_deref().map(str::trim) == Some(pool) {
        return Some(true);
    }
    None
}

fn registry_has_configured_pools(registry: Option<&crate::state::RegistryTelemetry>) -> bool {
    registry
        .map(|reg| {
            reg.markets.iter().any(|m| {
                !m.active_pool_addr.trim().is_empty()
                    || m.sunset_pool_addr
                        .as_deref()
                        .map(|s| !s.trim().is_empty())
                        .unwrap_or(false)
            })
        })
        .unwrap_or(false)
}

struct DiscoveredPositionView {
    market_id: u16,
    position_address: String,
    pool_address: String,
    market_name: String,
    is_sunset: bool,
}

async fn position_handler(
    State(app): State<Arc<IndexerServerState>>,
    req: Request,
) -> Response {
    let owner = match decode_path_param(req.uri(), "/api/v1/positions/", "") {
        Some(owner) => owner,
        None => return error_json(StatusCode::BAD_REQUEST, "invalid_address"),
    };
    let trimmed = owner.trim();
    if trimmed.is_empty() || trimmed.len() > 128 {
        return error_json(StatusCode::BAD_REQUEST, "invalid_address");
    }
    let canonical = match canonicalize_basechain(trimmed) {
        Ok(c) => c,
        Err(_) => return error_json(StatusCode::BAD_REQUEST, "invalid_address"),
    };
    // R-H1: clone only the requested account + matching discovery entries
    // under the read guard; never clone the whole IndexerState.
    let (account, discovered) = {
        let state = app.state.read().unwrap_or_else(|e| e.into_inner());
        let lowered = trimmed.to_ascii_lowercase();
        let account = state
            .accounts
            .get(&canonical)
            .or_else(|| state.accounts.get(&lowered))
            .cloned()
            .map(|mut account| {
                // Refresh isSunset accurately from registry sunset pools.
                for pos in &mut account.positions {
                    if let Some(is_sunset) = registry_pool_sunset_flag(
                        state.registry.as_ref(),
                        pos.market_id,
                        &pos.pool_address,
                    ) {
                        pos.is_sunset = is_sunset;
                    }
                }
                account
            });
        let discovered: Vec<DiscoveredPositionView> = state
            .discovery
            .positions
            .iter()
            .filter(|p| p.owner.as_deref() == Some(canonical.as_str()))
            .map(|p| {
                let market_name = state
                    .markets
                    .iter()
                    .find(|m| m.market_id == p.market_id)
                    .map(|m| m.name.clone())
                    .unwrap_or_else(|| format!("Market {}", p.market_id));
                let is_sunset = registry_pool_sunset_flag(
                    state.registry.as_ref(),
                    p.market_id,
                    &p.pool_address,
                )
                .unwrap_or_else(|| {
                    if registry_has_configured_pools(state.registry.as_ref()) {
                        false
                    } else {
                        let active_pool = state
                            .registry
                            .as_ref()
                            .and_then(|r| {
                                r.markets
                                    .iter()
                                    .find(|m| m.market_id == p.market_id)
                                    .map(|m| m.active_pool_addr.clone())
                            })
                            .unwrap_or_default();
                        !p.pool_address.is_empty()
                            && !active_pool.is_empty()
                            && p.pool_address != active_pool
                    }
                });
                DiscoveredPositionView {
                    market_id: p.market_id,
                    position_address: p.position_address.clone(),
                    pool_address: p.pool_address.clone(),
                    market_name,
                    is_sunset,
                }
            })
            .collect();
        (account, discovered)
    };
    if account.is_none() && discovered.is_empty() {
        return json_response(
            StatusCode::NOT_FOUND,
            json!({ "error": "position_not_found", "address": trimmed }),
        );
    }
    let mut account = account.unwrap_or_else(|| {
        let addr = aegis_core::TonAddress::parse_basechain(&canonical)
            .unwrap_or_else(|_| aegis_core::TonAddress::zero());
        crate::state::UserAccountRecord {
            address: addr.to_friendly(false, false),
            xmss_height: 0,
            xmss_root_hex: String::new(),
            network_id: None,
            tep911_backup_hash: None,
            slots: Vec::new(),
            positions: Vec::new(),
        }
    });
    for d in discovered {
        if account.positions.iter().any(|p| {
            p.position_address == d.position_address
                || (p.market_id == d.market_id
                    && !d.pool_address.is_empty()
                    && p.pool_address == d.pool_address)
        }) {
            continue;
        }
        account.positions.push(minimal_position_record(
            d.market_id,
            &d.market_name,
            &d.position_address,
            &d.pool_address,
            d.is_sunset,
        ));
    }
    account.positions.sort_by(|a, b| {
        a.market_id
            .cmp(&b.market_id)
            .then_with(|| a.pool_address.cmp(&b.pool_address))
            .then_with(|| a.position_address.cmp(&b.position_address))
    });
    json_response(
        StatusCode::OK,
        serde_json::to_value(account).unwrap_or(json!({})),
    )
}

async fn market_positions_handler(
    State(app): State<Arc<IndexerServerState>>,
    req: Request,
) -> Response {
    let raw_id = match decode_path_param(req.uri(), "/api/v1/markets/", "/positions") {
        Some(id) => id,
        None => return error_json(StatusCode::BAD_REQUEST, "invalid_market_id"),
    };
    let market_id = match parse_market_id(&raw_id) {
        Some(v) => v,
        None => return error_json(StatusCode::BAD_REQUEST, "invalid_market_id"),
    };
    let parsed_query = match parse_market_positions_query(req.uri().query().unwrap_or("")) {
        Ok(q) => q,
        Err(code) => return error_json(StatusCode::BAD_REQUEST, code),
    };
    let limit = parsed_query.limit;
    let offset = parsed_query.offset;
    let liquidatable_only = parsed_query.liquidatable_only;
    // H4: sort lightweight references under the read guard, slice the page,
    // and only materialize `serde_json::Value` DTOs for the requested page.
    let (page, total, has_more, next_offset) = {
        enum PositionSortEntry<'a> {
            Account {
                owner: &'a str,
                position: &'a UserPositionRecord,
                is_sunset: Option<bool>,
            },
            Discovery {
                owner: &'a str,
                discovered: &'a aegis_core::ton::discovery::DiscoveredPosition,
                is_sunset: bool,
            },
        }
        impl PositionSortEntry<'_> {
            fn sort_key(&self) -> (&str, &str) {
                match self {
                    PositionSortEntry::Account {
                        owner, position, ..
                    } => (owner, position.position_address.as_str()),
                    PositionSortEntry::Discovery {
                        owner, discovered, ..
                    } => (owner, discovered.position_address.as_str()),
                }
            }
        }

        let state = app.state.read().unwrap_or_else(|e| e.into_inner());
        if !state.markets.iter().any(|m| m.market_id == market_id) {
            return error_json(StatusCode::NOT_FOUND, "market_not_found");
        }
        let market_name = state
            .markets
            .iter()
            .find(|m| m.market_id == market_id)
            .map(|m| m.name.clone())
            .unwrap_or_else(|| format!("Market {market_id}"));
        let mut entries: Vec<PositionSortEntry<'_>> = Vec::new();
        for (owner_key, account) in &state.accounts {
            for p in &account.positions {
                if p.market_id != market_id {
                    continue;
                }
                if liquidatable_only && !p.is_liquidatable {
                    continue;
                }
                let is_sunset = registry_pool_sunset_flag(
                    state.registry.as_ref(),
                    p.market_id,
                    &p.pool_address,
                );
                entries.push(PositionSortEntry::Account {
                    owner: owner_key.as_str(),
                    position: p,
                    is_sunset,
                });
            }
        }
        if !liquidatable_only {
            for d in &state.discovery.positions {
                if d.market_id != market_id {
                    continue;
                }
                let Some(owner_raw) = d.owner.as_deref() else {
                    continue;
                };
                let already_indexed = state.accounts.get(owner_raw).is_some_and(|account| {
                    account.positions.iter().any(|p| {
                        p.market_id == market_id
                            && (p.position_address == d.position_address
                                || (!d.pool_address.is_empty()
                                    && p.pool_address == d.pool_address))
                    })
                });
                if already_indexed {
                    continue;
                }
                let is_sunset = registry_pool_sunset_flag(
                    state.registry.as_ref(),
                    market_id,
                    &d.pool_address,
                )
                .unwrap_or(false);
                entries.push(PositionSortEntry::Discovery {
                    owner: owner_raw,
                    discovered: d,
                    is_sunset,
                });
            }
        }
        entries.sort_by(|a, b| a.sort_key().cmp(&b.sort_key()));
        let total = entries.len();
        let page_len = entries.len().saturating_sub(offset).min(limit);
        let mut page: Vec<serde_json::Value> = Vec::with_capacity(page_len);
        for entry in entries.iter().skip(offset).take(limit) {
            match entry {
                PositionSortEntry::Account {
                    owner,
                    position,
                    is_sunset,
                } => {
                    let mut value =
                        serde_json::to_value(*position).unwrap_or_else(|_| json!({}));
                    if let serde_json::Value::Object(obj) = &mut value {
                        obj.insert("owner".to_string(), json!(*owner));
                        if let Some(is_sunset) = is_sunset {
                            obj.insert("isSunset".to_string(), json!(*is_sunset));
                        }
                    }
                    page.push(value);
                }
                PositionSortEntry::Discovery {
                    owner,
                    discovered,
                    is_sunset,
                } => {
                    let record = minimal_position_record(
                        market_id,
                        &market_name,
                        &discovered.position_address,
                        &discovered.pool_address,
                        *is_sunset,
                    );
                    let mut value =
                        serde_json::to_value(&record).unwrap_or_else(|_| json!({}));
                    if let serde_json::Value::Object(obj) = &mut value {
                        obj.insert("owner".to_string(), json!(*owner));
                        obj.insert("discovered".to_string(), json!(true));
                    }
                    page.push(value);
                }
            }
        }
        // API-L-03: expose explicit cursor-style pagination metadata.
        let next_offset_value = offset.saturating_add(page.len());
        let has_more = next_offset_value < total;
        let next_offset = if has_more {
            Some(next_offset_value)
        } else {
            None
        };
        (page, total, has_more, next_offset)
    };
    json_response(
        StatusCode::OK,
        json!({
            "marketId": market_id,
            "total": total,
            "limit": limit,
            "offset": offset,
            "hasMore": has_more,
            "nextOffset": next_offset,
            "positions": page
        }),
    )
}

const MARKET_HISTORY_MAX_RESPONSE_POINTS: usize = 256;

fn parse_market_history_timeframe(raw: &str) -> Option<&'static str> {
    match raw {
        "1m" => Some("1m"),
        "5m" => Some("5m"),
        "15m" => Some("15m"),
        "30m" => Some("30m"),
        "1h" => Some("1h"),
        "4h" => Some("4h"),
        "24h" => Some("24h"),
        "1d" => Some("1d"),
        "7d" => Some("7d"),
        "1w" => Some("1w"),
        "30d" => Some("30d"),
        "1M" => Some("1M"),
        "90d" => Some("90d"),
        "1y" => Some("1y"),
        _ => None,
    }
}

fn timeframe_duration_sec(timeframe: &str) -> u64 {
    // Exact parity with TMA `tradeView.ts::CHART_HISTORY_WINDOW_SEC`.
    match timeframe {
        "1m" => 3_600,
        "5m" => 18_000,
        "15m" => 57_600,
        "30m" => 86_400,
        "1h" => 86_400,
        "4h" => 604_800,
        "24h" | "1d" => 86_400,
        "7d" | "1w" => 604_800,
        "30d" | "1M" => 2_592_000,
        "90d" => 7_776_000,
        "1y" => 31_536_000,
        _ => 604_800,
    }
}

/// Strict query parser for `/api/v1/markets/:id/history`: `timeframe` is
/// optional (default `7d`); unknown/duplicate keys, malformed UTF-8 and
/// unsupported timeframes are rejected with 400.
fn parse_market_history_query(raw_query: &str) -> Result<&'static str, &'static str> {
    let mut timeframe: &'static str = "7d";
    if raw_query.is_empty() {
        return Ok(timeframe);
    }
    let mut seen_timeframe = false;
    for pair in raw_query.split('&') {
        let (raw_key, raw_value) = match pair.split_once('=') {
            Some((key, value)) => (key, value),
            None => (pair, ""),
        };
        let key = decode_query_component(raw_key).ok_or("invalid_query")?;
        if key != "timeframe" {
            return Err("invalid_query");
        }
        if seen_timeframe {
            return Err("invalid_query");
        }
        let value = decode_query_component(raw_value).ok_or("invalid_timeframe")?;
        timeframe = parse_market_history_timeframe(&value).ok_or("invalid_timeframe")?;
        seen_timeframe = true;
    }
    Ok(timeframe)
}

fn downsample_history_points(
    points: &[MarketHistoryPoint],
    max_points: usize,
) -> Vec<MarketHistoryPoint> {
    if points.len() <= max_points || max_points < 2 {
        return points.to_vec();
    }
    let last_index = points.len() - 1;
    let mut out = Vec::with_capacity(max_points);
    for i in 0..max_points {
        let idx = i * last_index / (max_points - 1);
        out.push(points[idx].clone());
    }
    out
}

trait HistoryPointsSource {
    fn history_segments(&self) -> (&[MarketHistoryPoint], &[MarketHistoryPoint]);
}

impl HistoryPointsSource for [MarketHistoryPoint] {
    fn history_segments(&self) -> (&[MarketHistoryPoint], &[MarketHistoryPoint]) {
        (self, &[])
    }
}

impl HistoryPointsSource for Vec<MarketHistoryPoint> {
    fn history_segments(&self) -> (&[MarketHistoryPoint], &[MarketHistoryPoint]) {
        (self.as_slice(), &[])
    }
}

impl HistoryPointsSource for VecDeque<MarketHistoryPoint> {
    fn history_segments(&self) -> (&[MarketHistoryPoint], &[MarketHistoryPoint]) {
        self.as_slices()
    }
}

fn history_points_get<S: HistoryPointsSource + ?Sized>(
    source: &S,
    idx: usize,
) -> Option<&MarketHistoryPoint> {
    let (first, second) = source.history_segments();
    if idx < first.len() {
        first.get(idx)
    } else {
        second.get(idx - first.len())
    }
}

fn history_points_iter<S: HistoryPointsSource + ?Sized>(
    source: &S,
) -> std::iter::Chain<std::slice::Iter<'_, MarketHistoryPoint>, std::slice::Iter<'_, MarketHistoryPoint>>
{
    let (first, second) = source.history_segments();
    first.iter().chain(second.iter())
}

fn history_points_strictly_sorted<S: HistoryPointsSource + ?Sized>(source: &S) -> bool {
    let mut iter = history_points_iter(source);
    let mut prev = match iter.next() {
        Some(point) => point.timestamp_sec,
        None => return true,
    };
    for point in iter {
        if point.timestamp_sec <= prev {
            return false;
        }
        prev = point.timestamp_sec;
    }
    true
}

fn next_history_point_in_window<'a, S: HistoryPointsSource + ?Sized>(
    points: &'a S,
    idx: &mut usize,
    window_start: u64,
    now_sec: u64,
) -> Option<&'a MarketHistoryPoint> {
    while let Some(point) = history_points_get(points, *idx) {
        if point.timestamp_sec < window_start {
            *idx += 1;
            continue;
        }
        if point.timestamp_sec > now_sec {
            return None;
        }
        return Some(point);
    }
    None
}

/// High-resolution ring serves recent windows when it covers the full window.
/// Whenever the requested window starts before the oldest retained high-res
/// point (or the ring is empty), or for >24h lookbacks, linearly merge the
/// sorted yearly hourly tier with the sorted recent high-res ring (high-res
/// overrides equal timestamps), then evenly downsample to <= 256 points.
fn query_market_history_points_impl<H, O>(
    high_res: &H,
    hourly: &O,
    timeframe: &str,
    now_sec: u64,
) -> Vec<MarketHistoryPoint>
where
    H: HistoryPointsSource + ?Sized,
    O: HistoryPointsSource + ?Sized,
{
    let window_sec = timeframe_duration_sec(timeframe);
    let window_start = now_sec.saturating_sub(window_sec);
    let high_res_covers_window = history_points_get(high_res, 0)
        .is_some_and(|first| first.timestamp_sec <= window_start);
    let merge_hourly = window_sec > 86_400 || !high_res_covers_window;
    let mut refs: Vec<&MarketHistoryPoint> = Vec::new();
    if merge_hourly
        && !(history_points_strictly_sorted(hourly)
            && history_points_strictly_sorted(high_res))
    {
        // Defensive fallback for unsorted legacy fixtures: preserve exact
        // timestamp-sorted override semantics.
        let mut merged: std::collections::BTreeMap<u64, MarketHistoryPoint> =
            std::collections::BTreeMap::new();
        for point in history_points_iter(hourly).filter(|p| {
            p.timestamp_sec >= window_start && p.timestamp_sec <= now_sec
        }) {
            merged.insert(point.timestamp_sec, point.clone());
        }
        for point in history_points_iter(high_res).filter(|p| {
            p.timestamp_sec >= window_start && p.timestamp_sec <= now_sec
        }) {
            merged.insert(point.timestamp_sec, point.clone());
        }
        let points: Vec<MarketHistoryPoint> = merged.into_values().collect();
        return downsample_history_points(&points, MARKET_HISTORY_MAX_RESPONSE_POINTS);
    }
    if merge_hourly {
        let mut hi = 0usize;
        let mut hr = 0usize;
        loop {
            let hourly_point =
                next_history_point_in_window(hourly, &mut hi, window_start, now_sec);
            let high_res_point =
                next_history_point_in_window(high_res, &mut hr, window_start, now_sec);
            match (hourly_point, high_res_point) {
                (None, None) => break,
                (Some(hp), None) => {
                    let ts = hp.timestamp_sec;
                    let mut chosen = hp;
                    while let Some(next) = history_points_get(hourly, hi) {
                        if next.timestamp_sec != ts {
                            break;
                        }
                        chosen = next;
                        hi += 1;
                    }
                    refs.push(chosen);
                }
                (None, Some(gp)) => {
                    let ts = gp.timestamp_sec;
                    let mut chosen = gp;
                    while let Some(next) = history_points_get(high_res, hr) {
                        if next.timestamp_sec != ts {
                            break;
                        }
                        chosen = next;
                        hr += 1;
                    }
                    refs.push(chosen);
                }
                (Some(hp), Some(gp)) if hp.timestamp_sec < gp.timestamp_sec => {
                    let ts = hp.timestamp_sec;
                    let mut chosen = hp;
                    while let Some(next) = history_points_get(hourly, hi) {
                        if next.timestamp_sec != ts {
                            break;
                        }
                        chosen = next;
                        hi += 1;
                    }
                    refs.push(chosen);
                }
                (Some(hp), Some(gp)) if hp.timestamp_sec > gp.timestamp_sec => {
                    let ts = gp.timestamp_sec;
                    let mut chosen = gp;
                    while let Some(next) = history_points_get(high_res, hr) {
                        if next.timestamp_sec != ts {
                            break;
                        }
                        chosen = next;
                        hr += 1;
                    }
                    refs.push(chosen);
                }
                (Some(hp), Some(gp)) => {
                    let ts = hp.timestamp_sec;
                    while let Some(next) = history_points_get(hourly, hi) {
                        if next.timestamp_sec != ts {
                            break;
                        }
                        hi += 1;
                    }
                    let mut chosen = gp;
                    while let Some(next) = history_points_get(high_res, hr) {
                        if next.timestamp_sec != ts {
                            break;
                        }
                        chosen = next;
                        hr += 1;
                    }
                    refs.push(chosen);
                }
            }
        }
    } else {
        for point in history_points_iter(high_res) {
            if point.timestamp_sec >= window_start && point.timestamp_sec <= now_sec {
                refs.push(point);
            }
        }
    }
    let len = refs.len();
    if len > MARKET_HISTORY_MAX_RESPONSE_POINTS {
        let last_index = len - 1;
        let max_points = MARKET_HISTORY_MAX_RESPONSE_POINTS;
        (0..max_points)
            .map(|i| refs[i * last_index / (max_points - 1)].clone())
            .collect()
    } else {
        refs.into_iter().cloned().collect()
    }
}

#[cfg(test)]
fn query_market_history_points(
    high_res: &[MarketHistoryPoint],
    hourly: &[MarketHistoryPoint],
    timeframe: &str,
    now_sec: u64,
) -> Vec<MarketHistoryPoint> {
    query_market_history_points_impl(high_res, hourly, timeframe, now_sec)
}

async fn market_history_handler(
    State(app): State<Arc<IndexerServerState>>,
    req: Request,
) -> Response {
    let raw_id = match decode_path_param(req.uri(), "/api/v1/markets/", "/history") {
        Some(id) => id,
        None => return error_json(StatusCode::BAD_REQUEST, "invalid_market_id"),
    };
    let market_id = match parse_market_id(&raw_id) {
        Some(v) => v,
        None => return error_json(StatusCode::BAD_REQUEST, "invalid_market_id"),
    };
    let timeframe = match parse_market_history_query(req.uri().query().unwrap_or("")) {
        Ok(tf) => tf,
        Err(code) => return error_json(StatusCode::BAD_REQUEST, code),
    };
    let now_sec = aegis_core::oracle::sources::system_now_sec();
    // Strict in-window filtering: no out-of-window latest-point fallback;
    // genuinely empty windows return `points: []`. Merge while holding the
    // read guard and clone only the final <= 256-point response vector.
    let points = {
        let state = app.state.read().unwrap_or_else(|e| e.into_inner());
        if !state.markets.iter().any(|m| m.market_id == market_id) {
            return error_json(StatusCode::NOT_FOUND, "market_not_found");
        }
        let empty = VecDeque::new();
        let history = state
            .market_history
            .get(&market_id)
            .unwrap_or(&empty);
        let hourly = state
            .market_history_hourly
            .get(&market_id)
            .unwrap_or(&empty);
        query_market_history_points_impl(history, hourly, timeframe, now_sec)
    };
    let points_value = serde_json::to_value(&points).unwrap_or_else(|_| json!([]));
    json_response(
        StatusCode::OK,
        json!({
            "marketId": market_id,
            "timeframe": timeframe,
            "points": points_value
        }),
    )
}

async fn registry_handler(State(app): State<Arc<IndexerServerState>>) -> Response {
    // R-H1: clone only the optional registry snapshot under the read guard.
    let registry = { app.state.read().unwrap_or_else(|e| e.into_inner()).registry.clone() };
    match registry {
        Some(registry) => {
            json_response(StatusCode::OK, serde_json::to_value(&registry).unwrap_or_else(|_| json!({})))
        }
        None => json_response(
            StatusCode::OK,
            json!({
                "configured": false,
                "protocolVersion": 0,
                "minClientVersion": 0,
                "guardianAddr": null,
                "oracleAddr": null,
                "wtonMasterAddr": null,
                "entryCount": 0,
                "markets": []
            }),
        ),
    }
}

async fn oracle_proof_handler(
    State(app): State<Arc<IndexerServerState>>,
    req: Request,
) -> Response {
    let raw_id = match decode_path_param(req.uri(), "/api/v1/oracle/proof/", "") {
        Some(id) => id,
        None => return error_json(StatusCode::BAD_REQUEST, "invalid_market_id"),
    };
    let market_id = match parse_market_id(&raw_id) {
        Some(v) => v,
        None => return error_json(StatusCode::BAD_REQUEST, "invalid_market_id"),
    };
    // API-L-07: consistent 404 market_not_found for syntactically valid but
    // unknown market IDs across `/markets/:id`, `/markets/:id/positions` and
    // `/oracle/proof/:marketId`.
    let known_market = app
        .state
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .markets
        .iter()
        .any(|m| m.market_id == market_id);
    if !known_market {
        return error_json(StatusCode::NOT_FOUND, "market_not_found");
    }
    let proof = {
        let proofs = app.oracle_proofs.read().unwrap_or_else(|e| e.into_inner());
        proofs.get(&market_id).cloned()
    };
    match proof {
        Some(proof) => json_response(
            StatusCode::OK,
            serde_json::to_value(&proof).unwrap_or(json!({})),
        ),
        None => error_json(StatusCode::NOT_FOUND, "oracle_proof_unavailable"),
    }
}

async fn kyt_screen_handler(
    State(app): State<Arc<IndexerServerState>>,
    req: Request,
) -> Response {
    let address = match decode_path_param(req.uri(), "/api/v1/kyt/screen/", "") {
        Some(address) => address,
        None => return error_json(StatusCode::BAD_REQUEST, "invalid_address"),
    };
    let trimmed = address.trim();
    if trimmed.is_empty() || trimmed.len() > 128 {
        return error_json(StatusCode::BAD_REQUEST, "invalid_address");
    }
    match app.kyt.screen(trimmed).await {
        Ok(result) => match serde_json::to_value(&result) {
            Ok(value) => json_response(StatusCode::OK, value),
            Err(_) => error_json(StatusCode::SERVICE_UNAVAILABLE, "kyt_unavailable"),
        },
        // T-08: masterchain / malformed addresses are 400 before any lookup.
        Err(CoreError::Address(_)) => error_json(StatusCode::BAD_REQUEST, "invalid_address"),
        Err(_) => error_json(StatusCode::SERVICE_UNAVAILABLE, "kyt_unavailable"),
    }
}

#[derive(Clone, Copy, Debug)]
struct OhlcvQuery {
    timeframe: Timeframe,
    limit: usize,
}

fn parse_ohlcv_timeframe(raw: &str) -> Option<Timeframe> {
    match raw {
        "1m" => Some(Timeframe::M1),
        "5m" => Some(Timeframe::M5),
        "15m" => Some(Timeframe::M15),
        "30m" => Some(Timeframe::M30),
        "1h" => Some(Timeframe::H1),
        "4h" => Some(Timeframe::H4),
        "1d" => Some(Timeframe::D1),
        _ => None,
    }
}

/// Strict query parser for `/api/v1/ohlcv/:market_id`:
/// `tf` in `{1m,5m,15m,30m,1h,4h,1d}` (default `15m`), `limit` in
/// `1..=1000` (default `256`). Unknown/duplicate/malformed keys are rejected
/// with `invalid_query`.
fn parse_ohlcv_query(raw_query: &str) -> Result<OhlcvQuery, &'static str> {
    if raw_query.is_empty() {
        return Ok(OhlcvQuery {
            timeframe: Timeframe::M15,
            limit: DEFAULT_OHLCV_LIMIT,
        });
    }
    let mut pairs: Vec<(String, String)> = Vec::new();
    let mut seen_keys: Vec<String> = Vec::new();
    for pair in raw_query.split('&') {
        let (raw_key, raw_value) = match pair.split_once('=') {
            Some((key, value)) => (key, value),
            None => (pair, ""),
        };
        let key = decode_query_component(raw_key).ok_or("invalid_query")?;
        if key.is_empty() || !matches!(key.as_str(), "tf" | "limit") {
            return Err("invalid_query");
        }
        if seen_keys.iter().any(|existing| existing == &key) {
            return Err("invalid_query");
        }
        seen_keys.push(key.clone());
        pairs.push((key, raw_value.to_string()));
    }
    let mut timeframe: Option<Timeframe> = None;
    let mut limit: Option<usize> = None;
    for (key, raw_value) in pairs {
        match key.as_str() {
            "tf" => {
                let value = decode_query_component(&raw_value).ok_or("invalid_tf")?;
                timeframe = Some(parse_ohlcv_timeframe(&value).ok_or("invalid_tf")?);
            }
            "limit" => {
                let value = decode_query_component(&raw_value).ok_or("invalid_limit")?;
                if value.is_empty() || !value.bytes().all(|b| b.is_ascii_digit()) {
                    return Err("invalid_limit");
                }
                let parsed = value.parse::<usize>().map_err(|_| "invalid_limit")?;
                if !(1..=MAX_OHLCV_LIMIT).contains(&parsed) {
                    return Err("invalid_limit");
                }
                limit = Some(parsed);
            }
            _ => return Err("invalid_query"),
        }
    }
    Ok(OhlcvQuery {
        timeframe: timeframe.unwrap_or(Timeframe::M15),
        limit: limit.unwrap_or(DEFAULT_OHLCV_LIMIT),
    })
}

fn strip_etag_weak_prefix(tag: &str) -> &str {
    tag.strip_prefix("W/")
        .or_else(|| tag.strip_prefix("w/"))
        .unwrap_or(tag)
        .trim()
}

/// Weak comparison per RFC 7232 `If-None-Match`: supports exact strong tags,
/// `W/`-prefixed weak tags, comma-separated lists, and `*`.
fn if_none_match_matches(headers: &HeaderMap, etag: &str) -> bool {
    let target = strip_etag_weak_prefix(etag.trim());
    for value in headers.get_all(header::IF_NONE_MATCH).iter() {
        let Ok(raw) = value.to_str() else {
            continue;
        };
        for candidate in raw.split(',') {
            let candidate = candidate.trim();
            if candidate == "*" {
                return true;
            }
            if strip_etag_weak_prefix(candidate) == target {
                return true;
            }
        }
    }
    false
}

async fn ohlcv_handler(State(app): State<Arc<IndexerServerState>>, req: Request) -> Response {
    let raw_id = match decode_path_param(req.uri(), "/api/v1/ohlcv/", "") {
        Some(id) => id,
        None => return error_json(StatusCode::BAD_REQUEST, "invalid_market_id"),
    };
    let market_id = match parse_market_id(&raw_id) {
        Some(v) => v,
        None => return error_json(StatusCode::BAD_REQUEST, "invalid_market_id"),
    };
    let query = match parse_ohlcv_query(req.uri().query().unwrap_or("")) {
        Ok(q) => q,
        Err(code) => return error_json(StatusCode::BAD_REQUEST, code),
    };
    let Some(runtime) = app.ohlcv.as_ref() else {
        return error_json(StatusCode::NOT_FOUND, "ohlcv_unavailable");
    };
    // All five canonical pools (0..=4) are served from the OHLCV runtime even
    // though the lending IndexerState only tracks markets 0..=2.
    let Some(data) = runtime.query_candles_shared(market_id, query.timeframe, query.limit) else {
        return error_json(StatusCode::NOT_FOUND, "ohlcv_unavailable");
    };
    let etag_header = match HeaderValue::from_str(data.etag()) {
        Ok(value) => value,
        Err(_) => return error_json(StatusCode::INTERNAL_SERVER_ERROR, "ohlcv_unavailable"),
    };
    if if_none_match_matches(req.headers(), data.etag()) {
        let mut resp = Response::new(Body::empty());
        *resp.status_mut() = StatusCode::NOT_MODIFIED;
        resp.headers_mut().insert(header::ETAG, etag_header);
        resp.headers_mut().insert(
            header::CACHE_CONTROL,
            HeaderValue::from_static(OHLCV_CACHE_CONTROL),
        );
        return resp;
    }
    let body = match data.to_json_bytes() {
        Ok(body) => body,
        Err(_) => return error_json(StatusCode::INTERNAL_SERVER_ERROR, "ohlcv_unavailable"),
    };
    let mut resp = Response::new(Body::from(body));
    *resp.status_mut() = StatusCode::OK;
    resp.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json; charset=utf-8"),
    );
    resp.headers_mut().insert(header::ETAG, etag_header);
    resp.headers_mut().insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static(OHLCV_CACHE_CONTROL),
    );
    resp
}

fn gateway_error_response(err: GatewayError) -> Response {
    match err.kind() {
        GatewayErrorKind::BadRequest => error_json(StatusCode::BAD_REQUEST, err.message()),
        GatewayErrorKind::NotFound => error_json(StatusCode::NOT_FOUND, err.message()),
        GatewayErrorKind::Upstream => error_json(StatusCode::BAD_GATEWAY, "ton_upstream_error"),
        GatewayErrorKind::Overloaded => {
            error_json(StatusCode::SERVICE_UNAVAILABLE, "ton_gateway_overloaded")
        }
    }
}

fn parse_pq_state_query(raw_query: &str) -> Result<bool, &'static str> {
    if raw_query.is_empty() {
        return Ok(false);
    }
    let mut fresh = false;
    let mut seen_fresh = false;
    for pair in raw_query.split('&') {
        let (raw_key, raw_value) = match pair.split_once('=') {
            Some((k, v)) => (k, v),
            None => (pair, ""),
        };
        let key = decode_query_component(raw_key).ok_or("invalid_query")?;
        if key != "fresh" || seen_fresh {
            return Err("invalid_query");
        }
        seen_fresh = true;
        let value = decode_query_component(raw_value).ok_or("invalid_fresh")?;
        fresh = match value.trim().to_ascii_lowercase().as_str() {
            "1" | "true" => true,
            "0" | "false" => false,
            _ => return Err("invalid_fresh"),
        };
    }
    Ok(fresh)
}

fn parse_wallet_balances_query(raw_query: &str) -> Result<WalletMasterQuery, &'static str> {
    let mut query = WalletMasterQuery::default();
    if raw_query.is_empty() {
        return Ok(query);
    }
    let mut seen_keys: Vec<String> = Vec::new();
    for pair in raw_query.split('&') {
        let (raw_key, raw_value) = match pair.split_once('=') {
            Some((k, v)) => (k, v),
            None => (pair, ""),
        };
        let key = decode_query_component(raw_key).ok_or("invalid_query")?;
        if !matches!(
            key.as_str(),
            "usdtMaster" | "tstonMaster" | "stonMaster" | "fresh"
        ) {
            return Err("invalid_query");
        }
        if seen_keys.iter().any(|existing| existing == &key) {
            return Err("invalid_query");
        }
        seen_keys.push(key.clone());
        if key == "fresh" {
            let value = decode_query_component(raw_value).ok_or("invalid_fresh")?;
            query.fresh = match value.trim().to_ascii_lowercase().as_str() {
                "1" | "true" => true,
                "0" | "false" => false,
                _ => return Err("invalid_fresh"),
            };
            continue;
        }
        let value = decode_query_component(raw_value).ok_or("invalid_query")?;
        let trimmed = value.trim();
        let opt = (!trimmed.is_empty()).then(|| trimmed.to_string());
        match key.as_str() {
            "usdtMaster" => query.usdt_master = opt,
            "tstonMaster" => query.tston_master = opt,
            "stonMaster" => query.ston_master = opt,
            _ => return Err("invalid_query"),
        }
    }
    Ok(query)
}

fn parse_market_activity_query(raw_query: &str) -> Result<usize, &'static str> {
    if raw_query.is_empty() {
        return Ok(MARKET_ACTIVITY_DEFAULT_LIMIT);
    }
    let mut seen_limit = false;
    let mut limit = MARKET_ACTIVITY_DEFAULT_LIMIT;
    for pair in raw_query.split('&') {
        let (raw_key, raw_value) = match pair.split_once('=') {
            Some((k, v)) => (k, v),
            None => (pair, ""),
        };
        let key = decode_query_component(raw_key).ok_or("invalid_query")?;
        if key != "limit" || seen_limit {
            return Err("invalid_query");
        }
        seen_limit = true;
        let value = decode_query_component(raw_value).ok_or("invalid_limit")?;
        let trimmed = value.trim();
        if trimmed.is_empty() || !trimmed.bytes().all(|b| b.is_ascii_digit()) {
            return Err("invalid_limit");
        }
        let parsed = trimmed.parse::<usize>().map_err(|_| "invalid_limit")?;
        if !(1..=MARKET_ACTIVITY_FETCH_LIMIT).contains(&parsed) {
            return Err("invalid_limit");
        }
        limit = parsed;
    }
    Ok(limit)
}

async fn ton_pq_state_handler(
    State(app): State<Arc<IndexerServerState>>,
    req: Request,
) -> Response {
    let address = match decode_path_param(req.uri(), "/api/v1/ton/pq-state/", "") {
        Some(address) => address,
        None => return error_json(StatusCode::BAD_REQUEST, "invalid_address"),
    };
    let fresh = match parse_pq_state_query(req.uri().query().unwrap_or("")) {
        Ok(v) => v,
        Err(code) => return error_json(StatusCode::BAD_REQUEST, code),
    };
    let Some(gateway) = app.ton_gateway.as_ref() else {
        return error_json(StatusCode::SERVICE_UNAVAILABLE, "ton_gateway_unavailable");
    };
    match gateway.get_pq_state(&address, fresh).await {
        Ok(payload) => json_response_ref(StatusCode::OK, &payload),
        Err(err) => gateway_error_response(err),
    }
}

async fn wallet_balances_handler(
    State(app): State<Arc<IndexerServerState>>,
    req: Request,
) -> Response {
    let address = match decode_path_param(req.uri(), "/api/v1/wallet/", "/balances") {
        Some(address) => address,
        None => return error_json(StatusCode::BAD_REQUEST, "invalid_address"),
    };
    let query_masters = match parse_wallet_balances_query(req.uri().query().unwrap_or("")) {
        Ok(q) => q,
        Err(code) => return error_json(StatusCode::BAD_REQUEST, code),
    };
    let Some(gateway) = app.ton_gateway.as_ref() else {
        return error_json(StatusCode::SERVICE_UNAVAILABLE, "ton_gateway_unavailable");
    };
    match gateway.get_wallet_balances(&address, query_masters).await {
        Ok(payload) => json_response_ref(StatusCode::OK, &payload),
        Err(err) => gateway_error_response(err),
    }
}

async fn market_activity_handler(
    State(app): State<Arc<IndexerServerState>>,
    req: Request,
) -> Response {
    let raw_id = match decode_path_param(req.uri(), "/api/v1/markets/", "/activity") {
        Some(id) => id,
        None => return error_json(StatusCode::BAD_REQUEST, "invalid_market_id"),
    };
    let market_id = match parse_market_id(&raw_id) {
        Some(v) => v,
        None => return error_json(StatusCode::BAD_REQUEST, "invalid_market_id"),
    };
    let limit = match parse_market_activity_query(req.uri().query().unwrap_or("")) {
        Ok(l) => l,
        Err(code) => return error_json(StatusCode::BAD_REQUEST, code),
    };
    let Some(gateway) = app.ton_gateway.as_ref() else {
        return error_json(StatusCode::SERVICE_UNAVAILABLE, "ton_gateway_unavailable");
    };
    match gateway.get_market_activity(market_id, limit).await {
        Ok(payload) => json_response_ref(StatusCode::OK, &payload),
        Err(err) => gateway_error_response(err),
    }
}

async fn not_found_handler() -> Response {
    error_json(StatusCode::NOT_FOUND, "not_found")
}

pub fn build_router(state: Arc<IndexerServerState>) -> Router {
    Router::new()
        .route("/health", get(health_handler))
        .route("/livez", get(livez_handler))
        .route("/metrics", get(metrics_handler))
        .route("/api/v1/registry", get(registry_handler))
        .route("/api/v1/markets", get(markets_handler))
        .route("/api/v1/markets/:id", get(market_handler))
        .route("/api/v1/markets/:id/positions", get(market_positions_handler))
        .route("/api/v1/markets/:id/history", get(market_history_handler))
        .route("/api/v1/markets/:id/activity", get(market_activity_handler))
        .route("/api/v1/positions/:owner", get(position_handler))
        .route("/api/v1/oracle/proof/:marketId", get(oracle_proof_handler))
        .route("/api/v1/kyt/screen/:address", get(kyt_screen_handler))
        .route("/api/v1/ohlcv/:market_id", get(ohlcv_handler))
        .route("/api/v1/ton/pq-state/:address", get(ton_pq_state_handler))
        .route("/api/v1/wallet/:address/balances", get(wallet_balances_handler))
        .fallback(not_found_handler)
        .layer(DefaultBodyLimit::max(MAX_REQUEST_BODY_BYTES))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            hardening_middleware,
        ))
        .with_state(state)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state::{create_default_indexer_state, UserAccountRecord};
    use aegis_ohlcv::{pool_by_market_id, DecodedSwap, IngestOutcome, OhlcvAggregator};
    use crate::ohlcv::{
        OhlcvRuntime, OhlcvRuntimeConfig, OhlcvSyncSource, TONCENTER_BASE_URL,
        DEFAULT_ADNL_MAX_CONNECTIONS, DEFAULT_ADNL_TIMEOUT_MS,
    };
    use axum::body::Body;
    use axum::http::Request as HttpRequest;
    use tower::ServiceExt;

    struct ReadyLocalDenylistProvider;

    #[async_trait::async_trait]
    impl aegis_core::kyt::KytProvider for ReadyLocalDenylistProvider {
        fn kind(&self) -> aegis_core::kyt::KytProviderKind {
            aegis_core::kyt::KytProviderKind::LocalDenylist
        }
        async fn lookup(
            &self,
            _canonical_address: &str,
        ) -> CoreResult<aegis_core::kyt::KytVerdict> {
            Ok(aegis_core::kyt::KytVerdict::clear("test clear"))
        }
        fn denylist_entry_count(&self) -> Option<usize> {
            Some(1)
        }
    }

    fn ready_kyt_gateway() -> Arc<KytGateway> {
        Arc::new(
            KytGateway::from_provider(
                aegis_core::kyt::KytConfig::default(),
                Arc::new(ReadyLocalDenylistProvider),
            )
            .unwrap(),
        )
    }

    fn test_app(cors: Vec<&str>, burst: f64, max_ips: usize) -> (Router, Arc<IndexerServerState>) {
        let mut state = create_default_indexer_state(1_700_000_000);
        let zero = "0:0000000000000000000000000000000000000000000000000000000000000000";
        let account = state.accounts.get(zero).unwrap().clone();
        // Add an extra account keyed canonically for lookup tests.
        state.accounts.insert(
            "0:4242424242424242424242424242424242424242424242424242424242424242".to_string(),
            UserAccountRecord {
                address: "EQBCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkI".to_string(),
                ..account
            },
        );
        let shared = Arc::new(RwLock::new(state));
        let cors = Arc::new(CorsConfig::new(cors, true).unwrap());
        let limiter = Arc::new(RateLimiter::new(1.0, burst, max_ips).unwrap());
        let app_state = Arc::new(
            IndexerServerState::new(shared, cors, limiter, true, 1, MAX_URL_LENGTH)
                .with_kyt(ready_kyt_gateway()),
        );
        (build_router(app_state.clone()), app_state)
    }

    async fn body_string(resp: Response) -> String {
        let bytes = axum::body::to_bytes(resp.into_body(), 1024 * 1024)
            .await
            .unwrap();
        String::from_utf8_lossy(&bytes).to_string()
    }

    async fn write_tcp_all(stream: &mut tokio::net::TcpStream, bytes: &[u8]) {
        let mut written = 0usize;
        while written < bytes.len() {
            stream.writable().await.unwrap();
            match stream.try_write(&bytes[written..]) {
                Ok(n) => written += n,
                Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {}
                Err(err) => panic!("tcp write failed: {err}"),
            }
        }
    }

    async fn read_tcp_headers(stream: &mut tokio::net::TcpStream) -> String {
        let mut buf = Vec::new();
        loop {
            stream.readable().await.unwrap();
            let mut chunk = [0u8; 2048];
            match stream.try_read(&mut chunk) {
                Ok(0) => break,
                Ok(n) => {
                    buf.extend_from_slice(&chunk[..n]);
                    if buf.windows(4).any(|w| w == b"\r\n\r\n") {
                        break;
                    }
                }
                Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {}
                Err(err) => panic!("tcp read failed: {err}"),
            }
        }
        String::from_utf8_lossy(&buf).into_owned()
    }

    #[tokio::test]
    async fn serves_health_metrics_markets_and_positions_with_security_headers() {
        let (app, _state) = test_app(vec!["https://app.example.com"], 100.0, 100);
        let resp = app
            .clone()
            .oneshot(
                HttpRequest::builder()
                    .uri("/health")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(
            resp.headers().get("content-security-policy").unwrap(),
            CSP_HEADER
        );
        assert_eq!(
            resp.headers().get("x-content-type-options").unwrap(),
            "nosniff"
        );
        assert_eq!(resp.headers().get("x-frame-options").unwrap(), "DENY");
        assert_eq!(
            resp.headers().get("referrer-policy").unwrap(),
            "no-referrer"
        );
        let body = body_string(resp).await;
        assert!(body.contains("\"status\":\"ok\""));
        assert!(body.contains("X25519MLKEM768"));

        let resp = app
            .clone()
            .oneshot(
                HttpRequest::builder()
                    .uri("/metrics")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        assert!(resp
            .headers()
            .get("content-type")
            .unwrap()
            .to_str()
            .unwrap()
            .starts_with("text/plain"));
        let body = body_string(resp).await;
        assert!(body.contains("aegis_indexer_requests_total"));
        assert!(body.contains("aegis_indexer_markets 3"));

        let resp = app
            .clone()
            .oneshot(
                HttpRequest::builder()
                    .uri("/api/v1/markets")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let body: serde_json::Value = serde_json::from_str(&body_string(resp).await).unwrap();
        assert_eq!(body["markets"].as_array().unwrap().len(), 3);
        assert_eq!(body["epochId"], "1042");

        let resp = app
            .clone()
            .oneshot(
                HttpRequest::builder()
                    .uri("/api/v1/markets/2")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let body: serde_json::Value = serde_json::from_str(&body_string(resp).await).unwrap();
        assert_eq!(body["marketId"], 2);
        assert_eq!(body["name"], "tsTON / GRAM");

        for (uri, status) in [
            ("/api/v1/markets/99", StatusCode::NOT_FOUND),
            ("/api/v1/markets/abc", StatusCode::BAD_REQUEST),
            ("/does-not-exist", StatusCode::NOT_FOUND),
        ] {
            let resp = app
                .clone()
                .oneshot(HttpRequest::builder().uri(uri).body(Body::empty()).unwrap())
                .await
                .unwrap();
            assert_eq!(resp.status(), status, "uri {uri}");
            assert!(resp.headers().contains_key("content-security-policy"));
        }

        // Position lookup via canonical raw address and friendly address.
        let raw = "0:4242424242424242424242424242424242424242424242424242424242424242";
        let friendly = aegis_core::TonAddress::new(0, [0x42u8; 32]).to_friendly(true, false);
        for addr in [raw.to_string(), friendly.clone()] {
            let resp = app
                .clone()
                .oneshot(
                    HttpRequest::builder()
                        .uri(format!("/api/v1/positions/{addr}"))
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(resp.status(), StatusCode::OK, "addr {addr}");
            let body: serde_json::Value = serde_json::from_str(&body_string(resp).await).unwrap();
            assert!(body["positions"].is_array());
        }
        // Masterchain and malformed rejected (T-08).
        for bad in [
            format!("-1:{}", "00".repeat(32)),
            "not-an-address".to_string(),
        ] {
            let resp = app
                .clone()
                .oneshot(
                    HttpRequest::builder()
                        .uri(format!("/api/v1/positions/{bad}"))
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
        }
        let resp = app
            .clone()
            .oneshot(
                HttpRequest::builder()
                    .uri(format!("/api/v1/positions/0:{}", "11".repeat(32)))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::NOT_FOUND);
        // POST -> 405, long URL -> 414.
        let resp = app
            .clone()
            .oneshot(
                HttpRequest::builder()
                    .method("POST")
                    .uri("/api/v1/markets")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::METHOD_NOT_ALLOWED);
        let long_uri = format!("/api/v1/markets/{}", "1".repeat(3000));
        let resp = app
            .oneshot(
                HttpRequest::builder()
                    .uri(long_uri)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::URI_TOO_LONG);
    }

    #[tokio::test]
    async fn strict_cors_allowlist_never_wildcard_and_preflight() {
        assert!(CorsConfig::new(vec!["*"], true).is_err());
        assert!(CorsConfig::new(vec!["http://api.example.com"], true).is_err());
        assert!(CorsConfig::new(Vec::<String>::new(), true).is_err());
        let (app, _state) = test_app(vec!["https://app.example.com"], 100.0, 100);
        // Allowed origin receives exact ACAO and never credentials.
        let resp = app
            .clone()
            .oneshot(
                HttpRequest::builder()
                    .uri("/health")
                    .header("Origin", "https://app.example.com")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(
            resp.headers().get("access-control-allow-origin").unwrap(),
            "https://app.example.com"
        );
        assert!(resp
            .headers()
            .get("access-control-allow-credentials")
            .is_none());
        assert_eq!(resp.headers().get("vary").unwrap(), "Origin");
        // Disallowed origin rejected with 403 and no ACAO.
        let resp = app
            .clone()
            .oneshot(
                HttpRequest::builder()
                    .uri("/health")
                    .header("Origin", "https://evil.example.com")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
        assert!(resp.headers().get("access-control-allow-origin").is_none());
        assert!(resp.headers().contains_key("content-security-policy"));
        // Preflight from allowed origin.
        let resp = app
            .clone()
            .oneshot(
                HttpRequest::builder()
                    .method("OPTIONS")
                    .uri("/api/v1/markets")
                    .header("Origin", "https://app.example.com")
                    .header("Access-Control-Request-Method", "GET")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::NO_CONTENT);
        assert_eq!(
            resp.headers().get("access-control-allow-methods").unwrap(),
            "GET, HEAD, OPTIONS"
        );
        // Preflight without origin rejected.
        let resp = app
            .oneshot(
                HttpRequest::builder()
                    .method("OPTIONS")
                    .uri("/api/v1/markets")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn per_ip_rate_limiter_returns_429_and_bounds_map() {
        let (app, state) = test_app(vec!["https://app.example.com"], 2.0, 3);
        for i in 0..2 {
            let resp = app
                .clone()
                .oneshot(
                    HttpRequest::builder()
                        .uri("/api/v1/markets")
                        .header("Origin", "https://app.example.com")
                        .header("X-Forwarded-For", "203.0.113.5")
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(resp.status(), StatusCode::OK, "request {i}");
        }
        let resp = app
            .clone()
            .oneshot(
                HttpRequest::builder()
                    .uri("/api/v1/markets")
                    .header("Origin", "https://app.example.com")
                    .header("X-Forwarded-For", "203.0.113.5")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::TOO_MANY_REQUESTS);
        assert!(resp.headers().get("retry-after").is_some());
        assert!(resp.headers().contains_key("content-security-policy"));
        assert_eq!(
            resp.headers().get("access-control-allow-origin").unwrap(),
            "https://app.example.com"
        );
        assert_eq!(state.rate_limiter.bucket_count(), 1);
        // Many distinct IPs cannot grow the bucket map beyond max_ips=3.
        for i in 0..50u32 {
            let ip = format!("198.51.100.{}", (i % 250) + 1);
            let _ = app
                .clone()
                .oneshot(
                    HttpRequest::builder()
                        .uri("/api/v1/markets")
                        .header("X-Forwarded-For", ip)
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
        }
        assert!(state.rate_limiter.bucket_count() <= 3);
        assert!(state.metrics.rate_limited_total() >= 1);
    }

    #[test]
    fn rate_limiter_refills_tokens_and_prunes_idle_buckets() {
        let limiter = RateLimiter::new(2.0, 2.0, 2).unwrap();
        let ip: IpAddr = "203.0.113.9".parse().unwrap();
        assert!(limiter.allow(ip, 100.0).allowed);
        assert!(limiter.allow(ip, 100.0).allowed);
        let denied = limiter.allow(ip, 100.0);
        assert!(!denied.allowed);
        assert_eq!(denied.retry_after_sec, 1);
        // After 0.5s one token refills.
        let ok = limiter.allow(ip, 100.5);
        assert!(ok.allowed, "{ok:?}");
        // After long idle the bucket is pruned/evicted and new IPs fit.
        let other: IpAddr = "203.0.113.10".parse().unwrap();
        let third: IpAddr = "203.0.113.11".parse().unwrap();
        assert!(limiter.allow(other, 100.0).allowed);
        assert_eq!(limiter.bucket_count(), 2);
        assert!(limiter.allow(third, 10_000.0).allowed);
        assert!(limiter.bucket_count() <= 2);
        assert!(RateLimiter::new(0.0, 1.0, 1).is_err());
        assert!(RateLimiter::new(1.0, 0.5, 1).is_err());
        assert!(RateLimiter::new(1.0, 1.0, 0).is_err());
    }

    #[test]
    fn rate_limiter_sweeps_expired_buckets_periodically_not_every_request() {
        let limiter = RateLimiter::new(2.0, 2.0, 10_000).unwrap();
        // Fill above RATE_LIMIT_SWEEP_MIN_BUCKETS with buckets last seen at t=100.
        for i in 0..100u32 {
            let ip = IpAddr::from([198, 51, 100, (i % 250) as u8 + 1]);
            assert!(limiter.allow(ip, 100.0).allowed);
        }
        let filled = limiter.bucket_count();
        assert!(filled >= 90, "expected many buckets, got {filled}");
        // Same-interval requests do not trigger the O(N) sweep on every call.
        assert!(limiter.allow("203.0.113.9".parse().unwrap(), 100.1).allowed);
        assert!(limiter.bucket_count() >= filled);
        // After >10s idle the periodic sweep drops stale buckets and only the
        // newcomer bucket remains.
        assert!(limiter.allow("203.0.113.10".parse().unwrap(), 1_000.0).allowed);
        assert_eq!(limiter.bucket_count(), 1);
    }

    #[test]
    fn uri_display_byte_len_matches_display_without_allocating() {
        for raw in [
            "/health",
            "/api/v1/markets/0/history?timeframe=7d",
            "https://example.com/api/v1/markets?x=1",
            "http://user:pass@example.com:8080/path?q=a%20b",
            "*",
        ] {
            let uri: Uri = raw.parse().unwrap();
            assert_eq!(uri_display_byte_len(&uri), uri.to_string().len(), "{raw}");
        }
    }

    #[test]
    fn rate_limiter_capacity_never_evicts_active_bucket_for_unseen_ip_flood() {
        let limiter = RateLimiter::new(1.0, 2.0, 1).unwrap();
        let active: IpAddr = "203.0.113.20".parse().unwrap();
        let unseen: IpAddr = "198.51.100.30".parse().unwrap();
        assert!(limiter.allow(active, 100.0).allowed);
        assert!(limiter.allow(active, 100.0).allowed);
        assert!(!limiter.allow(active, 100.0).allowed);
        // Unseen-IP flood at capacity must be rejected, not evict/reset the
        // active bucket to a fresh full burst.
        for _ in 0..100 {
            let denied = limiter.allow(unseen, 100.0);
            assert!(!denied.allowed, "unseen IP must be rejected at capacity");
        }
        assert_eq!(limiter.bucket_count(), 1);
        assert!(
            !limiter.allow(active, 100.0).allowed,
            "active bucket tokens must remain exhausted"
        );
        // After the periodic stale sweep, stale buckets expire and new IPs fit.
        assert!(limiter.allow(unseen, 10_000.0).allowed);
        assert_eq!(limiter.bucket_count(), 1);
    }

    #[test]
    fn normalize_rate_limit_ip_aggregates_ipv6_to_64_and_unmaps_ipv4() {
        let v4: IpAddr = "203.0.113.7".parse().unwrap();
        assert_eq!(normalize_rate_limit_ip(v4), v4);
        let first: IpAddr = "2001:db8:abcd:1234::1".parse().unwrap();
        let second: IpAddr = "2001:db8:abcd:1234:ffff:ffff:ffff:ffff"
            .parse()
            .unwrap();
        let expected: IpAddr = "2001:db8:abcd:1234::".parse().unwrap();
        assert_eq!(normalize_rate_limit_ip(first), expected);
        assert_eq!(normalize_rate_limit_ip(second), expected);
        let other_prefix: IpAddr = "2001:db8:abcd:1235::1".parse().unwrap();
        assert_ne!(normalize_rate_limit_ip(other_prefix), expected);
        let mapped_same: IpAddr = "::ffff:203.0.113.7".parse().unwrap();
        assert_eq!(normalize_rate_limit_ip(mapped_same), v4);
        let mapped_other: IpAddr = "::ffff:203.0.113.8".parse().unwrap();
        assert_ne!(normalize_rate_limit_ip(mapped_other), v4);
    }

    #[tokio::test]
    async fn ipv6_rate_limiter_aggregates_same_64_prefix_and_separates_prefixes() {
        let (app, state) = test_app(vec!["https://app.example.com"], 2.0, 10);
        for xff in [
            "2001:db8:1:2::1",
            "2001:db8:1:2:ffff:ffff:ffff:ffff",
        ] {
            let resp = app
                .clone()
                .oneshot(
                    HttpRequest::builder()
                        .uri("/api/v1/markets")
                        .header("X-Forwarded-For", xff)
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(resp.status(), StatusCode::OK, "xff {xff}");
        }
        let limited = app
            .clone()
            .oneshot(
                HttpRequest::builder()
                    .uri("/api/v1/markets")
                    .header("X-Forwarded-For", "2001:db8:1:2:aaaa::3")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(limited.status(), StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(state.rate_limiter.bucket_count(), 1);

        let other_prefix = app
            .clone()
            .oneshot(
                HttpRequest::builder()
                    .uri("/api/v1/markets")
                    .header("X-Forwarded-For", "2001:db8:1:3::1")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(other_prefix.status(), StatusCode::OK);
        assert_eq!(state.rate_limiter.bucket_count(), 2);

        // IPv4-mapped IPv6 addresses normalize to distinct IPv4 buckets.
        let (app, state) = test_app(vec!["https://app.example.com"], 1.0, 10);
        let mk_req = |xff: &'static str| {
            HttpRequest::builder()
                .uri("/api/v1/markets")
                .header("X-Forwarded-For", xff)
                .body(Body::empty())
                .unwrap()
        };
        let plain = app.clone().oneshot(mk_req("203.0.113.9")).await.unwrap();
        assert_eq!(plain.status(), StatusCode::OK);
        let mapped_same = app
            .clone()
            .oneshot(mk_req("::ffff:203.0.113.9"))
            .await
            .unwrap();
        assert_eq!(mapped_same.status(), StatusCode::TOO_MANY_REQUESTS);
        let mapped_other = app
            .clone()
            .oneshot(mk_req("::ffff:203.0.113.10"))
            .await
            .unwrap();
        assert_eq!(mapped_other.status(), StatusCode::OK);
        assert_eq!(state.rate_limiter.bucket_count(), 2);
    }

    #[tokio::test]
    async fn stalled_request_body_times_out_with_408_and_partial_get_headers_reject_fast() {
        let (app, _state) = test_app(vec!["https://app.example.com"], 1_000.0, 100);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        // A chunked or Content-Length GET with no body bytes sent must be
        // rejected immediately from the headers rather than hanging.
        for raw in [
            "GET /health HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\nTransfer-Encoding: chunked\r\n\r\n",
            "GET /health HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\nContent-Length: 1\r\n\r\n",
        ] {
            let started = Instant::now();
            let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
            write_tcp_all(&mut stream, raw.as_bytes()).await;
            let response = tokio::time::timeout(
                Duration::from_secs(1),
                read_tcp_headers(&mut stream),
            )
            .await
            .expect("partial GET body must be rejected immediately");
            assert!(started.elapsed() < Duration::from_millis(1500));
            assert!(response.starts_with("HTTP/1.1 413"), "{response}");
            assert!(response
                .to_ascii_lowercase()
                .contains("content-security-policy"));
        }

        // A stalled POST body stream is cut off by the 2s body-read timeout.
        let started = Instant::now();
        let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
        write_tcp_all(
            &mut stream,
            b"POST /health HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\nContent-Length: 5\r\n\r\n",
        )
        .await;
        let response = tokio::time::timeout(Duration::from_secs(5), read_tcp_headers(&mut stream))
            .await
            .expect("stalled body must time out cleanly");
        let elapsed = started.elapsed();
        assert_eq!(
            response.lines().next(),
            Some("HTTP/1.1 408 Request Timeout"),
            "{response}"
        );
        assert!(response
            .to_ascii_lowercase()
            .contains("content-security-policy"));
        assert!(elapsed >= Duration::from_millis(1500), "too early: {elapsed:?}");
        assert!(elapsed < Duration::from_secs(5), "too late: {elapsed:?}");
        server.abort();
    }

    #[tokio::test]
    async fn global_inflight_concurrency_cap_returns_503_and_recovers() {
        let (app, state) = test_app(vec!["https://app.example.com"], 1_000.0, 100);
        let permits = state
            .http_inflight
            .clone()
            .try_acquire_many_owned(u32::try_from(MAX_INFLIGHT_HTTP_REQUESTS).unwrap())
            .unwrap();
        let resp = app
            .clone()
            .oneshot(
                HttpRequest::builder()
                    .uri("/health")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(resp.headers().get("retry-after").unwrap(), "1");
        assert!(resp.headers().contains_key("content-security-policy"));
        assert_eq!(
            resp.headers().get("x-content-type-options").unwrap(),
            "nosniff"
        );
        let body: serde_json::Value = serde_json::from_str(&body_string(resp).await).unwrap();
        assert_eq!(body["error"], "server_overloaded");
        drop(permits);
        let resp = app
            .oneshot(
                HttpRequest::builder()
                    .uri("/health")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn oversized_uri_flood_is_rate_limited_after_burst() {
        let (app, _state) = test_app(vec!["https://app.example.com"], 1.0, 10);
        let long_uri = format!("/api/v1/markets/{}", "1".repeat(3000));
        let resp = app
            .clone()
            .oneshot(
                HttpRequest::builder()
                    .uri(&long_uri)
                    .header("Origin", "https://app.example.com")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::URI_TOO_LONG);
        assert_eq!(
            resp.headers().get("access-control-allow-origin").unwrap(),
            "https://app.example.com"
        );
        assert!(resp.headers().contains_key("content-security-policy"));
        let body: serde_json::Value =
            serde_json::from_str(&body_string(resp).await).unwrap();
        assert_eq!(body["error"], "uri_too_long");
        let resp = app
            .clone()
            .oneshot(
                HttpRequest::builder()
                    .uri(&long_uri)
                    .header("Origin", "https://app.example.com")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::TOO_MANY_REQUESTS);
        assert!(resp.headers().get("retry-after").is_some());
        let body: serde_json::Value =
            serde_json::from_str(&body_string(resp).await).unwrap();
        assert_eq!(body["error"], "rate_limited");
    }

    fn test_app_with_trust_hops(
        cors: Vec<&str>,
        burst: f64,
        max_ips: usize,
        trust_proxy: bool,
        trusted_proxy_hops: usize,
    ) -> (Router, Arc<IndexerServerState>) {
        let (_, state) = test_app(cors, burst, max_ips);
        let new_state = Arc::new(IndexerServerState {
            state: state.state.clone(),
            cors: state.cors.clone(),
            rate_limiter: Arc::new(RateLimiter::new(1.0, burst, max_ips).unwrap()),
            metrics: state.metrics.clone(),
            http_inflight: state.http_inflight.clone(),
            trust_proxy,
            trust_cloudflare_header: false,
            trusted_proxy_hops: state.trusted_proxy_hops.max(trusted_proxy_hops),
            max_url_length: state.max_url_length,
            kyt: state.kyt.clone(),
            oracle_proofs: state.oracle_proofs.clone(),
            ticks_completed: state.ticks_completed.clone(),
            ready: state.ready.clone(),
            epoch_max_age_sec: state.epoch_max_age_sec,
            require_fresh_oracle: state.require_fresh_oracle,
            ohlcv: state.ohlcv.clone(),
            ton_telemetry: state.ton_telemetry.clone(),
            ton_gateway: state.ton_gateway.clone(),
        });
        (build_router(new_state.clone()), new_state)
    }

    fn test_app_with_trust(
        cors: Vec<&str>,
        burst: f64,
        max_ips: usize,
        trust_proxy: bool,
    ) -> (Router, Arc<IndexerServerState>) {
        test_app_with_trust_hops(cors, burst, max_ips, trust_proxy, 1)
    }

    #[tokio::test]
    async fn trust_proxy_false_ignores_spoofed_forwarded_headers() {
        let (app, state) = test_app_with_trust(vec!["https://app.example.com"], 2.0, 10, false);
        // Spoofed X-Forwarded-For/X-Real-IP must NOT bypass the per-connection
        // rate limiter when TRUST_PROXY=false.
        for i in 0..2 {
            let resp = app
                .clone()
                .oneshot(
                    HttpRequest::builder()
                        .uri("/api/v1/markets")
                        .header("Origin", "https://app.example.com")
                        .header("X-Forwarded-For", format!("203.0.113.{}", i + 1))
                        .header("X-Real-IP", format!("198.51.100.{}", i + 1))
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(resp.status(), StatusCode::OK);
        }
        let resp = app
            .clone()
            .oneshot(
                HttpRequest::builder()
                    .uri("/api/v1/markets")
                    .header("Origin", "https://app.example.com")
                    .header("X-Forwarded-For", "203.0.113.99")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(state.rate_limiter.bucket_count(), 1);

        // With TRUST_PROXY=true malformed/multi-value chains are ignored
        // (fall back to connection IP) rather than trusting attacker text.
        let (app2, state2) = test_app_with_trust(vec!["https://app.example.com"], 100.0, 10, true);
        for bad_xff in ["not-an-ip", "203.0.113.5, garbage", &"1.2.3.4,".repeat(40)] {
            let resp = app2
                .clone()
                .oneshot(
                    HttpRequest::builder()
                        .uri("/api/v1/markets")
                        .header("Origin", "https://app.example.com")
                        .header("X-Forwarded-For", bad_xff)
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(resp.status(), StatusCode::OK);
        }
        assert_eq!(state2.rate_limiter.bucket_count(), 1);
    }

    #[test]
    fn parse_forwarded_for_selects_rightmost_untrusted_hop() {
        let spoof = "203.0.113.1, 198.51.100.2";
        assert_eq!(
            parse_forwarded_for(spoof, 1),
            Some("198.51.100.2".parse::<IpAddr>().unwrap())
        );
        // With two trusted proxy hops, the rightmost untrusted client is the
        // leftmost entry; the attacker-supplied prefix cannot control the key.
        assert_eq!(
            parse_forwarded_for(spoof, 2),
            Some("203.0.113.1".parse::<IpAddr>().unwrap())
        );
        assert_eq!(parse_forwarded_for("198.51.100.2", 1).unwrap().to_string(), "198.51.100.2");
        assert!(parse_forwarded_for("203.0.113.1, not-an-ip", 1).is_none());
        assert!(parse_forwarded_for("", 1).is_none());
        // R-H2: chains shorter than the configured trusted hops are rejected
        // (never trust attacker-controlled parsed[0]).
        assert!(parse_forwarded_for("203.0.113.1", 2).is_none());
        assert!(parse_forwarded_for("203.0.113.1, 198.51.100.2", 3).is_none());
    }

    #[tokio::test]
    async fn trust_proxy_short_forwarded_chain_falls_back_to_peer_ip() {
        use axum::extract::ConnectInfo;
        let (app, state) = test_app_with_trust_hops(
            vec!["https://app.example.com"],
            1.0,
            10,
            true,
            2,
        );
        let peer = SocketAddr::from(([198, 51, 100, 7], 40000));
        let make_req = |xff: &str| {
            let mut req = HttpRequest::builder()
                .uri("/api/v1/markets")
                .header("Origin", "https://app.example.com")
                .header("X-Forwarded-For", xff)
                .body(Body::empty())
                .unwrap();
            req.extensions_mut().insert(ConnectInfo(peer));
            req
        };
        // A 1-entry chain is shorter than trusted_proxy_hops=2, so the
        // attacker-selected 203.0.113.x must not create a fresh bucket: both
        // requests share the ConnectInfo peer bucket and the second is limited.
        let first = app.clone().oneshot(make_req("203.0.113.1")).await.unwrap();
        assert_eq!(first.status(), StatusCode::OK);
        let spoofed = app.clone().oneshot(make_req("203.0.113.2")).await.unwrap();
        assert_eq!(spoofed.status(), StatusCode::TOO_MANY_REQUESTS);
        // A valid 2-hop chain is trusted and selects its leftmost unchecked hop.
        let valid = app
            .clone()
            .oneshot(make_req("198.51.100.20, 198.51.100.21"))
            .await
            .unwrap();
        assert_eq!(valid.status(), StatusCode::OK);
        assert_eq!(state.rate_limiter.bucket_count(), 2);
    }

    #[tokio::test]
    async fn trust_proxy_true_uses_rightmost_hop_and_ignores_leftmost_spoof() {
        let (app, state) = test_app_with_trust(vec!["https://app.example.com"], 1.0, 10, true);
        // Attacker rotates the leftmost XFF prefix while the proxy appends the
        // real peer; both requests must hit the SAME rate-limit bucket.
        let first = app
            .clone()
            .oneshot(
                HttpRequest::builder()
                    .uri("/api/v1/markets")
                    .header("Origin", "https://app.example.com")
                    .header("X-Forwarded-For", "203.0.113.1, 198.51.100.2")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(first.status(), StatusCode::OK);
        let spoofed = app
            .clone()
            .oneshot(
                HttpRequest::builder()
                    .uri("/api/v1/markets")
                    .header("Origin", "https://app.example.com")
                    .header("X-Forwarded-For", "203.0.113.99, 198.51.100.2")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(spoofed.status(), StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(state.rate_limiter.bucket_count(), 1);
        // A different real peer (rightmost hop) gets its own bucket.
        let other_peer = app
            .clone()
            .oneshot(
                HttpRequest::builder()
                    .uri("/api/v1/markets")
                    .header("Origin", "https://app.example.com")
                    .header("X-Forwarded-For", "203.0.113.1, 198.51.100.3")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(other_peer.status(), StatusCode::OK);
        assert_eq!(state.rate_limiter.bucket_count(), 2);
    }

    #[tokio::test]
    async fn oversized_request_body_and_hostile_paths_rejected() {
        let (app, _state) = test_app(vec!["https://app.example.com"], 100.0, 100);
        let big = vec![b'a'; MAX_REQUEST_BODY_BYTES + 1];
        let resp = app
            .clone()
            .oneshot(
                HttpRequest::builder()
                    .method("GET")
                    .uri("/health")
                    .header("Origin", "https://app.example.com")
                    .header("Content-Length", big.len().to_string())
                    .body(Body::from(big))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::PAYLOAD_TOO_LARGE);
        assert!(resp.headers().contains_key("content-security-policy"));
        // Invalid market id bounds and hostile whitespace/control path params.
        for (uri, status) in [
            ("/api/v1/markets/65536", StatusCode::BAD_REQUEST),
            ("/api/v1/markets/999999999999", StatusCode::BAD_REQUEST),
            ("/api/v1/positions/%00%01", StatusCode::BAD_REQUEST),
            ("/api/v1/positions/0%3A", StatusCode::BAD_REQUEST),
        ] {
            let resp = app
                .clone()
                .oneshot(
                    HttpRequest::builder()
                        .uri(uri)
                        .header("Origin", "https://app.example.com")
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(resp.status(), status, "uri {uri}");
        }
    }

    fn market_position_record(
        market_id: u16,
        is_liquidatable: bool,
        position_address: &str,
    ) -> UserPositionRecord {
        UserPositionRecord {
            market_id,
            market_name: "TON / USDT".to_string(),
            col_amount: "1000".to_string(),
            sup_amount: "0".to_string(),
            debt_amount: "900".to_string(),
            health_factor: 0.85,
            pending_wd_col: "5".to_string(),
            pending_wd_sup: "0".to_string(),
            health_factor_wad: "850000000000000000".to_string(),
            effective_col_shares: "1005".to_string(),
            col_shares: "1000".to_string(),
            supply_shares: "0".to_string(),
            debt_shares: "900".to_string(),
            is_liquidatable,
            position_address: position_address.to_string(),
            pool_address: format!("0:{}", "aa".repeat(32)),
            is_sunset: false,
            refund_l: "0".to_string(),
            refund_c: "0".to_string(),
            pq_initialized: None,
        }
    }

    async fn get_json(app: &Router, uri: &str) -> (StatusCode, serde_json::Value) {
        let resp = app
            .clone()
            .oneshot(
                HttpRequest::builder()
                    .uri(uri)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let status = resp.status();
        let bytes = axum::body::to_bytes(resp.into_body(), 1024 * 1024)
            .await
            .unwrap();
        let value = serde_json::from_slice(&bytes).unwrap_or_else(|_| json!({}));
        (status, value)
    }

    fn test_app_with_kyt(
        kyt: Arc<KytGateway>,
        cors: Vec<&str>,
        burst: f64,
        max_ips: usize,
    ) -> (Router, Arc<IndexerServerState>) {
        let state = create_default_indexer_state(1_700_000_000);
        let shared = Arc::new(RwLock::new(state));
        let cors = Arc::new(CorsConfig::new(cors, true).unwrap());
        let limiter = Arc::new(RateLimiter::new(1.0, burst, max_ips).unwrap());
        let app_state = Arc::new(
            IndexerServerState::new(shared, cors, limiter, true, 1, MAX_URL_LENGTH)
                .with_kyt(kyt),
        );
        (build_router(app_state.clone()), app_state)
    }

    struct DownHttp;
    #[async_trait::async_trait]
    impl aegis_core::http::HttpTransport for DownHttp {
        async fn send(
            &self,
            _request: aegis_core::http::HttpRequest,
        ) -> CoreResult<aegis_core::http::HttpResponse> {
            Err(CoreError::Http(
                "provider outage includes secret-kyt-key-98765".to_string(),
            ))
        }
    }

    #[tokio::test]
    async fn kyt_screen_endpoint_clear_blocked_400_fail_closed_and_hardened() {
        use aegis_core::kyt::{KytConfig, KytFailMode, KytProviderKind};
        use aegis_core::http::UreqHttpTransport;
        let dir = tempfile::tempdir().unwrap();
        let clean = format!("0:{}", "11".repeat(32));
        let sanctioned = format!("0:{}", "deadbeef".repeat(8));
        let denylist = dir.path().join("denylist.json");
        std::fs::write(
            &denylist,
            json!({
                "entries": [{
                    "address": sanctioned,
                    "categories": ["sanctions", "exploit"],
                    "riskLevel": "severe",
                    "reason": "Synthetic demo sanctioned address"
                }]
            })
            .to_string(),
        )
        .unwrap();
        let kyt = Arc::new(
            KytGateway::new(
                KytConfig {
                    denylist_path: Some(denylist),
                    allow_demo_denylist: true,
                    ..KytConfig::default()
                },
                Arc::new(UreqHttpTransport),
            )
            .unwrap(),
        );
        let (app, _state) =
            test_app_with_kyt(kyt, vec!["https://app.example.com"], 100.0, 100);

        // Clean address: 200 camelCase result + strict CORS + security headers.
        let resp = app
            .clone()
            .oneshot(
                HttpRequest::builder()
                    .uri(format!("/api/v1/kyt/screen/{clean}"))
                    .header("Origin", "https://app.example.com")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(
            resp.headers().get("access-control-allow-origin").unwrap(),
            "https://app.example.com"
        );
        assert_eq!(
            resp.headers().get("content-security-policy").unwrap(),
            CSP_HEADER
        );
        assert_eq!(resp.headers().get("x-frame-options").unwrap(), "DENY");
        let body: serde_json::Value = serde_json::from_str(&body_string(resp).await).unwrap();
        assert_eq!(body["address"], clean);
        assert_eq!(body["allowed"], true);
        assert_eq!(body["riskLevel"], "low");
        assert_eq!(body["categories"], json!([]));
        assert_eq!(body["provider"], "local_denylist");
        assert!(body["screenedAt"].as_u64().is_some());
        assert_eq!(body["cached"], false);
        assert!(body["reason"].is_string());

        // Second identical request hits the bounded TTL cache.
        let (status, body) = get_json(&app, &format!("/api/v1/kyt/screen/{clean}")).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["cached"], true);
        assert_eq!(body["allowed"], true);

        // Sanctioned address: blocked with severe risk + categories.
        let (status, body) = get_json(&app, &format!("/api/v1/kyt/screen/{sanctioned}")).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["allowed"], false);
        assert_eq!(body["riskLevel"], "severe");
        assert_eq!(body["categories"], json!(["sanctions", "exploit"]));
        assert_eq!(body["provider"], "local_denylist");
        assert_eq!(body["reason"], "Synthetic demo sanctioned address");

        // Friendly Basechain form maps to the same canonical denylist hit.
        let friendly = aegis_core::TonAddress::parse_basechain(&sanctioned)
            .unwrap()
            .to_friendly(true, false);
        let (status, body) = get_json(&app, &format!("/api/v1/kyt/screen/{friendly}")).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["address"], sanctioned);
        assert_eq!(body["allowed"], false);

        // T-08: masterchain and malformed addresses are rejected with 400.
        for bad in [
            format!("-1:{}", "22".repeat(32)),
            "not-an-address".to_string(),
            "0:1234".to_string(),
            "0%3A".to_string(),
        ] {
            let resp = app
                .clone()
                .oneshot(
                    HttpRequest::builder()
                        .uri(format!("/api/v1/kyt/screen/{bad}"))
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(resp.status(), StatusCode::BAD_REQUEST, "bad {bad}");
            assert!(resp.headers().contains_key("content-security-policy"));
            let body: serde_json::Value =
                serde_json::from_str(&body_string(resp).await).unwrap();
            assert_eq!(body["error"], "invalid_address");
        }

        // Strict CORS allowlist applies to the KYT route too.
        let resp = app
            .clone()
            .oneshot(
                HttpRequest::builder()
                    .uri(format!("/api/v1/kyt/screen/{clean}"))
                    .header("Origin", "https://evil.example.com")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
        assert!(resp.headers().get("access-control-allow-origin").is_none());

        // Per-IP rate limiting applies to the KYT route (429 + Retry-After).
        let (limited_app, _) =
            test_app_with_kyt(Arc::new(KytGateway::offline_empty()), vec!["https://app.example.com"], 2.0, 10);
        for i in 0..2 {
            let resp = limited_app
                .clone()
                .oneshot(
                    HttpRequest::builder()
                        .uri(format!("/api/v1/kyt/screen/{clean}"))
                        .header("X-Forwarded-For", "203.0.113.77")
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(resp.status(), StatusCode::OK, "request {i}");
        }
        let resp = limited_app
            .clone()
            .oneshot(
                HttpRequest::builder()
                    .uri(format!("/api/v1/kyt/screen/{clean}"))
                    .header("X-Forwarded-For", "203.0.113.77")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::TOO_MANY_REQUESTS);
        assert!(resp.headers().get("retry-after").is_some());

        // Fail-closed: provider/network failure => allowed=false riskLevel=unavailable,
        // and the API key is never exposed in the JSON response.
        let failing = Arc::new(
            KytGateway::new(
                KytConfig {
                    provider: KytProviderKind::Chainalysis,
                    api_key: "secret-kyt-key-98765".to_string(),
                    fail_mode: KytFailMode::Closed,
                    ..KytConfig::default()
                },
                Arc::new(DownHttp),
            )
            .unwrap(),
        );
        let (fail_app, _) =
            test_app_with_kyt(failing, vec!["https://app.example.com"], 100.0, 100);
        let resp = fail_app
            .oneshot(
                HttpRequest::builder()
                    .uri(format!("/api/v1/kyt/screen/{clean}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let raw_body = body_string(resp).await;
        assert!(!raw_body.contains("secret-kyt-key-98765"), "{raw_body}");
        let body: serde_json::Value = serde_json::from_str(&raw_body).unwrap();
        assert_eq!(body["allowed"], false);
        assert_eq!(body["riskLevel"], "unavailable");
        assert_eq!(body["provider"], "chainalysis");
        assert_eq!(body["categories"], json!(["provider_unavailable"]));
        let reason = body["reason"].as_str().unwrap();
        // API-L-06: stable fail-closed reason, no internal detail or secrets.
        assert_eq!(reason, "KYT provider unavailable (fail-closed)");
        assert!(!reason.contains("secret-kyt-key-98765"));
        assert!(!raw_body.contains("[REDACTED]"));
    }

    #[tokio::test]
    async fn markets_caps_and_market_positions_pagination_and_liquidatable_filter() {
        let (app, state) = test_app(vec!["https://app.example.com"], 1000.0, 100);
        {
            let mut s = state.state.write().unwrap();
            s.accounts.clear();
            for (owner_byte, liq, pos_byte) in [(0x11u8, true, 0xaa), (0x22, false, 0xbb), (0x33, true, 0xcc)] {
                let owner = format!("0:{}", format!("{owner_byte:02x}").repeat(32));
                let addr = aegis_core::TonAddress::new(0, [owner_byte; 32]);
                s.accounts.insert(
                    owner.clone(),
                    UserAccountRecord {
                        address: addr.to_friendly(false, false),
                        xmss_height: 0,
                        xmss_root_hex: String::new(),
                        network_id: None,
                        tep911_backup_hash: None,
                        slots: Vec::new(),
                        positions: vec![market_position_record(
                            0,
                            liq,
                            &format!("0:{}", format!("{pos_byte:02x}").repeat(32)),
                        )],
                    },
                );
            }
            s.markets[0].max_supply_cap = "999000".to_string();
            s.markets[0].max_col_cap = "888000".to_string();
            s.markets[0].sunset_mode = true;
            s.discovery.positions.push(aegis_core::ton::discovery::DiscoveredPosition {
                market_id: 1,
                position_address: format!("0:{}", "dd".repeat(32)),
                pool_address: String::new(),
                owner: Some(format!("0:{}", "44".repeat(32))),
                last_seen_lt: 10,
                first_seen_ts: 1,
                last_seen_ts: 1,
            });
        }
        // Caps included in /markets and /markets/:id.
        let (status, body) = get_json(&app, "/api/v1/markets").await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["markets"][0]["maxSupplyCap"], "999000");
        assert_eq!(body["markets"][0]["maxColCap"], "888000");
        assert_eq!(body["markets"][0]["sunsetMode"], true);
        let (status, body) = get_json(&app, "/api/v1/markets/0").await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["maxSupplyCap"], "999000");
        assert_eq!(body["maxColCap"], "888000");
        assert_eq!(body["sunsetMode"], true);

        // Pagination bounded and deterministic.
        let (status, body) = get_json(&app, "/api/v1/markets/0/positions?limit=2&offset=0").await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["marketId"], 0);
        assert_eq!(body["total"], 3);
        assert_eq!(body["limit"], 2);
        assert_eq!(body["offset"], 0);
        let arr = body["positions"].as_array().unwrap();
        assert_eq!(arr.len(), 2);
        assert_eq!(
            arr[0]["owner"],
            format!("0:{}", "11".repeat(32))
        );
        assert_eq!(arr[0]["healthFactorWad"], "850000000000000000");
        assert_eq!(arr[0]["effectiveColShares"], "1005");
        assert_eq!(arr[0]["pendingWdCol"], "5");
        assert_eq!(arr[0]["colShares"], "1000");
        assert_eq!(arr[0]["supplyShares"], "0");
        assert_eq!(arr[0]["debtShares"], "900");
        assert_eq!(arr[0]["isLiquidatable"], true);
        let (_, body2) = get_json(&app, "/api/v1/markets/0/positions?limit=2&offset=2").await;
        assert_eq!(body2["total"], 3);
        assert_eq!(body2["positions"].as_array().unwrap().len(), 1);
        assert_eq!(
            body2["positions"][0]["owner"],
            format!("0:{}", "33".repeat(32))
        );
        // liquidatable_only filter.
        let (status, body) =
            get_json(&app, "/api/v1/markets/0/positions?liquidatable_only=true").await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["total"], 2);
        let arr = body["positions"].as_array().unwrap();
        assert_eq!(arr.len(), 2);
        assert!(arr.iter().all(|p| p["isLiquidatable"] == true));
        let (status, body) =
            get_json(&app, "/api/v1/markets/0/positions?liquidatable_only=1&limit=1").await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["total"], 2);
        assert_eq!(body["positions"].as_array().unwrap().len(), 1);
        // limit=200 accepted; >200 / invalid rejected.
        let (status, _) =
            get_json(&app, "/api/v1/markets/0/positions?limit=200&offset=0").await;
        assert_eq!(status, StatusCode::OK);
        for (uri, expected) in [
            ("/api/v1/markets/0/positions?limit=201", StatusCode::BAD_REQUEST),
            ("/api/v1/markets/0/positions?limit=0", StatusCode::BAD_REQUEST),
            ("/api/v1/markets/0/positions?limit=abc", StatusCode::BAD_REQUEST),
            ("/api/v1/markets/0/positions?limit=+5", StatusCode::BAD_REQUEST),
            ("/api/v1/markets/0/positions?limit=%205", StatusCode::BAD_REQUEST),
            ("/api/v1/markets/0/positions?limit=5%20", StatusCode::BAD_REQUEST),
            ("/api/v1/markets/0/positions?limit=", StatusCode::BAD_REQUEST),
            ("/api/v1/markets/0/positions?offset=+5", StatusCode::BAD_REQUEST),
            ("/api/v1/markets/0/positions?offset=%205", StatusCode::BAD_REQUEST),
            ("/api/v1/markets/0/positions?offset=5%20", StatusCode::BAD_REQUEST),
            ("/api/v1/markets/0/positions?offset=-1", StatusCode::BAD_REQUEST),
            ("/api/v1/markets/0/positions?offset=999999999", StatusCode::BAD_REQUEST),
            (
                "/api/v1/markets/0/positions?liquidatable_only=maybe",
                StatusCode::BAD_REQUEST,
            ),
            ("/api/v1/markets/0/positions?unknown=1", StatusCode::BAD_REQUEST),
            ("/api/v1/markets/9/positions", StatusCode::NOT_FOUND),
            ("/api/v1/markets/abc/positions", StatusCode::BAD_REQUEST),
        ] {
            let (status, _) = get_json(&app, uri).await;
            assert_eq!(status, expected, "uri {uri}");
        }
        // Discovered-only owner served by /positions/:owner with required fields.
        let discovered_owner = format!("0:{}", "44".repeat(32));
        let (status, body) =
            get_json(&app, &format!("/api/v1/positions/{discovered_owner}")).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["positions"].as_array().unwrap().len(), 1);
        let dp = &body["positions"][0];
        assert_eq!(dp["marketId"], 1);
        assert_eq!(
            dp["positionAddress"],
            format!("0:{}", "dd".repeat(32))
        );
        assert_eq!(dp["healthFactorWad"], "0");
        assert_eq!(dp["effectiveColShares"], "0");
        assert_eq!(dp["pendingWdCol"], "0");
        assert_eq!(dp["colShares"], "0");
        assert_eq!(dp["supplyShares"], "0");
        assert_eq!(dp["debtShares"], "0");
        assert_eq!(dp["isLiquidatable"], false);
        // Market 1 positions includes discovered entry with owner.
        let (status, body) = get_json(&app, "/api/v1/markets/1/positions").await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["total"], 1);
        assert_eq!(body["positions"][0]["owner"], discovered_owner);
        assert_eq!(body["positions"][0]["discovered"], true);
        // Security headers remain on new route.
        let resp = app
            .clone()
            .oneshot(
                HttpRequest::builder()
                    .uri("/api/v1/markets/0/positions")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        assert!(resp.headers().contains_key("content-security-policy"));
        assert_eq!(
            resp.headers().get("x-content-type-options").unwrap(),
            "nosniff"
        );
        assert_eq!(resp.headers().get("x-frame-options").unwrap(), "DENY");
    }

    #[tokio::test]
    async fn sim_h2_positions_api_exposes_dual_v1_v2_pools_and_refunds() {
        let (app, state) = test_app(vec!["https://app.example.com"], 100.0, 100);
        let owner = format!("0:{}", "42".repeat(32));
        let v1_pool = format!("0:{}", "61".repeat(32));
        let v2_pool = format!("0:{}", "62".repeat(32));
        let v1_pos = format!("0:{}", "63".repeat(32));
        let v2_pos = format!("0:{}", "64".repeat(32));
        {
            let mut s = state.state.write().unwrap();
            let account = s.accounts.get_mut(&owner).expect("test account");
            let mut p1 = market_position_record(0, false, &v1_pos);
            p1.pool_address = v1_pool.clone();
            p1.is_sunset = true;
            p1.refund_l = "1500".to_string();
            p1.refund_c = "2500".to_string();
            let mut p2 = market_position_record(0, false, &v2_pos);
            p2.pool_address = v2_pool.clone();
            p2.is_sunset = false;
            p2.refund_l = "0".to_string();
            p2.refund_c = "0".to_string();
            account.positions = vec![p1, p2];
        }
        let (status, body) = get_json(&app, &format!("/api/v1/positions/{owner}")).await;
        assert_eq!(status, StatusCode::OK);
        let positions = body["positions"].as_array().unwrap();
        assert_eq!(positions.len(), 2);
        assert_eq!(positions[0]["poolAddress"], v1_pool);
        assert_eq!(positions[0]["isSunset"], true);
        assert_eq!(positions[0]["refundL"], "1500");
        assert_eq!(positions[0]["refundC"], "2500");
        assert_eq!(positions[1]["poolAddress"], v2_pool);
        assert_eq!(positions[1]["isSunset"], false);
        let (status, body) = get_json(&app, "/api/v1/markets/0/positions").await;
        assert_eq!(status, StatusCode::OK);
        let arr = body["positions"].as_array().unwrap();
        assert!(arr
            .iter()
            .any(|p| p["positionAddress"] == v1_pos && p["poolAddress"] == v1_pool));
        assert!(arr
            .iter()
            .any(|p| p["positionAddress"] == v2_pos && p["poolAddress"] == v2_pool));
    }

    async fn head_response(app: &Router, uri: &str) -> Response {
        app.clone()
            .oneshot(
                HttpRequest::builder()
                    .method("HEAD")
                    .uri(uri)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap()
    }

    #[tokio::test]
    async fn api_h01_m01_health_503_livez_200_and_head_matrix_with_allow() {
        let (app, state) = test_app(vec!["https://app.example.com"], 1_000.0, 100);
        // Warm/ready health: 200 with KYT telemetry fields (API-M-04).
        let (status, body) = get_json(&app, "/health").await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["status"], "ok");
        assert_eq!(body["ready"], true);
        assert_eq!(body["kytEnabled"], true);
        assert_eq!(body["kytProvider"], "local_denylist");
        assert_eq!(body["kytDenylistEntries"], 1);
        assert_eq!(body["kytReady"], true);
        assert_eq!(body["oracleFresh"], false); // fixture epoch is old vs wall clock
        assert!(body["oracleAgeSec"].as_u64().is_some());
        assert_eq!(body["degraded"], true);
        assert!(body["degradedReasons"]
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r == "oracle_stale"));

        // Cold/degraded: /health returns 503 with the full degraded JSON body.
        state.ticks_completed.store(0, Ordering::SeqCst);
        state.ready.store(false, Ordering::SeqCst);
        let resp = app
            .clone()
            .oneshot(
                HttpRequest::builder()
                    .uri("/health")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(
            resp.headers().get("content-type").unwrap(),
            "application/json; charset=utf-8"
        );
        let body: serde_json::Value =
            serde_json::from_str(&body_string(resp).await).unwrap();
        assert_eq!(body["status"], "degraded");
        assert_eq!(body["ready"], false);
        assert_eq!(body["ticksCompleted"], 0);
        assert_eq!(body["epochRootHex"].as_str().unwrap().len(), 64);
        assert_eq!(body["kytEnabled"], true);
        assert_eq!(body["kytProvider"], "local_denylist");
        assert_eq!(body["ready"], false);
        assert_eq!(body["degraded"], true);
        assert!(body["degradedReasons"]
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r == "not_ready"));
        assert!(body["degradedReasons"]
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r == "ticks_not_completed"));

        // Liveness stays 200 in degraded state, GET and HEAD.
        let (status, body) = get_json(&app, "/livez").await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body, json!({ "status": "alive" }));
        let resp = head_response(&app, "/livez").await;
        assert_eq!(resp.status(), StatusCode::OK);
        assert!(body_string(resp).await.is_empty());
        let resp = head_response(&app, "/health").await;
        assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert!(resp.headers().contains_key("content-security-policy"));
        assert!(body_string(resp).await.is_empty());

        // Restore ready state: HEAD returns 200 headers-only, empty body.
        state.ticks_completed.store(1, Ordering::SeqCst);
        state.ready.store(true, Ordering::SeqCst);
        let resp = head_response(&app, "/health").await;
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(
            resp.headers().get("content-type").unwrap(),
            "application/json; charset=utf-8"
        );
        assert!(body_string(resp).await.is_empty());

        // HEAD matrix across every GET route matches GET status with empty body.
        let zero = format!("0:{}", "00".repeat(32));
        let clean = format!("0:{}", "11".repeat(32));
        let proof_uri = "/api/v1/oracle/proof/0";
        let routes = vec![
            "/health".to_string(),
            "/livez".to_string(),
            "/metrics".to_string(),
            "/api/v1/registry".to_string(),
            "/api/v1/markets".to_string(),
            "/api/v1/markets/0".to_string(),
            "/api/v1/markets/0/positions".to_string(),
            format!("/api/v1/positions/{zero}"),
            proof_uri.to_string(),
            format!("/api/v1/kyt/screen/{clean}"),
        ];
        for uri in &routes {
            let get_resp = app
                .clone()
                .oneshot(
                    HttpRequest::builder()
                        .uri(uri)
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            let get_status = get_resp.status();
            let get_ct = get_resp
                .headers()
                .get("content-type")
                .map(|v| v.to_str().unwrap().to_string());
            let get_body = body_string(get_resp).await;
            if uri != proof_uri {
                assert!(!get_body.is_empty(), "GET body for {uri}");
            }
            let head_resp = head_response(&app, uri).await;
            assert_eq!(head_resp.status(), get_status, "HEAD status for {uri}");
            assert_eq!(
                head_resp
                    .headers()
                    .get("content-type")
                    .map(|v| v.to_str().unwrap().to_string()),
                get_ct,
                "HEAD content-type for {uri}"
            );
            assert!(
                body_string(head_resp).await.is_empty(),
                "HEAD body must be empty for {uri}"
            );
        }

        // Non-GET/HEAD/OPTIONS always 405 with accurate Allow header.
        for uri in ["/health", "/livez", "/metrics", "/api/v1/markets"] {
            for method in ["POST", "PUT", "DELETE", "PATCH"] {
                let resp = app
                    .clone()
                    .oneshot(
                        HttpRequest::builder()
                            .method(method)
                            .uri(uri)
                            .body(Body::empty())
                            .unwrap(),
                    )
                    .await
                    .unwrap();
                assert_eq!(
                    resp.status(),
                    StatusCode::METHOD_NOT_ALLOWED,
                    "{method} {uri}"
                );
                assert_eq!(
                    resp.headers().get("allow").unwrap(),
                    ALLOW_METHODS_HEADER,
                    "{method} {uri}"
                );
                let body: serde_json::Value =
                    serde_json::from_str(&body_string(resp).await).unwrap();
                assert_eq!(body["error"], "method_not_allowed");
            }
        }
    }

    #[tokio::test]
    async fn api_m03_ops_exempt_and_pre_rejection_rate_accounting() {
        // Ops/probe routes never consume or get throttled by the public bucket.
        let (app, state) = test_app(vec!["https://app.example.com"], 2.0, 10);
        for _ in 0..2 {
            let (status, _) = get_json(&app, "/api/v1/markets").await;
            assert_eq!(status, StatusCode::OK);
        }
        let (status, _) = get_json(&app, "/api/v1/markets").await;
        assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(state.rate_limiter.bucket_count(), 1);
        for uri in ["/health", "/livez", "/metrics"] {
            let (status, _) = get_json(&app, uri).await;
            assert_eq!(status, StatusCode::OK, "ops {uri} must stay unthrottled");
        }
        let resp = head_response(&app, "/health").await;
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(state.rate_limiter.bucket_count(), 1);

        // POST/405 floods consume tokens before method rejection.
        let (app, _state) = test_app(vec!["https://app.example.com"], 2.0, 10);
        for i in 0..2 {
            let resp = app
                .clone()
                .oneshot(
                    HttpRequest::builder()
                        .method("POST")
                        .uri("/api/v1/markets")
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(resp.status(), StatusCode::METHOD_NOT_ALLOWED, "post {i}");
        }
        let (status, body) = get_json(&app, "/api/v1/markets").await;
        assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(body["error"], "rate_limited");

        // OPTIONS preflights also consume tokens.
        let (app, _state) = test_app(vec!["https://app.example.com"], 1.0, 10);
        let resp = app
            .clone()
            .oneshot(
                HttpRequest::builder()
                    .method("OPTIONS")
                    .uri("/api/v1/markets")
                    .header("Origin", "https://app.example.com")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::NO_CONTENT);
        let resp = app
            .clone()
            .oneshot(
                HttpRequest::builder()
                    .uri("/api/v1/markets")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::TOO_MANY_REQUESTS);

        // Oversized-body 413 also consumes a token (rate check before body cap).
        let (app, _state) = test_app(vec!["https://app.example.com"], 1.0, 10);
        let big = vec![b'a'; MAX_REQUEST_BODY_BYTES + 1];
        let resp = app
            .clone()
            .oneshot(
                HttpRequest::builder()
                    .method("GET")
                    .uri("/api/v1/markets")
                    .header("Content-Length", big.len().to_string())
                    .body(Body::from(big))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::PAYLOAD_TOO_LARGE);
        let resp = app
            .clone()
            .oneshot(
                HttpRequest::builder()
                    .uri("/api/v1/markets")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::TOO_MANY_REQUESTS);

        // 414 URI-length rejection is the cheap guarded pre-check (still 414).
        let (app, _state) = test_app(vec!["https://app.example.com"], 1.0, 10);
        let long_uri = format!("/api/v1/markets/{}", "1".repeat(3000));
        let resp = app
            .clone()
            .oneshot(
                HttpRequest::builder()
                    .uri(long_uri)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::URI_TOO_LONG);
    }

    #[tokio::test]
    async fn health_surfaces_oracle_freshness_kyt_readiness_and_strict_oracle_gate() {
        use aegis_core::http::UreqHttpTransport;
        use aegis_core::kyt::{KytConfig, KytFailMode, KytGateway};

        async fn health_for(
            epoch_ts: u64,
            kyt: Arc<KytGateway>,
            require_fresh_oracle: bool,
        ) -> (StatusCode, serde_json::Value) {
            let mut state = create_default_indexer_state(1_700_000_000);
            state.epoch_ts = epoch_ts;
            let shared = Arc::new(RwLock::new(state));
            let cors = Arc::new(CorsConfig::new(vec!["https://app.example.com"], true).unwrap());
            let limiter = Arc::new(RateLimiter::new(1.0, 100.0, 100).unwrap());
            let app_state = Arc::new(
                IndexerServerState::new(shared, cors, limiter, true, 1, MAX_URL_LENGTH)
                    .with_kyt(kyt)
                    .with_health_policy(120, require_fresh_oracle),
            );
            get_json(&build_router(app_state), "/health").await
        }

        let now = system_now_sec();
        let ready_kyt = ready_kyt_gateway();
        // Fresh oracle + ready KYT: fully healthy (200, degraded=false).
        let (status, body) = health_for(now.saturating_sub(10), ready_kyt.clone(), false).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["status"], "ok");
        assert_eq!(body["ready"], true);
        assert_eq!(body["oracleFresh"], true);
        assert!(body["oracleAgeSec"].as_u64().unwrap() < 120);
        assert_eq!(body["degraded"], false);
        assert_eq!(body["degradedReasons"], json!([]));

        // Stale oracle without strict gate: surfaced as degraded telemetry
        // while readiness/HTTP stays 200 for testnet manual-epoch operation.
        let stale_ts = now.saturating_sub(3_600);
        let (status, body) = health_for(stale_ts, ready_kyt.clone(), false).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["status"], "ok");
        assert_eq!(body["ready"], true);
        assert_eq!(body["oracleFresh"], false);
        assert!(body["oracleAgeSec"].as_u64().unwrap() >= 3_600);
        assert_eq!(body["degraded"], true);
        assert!(body["degradedReasons"]
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r == "oracle_stale"));

        // Strict INDEXER_HEALTH_REQUIRE_FRESH_ORACLE=true gates readiness 503.
        let (status, body) = health_for(stale_ts, ready_kyt.clone(), true).await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(body["status"], "degraded");
        assert_eq!(body["ready"], false);
        assert_eq!(body["oracleFresh"], false);
        assert!(body["degradedReasons"]
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r == "oracle_stale"));

        // Missing epoch_ts reports oracle_missing and is not fresh.
        let (status, body) = health_for(0, ready_kyt.clone(), false).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["oracleFresh"], false);
        assert!(body["oracleAgeSec"].is_null());
        assert_eq!(body["degraded"], true);
        assert!(body["degradedReasons"]
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r == "oracle_missing"));

        // Enabled + fail-closed KYT that is not ready gates readiness to 503
        // even with a fresh oracle.
        let offline_closed = Arc::new(
            KytGateway::new(
                KytConfig {
                    fail_mode: KytFailMode::Closed,
                    ..KytConfig::default()
                },
                Arc::new(UreqHttpTransport),
            )
            .unwrap(),
        );
        let (status, body) = health_for(now.saturating_sub(10), offline_closed, false).await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(body["ready"], false);
        assert_eq!(body["status"], "degraded");
        assert_eq!(body["kytEnabled"], true);
        assert_eq!(body["kytReady"], false);
        assert!(body["degradedReasons"]
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r == "kyt_not_ready"));

        // Fail-open KYT that is not ready does not gate readiness, but remains
        // visible as degraded telemetry.
        let offline_open = Arc::new(
            KytGateway::new(
                KytConfig {
                    fail_mode: KytFailMode::Open,
                    ..KytConfig::default()
                },
                Arc::new(UreqHttpTransport),
            )
            .unwrap(),
        );
        let (status, body) = health_for(now.saturating_sub(10), offline_open, false).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["ready"], true);
        assert_eq!(body["kytReady"], false);
        assert_eq!(body["degraded"], true);
        assert!(body["degradedReasons"]
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r == "kyt_not_ready"));
    }

    #[tokio::test]
    async fn api_m04_health_reports_kyt_denylist_entries_and_require_flag() {
        use aegis_core::kyt::{KytConfig, KytGateway};
        use aegis_core::http::UreqHttpTransport;
        let dir = tempfile::tempdir().unwrap();
        let sanctioned = format!("0:{}", "ab".repeat(32));
        let denylist = dir.path().join("denylist.json");
        std::fs::write(
            &denylist,
            json!({ "entries": [sanctioned] }).to_string(),
        )
        .unwrap();
        let gateway = Arc::new(
            KytGateway::new(
                KytConfig {
                    denylist_path: Some(denylist.clone()),
                    ..KytConfig::default()
                },
                Arc::new(UreqHttpTransport),
            )
            .unwrap(),
        );
        let (app, _state) =
            test_app_with_kyt(gateway, vec!["https://app.example.com"], 100.0, 100);
        let (status, body) = get_json(&app, "/health").await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["kytEnabled"], true);
        assert_eq!(body["kytProvider"], "local_denylist");
        assert_eq!(body["kytDenylistEntries"], 1);
        assert_eq!(body["kytReady"], true);

        // Zero-entry local denylist with require flag fails gateway construction.
        let err = KytGateway::new(
            KytConfig {
                require_nonempty_denylist: true,
                ..KytConfig::default()
            },
            Arc::new(UreqHttpTransport),
        )
        .unwrap_err();
        assert!(err.to_string().contains("KYT_REQUIRE_NONEMPTY_DENYLIST"));
    }

    #[tokio::test]
    async fn api_l01_l07_invalid_utf8_json_errors_shared_market_id_and_404_consistency() {
        let (app, _state) = test_app(vec!["https://app.example.com"], 1_000.0, 100);
        assert_eq!(parse_market_id("0"), Some(0));
        assert_eq!(parse_market_id("12"), Some(12));
        assert_eq!(parse_market_id("3"), Some(3));
        assert_eq!(parse_market_id("00"), None);
        assert_eq!(parse_market_id("01"), None);
        assert_eq!(parse_market_id("0000"), None);
        assert_eq!(parse_market_id(" 0"), None);
        assert_eq!(parse_market_id("0 "), None);
        assert_eq!(parse_market_id("+0"), None);
        assert_eq!(parse_market_id("-1"), None);
        assert_eq!(parse_market_id("abc"), None);
        assert_eq!(parse_market_id("65536"), None);
        assert_eq!(parse_market_id(""), None);

        // Invalid UTF-8 route params return JSON (never Axum plain-text leak).
        for (uri, expected_error) in [
            ("/api/v1/positions/%FF", "invalid_address"),
            ("/api/v1/positions/%C3%28", "invalid_address"),
            ("/api/v1/kyt/screen/%FF", "invalid_address"),
            ("/api/v1/kyt/screen/%C3%28", "invalid_address"),
            ("/api/v1/markets/%FF", "invalid_market_id"),
            ("/api/v1/markets/%C3%28", "invalid_market_id"),
            ("/api/v1/markets/%FF/positions", "invalid_market_id"),
            ("/api/v1/markets/%C3%28/positions", "invalid_market_id"),
            ("/api/v1/oracle/proof/%FF", "invalid_market_id"),
            ("/api/v1/oracle/proof/%C3%28", "invalid_market_id"),
        ] {
            let resp = app
                .clone()
                .oneshot(
                    HttpRequest::builder()
                        .uri(uri)
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(resp.status(), StatusCode::BAD_REQUEST, "uri {uri}");
            let ct = resp
                .headers()
                .get("content-type")
                .unwrap()
                .to_str()
                .unwrap()
                .to_string();
            assert!(ct.starts_with("application/json"), "uri {uri}: {ct}");
            let body: serde_json::Value =
                serde_json::from_str(&body_string(resp).await).unwrap();
            assert_eq!(body["error"], expected_error, "uri {uri}");
        }

        // Syntactically valid unknown market IDs => consistent 404 across all 3 routes.
        for uri in [
            "/api/v1/markets/3",
            "/api/v1/markets/999",
            "/api/v1/markets/3/positions",
            "/api/v1/markets/999/positions",
            "/api/v1/oracle/proof/3",
            "/api/v1/oracle/proof/999",
        ] {
            let (status, body) = get_json(&app, uri).await;
            assert_eq!(status, StatusCode::NOT_FOUND, "uri {uri}");
            assert_eq!(body["error"], "market_not_found", "uri {uri}");
        }
        // Known market with no loaded proof still reports oracle_proof_unavailable.
        let (status, body) = get_json(&app, "/api/v1/oracle/proof/0").await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        assert_eq!(body["error"], "oracle_proof_unavailable");

        // Leading zeros and whitespace rejected consistently across all 3 routes.
        for uri in [
            "/api/v1/markets/00",
            "/api/v1/markets/01",
            "/api/v1/markets/0%20",
            "/api/v1/markets/%200%20",
            "/api/v1/markets/000000000000000000000000000000000000",
            "/api/v1/markets/00/positions",
            "/api/v1/markets/01/positions",
            "/api/v1/markets/0%20/positions",
            "/api/v1/markets/%200%20/positions",
            "/api/v1/oracle/proof/00",
            "/api/v1/oracle/proof/01",
            "/api/v1/oracle/proof/0%20",
            "/api/v1/oracle/proof/%200%20",
            "/api/v1/oracle/proof/000000000000000000000000000000000000",
        ] {
            let (status, body) = get_json(&app, uri).await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "uri {uri}");
            assert_eq!(body["error"], "invalid_market_id", "uri {uri}");
        }
    }

    #[tokio::test]
    async fn api_l02_body_bearing_get_head_options_rejected_and_chunked_post_reaches_method_logic() {
        let (app, _state) = test_app(vec!["https://app.example.com"], 1_000.0, 100);
        // F1: GET/HEAD/OPTIONS reject any Transfer-Encoding or positive
        // Content-Length immediately from headers (413 request_body_too_large).
        for (method, body, header) in [
            ("GET", Some("hello"), ("Transfer-Encoding", "chunked")),
            ("GET", None, ("Transfer-Encoding", "chunked")),
            ("HEAD", Some("x"), ("Transfer-Encoding", "chunked")),
            ("OPTIONS", Some("x"), ("Transfer-Encoding", "chunked")),
            ("GET", Some("x"), ("Content-Length", "1")),
            ("HEAD", Some("x"), ("Content-Length", "1")),
            ("OPTIONS", Some("x"), ("Content-Length", "1")),
        ] {
            let mut builder = HttpRequest::builder()
                .method(method)
                .uri("/health")
                .header(header.0, header.1);
            if method == "OPTIONS" {
                builder = builder.header("Origin", "https://app.example.com");
            }
            let resp = app
                .clone()
                .oneshot(
                    builder
                        .body(body.map(Body::from).unwrap_or_else(Body::empty))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(
                resp.status(),
                StatusCode::PAYLOAD_TOO_LARGE,
                "{method} {}",
                header.0
            );
            assert!(resp.headers().contains_key("content-security-policy"));
            if method != "HEAD" {
                let body: serde_json::Value =
                    serde_json::from_str(&body_string(resp).await).unwrap();
                assert_eq!(body["error"], "request_body_too_large");
            }
        }
        // Zero-length Content-Length is body-free and passes.
        let resp = app
            .clone()
            .oneshot(
                HttpRequest::builder()
                    .uri("/health")
                    .header("Content-Length", "0")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        // Small chunked POST reaches method logic (405, not 413).
        let resp = app
            .clone()
            .oneshot(
                HttpRequest::builder()
                    .method("POST")
                    .uri("/api/v1/markets")
                    .header("Transfer-Encoding", "chunked")
                    .body(Body::from("x"))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::METHOD_NOT_ALLOWED);

        // Oversized chunked bodies still hit the 16 KiB cap with JSON 413.
        let big = vec![b'a'; MAX_REQUEST_BODY_BYTES + 1];
        for (method, uri) in [("GET", "/health"), ("OPTIONS", "/api/v1/markets")] {
            let resp = app
                .clone()
                .oneshot(
                    HttpRequest::builder()
                        .method(method)
                        .uri(uri)
                        .header("Origin", "https://app.example.com")
                        .header("Transfer-Encoding", "chunked")
                        .body(Body::from(big.clone()))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(
                resp.status(),
                StatusCode::PAYLOAD_TOO_LARGE,
                "{method} {uri}"
            );
            let body: serde_json::Value =
                serde_json::from_str(&body_string(resp).await).unwrap();
            assert_eq!(body["error"], "request_body_too_large");
        }
    }

    #[tokio::test]
    async fn api_l03_l04_pagination_envelope_and_duplicate_query_rejected() {
        let (app, state) = test_app(vec!["https://app.example.com"], 1_000.0, 100);
        {
            let mut s = state.state.write().unwrap();
            s.accounts.clear();
            for (owner_byte, pos_byte) in [(0x11u8, 0xaau8), (0x22, 0xbb), (0x33, 0xcc)] {
                let owner = format!("0:{}", format!("{owner_byte:02x}").repeat(32));
                let addr = aegis_core::TonAddress::new(0, [owner_byte; 32]);
                s.accounts.insert(
                    owner,
                    UserAccountRecord {
                        address: addr.to_friendly(false, false),
                        xmss_height: 0,
                        xmss_root_hex: String::new(),
                        network_id: None,
                        tep911_backup_hash: None,
                        slots: Vec::new(),
                        positions: vec![market_position_record(
                            0,
                            false,
                            &format!("0:{}", format!("{pos_byte:02x}").repeat(32)),
                        )],
                    },
                );
            }
        }
        let (status, body) = get_json(&app, "/api/v1/markets/0/positions?limit=2&offset=0").await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["total"], 3);
        assert_eq!(body["positions"].as_array().unwrap().len(), 2);
        assert_eq!(body["hasMore"], true);
        assert_eq!(body["nextOffset"], 2);
        let (status, body) = get_json(&app, "/api/v1/markets/0/positions?limit=2&offset=2").await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["positions"].as_array().unwrap().len(), 1);
        assert_eq!(body["hasMore"], false);
        assert!(body["nextOffset"].is_null());
        let (status, body) = get_json(&app, "/api/v1/markets/0/positions?limit=1&offset=1").await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["hasMore"], true);
        assert_eq!(body["nextOffset"], 2);
        let (status, body) = get_json(&app, "/api/v1/markets/0/positions?offset=3&limit=2").await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["positions"].as_array().unwrap().len(), 0);
        assert_eq!(body["hasMore"], false);
        assert!(body["nextOffset"].is_null());
        let (status, body) = get_json(&app, "/api/v1/markets/1/positions").await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["hasMore"], false);
        assert!(body["nextOffset"].is_null());
        // Bare `?` remains a valid empty query.
        let (status, body) = get_json(&app, "/api/v1/markets/0/positions?").await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["hasMore"], false);

        // Duplicate query keys are rejected with 400 invalid_query.
        for uri in [
            "/api/v1/markets/0/positions?limit=5&limit=10",
            "/api/v1/markets/0/positions?limit=10&limit=0",
            "/api/v1/markets/0/positions?offset=0&offset=1",
            "/api/v1/markets/0/positions?liquidatable_only=true&liquidatable_only=false",
            "/api/v1/markets/0/positions?foo=1&foo=2",
            "/api/v1/markets/0/positions?limit=1&offset=0&limit=2",
            "/api/v1/markets/0/positions?%FF=1",
        ] {
            let (status, body) = get_json(&app, uri).await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "uri {uri}");
            assert_eq!(body["error"], "invalid_query", "uri {uri}");
        }
        let (status, body) = get_json(&app, "/api/v1/markets/0/positions?limit=%FF").await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(body["error"], "invalid_limit");
    }

    #[tokio::test]
    async fn api_l08_duplicate_origin_rejected_and_canonical_origin_echoed() {
        let (app, _state) = test_app(vec!["https://app.example.com"], 1_000.0, 100);
        for headers in [
            ["https://app.example.com", "https://evil.example.com"],
            ["https://evil.example.com", "https://app.example.com"],
        ] {
            let mut req = HttpRequest::builder()
                .uri("/health")
                .body(Body::empty())
                .unwrap();
            req.headers_mut()
                .append(header::ORIGIN, HeaderValue::from_static(headers[0]));
            req.headers_mut()
                .append(header::ORIGIN, HeaderValue::from_static(headers[1]));
            let resp = app.clone().oneshot(req).await.unwrap();
            assert_eq!(resp.status(), StatusCode::FORBIDDEN);
            assert!(resp.headers().get("access-control-allow-origin").is_none());
            let body: serde_json::Value =
                serde_json::from_str(&body_string(resp).await).unwrap();
            assert_eq!(body["error"], "cors_origin_not_allowed");
        }
        // Canonical allowlist entry is echoed rather than raw client casing/port/slash.
        for raw_origin in [
            "https://APP.EXAMPLE.COM",
            "https://app.example.com:443",
            "https://app.example.com/",
        ] {
            let resp = app
                .clone()
                .oneshot(
                    HttpRequest::builder()
                        .uri("/health")
                        .header("Origin", raw_origin)
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(resp.status(), StatusCode::OK, "origin {raw_origin}");
            assert_eq!(
                resp.headers().get("access-control-allow-origin").unwrap(),
                "https://app.example.com",
                "origin {raw_origin}"
            );
        }
    }

    #[tokio::test]
    async fn market_history_endpoint_serves_real_points_and_strict_validation() {
        let (app, state) = test_app(vec!["https://app.example.com"], 1_000.0, 100);
        // Empty real history returns 200 with [].
        let (status, body) = get_json(&app, "/api/v1/markets/0/history").await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["marketId"], 0);
        assert_eq!(body["timeframe"], "7d");
        assert_eq!(body["points"].as_array().unwrap().len(), 0);

        let now = aegis_core::oracle::sources::system_now_sec();
        let make_point = |ts: u64, tvl: f64| MarketHistoryPoint {
            timestamp_sec: ts,
            tvl_usd: tvl,
            supply_apr_pct: 3.5,
            borrow_apr_pct: 5.25,
            utilization_pct: 70.0,
        };
        {
            let mut s = state.state.write().unwrap();
            // Two recent in-window points for every supported timeframe.
            s.market_history.insert(
                0,
                vec![
                    make_point(now.saturating_sub(100), 1_000.0),
                    make_point(now.saturating_sub(40), 1_100.0),
                ]
                .into(),
            );
        }
        // All supported timeframes accepted and return only in-window points.
        for tf in [
            "1m", "5m", "15m", "30m", "1h", "4h", "24h", "1d", "7d", "1w", "30d", "1M",
            "90d", "1y",
        ] {
            let (status, body) = get_json(
                &app,
                &format!("/api/v1/markets/0/history?timeframe={tf}"),
            )
            .await;
            assert_eq!(status, StatusCode::OK, "timeframe {tf}");
            assert_eq!(body["timeframe"], tf);
            let pts = body["points"].as_array().unwrap();
            assert_eq!(pts.len(), 2, "timeframe {tf}");
            for key in [
                "timestampSec",
                "tvlUsd",
                "supplyAprPct",
                "borrowAprPct",
                "utilizationPct",
            ] {
                assert!(pts[0].get(key).is_some(), "{tf} missing {key}");
            }
        }
        let (status, body) = get_json(&app, "/api/v1/markets/0/history").await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["timeframe"], "7d");
        assert_eq!(body["points"].as_array().unwrap().len(), 2);

        // Out-of-window points are excluded with NO latest-point fallback:
        // a point >24h old yields `points: []` for 1m..1h windows.
        {
            let mut s = state.state.write().unwrap();
            s.market_history.insert(
                0,
                vec![make_point(now.saturating_sub(200_000), 1_000.0)].into(),
            );
        }
        for tf in ["1m", "5m", "15m", "30m", "1h"] {
            let (status, body) = get_json(
                &app,
                &format!("/api/v1/markets/0/history?timeframe={tf}"),
            )
            .await;
            assert_eq!(status, StatusCode::OK);
            assert_eq!(body["points"], json!([]), "timeframe {tf}");
        }

        // Downsampling: 300 points within 7d => 256 preserving first and last.
        {
            let mut s = state.state.write().unwrap();
            let base = now.saturating_sub(300_000);
            let pts: Vec<MarketHistoryPoint> = (0..300)
                .map(|i| make_point(base + (i as u64) * 1_000, 1_000.0 + i as f64))
                .collect();
            s.market_history.insert(0, pts.into());
        }
        let (status, body) = get_json(&app, "/api/v1/markets/0/history?timeframe=7d").await;
        assert_eq!(status, StatusCode::OK);
        let pts = body["points"].as_array().unwrap();
        assert_eq!(pts.len(), 256);
        assert_eq!(pts[0]["tvlUsd"], 1_000.0);
        assert_eq!(pts[255]["tvlUsd"], 1_299.0);
        assert!(pts.windows(2).all(|w| {
            w[0]["timestampSec"].as_u64().unwrap() < w[1]["timestampSec"].as_u64().unwrap()
        }));

        for (uri, expected_status, expected_error) in [
            (
                "/api/v1/markets/abc/history",
                StatusCode::BAD_REQUEST,
                "invalid_market_id",
            ),
            (
                "/api/v1/markets/%FF/history",
                StatusCode::BAD_REQUEST,
                "invalid_market_id",
            ),
            (
                "/api/v1/markets/00/history",
                StatusCode::BAD_REQUEST,
                "invalid_market_id",
            ),
            (
                "/api/v1/markets/3/history",
                StatusCode::NOT_FOUND,
                "market_not_found",
            ),
            (
                "/api/v1/markets/99/history?timeframe=7d",
                StatusCode::NOT_FOUND,
                "market_not_found",
            ),
            (
                "/api/v1/markets/0/history?foo=1",
                StatusCode::BAD_REQUEST,
                "invalid_query",
            ),
            (
                "/api/v1/markets/0/history?timeframe=2h",
                StatusCode::BAD_REQUEST,
                "invalid_timeframe",
            ),
            (
                "/api/v1/markets/0/history?timeframe=",
                StatusCode::BAD_REQUEST,
                "invalid_timeframe",
            ),
            (
                "/api/v1/markets/0/history?timeframe=7d&timeframe=24h",
                StatusCode::BAD_REQUEST,
                "invalid_query",
            ),
            (
                "/api/v1/markets/0/history?timeframe=7D",
                StatusCode::BAD_REQUEST,
                "invalid_timeframe",
            ),
            (
                "/api/v1/markets/0/history?timeframe=%FF",
                StatusCode::BAD_REQUEST,
                "invalid_timeframe",
            ),
        ] {
            let (status, body) = get_json(&app, uri).await;
            assert_eq!(status, expected_status, "uri {uri}");
            assert_eq!(body["error"], expected_error, "uri {uri}");
        }
        let resp = app
            .clone()
            .oneshot(
                HttpRequest::builder()
                    .method("POST")
                    .uri("/api/v1/markets/0/history")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::METHOD_NOT_ALLOWED);
        assert!(resp.headers().contains_key("content-security-policy"));
    }

    #[test]
    fn timeframe_windows_match_tradeview_chart_history_windows() {
        for (tf, expected) in [
            ("1m", 3_600u64),
            ("5m", 18_000),
            ("15m", 57_600),
            ("30m", 86_400),
            ("1h", 86_400),
            ("4h", 604_800),
            ("24h", 86_400),
            ("1d", 86_400),
            ("7d", 604_800),
            ("1w", 604_800),
            ("30d", 2_592_000),
            ("1M", 2_592_000),
            ("90d", 7_776_000),
            ("1y", 31_536_000),
        ] {
            assert_eq!(timeframe_duration_sec(tf), expected, "timeframe {tf}");
        }
    }

    #[test]
    fn history_query_strict_windows_merge_hourly_and_downsamples() {
        use super::*;
        let now = 1_800_000_000u64;
        let pt = |ts: u64, tvl: f64| MarketHistoryPoint {
            timestamp_sec: ts,
            tvl_usd: tvl,
            supply_apr_pct: 1.0,
            borrow_apr_pct: 2.0,
            utilization_pct: 50.0,
        };
        let high = vec![
            pt(now - 80_000, 1.0),
            pt(now - 20_000, 2.0),
            pt(now - 4_000, 3.0),
            pt(now - 3_500, 4.0),
            pt(now - 1_800, 5.0),
            pt(now - 100, 6.0),
            pt(now + 60, 7.0), // future tick excluded
        ];
        let timestamps = |pts: Vec<MarketHistoryPoint>| -> Vec<u64> {
            pts.into_iter().map(|p| p.timestamp_sec).collect()
        };
        // <=24h windows use high-res only and strictly filter [now-window, now].
        assert_eq!(
            timestamps(query_market_history_points(&high, &[], "1m", now)),
            vec![now - 3_500, now - 1_800, now - 100]
        );
        assert_eq!(
            timestamps(query_market_history_points(&high, &[], "5m", now)),
            vec![now - 4_000, now - 3_500, now - 1_800, now - 100]
        );
        assert_eq!(
            query_market_history_points(&high, &[], "15m", now).len(),
            5
        );
        assert_eq!(
            query_market_history_points(&high, &[], "30m", now).len(),
            6
        );
        assert_eq!(query_market_history_points(&high, &[], "1h", now).len(), 6);
        assert_eq!(
            query_market_history_points(&high, &[], "24h", now).len(),
            6
        );
        // Out-of-window point yields [] (no latest-point fallback).
        assert!(query_market_history_points(&[pt(now - 4_000, 1.0)], &[], "1m", now).is_empty());
        assert!(query_market_history_points(&[], &[], "1m", now).is_empty());

        // >24h windows merge hourly + recent high-res, deduped by timestampSec.
        let hourly = vec![
            pt(now - 360 * 86_400, 10.0),
            pt(now - 200 * 86_400, 11.0),
            pt(now - 60 * 86_400, 12.0),
            pt(now - 20 * 86_400, 13.0),
            pt(now - 6 * 86_400, 14.0),
            pt(now - 2 * 86_400, 15.0),
            pt(now - 100, 99.0), // duplicate ts; high-res value must win
        ];
        let high_long = vec![pt(now - 100, 6.0), pt(now - 30, 20.0), pt(now - 10, 21.0)];
        let merged7 = query_market_history_points(&high_long, &hourly, "7d", now);
        assert_eq!(
            timestamps(merged7.clone()),
            vec![
                now - 6 * 86_400,
                now - 2 * 86_400,
                now - 100,
                now - 30,
                now - 10
            ]
        );
        let duplicate = merged7
            .iter()
            .find(|p| p.timestamp_sec == now - 100)
            .unwrap();
        assert_eq!(duplicate.tvl_usd, 6.0);
        assert_eq!(
            query_market_history_points(&high_long, &hourly, "30d", now).len(),
            6
        );
        assert_eq!(
            query_market_history_points(&high_long, &hourly, "90d", now).len(),
            7
        );
        let year = query_market_history_points(&high_long, &hourly, "1y", now);
        assert_eq!(year.len(), 9);
        assert!(year
            .windows(2)
            .all(|w| w[0].timestamp_sec < w[1].timestamp_sec));
        assert!(year
            .iter()
            .all(|p| p.timestamp_sec >= now - 31_536_000 && p.timestamp_sec <= now));

        // One year of hourly buckets downsampled evenly to <=256 preserving ends.
        let many_hourly: Vec<MarketHistoryPoint> = (0..8_760u64)
            .map(|i| pt(now - (8_759 - i) * 3_600, 1_000.0 + i as f64))
            .collect();
        let sampled = query_market_history_points(&[], &many_hourly, "1y", now);
        assert_eq!(sampled.len(), 256);
        assert_eq!(
            sampled[0].timestamp_sec,
            many_hourly.first().unwrap().timestamp_sec
        );
        assert_eq!(
            sampled[255].timestamp_sec,
            many_hourly.last().unwrap().timestamp_sec
        );
        assert!(sampled
            .windows(2)
            .all(|w| w[0].timestamp_sec < w[1].timestamp_sec));
    }

    #[test]
    fn history_24h_window_merges_hourly_when_high_res_does_not_cover_window() {
        let now = 1_800_000_000u64;
        let pt = |ts: u64, tvl: f64| MarketHistoryPoint {
            timestamp_sec: ts,
            tvl_usd: tvl,
            supply_apr_pct: 1.0,
            borrow_apr_pct: 2.0,
            utilization_pct: 50.0,
        };
        // Full high-res ring (2048 points at 20s spacing spans >11h, i.e.
        // >8.53h) starts well inside a 24h window, so older hourly points
        // would be silently dropped by the old >24h-only merge condition.
        let high: Vec<MarketHistoryPoint> = (0..2_048u64)
            .map(|i| pt(now - (2_047 - i) * 20, 5_000.0 + i as f64))
            .collect();
        let high_first = high.first().unwrap().timestamp_sec;
        assert!(now - high_first > 8 * 3_600 + 32 * 60);
        let hourly = vec![
            pt(now - 23 * 3_600, 10.0),
            pt(now - 20 * 3_600, 11.0),
            pt(high_first, 999.0), // duplicate ts; high-res must win
            pt(now - 25 * 3_600, 12.0),
        ];
        let merged = query_market_history_points(&high, &hourly, "24h", now);
        assert_eq!(merged.len(), MARKET_HISTORY_MAX_RESPONSE_POINTS);
        assert_eq!(merged[0].timestamp_sec, now - 23 * 3_600);
        assert_eq!(merged[0].tvl_usd, 10.0);
        assert!(merged[0].timestamp_sec < high_first);
        assert_eq!(
            merged.last().unwrap().timestamp_sec,
            high.last().unwrap().timestamp_sec
        );
        assert!(merged
            .windows(2)
            .all(|w| w[0].timestamp_sec < w[1].timestamp_sec));
        assert!(merged
            .iter()
            .all(|p| p.timestamp_sec >= now - 86_400 && p.timestamp_sec <= now));
        assert!(!merged.iter().any(|p| p.timestamp_sec == now - 25 * 3_600));

        // Smaller high-res series spanning >8.53h preserves both old hourly
        // points and exact high-res override precedence.
        let high_small = vec![
            pt(now - 9 * 3_600, 20.0),
            pt(now - 20 * 3_600, 21.0), // duplicates hourly ts; high-res wins
            pt(now - 100, 22.0),
        ];
        let hourly_small = vec![
            pt(now - 23 * 3_600, 10.0),
            pt(now - 20 * 3_600, 11.0),
            pt(now - 25 * 3_600, 12.0),
        ];
        let exact = query_market_history_points(&high_small, &hourly_small, "24h", now);
        let timestamps: Vec<u64> = exact.iter().map(|p| p.timestamp_sec).collect();
        assert_eq!(
            timestamps,
            vec![now - 23 * 3_600, now - 20 * 3_600, now - 9 * 3_600, now - 100]
        );
        assert_eq!(exact[1].tvl_usd, 21.0);
        // 1d alias uses the same 24h window behavior.
        let exact_1d = query_market_history_points(&high_small, &hourly_small, "1d", now);
        assert_eq!(
            exact_1d
                .iter()
                .map(|p| p.timestamp_sec)
                .collect::<Vec<_>>(),
            timestamps
        );
    }

    fn app_with_proxy_trust(
        trust_proxy: bool,
        trust_cloudflare_header: bool,
    ) -> (Router, Arc<IndexerServerState>) {
        let state = create_default_indexer_state(1_700_000_000);
        let shared = Arc::new(RwLock::new(state));
        let cors = Arc::new(CorsConfig::new(vec!["https://app.example.com"], true).unwrap());
        // Extreme low refill rate makes bucket reuse deterministic in tests.
        let limiter = Arc::new(RateLimiter::new(0.001, 1.0, 32).unwrap());
        let app_state = Arc::new(
            IndexerServerState::new(shared, cors, limiter, trust_proxy, 1, MAX_URL_LENGTH)
                .with_trust_cloudflare_header(trust_cloudflare_header),
        );
        (build_router(app_state.clone()), app_state)
    }

    async fn markets_request_with_headers(
        app: &Router,
        headers: &[(&str, &str)],
        peer: Option<SocketAddr>,
    ) -> StatusCode {
        use axum::extract::ConnectInfo;
        let mut builder = HttpRequest::builder()
            .uri("/api/v1/markets")
            .header("Origin", "https://app.example.com");
        for (name, value) in headers {
            builder = builder.header(*name, *value);
        }
        let mut req = builder.body(Body::empty()).unwrap();
        if let Some(addr) = peer {
            req.extensions_mut().insert(ConnectInfo(addr));
        }
        app.clone().oneshot(req).await.unwrap().status()
    }

    #[tokio::test]
    async fn cloudflare_connecting_ip_rate_limit_chain_with_trust_proxy_toggle() {
        let (app, state) = app_with_proxy_trust(true, true);
        let cf = "CF-Connecting-IP";
        // Valid CF-Connecting-IP wins over XFF and identifies the bucket.
        assert_eq!(
            markets_request_with_headers(
                &app,
                &[
                    (cf, "203.0.113.50"),
                    ("X-Forwarded-For", "198.51.100.1, 10.0.0.1"),
                ],
                None
            )
            .await,
            StatusCode::OK
        );
        assert_eq!(
            markets_request_with_headers(
                &app,
                &[
                    (cf, "203.0.113.50"),
                    ("X-Forwarded-For", "198.51.100.99, 10.0.0.9"),
                ],
                None
            )
            .await,
            StatusCode::TOO_MANY_REQUESTS
        );
        assert_eq!(state.rate_limiter.bucket_count(), 1);
        assert_eq!(
            markets_request_with_headers(&app, &[(cf, "203.0.113.51")], None).await,
            StatusCode::OK
        );
        assert_eq!(state.rate_limiter.bucket_count(), 2);

        // Malformed CF-Connecting-IP falls through to the rightmost XFF hop.
        assert_eq!(
            markets_request_with_headers(
                &app,
                &[
                    (cf, "not-an-ip"),
                    ("X-Forwarded-For", "203.0.113.52"),
                ],
                None
            )
            .await,
            StatusCode::OK
        );
        assert_eq!(
            markets_request_with_headers(
                &app,
                &[
                    (cf, "1.2.3.4, 5.6.7.8"),
                    ("X-Forwarded-For", "203.0.113.52"),
                ],
                None
            )
            .await,
            StatusCode::TOO_MANY_REQUESTS
        );

        // Multiple CF-Connecting-IP headers are rejected, falling back to XFF.
        assert_eq!(
            markets_request_with_headers(
                &app,
                &[
                    (cf, "203.0.113.60"),
                    (cf, "203.0.113.61"),
                    ("X-Forwarded-For", "203.0.113.53"),
                ],
                None
            )
            .await,
            StatusCode::OK
        );
        assert_eq!(
            markets_request_with_headers(
                &app,
                &[
                    (cf, "203.0.113.60"),
                    (cf, "203.0.113.61"),
                    ("X-Forwarded-For", "203.0.113.53"),
                ],
                None
            )
            .await,
            StatusCode::TOO_MANY_REQUESTS
        );

        // Malformed CF with no XFF falls through to X-Real-IP.
        assert_eq!(
            markets_request_with_headers(
                &app,
                &[(cf, "bad-cf"), ("X-Real-IP", "203.0.113.54")],
                None
            )
            .await,
            StatusCode::OK
        );
        assert_eq!(
            markets_request_with_headers(
                &app,
                &[(cf, "bad-cf-2"), ("X-Real-IP", "203.0.113.54")],
                None
            )
            .await,
            StatusCode::TOO_MANY_REQUESTS
        );

        // Malformed CF with no forwarded headers falls through to ConnectInfo.
        let peer = SocketAddr::from(([198, 51, 100, 70], 40000));
        assert_eq!(
            markets_request_with_headers(&app, &[(cf, "bad-cf")], Some(peer)).await,
            StatusCode::OK
        );
        assert_eq!(
            markets_request_with_headers(&app, &[(cf, "bad-cf-2")], Some(peer)).await,
            StatusCode::TOO_MANY_REQUESTS
        );

        // TRUST_PROXY=false ignores CF-Connecting-IP completely: rotating it
        // cannot create new buckets (all requests share ConnectInfo peer).
        let (untrusted, untrusted_state) = app_with_proxy_trust(false, false);
        assert_eq!(
            markets_request_with_headers(&untrusted, &[(cf, "203.0.113.1")], None).await,
            StatusCode::OK
        );
        assert_eq!(
            markets_request_with_headers(&untrusted, &[(cf, "203.0.113.2")], None).await,
            StatusCode::TOO_MANY_REQUESTS
        );
        assert_eq!(untrusted_state.rate_limiter.bucket_count(), 1);
    }

    #[tokio::test]
    async fn trust_proxy_true_without_cloudflare_trust_ignores_spoofed_cf_header() {
        let (app, state) = app_with_proxy_trust(true, false);
        let cf = "CF-Connecting-IP";
        // Rotating spoofed CF-Connecting-IP headers must not bypass rate
        // limiting: only the rightmost X-Forwarded-For hop keys the bucket.
        assert_eq!(
            markets_request_with_headers(
                &app,
                &[
                    (cf, "203.0.113.1"),
                    ("X-Forwarded-For", "198.51.100.10"),
                ],
                None
            )
            .await,
            StatusCode::OK
        );
        assert_eq!(
            markets_request_with_headers(
                &app,
                &[
                    (cf, "203.0.113.2"),
                    ("X-Forwarded-For", "198.51.100.10"),
                ],
                None
            )
            .await,
            StatusCode::TOO_MANY_REQUESTS
        );
        assert_eq!(state.rate_limiter.bucket_count(), 1);

        // Without XFF, rotating CF-Connecting-IP falls back to the shared
        // ConnectInfo peer bucket.
        let peer = SocketAddr::from(([198, 51, 100, 71], 40000));
        assert_eq!(
            markets_request_with_headers(&app, &[(cf, "203.0.113.3")], Some(peer)).await,
            StatusCode::OK
        );
        assert_eq!(
            markets_request_with_headers(&app, &[(cf, "203.0.113.4")], Some(peer)).await,
            StatusCode::TOO_MANY_REQUESTS
        );
        assert_eq!(state.rate_limiter.bucket_count(), 2);
    }

    #[tokio::test]
    async fn trust_proxy_false_ignores_cf_header_even_when_cloudflare_trust_enabled() {
        let (app, state) = app_with_proxy_trust(false, true);
        let cf = "CF-Connecting-IP";
        // TRUST_PROXY=false must ignore CF-Connecting-IP even when
        // TRUST_CLOUDFLARE_HEADER=true; rotating it cannot create buckets.
        assert_eq!(
            markets_request_with_headers(&app, &[(cf, "203.0.113.21")], None).await,
            StatusCode::OK
        );
        assert_eq!(
            markets_request_with_headers(&app, &[(cf, "203.0.113.22")], None).await,
            StatusCode::TOO_MANY_REQUESTS
        );
        assert_eq!(state.rate_limiter.bucket_count(), 1);
    }

    fn server_registry_with_sunset(
        active: [aegis_core::TonAddress; 3],
        sunset_market0: Option<aegis_core::TonAddress>,
    ) -> crate::state::RegistryTelemetry {
        use crate::state::{RegistryMarketTelemetry, RegistryTelemetry};
        let mk = |market_id: u16, active_addr: aegis_core::TonAddress, sunset_addr: Option<aegis_core::TonAddress>| {
            RegistryMarketTelemetry {
                market_id,
                status: "ACTIVE".to_string(),
                active_version: 2,
                active_pool_addr: active_addr.to_raw_string(),
                active_status: "ACTIVE".to_string(),
                active_successor_addr: None,
                active_code_hash: "aa".repeat(32),
                active_deployed_at: 100,
                sunset_version: if sunset_addr.is_some() { 1 } else { 0 },
                sunset_pool_addr: sunset_addr.map(|a| a.to_raw_string()),
                sunset_status: sunset_addr.map(|_| "SUNSET".to_string()),
                sunset_successor_addr: None,
                sunset_code_hash: sunset_addr.map(|_| "bb".repeat(32)),
                sunset_deployed_at: sunset_addr.map(|_| 50),
                successor_addr: None,
                code_hash: "aa".repeat(32),
                deployed_at: 100,
                migration_deadline: 0,
            }
        };
        RegistryTelemetry {
            protocol_version: 2,
            min_client_version: 1,
            guardian_addr: aegis_core::TonAddress::zero().to_raw_string(),
            oracle_addr: aegis_core::TonAddress::zero().to_raw_string(),
            wton_master_addr: aegis_core::TonAddress::zero().to_raw_string(),
            entry_count: 3,
            updated_at: 100,
            markets: vec![
                mk(0, active[0], sunset_market0),
                mk(1, active[1], None),
                mk(2, active[2], None),
            ],
        }
    }

    #[tokio::test]
    async fn positions_api_computes_is_sunset_from_registry_sunset_pools() {
        use aegis_core::ton::discovery::DiscoveredPosition;
        use aegis_core::TonAddress;
        let (app, state) = test_app(vec!["https://app.example.com"], 1_000.0, 100);
        let active_pool = TonAddress::new(0, [0x71u8; 32]);
        let sunset_pool = TonAddress::new(0, [0x72u8; 32]);
        let owner_addr = TonAddress::new(0, [0x31u8; 32]);
        let owner = owner_addr.to_raw_string();
        let discovered_owner_addr = TonAddress::new(0, [0x32u8; 32]);
        let discovered_owner = discovered_owner_addr.to_raw_string();
        let active_pos = TonAddress::new(0, [0x81u8; 32]).to_raw_string();
        let sunset_pos = TonAddress::new(0, [0x82u8; 32]).to_raw_string();
        let discovered_pos = TonAddress::new(0, [0x83u8; 32]).to_raw_string();
        {
            let mut s = state.state.write().unwrap();
            s.accounts.clear();
            s.registry = Some(server_registry_with_sunset(
                [
                    active_pool,
                    TonAddress::new(0, [0x73u8; 32]),
                    TonAddress::new(0, [0x74u8; 32]),
                ],
                Some(sunset_pool),
            ));
            let mut active_rec = market_position_record(0, false, &active_pos);
            active_rec.pool_address = active_pool.to_raw_string();
            active_rec.is_sunset = false;
            let mut sunset_rec = market_position_record(0, false, &sunset_pos);
            sunset_rec.pool_address = sunset_pool.to_raw_string();
            // Simulate a stale persisted false; API must recompute from registry.
            sunset_rec.is_sunset = false;
            s.accounts.insert(
                owner.clone(),
                UserAccountRecord {
                    address: owner_addr.to_friendly(false, false),
                    xmss_height: 0,
                    xmss_root_hex: String::new(),
                    network_id: None,
                    tep911_backup_hash: None,
                    slots: Vec::new(),
                    positions: vec![active_rec, sunset_rec],
                },
            );
            s.discovery.positions.push(DiscoveredPosition {
                market_id: 0,
                position_address: discovered_pos.clone(),
                pool_address: sunset_pool.to_raw_string(),
                owner: Some(discovered_owner.clone()),
                last_seen_lt: 1,
                first_seen_ts: 1,
                last_seen_ts: 1,
            });
        }
        let (status, body) = get_json(&app, &format!("/api/v1/positions/{owner}")).await;
        assert_eq!(status, StatusCode::OK);
        let positions = body["positions"].as_array().unwrap();
        assert_eq!(positions.len(), 2);
        let find = |positions: &[serde_json::Value], pool: &str, pos: &str| {
            positions
                .iter()
                .find(|p| p["poolAddress"] == pool && p["positionAddress"] == pos)
                .unwrap()
                .clone()
        };
        assert_eq!(
            find(positions, &active_pool.to_raw_string(), &active_pos)["isSunset"],
            false
        );
        assert_eq!(
            find(positions, &sunset_pool.to_raw_string(), &sunset_pos)["isSunset"],
            true
        );

        // Discovered-only account also reports isSunset from registry sunset pools.
        let (status, body) = get_json(&app, &format!("/api/v1/positions/{discovered_owner}")).await;
        assert_eq!(status, StatusCode::OK);
        let positions = body["positions"].as_array().unwrap();
        assert_eq!(positions.len(), 1);
        assert_eq!(positions[0]["positionAddress"], discovered_pos);
        assert_eq!(positions[0]["poolAddress"], sunset_pool.to_raw_string());
        assert_eq!(positions[0]["isSunset"], true);

        let (status, body) = get_json(&app, "/api/v1/markets/0/positions").await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["total"], 3);
        let positions = body["positions"].as_array().unwrap();
        for pos in positions {
            let expected = pos["poolAddress"] == sunset_pool.to_raw_string();
            assert_eq!(pos["isSunset"], expected, "{pos}");
        }
    }

    fn ohlcv_test_swap(
        market: &aegis_ohlcv::OhlcvPoolConfig,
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

    fn ohlcv_runtime_with_markets(market_ids: &[u8]) -> Arc<OhlcvRuntime> {
        let dir = tempfile::tempdir().unwrap();
        for &market_id in market_ids {
            let market = pool_by_market_id(market_id).unwrap();
            let mut aggregator = OhlcvAggregator::new(market.clone());
            let base = 1_700_000_040u64;
            for swap in [
                ohlcv_test_swap(&market, base + 5, 100, "aa", 1.5),
                ohlcv_test_swap(&market, base + 20, 110, "bb", 1.8),
                ohlcv_test_swap(&market, base + 185, 200, "cc", 1.2),
            ] {
                assert_eq!(
                    aggregator.ingest_swap(&swap).unwrap(),
                    IngestOutcome::Inserted
                );
            }
            aggregator
                .save_checkpoint(&dir.path().join(format!("market-{market_id}.json")))
                .unwrap();
        }
        Arc::new(OhlcvRuntime::new(OhlcvRuntimeConfig {
            data_dir: dir.path().to_path_buf(),
            sync_interval_sec: 60,
            checkpoint_interval_sec: 300,
            backfill_days: 7,
            api_key: None,
            min_spacing_ms: 0,
            seed_history: false,
            toncenter_base_url: TONCENTER_BASE_URL.to_string(),
            toncenter_api_key: None,
            sync_source: OhlcvSyncSource::Adnl,
            liteserver_config_path: None,
            adnl_max_connections: DEFAULT_ADNL_MAX_CONNECTIONS,
            adnl_timeout_ms: DEFAULT_ADNL_TIMEOUT_MS,
        }))
    }

    fn test_app_with_ohlcv(
        cors: Vec<&str>,
        burst: f64,
        max_ips: usize,
        ohlcv: Option<Arc<OhlcvRuntime>>,
    ) -> Router {
        // Default lending state tracks only markets 0..=2.
        let state = create_default_indexer_state(1_700_000_000);
        assert_eq!(state.markets.len(), 3);
        let shared = Arc::new(RwLock::new(state));
        let cors = Arc::new(CorsConfig::new(cors, true).unwrap());
        let limiter = Arc::new(RateLimiter::new(1.0, burst, max_ips).unwrap());
        let mut app_state = IndexerServerState::new(
            shared,
            cors,
            limiter,
            true,
            1,
            MAX_URL_LENGTH,
        );
        if let Some(runtime) = ohlcv {
            app_state = app_state.with_ohlcv(runtime);
        }
        build_router(Arc::new(app_state))
    }

    async fn send_test_request(
        app: &Router,
        method: Method,
        uri: &str,
        headers: &[(&str, &str)],
    ) -> Response {
        let mut builder = HttpRequest::builder().method(method).uri(uri);
        for (name, value) in headers {
            builder = builder.header(*name, *value);
        }
        app.clone()
            .oneshot(builder.body(Body::empty()).unwrap())
            .await
            .unwrap()
    }

    #[tokio::test]
    async fn ohlcv_serves_all_five_pools_with_public_cache_and_other_endpoints_no_store() {
        let runtime = ohlcv_runtime_with_markets(&[3, 4]);
        let app = test_app_with_ohlcv(
            vec!["https://app.example.com"],
            100.0,
            100,
            Some(runtime),
        );

        // Market 3 and 4 are served from the OHLCV runtime even though the
        // lending IndexerState only contains markets 0..=2.
        let resp = send_test_request(
            &app,
            Method::GET,
            "/api/v1/ohlcv/3",
            &[("origin", "https://app.example.com")],
        )
        .await;
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(
            resp.headers().get("cache-control").unwrap(),
            OHLCV_CACHE_CONTROL
        );
        assert_eq!(
            resp.headers().get("access-control-allow-origin").unwrap(),
            "https://app.example.com"
        );
        assert!(resp.headers().contains_key("content-security-policy"));
        assert_eq!(
            resp.headers().get("x-content-type-options").unwrap(),
            "nosniff"
        );
        let etag3 = resp.headers().get("etag").unwrap().to_str().unwrap().to_string();
        assert!(etag3.starts_with('"') && etag3.ends_with('"'));
        assert_eq!(etag3.len(), 66);
        let body: serde_json::Value =
            serde_json::from_str(&body_string(resp).await).unwrap();
        assert_eq!(body["marketId"], 3);
        assert_eq!(body["timeframe"], "15m");
        let points = body["points"].as_array().unwrap();
        assert_eq!(points.len(), 2);
        assert!(
            points[0]["timestampSec"].as_u64().unwrap()
                < points[1]["timestampSec"].as_u64().unwrap()
        );
        assert_eq!(points[0]["price"].as_f64().unwrap(), 1.8);
        assert!(points[0].get("volumeUsd").is_some());
        assert!(points[0].get("timestamp_sec").is_none());

        let resp = send_test_request(&app, Method::GET, "/api/v1/ohlcv/4?tf=1h&limit=1", &[]).await;
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(
            resp.headers().get("cache-control").unwrap(),
            OHLCV_CACHE_CONTROL
        );
        let etag4 = resp.headers().get("etag").unwrap().to_str().unwrap().to_string();
        assert_ne!(etag4, etag3);
        let body: serde_json::Value =
            serde_json::from_str(&body_string(resp).await).unwrap();
        assert_eq!(body["marketId"], 4);
        assert_eq!(body["timeframe"], "1h");
        assert_eq!(body["points"].as_array().unwrap().len(), 1);

        // Cold start market with no candles yet: 200 with an empty sparse list.
        let resp = send_test_request(&app, Method::GET, "/api/v1/ohlcv/0", &[]).await;
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(
            resp.headers().get("cache-control").unwrap(),
            OHLCV_CACHE_CONTROL
        );
        assert!(resp.headers().contains_key("etag"));
        let body: serde_json::Value =
            serde_json::from_str(&body_string(resp).await).unwrap();
        assert_eq!(
            body,
            serde_json::json!({"marketId": 0, "timeframe": "15m", "points": []})
        );

        // Boundary query limits accepted.
        for limit in ["1", "1000"] {
            let resp = send_test_request(
                &app,
                Method::GET,
                &format!("/api/v1/ohlcv/3?limit={limit}"),
                &[],
            )
            .await;
            assert_eq!(resp.status(), StatusCode::OK, "limit {limit}");
        }

        // Out-of-range canonical market id -> 404 ohlcv_unavailable.
        for market in ["5", "99"] {
            let resp =
                send_test_request(&app, Method::GET, &format!("/api/v1/ohlcv/{market}"), &[])
                    .await;
            assert_eq!(resp.status(), StatusCode::NOT_FOUND, "market {market}");
            assert_eq!(
                resp.headers().get("cache-control").unwrap(),
                "no-store"
            );
            let body: serde_json::Value =
                serde_json::from_str(&body_string(resp).await).unwrap();
            assert_eq!(body, serde_json::json!({"error": "ohlcv_unavailable"}));
        }

        // Every existing endpoint keeps Cache-Control: no-store.
        for uri in ["/api/v1/markets", "/api/v1/markets/0", "/health"] {
            let resp = send_test_request(&app, Method::GET, uri, &[]).await;
            assert!(
                resp.status().is_success() || resp.status() == StatusCode::SERVICE_UNAVAILABLE,
                "{uri}"
            );
            assert_eq!(
                resp.headers().get("cache-control").unwrap(),
                "no-store",
                "{uri}"
            );
            assert!(resp.headers().get("etag").is_none(), "{uri}");
        }

        // Disabled runtime -> 404 ohlcv_unavailable for valid market ids.
        let disabled = test_app_with_ohlcv(vec!["https://app.example.com"], 100.0, 100, None);
        let resp = send_test_request(&disabled, Method::GET, "/api/v1/ohlcv/0", &[]).await;
        assert_eq!(resp.status(), StatusCode::NOT_FOUND);
        assert_eq!(resp.headers().get("cache-control").unwrap(), "no-store");
        let body: serde_json::Value =
            serde_json::from_str(&body_string(resp).await).unwrap();
        assert_eq!(body, serde_json::json!({"error": "ohlcv_unavailable"}));
    }

    #[tokio::test]
    async fn ohlcv_if_none_match_returns_304_with_strong_etag_cache_and_cors() {
        let runtime = ohlcv_runtime_with_markets(&[3]);
        let app = test_app_with_ohlcv(
            vec!["https://app.example.com"],
            100.0,
            100,
            Some(runtime),
        );

        let base_resp =
            send_test_request(&app, Method::GET, "/api/v1/ohlcv/3?tf=1m&limit=10", &[]).await;
        assert_eq!(base_resp.status(), StatusCode::OK);
        let etag = base_resp
            .headers()
            .get("etag")
            .unwrap()
            .to_str()
            .unwrap()
            .to_string();
        let body = body_string(base_resp).await;
        assert!(body.contains("\"marketId\":3"));

        let weak = format!("W/{etag}");
        let list = format!("\"deadbeef\", {etag}");
        let list_first = format!("{etag}, \"deadbeef\"");
        let cases: Vec<Vec<(&str, &str)>> = vec![
            vec![
                ("origin", "https://app.example.com"),
                ("if-none-match", etag.as_str()),
            ],
            vec![
                ("origin", "https://app.example.com"),
                ("if-none-match", weak.as_str()),
            ],
            vec![
                ("origin", "https://app.example.com"),
                ("if-none-match", list.as_str()),
            ],
            vec![
                ("origin", "https://app.example.com"),
                ("if-none-match", list_first.as_str()),
            ],
            vec![
                ("origin", "https://app.example.com"),
                ("if-none-match", "*"),
            ],
        ];
        for headers in cases {
            let resp = send_test_request(
                &app,
                Method::GET,
                "/api/v1/ohlcv/3?tf=1m&limit=10",
                &headers,
            )
            .await;
            assert_eq!(resp.status(), StatusCode::NOT_MODIFIED, "headers {headers:?}");
            assert_eq!(resp.headers().get("etag").unwrap(), etag.as_str());
            assert_eq!(
                resp.headers().get("cache-control").unwrap(),
                OHLCV_CACHE_CONTROL
            );
            assert!(resp.headers().contains_key("content-security-policy"));
            assert_eq!(
                resp.headers().get("x-content-type-options").unwrap(),
                "nosniff"
            );
            assert_eq!(
                resp.headers().get("access-control-allow-origin").unwrap(),
                "https://app.example.com"
            );
            assert_eq!(resp.headers().get("vary").unwrap(), "Origin");
            let bytes = axum::body::to_bytes(resp.into_body(), 1024).await.unwrap();
            assert!(bytes.is_empty());
        }

        // Non-matching If-None-Match serves the full 200 body.
        let resp = send_test_request(
            &app,
            Method::GET,
            "/api/v1/ohlcv/3?tf=1m&limit=10",
            &[("if-none-match", "\"0000000000000000000000000000000000000000000000000000000000000000\"")],
        )
        .await;
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(resp.headers().get("etag").unwrap(), etag.as_str());
        assert_eq!(body_string(resp).await, body);

        // Different query parameters produce a different strong ETag, so the
        // previous validator no longer matches.
        let resp = send_test_request(&app, Method::GET, "/api/v1/ohlcv/3?tf=1m&limit=1", &[]).await;
        assert_eq!(resp.status(), StatusCode::OK);
        let etag_limited = resp.headers().get("etag").unwrap().to_str().unwrap().to_string();
        assert_ne!(etag_limited, etag);
        let limited_body: serde_json::Value =
            serde_json::from_str(&body_string(resp).await).unwrap();
        assert_eq!(limited_body["points"].as_array().unwrap().len(), 1);

        let resp = send_test_request(
            &app,
            Method::GET,
            "/api/v1/ohlcv/3?tf=1m&limit=10",
            &[("if-none-match", etag_limited.as_str())],
        )
        .await;
        assert_eq!(resp.status(), StatusCode::OK);

        // Timeframe change also changes the ETag.
        let resp = send_test_request(&app, Method::GET, "/api/v1/ohlcv/3?tf=5m&limit=10", &[]).await;
        assert_eq!(resp.status(), StatusCode::OK);
        let etag_5m = resp.headers().get("etag").unwrap().to_str().unwrap().to_string();
        assert_ne!(etag_5m, etag);
    }

    #[tokio::test]
    async fn ohlcv_rejects_invalid_market_ids_queries_and_limits() {
        let runtime = ohlcv_runtime_with_markets(&[3]);
        let app = test_app_with_ohlcv(
            vec!["https://app.example.com"],
            100.0,
            100,
            Some(runtime),
        );

        for uri in [
            "/api/v1/ohlcv/abc",
            "/api/v1/ohlcv/03",
            "/api/v1/ohlcv/-1",
            "/api/v1/ohlcv/%FF",
            "/api/v1/ohlcv/3/extra",
        ] {
            let resp = send_test_request(&app, Method::GET, uri, &[]).await;
            if uri.ends_with("/extra") {
                assert_eq!(resp.status(), StatusCode::NOT_FOUND, "{uri}");
                continue;
            }
            assert_eq!(resp.status(), StatusCode::BAD_REQUEST, "{uri}");
            assert_eq!(resp.headers().get("cache-control").unwrap(), "no-store");
            let body: serde_json::Value =
                serde_json::from_str(&body_string(resp).await).unwrap();
            assert_eq!(body, serde_json::json!({"error": "invalid_market_id"}), "{uri}");
        }

        for uri in [
            "/api/v1/ohlcv/3?tf=2m",
            "/api/v1/ohlcv/3?tf=15M",
            "/api/v1/ohlcv/3?tf=",
            "/api/v1/ohlcv/3?tf=15m%20",
            "/api/v1/ohlcv/3?tf=%ZZ",
        ] {
            let resp = send_test_request(&app, Method::GET, uri, &[]).await;
            assert_eq!(resp.status(), StatusCode::BAD_REQUEST, "{uri}");
            assert_eq!(resp.headers().get("cache-control").unwrap(), "no-store");
            let body: serde_json::Value =
                serde_json::from_str(&body_string(resp).await).unwrap();
            assert_eq!(body, serde_json::json!({"error": "invalid_tf"}), "{uri}");
        }

        for uri in [
            "/api/v1/ohlcv/3?limit=0",
            "/api/v1/ohlcv/3?limit=1001",
            "/api/v1/ohlcv/3?limit=abc",
            "/api/v1/ohlcv/3?limit=-1",
            "/api/v1/ohlcv/3?limit=+5",
            "/api/v1/ohlcv/3?limit=1.5",
            "/api/v1/ohlcv/3?limit=",
        ] {
            let resp = send_test_request(&app, Method::GET, uri, &[]).await;
            assert_eq!(resp.status(), StatusCode::BAD_REQUEST, "{uri}");
            let body: serde_json::Value =
                serde_json::from_str(&body_string(resp).await).unwrap();
            assert_eq!(body, serde_json::json!({"error": "invalid_limit"}), "{uri}");
        }

        for uri in [
            "/api/v1/ohlcv/3?foo=bar",
            "/api/v1/ohlcv/3?tf=15m&tf=1m",
            "/api/v1/ohlcv/3?limit=10&limit=20",
            "/api/v1/ohlcv/3?tf=15m&unknown=1",
            "/api/v1/ohlcv/3?&",
            "/api/v1/ohlcv/3?%ZZ=1",
            "/api/v1/ohlcv/3?=1",
        ] {
            let resp = send_test_request(&app, Method::GET, uri, &[]).await;
            assert_eq!(resp.status(), StatusCode::BAD_REQUEST, "{uri}");
            let body: serde_json::Value =
                serde_json::from_str(&body_string(resp).await).unwrap();
            assert_eq!(body, serde_json::json!({"error": "invalid_query"}), "{uri}");
        }
    }

    #[tokio::test]
    async fn health_and_metrics_surface_ton_telemetry_when_attached_and_omit_when_none() {
        use aegis_core::ton::lite::{GlobalConfig, LiteClientPool, LiteClientPoolConfig, TonNetwork};
        use aegis_core::ton::rpc::{TonRpcSource, TransportEndpointKind};

        let make_router = |telemetry: Option<Arc<TonTransportTelemetry>>| {
            let shared = Arc::new(RwLock::new(create_default_indexer_state(1_700_000_000)));
            let cors = Arc::new(CorsConfig::new(vec!["https://app.example.com"], true).unwrap());
            let limiter = Arc::new(RateLimiter::new(100.0, 100.0, 100).unwrap());
            let app_state = Arc::new(
                IndexerServerState::new(shared, cors, limiter, true, 1, MAX_URL_LENGTH)
                    .with_kyt(ready_kyt_gateway())
                    .with_ton_telemetry(telemetry),
            );
            build_router(app_state)
        };

        // Omitted cleanly when None.
        let app_none = make_router(None);
        let (status, health_none) = get_json(&app_none, "/health").await;
        assert_eq!(status, StatusCode::OK);
        assert!(health_none.get("tonTransport").is_none());
        let metrics_none = body_string(send_test_request(&app_none, Method::GET, "/metrics", &[]).await).await;
        assert!(!metrics_none.contains("aegis_indexer_ton_transport_"));
        assert!(!metrics_none.contains("aegis_indexer_ton_adnl_nodes_"));

        // HTTP-only telemetry (no lite_pool): exports counters, omits pool gauges.
        let http_tel = Arc::new(TonTransportTelemetry::new(
            TonRpcSource::Http,
            TonNetwork::Testnet,
            None,
        ));
        http_tel.record_success(TransportEndpointKind::Http, false);
        http_tel.record_success(TransportEndpointKind::Http, false);
        http_tel.record_error(TransportEndpointKind::Http, false);
        http_tel.record_success(TransportEndpointKind::Http, true);
        http_tel.record_error(TransportEndpointKind::Http, true);
        let app_http = make_router(Some(http_tel));
        let (status, health_http) = get_json(&app_http, "/health").await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(health_http["tonTransport"]["source"], "http");
        assert_eq!(health_http["tonTransport"]["network"], "testnet");
        assert_eq!(health_http["tonTransport"]["http_primary_ok"], 2);
        assert_eq!(health_http["tonTransport"]["http_primary_err"], 1);
        assert_eq!(health_http["tonTransport"]["http_fallback_ok"], 1);
        assert_eq!(health_http["tonTransport"]["http_fallback_err"], 1);
        assert!(health_http["tonTransport"]["lite_pool"].is_null());
        let metrics_http = body_string(send_test_request(&app_http, Method::GET, "/metrics", &[]).await).await;
        for line in [
            "aegis_indexer_ton_transport_adnl_ok_total 0",
            "aegis_indexer_ton_transport_adnl_err_total 0",
            "aegis_indexer_ton_transport_http_fallback_ok_total 1",
            "aegis_indexer_ton_transport_http_fallback_err_total 1",
            "aegis_indexer_ton_transport_http_primary_ok_total 2",
            "aegis_indexer_ton_transport_http_primary_err_total 1",
        ] {
            assert!(metrics_http.contains(line), "missing {line:?} in:\n{metrics_http}");
        }
        assert!(!metrics_http.contains("aegis_indexer_ton_adnl_nodes_"));

        // Tandem telemetry with LiteClientPool: exports counters and pool gauges.
        let pool = Arc::new(
            LiteClientPool::new(
                GlobalConfig::default_mainnet(),
                LiteClientPoolConfig::default(),
            )
            .unwrap(),
        );
        let tandem_tel = Arc::new(TonTransportTelemetry::new(
            TonRpcSource::AdnlWithHttpFallback,
            TonNetwork::Mainnet,
            Some(pool.clone()),
        ));
        tandem_tel.record_success(TransportEndpointKind::Adnl, false);
        tandem_tel.record_success(TransportEndpointKind::Adnl, false);
        tandem_tel.record_success(TransportEndpointKind::Adnl, false);
        tandem_tel.record_error(TransportEndpointKind::Adnl, false);
        let app_tandem = make_router(Some(tandem_tel));
        let (status, health_tandem) = get_json(&app_tandem, "/health").await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(health_tandem["tonTransport"]["source"], "adnl_with_http_fallback");
        assert_eq!(health_tandem["tonTransport"]["network"], "mainnet");
        assert_eq!(health_tandem["tonTransport"]["adnl_ok"], 3);
        assert_eq!(health_tandem["tonTransport"]["adnl_err"], 1);
        assert_eq!(health_tandem["tonTransport"]["lite_pool"]["total_nodes"], 18);
        let metrics_tandem = body_string(send_test_request(&app_tandem, Method::GET, "/metrics", &[]).await).await;
        for line in [
            "aegis_indexer_ton_transport_adnl_ok_total 3",
            "aegis_indexer_ton_transport_adnl_err_total 1",
            "aegis_indexer_ton_adnl_nodes_configured 18",
            "aegis_indexer_ton_adnl_nodes_connected 0",
            "aegis_indexer_ton_adnl_nodes_healthy 18",
            "aegis_indexer_ton_adnl_nodes_cooldown 0",
        ] {
            assert!(metrics_tandem.contains(line), "missing {line:?} in:\n{metrics_tandem}");
        }
        assert!(
            !metrics_tandem.contains("aegis_indexer_ton_adnl_nodes_total"),
            "ADNL node gauge must not use a _total suffix:\n{metrics_tandem}"
        );
        pool.close_all();
    }

    struct GatewayRouterMock {
        pq_result: std::sync::Mutex<CoreResult<aegis_core::ton::stack::GetMethodResult>>,
        balance_result: std::sync::Mutex<CoreResult<Option<u128>>>,
        txs_result: std::sync::Mutex<CoreResult<Vec<aegis_core::ton::rpc::TonTransaction>>>,
    }

    #[async_trait::async_trait]
    impl aegis_core::ton::rpc::TonRpcTransport for GatewayRouterMock {
        async fn run_get_method(
            &self,
            _address: &aegis_core::address::TonAddress,
            method: &str,
            _stack: Vec<aegis_core::ton::stack::StackValue>,
        ) -> CoreResult<aegis_core::ton::stack::GetMethodResult> {
            match method {
                "getPqState" => self.pq_result.lock().unwrap().clone(),
                _ => Ok(aegis_core::ton::stack::GetMethodResult {
                    exit_code: -13,
                    stack: Vec::new(),
                    gas_used: None,
                }),
            }
        }
        async fn send_boc(
            &self,
            _boc: &[u8],
        ) -> CoreResult<aegis_core::ton::stack::SendBocResult> {
            Err(CoreError::RpcTransport("read-only".to_string()))
        }
        async fn get_address_balance(
            &self,
            _address: &aegis_core::address::TonAddress,
        ) -> CoreResult<Option<u128>> {
            self.balance_result.lock().unwrap().clone()
        }
        async fn get_latest_transactions(
            &self,
            _address: &aegis_core::address::TonAddress,
            _limit: usize,
        ) -> CoreResult<Vec<aegis_core::ton::rpc::TonTransaction>> {
            self.txs_result.lock().unwrap().clone()
        }
    }

    #[tokio::test]
    async fn ton_gateway_routes_and_metrics_integrate_with_router() {
        use aegis_core::address::TonAddress;
        use aegis_core::ton::lite::TonNetwork;
        use aegis_core::ton::stack::{GetMethodResult, StackValue, TonInt};
        use aegis_core::u256::U256;

        let addr = TonAddress::new(0, [0x42; 32]).to_raw_string();
        let pool = TonAddress::new(0, [0x12; 32]);

        // 503 when gateway is absent.
        let (app_none, _) = test_app(vec!["https://app.example.com"], 100.0, 100);
        for uri in [
            format!("/api/v1/ton/pq-state/{addr}"),
            format!("/api/v1/wallet/{addr}/balances"),
            "/api/v1/markets/0/activity".to_string(),
        ] {
            let resp = app_none
                .clone()
                .oneshot(HttpRequest::builder().uri(&uri).body(Body::empty()).unwrap())
                .await
                .unwrap();
            assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE, "uri {uri}");
            let body: serde_json::Value = serde_json::from_str(&body_string(resp).await).unwrap();
            assert_eq!(body["error"], "ton_gateway_unavailable");
        }
        let metrics_none = body_string(
            app_none
                .oneshot(HttpRequest::builder().uri("/metrics").body(Body::empty()).unwrap())
                .await
                .unwrap(),
        )
        .await;
        assert!(!metrics_none.contains("aegis_indexer_ton_gateway_"));

        // Build router with mock gateway.
        let mock = Arc::new(GatewayRouterMock {
            pq_result: std::sync::Mutex::new(Ok(GetMethodResult {
                exit_code: 0,
                stack: vec![
                    StackValue::Int(TonInt::from_u256(U256::from_u64(0x99))),
                    StackValue::Int(TonInt::from_u256(U256::from_u64(0x88))),
                    StackValue::int_u64(12),
                    StackValue::int_i64(-239),
                    StackValue::Int(TonInt::from_u256(U256::ZERO)),
                    StackValue::int_u64(0),
                    StackValue::int_u64(0),
                    StackValue::int_u64(0),
                    StackValue::int_u64(0),
                    StackValue::int_u64(0),
                    StackValue::int_u64(0),
                    StackValue::int_u64(0),
                    StackValue::int_u64(0),
                ],
                gas_used: None,
            })),
            balance_result: std::sync::Mutex::new(Ok(Some(3_000_000_000))),
            txs_result: std::sync::Mutex::new(Ok(Vec::new())),
        });
        let state = Arc::new(RwLock::new(create_default_indexer_state(1_700_000_000)));
        let mut pools = std::collections::BTreeMap::new();
        pools.insert(0u16, pool);
        let gw = Arc::new(
            TonReadGateway::new(mock.clone(), TonNetwork::Mainnet, state.clone())
                .with_pool_addresses(pools),
        );
        let cors = Arc::new(CorsConfig::new(vec!["https://app.example.com"], true).unwrap());
        let limiter = Arc::new(RateLimiter::new(100.0, 100.0, 100).unwrap());
        let app_state = Arc::new(
            IndexerServerState::new(state, cors, limiter, true, 1, MAX_URL_LENGTH)
                .with_kyt(ready_kyt_gateway())
                .with_ton_gateway(gw),
        );
        let app = build_router(app_state);

        // 200 pq-state
        let resp = app
            .clone()
            .oneshot(
                HttpRequest::builder()
                    .uri(format!("/api/v1/ton/pq-state/{addr}?fresh=0"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let body: serde_json::Value = serde_json::from_str(&body_string(resp).await).unwrap();
        assert_eq!(body["initialized"], true);

        // 200 wallet balances (including ?fresh=1 alongside master params)
        let resp = app
            .clone()
            .oneshot(
                HttpRequest::builder()
                    .uri(format!("/api/v1/wallet/{addr}/balances"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let body: serde_json::Value = serde_json::from_str(&body_string(resp).await).unwrap();
        assert_eq!(body["ton"], 3.0);
        for uri in [
            format!("/api/v1/wallet/{addr}/balances?fresh=1"),
            format!(
                "/api/v1/wallet/{addr}/balances?fresh=1&usdtMaster={}",
                crate::ton_gateway::MAINNET_USDT_MASTER
            ),
        ] {
            let resp = app
                .clone()
                .oneshot(HttpRequest::builder().uri(&uri).body(Body::empty()).unwrap())
                .await
                .unwrap();
            assert_eq!(resp.status(), StatusCode::OK, "uri {uri}");
        }
        for (uri, expected_error) in [
            (
                format!("/api/v1/wallet/{addr}/balances?foo=bar"),
                "invalid_query",
            ),
            (
                format!("/api/v1/wallet/{addr}/balances?fresh=maybe"),
                "invalid_fresh",
            ),
            (
                format!("/api/v1/wallet/{addr}/balances?fresh=1&fresh=0"),
                "invalid_query",
            ),
            (
                format!("/api/v1/ton/pq-state/{addr}?foo=bar"),
                "invalid_query",
            ),
        ] {
            let resp = app
                .clone()
                .oneshot(HttpRequest::builder().uri(&uri).body(Body::empty()).unwrap())
                .await
                .unwrap();
            assert_eq!(resp.status(), StatusCode::BAD_REQUEST, "uri {uri}");
            let body: serde_json::Value =
                serde_json::from_str(&body_string(resp).await).unwrap();
            assert_eq!(body["error"], expected_error, "uri {uri}");
        }

        // 200 market activity
        let resp = app
            .clone()
            .oneshot(
                HttpRequest::builder()
                    .uri("/api/v1/markets/0/activity?limit=10")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);

        // 400 bad masterchain address & bad limit
        let mc = format!("-1:{}", "00".repeat(32));
        for uri in [
            format!("/api/v1/ton/pq-state/{mc}"),
            format!("/api/v1/wallet/{addr}/balances?usdtMaster={}", TonAddress::new(0, [0xfe; 32]).to_raw_string()),
            "/api/v1/markets/0/activity?limit=129".to_string(),
        ] {
            let resp = app
                .clone()
                .oneshot(HttpRequest::builder().uri(&uri).body(Body::empty()).unwrap())
                .await
                .unwrap();
            assert_eq!(resp.status(), StatusCode::BAD_REQUEST, "uri {uri}");
        }

        // 404 unknown market activity
        let resp = app
            .clone()
            .oneshot(
                HttpRequest::builder()
                    .uri("/api/v1/markets/99/activity")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::NOT_FOUND);

        // 502 redacted upstream error
        *mock.pq_result.lock().unwrap() = Err(CoreError::RpcTransport("secret-api-key-leak".to_string()));
        let err_addr = TonAddress::new(0, [0x43; 32]).to_raw_string();
        let resp = app
            .clone()
            .oneshot(
                HttpRequest::builder()
                    .uri(format!("/api/v1/ton/pq-state/{err_addr}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::BAD_GATEWAY);
        let body = body_string(resp).await;
        assert!(body.contains("ton_upstream_error"));
        assert!(!body.contains("secret-api-key-leak"));

        // 502 on non-zero getPqState exit code (fail-closed, never 200).
        *mock.pq_result.lock().unwrap() = Ok(GetMethodResult {
            exit_code: -13,
            stack: Vec::new(),
            gas_used: None,
        });
        let exit_addr = TonAddress::new(0, [0x44; 32]).to_raw_string();
        let resp = app
            .clone()
            .oneshot(
                HttpRequest::builder()
                    .uri(format!("/api/v1/ton/pq-state/{exit_addr}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::BAD_GATEWAY);
        let body: serde_json::Value = serde_json::from_str(&body_string(resp).await).unwrap();
        assert_eq!(body["error"], "ton_upstream_error");

        // /metrics exports one labeled family per gateway cache counter with
        // no unlabeled aggregate duplicate samples.
        let metrics = body_string(
            app.oneshot(HttpRequest::builder().uri("/metrics").body(Body::empty()).unwrap())
                .await
                .unwrap(),
        )
        .await;
        for metric in [
            "cache_hits",
            "cache_misses",
            "coalesced_waits",
            "upstream_errors",
        ] {
            let family = format!("aegis_indexer_ton_gateway_{metric}_total");
            for header in [
                format!("# HELP {family} "),
                format!("# TYPE {family} counter"),
            ] {
                assert!(
                    metrics.contains(&header),
                    "missing {header:?} in:\n{metrics}"
                );
            }
            let unlabeled = format!("{family} ");
            assert!(
                !metrics.lines().any(|line| line.starts_with(&unlabeled)),
                "unlabeled aggregate duplicate {family} line emitted:\n{metrics}"
            );
        }
        for cache in [
            "pq_state",
            "wallet_balances",
            "jetton_wallet_addr",
            "market_activity",
        ] {
            for metric in [
                "cache_hits",
                "cache_misses",
                "coalesced_waits",
                "upstream_errors",
            ] {
                let needle = format!(
                    "aegis_indexer_ton_gateway_{metric}_total{{cache=\"{cache}\"}}"
                );
                assert!(metrics.contains(&needle), "missing {needle} in:\n{metrics}");
            }
        }
        assert!(
            !metrics.contains("aegis_indexer_ton_adnl_nodes_total"),
            "ADNL node gauge must use the _configured name:\n{metrics}"
        );
    }

    struct BlockingPqTransport {
        started: Arc<tokio::sync::Notify>,
        release: Arc<tokio::sync::Semaphore>,
    }

    #[async_trait::async_trait]
    impl aegis_core::ton::rpc::TonRpcTransport for BlockingPqTransport {
        async fn run_get_method(
            &self,
            _address: &aegis_core::address::TonAddress,
            method: &str,
            _stack: Vec<aegis_core::ton::stack::StackValue>,
        ) -> CoreResult<aegis_core::ton::stack::GetMethodResult> {
            if method == "getPqState" {
                self.started.notify_one();
                let permit = self
                    .release
                    .acquire()
                    .await
                    .map_err(|_| CoreError::RpcTransport("release closed".to_string()))?;
                permit.forget();
                Ok(aegis_core::ton::stack::GetMethodResult {
                    exit_code: 0,
                    stack: vec![
                        aegis_core::ton::stack::StackValue::Int(
                            aegis_core::ton::stack::TonInt::from_u256(
                                aegis_core::u256::U256::from_u64(0x99),
                            ),
                        ),
                        aegis_core::ton::stack::StackValue::Int(
                            aegis_core::ton::stack::TonInt::from_u256(
                                aegis_core::u256::U256::from_u64(0x88),
                            ),
                        ),
                        aegis_core::ton::stack::StackValue::int_u64(12),
                        aegis_core::ton::stack::StackValue::int_i64(-239),
                        aegis_core::ton::stack::StackValue::Int(
                            aegis_core::ton::stack::TonInt::from_u256(aegis_core::u256::U256::ZERO),
                        ),
                        aegis_core::ton::stack::StackValue::int_u64(0),
                        aegis_core::ton::stack::StackValue::int_u64(0),
                        aegis_core::ton::stack::StackValue::int_u64(0),
                        aegis_core::ton::stack::StackValue::int_u64(0),
                        aegis_core::ton::stack::StackValue::int_u64(0),
                        aegis_core::ton::stack::StackValue::int_u64(0),
                        aegis_core::ton::stack::StackValue::int_u64(0),
                        aegis_core::ton::stack::StackValue::int_u64(0),
                    ],
                    gas_used: None,
                })
            } else {
                Ok(aegis_core::ton::stack::GetMethodResult {
                    exit_code: -13,
                    stack: Vec::new(),
                    gas_used: None,
                })
            }
        }

        async fn send_boc(
            &self,
            _boc: &[u8],
        ) -> CoreResult<aegis_core::ton::stack::SendBocResult> {
            Err(CoreError::RpcTransport("read-only".to_string()))
        }
    }

    #[tokio::test]
    async fn ton_gateway_overload_route_returns_fast_503_and_recovers() {
        use aegis_core::address::TonAddress;
        use aegis_core::ton::lite::TonNetwork;

        let started = Arc::new(tokio::sync::Notify::new());
        let release = Arc::new(tokio::sync::Semaphore::new(0));
        let transport = Arc::new(BlockingPqTransport {
            started: started.clone(),
            release: release.clone(),
        });
        let state = Arc::new(RwLock::new(create_default_indexer_state(1_700_000_000)));
        let gw = Arc::new(TonReadGateway::with_test_limits(
            transport,
            TonNetwork::Mainnet,
            state.clone(),
            1,
            4,
        ));
        let cors = Arc::new(CorsConfig::new(vec!["https://app.example.com"], true).unwrap());
        let limiter = Arc::new(RateLimiter::new(100.0, 100.0, 100).unwrap());
        let app_state = Arc::new(
            IndexerServerState::new(state, cors, limiter, true, 1, MAX_URL_LENGTH)
                .with_kyt(ready_kyt_gateway())
                .with_ton_gateway(gw),
        );
        let app = build_router(app_state);
        let addr1 = TonAddress::new(0, [0x51; 32]).to_raw_string();
        let addr2 = TonAddress::new(0, [0x52; 32]).to_raw_string();
        let addr3 = TonAddress::new(0, [0x53; 32]).to_raw_string();

        let app1 = app.clone();
        let first_uri = format!("/api/v1/ton/pq-state/{addr1}");
        let first = tokio::spawn(async move {
            app1.oneshot(
                HttpRequest::builder()
                    .uri(first_uri)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap()
        });
        started.notified().await;
        let resp = app
            .clone()
            .oneshot(
                HttpRequest::builder()
                    .uri(format!("/api/v1/ton/pq-state/{addr2}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);
        let body: serde_json::Value = serde_json::from_str(&body_string(resp).await).unwrap();
        assert_eq!(body["error"], "ton_gateway_overloaded");

        // Release the saturating request; the semaphore recovers immediately.
        release.add_permits(2);
        let first_resp = first.await.unwrap();
        assert_eq!(first_resp.status(), StatusCode::OK);
        let resp = app
            .clone()
            .oneshot(
                HttpRequest::builder()
                    .uri(format!("/api/v1/ton/pq-state/{addr3}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn health_reports_ton_adnl_no_healthy_nodes_only_for_adnl_source() {
        use aegis_core::ton::lite::{
            GlobalConfig, LiteClientPool, LiteClientPoolConfig, LiteServerEndpoint, TonNetwork,
        };
        use aegis_core::ton::rpc::TonRpcSource;
        use std::net::Ipv4Addr;

        let pool_cfg = LiteClientPoolConfig {
            mc_info_quorum: 1,
            max_failover_attempts: 1,
            connect_timeout_ms: 100,
            handshake_timeout_ms: 100,
            query_timeout_ms: 100,
            ..Default::default()
        };
        let pubkey_vec = {
            use base64::Engine;
            base64::engine::general_purpose::STANDARD
                .decode("n4VDnSCUuSpjnCyUk9e3QOOd6o0ItSWYbTnW3Wnn8wk=")
                .unwrap()
        };
        let mut pubkey = [0u8; 32];
        pubkey.copy_from_slice(&pubkey_vec);
        let endpoint = LiteServerEndpoint {
            ip: Ipv4Addr::new(127, 0, 0, 1),
            port: 1,
            pubkey,
        };
        let pool = Arc::new(
            LiteClientPool::new(GlobalConfig::from_endpoints(vec![endpoint]), pool_cfg).unwrap(),
        );
        let _ = pool.get_masterchain_info().await;
        assert_eq!(pool.health_snapshot().healthy_nodes, 0);

        let make_router = |source: TonRpcSource| {
            let shared = Arc::new(RwLock::new(create_default_indexer_state(1_700_000_000)));
            let cors = Arc::new(CorsConfig::new(vec!["https://app.example.com"], true).unwrap());
            let limiter = Arc::new(RateLimiter::new(100.0, 100.0, 100).unwrap());
            let telemetry = Arc::new(TonTransportTelemetry::new(
                source,
                TonNetwork::Mainnet,
                Some(pool.clone()),
            ));
            let app_state = Arc::new(
                IndexerServerState::new(shared, cors, limiter, true, 1, MAX_URL_LENGTH)
                    .with_kyt(ready_kyt_gateway())
                    .with_ton_telemetry(telemetry),
            );
            build_router(app_state)
        };

        let adnl_app = make_router(TonRpcSource::Adnl);
        let (status, health) = get_json(&adnl_app, "/health").await;
        assert_eq!(status, StatusCode::OK);
        let reasons = health["degradedReasons"].as_array().unwrap();
        assert!(
            reasons.iter().any(|v| v == "ton_adnl_no_healthy_nodes"),
            "missing degraded reason: {health}"
        );

        let tandem_app = make_router(TonRpcSource::AdnlWithHttpFallback);
        let (_, health) = get_json(&tandem_app, "/health").await;
        let reasons = health["degradedReasons"].as_array().unwrap();
        assert!(!reasons.iter().any(|v| v == "ton_adnl_no_healthy_nodes"));
        pool.close_all();
    }
}
