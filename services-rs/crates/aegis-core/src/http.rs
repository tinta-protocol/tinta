//! Injectable async HTTP transport with a production `ureq` implementation.
//! All adapters and alert senders accept this trait so tests run offline.

use std::collections::HashMap;
use std::io::Read;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use async_trait::async_trait;
use url::Url;

use crate::error::{CoreError, CoreResult};

/// Hard cap for any outbound HTTP response body (4,000,000 bytes ≈ 3.8 MiB).
/// Callers may request a smaller cap, never a larger one.
pub const MAX_RESPONSE_BYTES_HARD_CAP: usize = 4_000_000;

/// Dedicated bounded hard cap for DeDust `/v2/pools` catalog fetches
/// (~25 MB live payload as of 2026). Only requests explicitly opted into the
/// `dedust_pools_catalog` cap path may exceed `MAX_RESPONSE_BYTES_HARD_CAP`.
pub const DEDUST_POOLS_MAX_RESPONSE_BYTES: usize = 36 * 1024 * 1024;

#[derive(Clone)]
pub struct HttpRequest {
    pub method: String,
    pub url: String,
    pub headers: Vec<(String, String)>,
    pub body: Option<Vec<u8>>,
    pub timeout_ms: u64,
    pub max_response_bytes: usize,
    /// Dedicated cap path used exclusively by DeDust pool catalog fetches.
    pub(crate) dedust_pools_catalog: bool,
    /// Host explicitly validated by the DeDust adapter builder (default
    /// `api.dedust.io` is always accepted). Kept crate-private so arbitrary
    /// callers cannot widen the 36 MiB cap to attacker-controlled URLs.
    pub(crate) dedust_catalog_host: Option<String>,
}

fn is_sensitive_header_name(name: &str) -> bool {
    matches!(
        name.trim().to_ascii_lowercase().as_str(),
        "authorization"
            | "x-api-key"
            | "x-tonapi-key"
            | "cookie"
            | "proxy-authorization"
    )
}

impl std::fmt::Debug for HttpRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let redacted_headers: Vec<(String, String)> = self
            .headers
            .iter()
            .map(|(name, value)| {
                if is_sensitive_header_name(name) {
                    (name.clone(), "<redacted>".to_string())
                } else {
                    (name.clone(), value.clone())
                }
            })
            .collect();
        let redacted_body = self
            .body
            .as_ref()
            .map(|b| format!("<redacted {} bytes>", b.len()));
        f.debug_struct("HttpRequest")
            .field("method", &self.method)
            .field("url", &redact_url_for_log(&self.url))
            .field("headers", &redacted_headers)
            .field("body", &redacted_body)
            .field("timeout_ms", &self.timeout_ms)
            .field("max_response_bytes", &self.max_response_bytes)
            .field("dedust_pools_catalog", &self.dedust_pools_catalog)
            .field("dedust_catalog_host", &self.dedust_catalog_host)
            .finish()
    }
}

impl HttpRequest {
    pub fn get(url: impl Into<String>, timeout_ms: u64) -> Self {
        Self {
            method: "GET".to_string(),
            url: url.into(),
            headers: Vec::new(),
            body: None,
            timeout_ms,
            max_response_bytes: 4_000_000,
            dedust_pools_catalog: false,
            dedust_catalog_host: None,
        }
    }

    pub fn post_json(
        url: impl Into<String>,
        body: Vec<u8>,
        timeout_ms: u64,
        max_response_bytes: usize,
    ) -> Self {
        Self {
            method: "POST".to_string(),
            url: url.into(),
            headers: vec![("content-type".to_string(), "application/json".to_string())],
            body: Some(body),
            timeout_ms,
            max_response_bytes,
            dedust_pools_catalog: false,
            dedust_catalog_host: None,
        }
    }

    pub fn header(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
        self.headers.push((name.into(), value.into()));
        self
    }

    /// Opts this request into the dedicated bounded DeDust pool-catalog cap.
    /// Crate-private: only the validated DeDust adapter may opt in, and the
    /// cap is only honored for `GET https://api.dedust.io/v2/pools`.
    #[allow(dead_code)]
    pub(crate) fn with_dedust_pools_catalog_cap(self, max_response_bytes: usize) -> Self {
        self.with_dedust_catalog_host_cap(max_response_bytes, None)
    }

    /// Same as [`Self::with_dedust_pools_catalog_cap`] but also permits the
    /// explicit DeDust base host validated by `DeDustSpotAdapter::new`.
    pub(crate) fn with_dedust_catalog_host_cap(
        mut self,
        max_response_bytes: usize,
        allowed_host: Option<&str>,
    ) -> Self {
        self.max_response_bytes = max_response_bytes;
        self.dedust_pools_catalog = true;
        self.dedust_catalog_host = allowed_host
            .map(|h| h.trim().to_ascii_lowercase())
            .filter(|h| !h.is_empty());
        self
    }
}

#[derive(Clone, Debug)]
pub struct HttpResponse {
    pub status: u16,
    pub body: Vec<u8>,
    pub headers: Vec<(String, String)>,
}

#[async_trait]
pub trait HttpTransport: Send + Sync {
    async fn send(&self, request: HttpRequest) -> CoreResult<HttpResponse>;
}

#[async_trait]
impl<T: HttpTransport + ?Sized> HttpTransport for Arc<T> {
    async fn send(&self, request: HttpRequest) -> CoreResult<HttpResponse> {
        (**self).send(request).await
    }
}

/// Production HTTPS transport backed by `ureq` + rustls with strict timeouts
/// and a response byte cap. Blocking I/O runs on Tokio's blocking pool.
#[derive(Clone, Debug, Default)]
pub struct UreqHttpTransport;

fn valid_header_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 128
        && name.chars().all(|c| {
            c.is_ascii_alphanumeric()
                || matches!(c, '!' | '#' | '$' | '%' | '&' | '\'' | '*' | '+' | '-' | '.' | '^' | '_' | '`' | '|' | '~')
        })
}

fn valid_header_value(value: &str) -> bool {
    value.len() <= 8192
        && !value
            .chars()
            .any(|c| c == '\r' || c == '\n' || c == '\0' || (c.is_control() && c != '\t'))
}

fn validate_response_cap(
    max_response_bytes: usize,
    dedust_pools_catalog: bool,
    method: &str,
    url: &Url,
    dedust_allowed_host: Option<&str>,
) -> CoreResult<()> {
    let hard_cap = if dedust_pools_catalog {
        // Strictly scope the 36 MiB DeDust catalog cap: GET only, exactly
        // `/v2/pools` with no query, and host `api.dedust.io` (or the host
        // explicitly validated by the DeDust adapter builder).
        if method != "GET" {
            return Err(CoreError::invalid(
                "DeDust pool catalog cap requires HTTP GET",
            ));
        }
        if url.path() != "/v2/pools" || url.query().is_some() {
            return Err(CoreError::invalid(
                "DeDust pool catalog cap requires path /v2/pools without query",
            ));
        }
        let host = url.host_str().unwrap_or("");
        let host_allowed = host.eq_ignore_ascii_case("api.dedust.io")
            || dedust_allowed_host
                .map(|allowed| host.eq_ignore_ascii_case(allowed))
                .unwrap_or(false);
        if host.is_empty() || !host_allowed {
            return Err(CoreError::invalid(
                "DeDust pool catalog cap only allowed for api.dedust.io or the validated DeDust base host",
            ));
        }
        DEDUST_POOLS_MAX_RESPONSE_BYTES
    } else {
        MAX_RESPONSE_BYTES_HARD_CAP
    };
    if max_response_bytes == 0 || max_response_bytes > hard_cap {
        return Err(CoreError::invalid(format!(
            "maxResponseBytes must be in 1..={hard_cap}"
        )));
    }
    Ok(())
}

/// Largest power-of-two bucket `<= timeout_ms`. Used to key cached `ureq`
/// agents so each agent's connect timeout is always `<= request.timeout_ms`
/// while preserving connection reuse for typical timeout values.
fn ureq_timeout_bucket(timeout_ms: u64) -> u64 {
    debug_assert!(timeout_ms >= 1);
    1u64 << (63 - timeout_ms.leading_zeros())
}

/// Cached `ureq` agent bound to a connect-timeout bucket (`<= timeout_ms`),
/// providing HTTP keep-alive and TLS session reuse with redirects disabled
/// (SSRF guard), a bounded idle connection pool, and no cookie store.
fn ureq_agent_for_timeout(timeout_ms: u64) -> ureq::Agent {
    static AGENTS: OnceLock<Mutex<HashMap<u64, ureq::Agent>>> = OnceLock::new();
    let bucket_ms = ureq_timeout_bucket(timeout_ms);
    let agents = AGENTS.get_or_init(|| Mutex::new(HashMap::new()));
    let mut guard = agents.lock().unwrap_or_else(|e| e.into_inner());
    guard
        .entry(bucket_ms)
        .or_insert_with(|| {
            ureq::AgentBuilder::new()
                .redirects(0)
                .max_idle_connections(32)
                .max_idle_connections_per_host(8)
                .timeout_connect(Duration::from_millis(bucket_ms))
                .build()
        })
        .clone()
}

fn execute_blocking(request: HttpRequest) -> CoreResult<HttpResponse> {
    if request.timeout_ms == 0 || request.timeout_ms > 120_000 {
        return Err(CoreError::invalid("timeoutMs must be in (0, 120000]"));
    }
    if request.method.len() > 16
        || !request.method.chars().all(|c| c.is_ascii_uppercase())
    {
        return Err(CoreError::invalid("invalid HTTP method"));
    }
    // Enforce HTTPS (or loopback HTTP for local dev) and reject credentials in
    // URLs even when called directly without adapter-side validation.
    let parsed_url = validate_https_url(&request.url, "request.url", true)?;
    validate_response_cap(
        request.max_response_bytes,
        request.dedust_pools_catalog,
        &request.method,
        &parsed_url,
        request.dedust_catalog_host.as_deref(),
    )?;
    for (name, value) in &request.headers {
        if !valid_header_name(name) || !valid_header_value(value) {
            return Err(CoreError::invalid("invalid HTTP header name or value"));
        }
    }
    // Redirects are disabled (0) to prevent SSRF via attacker-controlled
    // Location headers; 3xx responses are returned/treated as non-2xx errors.
    // Reuse the shared agent for keep-alive/TLS reuse while applying the
    // per-request timeout override on each request.
    let mut req = ureq_agent_for_timeout(request.timeout_ms)
        .request(&request.method, &request.url)
        .timeout(Duration::from_millis(request.timeout_ms));
    for (name, value) in &request.headers {
        req = req.set(name, value);
    }
    let result = match &request.body {
        Some(body) => req.send_bytes(body),
        None => req.call(),
    };
    let response = match result {
        Ok(resp) => resp,
        Err(ureq::Error::Status(code, resp)) => {
            // Preserve response headers (e.g. Retry-After) on non-2xx
            // responses while bounding the error-body read and refusing
            // oversized error responses.
            let headers: Vec<(String, String)> = resp
                .headers_names()
                .into_iter()
                .filter_map(|name| {
                    resp.header(&name)
                        .map(|v| (name.to_ascii_lowercase(), v.to_string()))
                })
                .collect();
            let reader = resp.into_reader();
            let mut buf = Vec::new();
            let _ = reader
                .take(request.max_response_bytes as u64 + 1)
                .read_to_end(&mut buf);
            if buf.len() > request.max_response_bytes {
                return Err(CoreError::Http(format!(
                    "response exceeds max byte cap ({})",
                    request.max_response_bytes
                )));
            }
            return Ok(HttpResponse {
                status: code as u16,
                body: buf,
                headers,
            });
        }
        Err(ureq::Error::Transport(t)) => {
            // Never format `t`/`t.to_string()`: ureq appends `t.url()` which
            // may contain credentials/tokens. Format only kind + sanitized,
            // truncated message (falling back to sanitized source) with
            // URL-like tokens redacted.
            let kind = t.kind();
            let source_error = std::error::Error::source(&t);
            let io_timed_out = source_error
                .and_then(|e| e.downcast_ref::<std::io::Error>())
                .map(|e| {
                    matches!(
                        e.kind(),
                        std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock
                    )
                })
                .unwrap_or(false);
            let raw_message = match t.message() {
                Some(m) if !m.is_empty() => m.to_string(),
                _ => source_error
                    .map(|e| e.to_string())
                    .unwrap_or_default(),
            };
            let message = truncate_log_text(&redact_urls_in_text(&raw_message), 300);
            let lower = message.to_ascii_lowercase();
            if io_timed_out || lower.contains("timed out") || lower.contains("timeout") {
                return Err(CoreError::Timeout(format!(
                    "request timed out after {}ms",
                    request.timeout_ms
                )));
            }
            return Err(CoreError::Http(format!(
                "request failed ({kind:?}): {message}"
            )));
        }
    };
    let status = response.status();
    let headers: Vec<(String, String)> = response
        .headers_names()
        .into_iter()
        .filter_map(|name| {
            response
                .header(&name)
                .map(|v| (name.to_ascii_lowercase(), v.to_string()))
        })
        .collect();
    let mut body = Vec::new();
    response
        .into_reader()
        .take(request.max_response_bytes as u64 + 1)
        .read_to_end(&mut body)
        .map_err(|e| CoreError::Http(format!("failed to read response: {e}")))?;
    if body.len() > request.max_response_bytes {
        return Err(CoreError::Http(format!(
            "response exceeds max byte cap ({})",
            request.max_response_bytes
        )));
    }
    Ok(HttpResponse {
        status: status as u16,
        body,
        headers,
    })
}

#[async_trait]
impl HttpTransport for UreqHttpTransport {
    async fn send(&self, request: HttpRequest) -> CoreResult<HttpResponse> {
        tokio::task::spawn_blocking(move || execute_blocking(request))
            .await
            .map_err(|e| CoreError::Http(format!("HTTP worker join error: {e}")))?
    }
}

/// Validates an HTTPS URL (or loopback HTTP for local development). Rejects
/// embedded credentials and non-HTTP schemes.
pub fn validate_https_url(raw: &str, field: &str, allow_loopback_http: bool) -> CoreResult<Url> {
    if raw.is_empty()
        || raw.len() > 2048
        || raw
            .chars()
            .any(|c| c.is_control() || c == '\r' || c == '\n' || c == '\0')
    {
        return Err(CoreError::Config(format!("{field}: invalid URL")));
    }
    let url = Url::parse(raw).map_err(|_| CoreError::Config(format!("{field}: invalid URL")))?;
    if !url.username().is_empty() || url.password().is_some() {
        return Err(CoreError::Config(format!(
            "{field}: credentials in URL are not allowed"
        )));
    }
    if url.fragment().is_some() {
        return Err(CoreError::Config(format!(
            "{field}: URL fragments are not allowed"
        )));
    }
    let host = url.host_str().unwrap_or("");
    let loopback = host == "localhost" || host == "127.0.0.1" || host == "::1" || host == "[::1]";
    match url.scheme() {
        "https" => Ok(url),
        "http" if allow_loopback_http && loopback => Ok(url),
        _ => Err(CoreError::Config(format!(
            "{field}: HTTPS is required (HTTP only allowed for loopback)"
        ))),
    }
}

/// Returns a log-safe URL representation with path/query/fragment/userinfo
/// stripped (host + port only), never leaking secret-bearing path/query data.
pub fn redact_url_for_log(raw: &str) -> String {
    match Url::parse(raw.trim()) {
        Ok(url) => {
            let host = url.host_str().unwrap_or("<redacted>");
            match url.port() {
                Some(port) => format!("{}://{}:{}/<redacted>", url.scheme(), host, port),
                None => format!("{}://{}/<redacted>", url.scheme(), host),
            }
        }
        Err(_) => "<redacted-url>".to_string(),
    }
}

/// Replaces whitespace-delimited URL-like tokens (`scheme://...`) in free-form
/// error/log text with `[url]` so embedded URLs/secrets cannot leak.
pub fn redact_urls_in_text(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for (i, token) in text.split_whitespace().enumerate() {
        if i > 0 {
            out.push(' ');
        }
        if token.contains("://") {
            out.push_str("[url]");
        } else {
            out.push_str(token);
        }
    }
    out
}

fn truncate_log_text(text: &str, max_chars: usize) -> String {
    if text.chars().count() <= max_chars {
        return text.to_string();
    }
    let mut out: String = text.chars().take(max_chars).collect();
    out.push('…');
    out
}

/// Redacts a secret from error/log text (both raw and percent-encoded forms).
pub fn redact_secret(text: &str, secret: &str) -> String {
    if secret.is_empty() {
        return text.to_string();
    }
    let mut out = text.replace(secret, "[REDACTED]");
    let encoded = percent_encoding::utf8_percent_encode(secret, percent_encoding::NON_ALPHANUMERIC)
        .to_string();
    if encoded != secret {
        out = out.replace(&encoded, "[REDACTED]");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn url_validation_enforces_https_or_loopback() {
        assert!(validate_https_url("https://api.example.com", "X", true).is_ok());
        assert!(validate_https_url("http://127.0.0.1:8545", "X", true).is_ok());
        assert!(validate_https_url("http://localhost:8080", "X", true).is_ok());
        assert!(validate_https_url("http://api.example.com", "X", true).is_err());
        assert!(validate_https_url("https://user:pass@api.example.com", "X", true).is_err());
        assert!(validate_https_url("ftp://api.example.com", "X", true).is_err());
        assert!(validate_https_url("not a url", "X", true).is_err());
    }

    #[test]
    fn http_request_debug_redacts_sensitive_headers_case_insensitively() {
        let req = HttpRequest::get("https://api.example.com/x", 1_000)
            .header("Authorization", "Bearer dummy-secret-auth")
            .header("X-API-KEY", "dummy-secret-x-api-key")
            .header("X-TonAPI-Key", "dummy-secret-tonapi")
            .header("Cookie", "session=dummy-secret-cookie")
            .header("Proxy-Authorization", "Basic dummy-secret-proxy")
            .header("X-Public", "visible-value");
        let debug = format!("{req:?}");
        for secret in [
            "dummy-secret-auth",
            "dummy-secret-x-api-key",
            "dummy-secret-tonapi",
            "dummy-secret-cookie",
            "dummy-secret-proxy",
        ] {
            assert!(!debug.contains(secret), "secret leaked in {debug}");
        }
        assert!(debug.contains("<redacted>"));
        assert!(debug.contains("visible-value"));
    }

    #[test]
    fn http_request_debug_redacts_url_path_query_and_body() {
        let req = HttpRequest::post_json(
            "https://hooks.example.com/secret-path?token=secret-query",
            b"super-secret-body".to_vec(),
            1_000,
            1_000,
        );
        let debug = format!("{req:?}");
        for secret in ["secret-path", "secret-query", "super-secret-body"] {
            assert!(!debug.contains(secret), "secret leaked in {debug}");
        }
        assert!(debug.contains("hooks.example.com"));
    }

    #[test]
    fn transport_errors_redact_urls_and_connect_timeout_is_bounded() {
        for timeout_ms in [1u64, 50, 1_000, 2_000, 5_000, 120_000] {
            let bucket = ureq_timeout_bucket(timeout_ms);
            assert!(bucket <= timeout_ms, "{bucket} > {timeout_ms}");
            assert!(bucket.is_power_of_two());
        }
        // Connection refused to a loopback URL whose path contains a token:
        // transport error formatting must never embed the URL.
        let err = execute_blocking(HttpRequest::get(
            "http://127.0.0.1:1/very-secret-url-token",
            300,
        ))
        .unwrap_err()
        .to_string();
        assert!(!err.contains("very-secret-url-token"), "{err}");
        assert!(!err.contains("127.0.0.1"), "{err}");
    }

    #[test]
    fn secret_redaction_removes_raw_and_encoded_forms() {
        let secret = "12345:ABCDEF_secret-token";
        let text = format!(
            "failed calling /bot{secret}/sendMessage?token={}",
            "12345%3AABCDEF_secret-token"
        );
        let red = redact_secret(&text, secret);
        assert!(!red.contains(secret));
        assert!(red.contains("[REDACTED]"));
    }

    #[test]
    fn request_validation_rejects_oversize_cap_bad_headers_urls_and_methods() {
        let base = "https://api.example.com/x";
        let mk = |f: &dyn Fn(&mut HttpRequest)| {
            let mut r = HttpRequest::get(base, 1_000);
            f(&mut r);
            execute_blocking(r)
        };
        assert!(mk(&|r| r.max_response_bytes = 8_000_000).is_err());
        assert!(mk(&|r| r.max_response_bytes = 0).is_err());
        assert!(mk(&|r| r.timeout_ms = 0).is_err());
        assert!(mk(&|r| r.method = "get".to_string()).is_err());
        assert!(mk(&|r| r.method = "BAD METHOD".to_string()).is_err());
        assert!(mk(&|r| r.url = "http://api.example.com/x".to_string()).is_err());
        assert!(mk(&|r| r.url = format!("https://u:p@api.example.com/x")).is_err());
        assert!(mk(&|r| r.url = format!("https://api.example.com/x#frag")).is_err());
        assert!(mk(&|r| r.url = format!("https://api.example.com/{}", "a".repeat(3000))).is_err());
        assert!(mk(&|r| r.headers = vec![("bad name".to_string(), "x".to_string())]).is_err());
        assert!(mk(&|r| r.headers = vec![("x-test".to_string(), "a\r\nInjected: 1".to_string())]).is_err());
    }

    #[test]
    fn dedust_pools_catalog_cap_is_dedicated_and_bounded() {
        let url = Url::parse("https://api.dedust.io/v2/pools").unwrap();
        // Normal requests keep the strict 4 MB hard cap.
        assert!(validate_response_cap(
            MAX_RESPONSE_BYTES_HARD_CAP,
            false,
            "GET",
            &url,
            None
        )
        .is_ok());
        assert!(validate_response_cap(
            MAX_RESPONSE_BYTES_HARD_CAP + 1,
            false,
            "GET",
            &url,
            None
        )
        .is_err());
        assert!(validate_response_cap(25_000_000, false, "GET", &url, None).is_err());
        // Dedicated DeDust pool catalog path allows the ~25 MB live payload up
        // to its own 36 MB hard bound.
        assert!(validate_response_cap(0, true, "GET", &url, None).is_err());
        assert!(validate_response_cap(25_000_000, true, "GET", &url, None).is_ok());
        assert!(validate_response_cap(
            DEDUST_POOLS_MAX_RESPONSE_BYTES,
            true,
            "GET",
            &url,
            None
        )
        .is_ok());
        assert!(validate_response_cap(
            DEDUST_POOLS_MAX_RESPONSE_BYTES + 1,
            true,
            "GET",
            &url,
            None
        )
        .is_err());
        let req = HttpRequest::get("https://api.dedust.io/v2/pools", 1_000)
            .with_dedust_pools_catalog_cap(DEDUST_POOLS_MAX_RESPONSE_BYTES);
        assert!(req.dedust_pools_catalog);
        assert_eq!(req.max_response_bytes, DEDUST_POOLS_MAX_RESPONSE_BYTES);
        // Default HttpRequest is not on the dedicated cap path.
        assert!(!HttpRequest::get("https://api.example.com", 1_000).dedust_pools_catalog);
        // Validated custom DeDust base host is accepted only when explicitly
        // passed by the crate-internal DeDust adapter builder.
        let custom = Url::parse("https://mock.dedust.test/v2/pools").unwrap();
        assert!(validate_response_cap(
            25_000_000,
            true,
            "GET",
            &custom,
            Some("mock.dedust.test")
        )
        .is_ok());
        assert!(validate_response_cap(25_000_000, true, "GET", &custom, None).is_err());
    }

    #[test]
    fn dedust_catalog_cap_rejects_unscoped_urls_paths_methods_and_hosts() {
        let api_url = Url::parse("https://api.dedust.io/v2/pools").unwrap();
        // Wrong method.
        assert!(validate_response_cap(
            DEDUST_POOLS_MAX_RESPONSE_BYTES,
            true,
            "POST",
            &api_url,
            None
        )
        .is_err());
        // Wrong path / query.
        let wrong_path = Url::parse("https://api.dedust.io/v2/other").unwrap();
        assert!(validate_response_cap(
            DEDUST_POOLS_MAX_RESPONSE_BYTES,
            true,
            "GET",
            &wrong_path,
            None
        )
        .is_err());
        let with_query = Url::parse("https://api.dedust.io/v2/pools?redirect=evil").unwrap();
        assert!(validate_response_cap(
            DEDUST_POOLS_MAX_RESPONSE_BYTES,
            true,
            "GET",
            &with_query,
            None
        )
        .is_err());
        // Wrong host cannot borrow the 36 MiB catalog cap.
        let evil_url = Url::parse("https://evil.example/v2/pools").unwrap();
        assert!(validate_response_cap(
            DEDUST_POOLS_MAX_RESPONSE_BYTES,
            true,
            "GET",
            &evil_url,
            None
        )
        .is_err());
        // Even with the flag set, an arbitrary host exceeding the 4 MB hard cap
        // is rejected by execute_blocking before any network I/O.
        let mut evil_req = HttpRequest::get("https://evil.example/v2/pools", 1_000)
            .with_dedust_pools_catalog_cap(DEDUST_POOLS_MAX_RESPONSE_BYTES);
        evil_req.max_response_bytes = 25_000_000;
        assert!(execute_blocking(evil_req).is_err());
        // Wrong method through execute_blocking is rejected before network I/O.
        let mut post_req = HttpRequest::get("https://api.dedust.io/v2/pools", 1_000)
            .with_dedust_pools_catalog_cap(25_000_000);
        post_req.method = "POST".to_string();
        assert!(execute_blocking(post_req).is_err());
        // A raw request with no catalog flag cannot exceed the 4 MB hard cap.
        let mut oversized = HttpRequest::get("https://api.dedust.io/v2/pools", 1_000);
        oversized.max_response_bytes = DEDUST_POOLS_MAX_RESPONSE_BYTES;
        assert!(execute_blocking(oversized).is_err());
    }

    #[test]
    fn ureq_transport_enforces_body_cap_and_does_not_follow_redirects() {
        use std::io::{Read, Write};
        use std::net::TcpListener;
        use std::thread;
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = thread::spawn(move || {
            for _ in 0..2 {
                let (mut stream, _) = listener.accept().unwrap();
                let mut req = [0u8; 2048];
                let _ = stream.read(&mut req);
                let (status, headers, body) = if String::from_utf8_lossy(&req).contains("/huge") {
                    ("200 OK", "Content-Length: 5000\r\n", "x".repeat(5000))
                } else {
                    (
                        "302 Found",
                        "Location: http://127.0.0.1:1/evil\r\nContent-Length: 0\r\n",
                        String::new(),
                    )
                };
                let resp = format!(
                    "HTTP/1.1 {status}\r\n{headers}Connection: close\r\n\r\n{body}"
                );
                let _ = stream.write_all(resp.as_bytes());
            }
        });
        let mut r = HttpRequest::get(format!("http://{addr}/huge"), 2_000);
        r.max_response_bytes = 64;
        let err = execute_blocking(r).unwrap_err();
        assert!(err.to_string().contains("exceeds max byte cap"), "{err}");
        // Redirect is not followed; 3xx response is surfaced as non-2xx status.
        let r2 = HttpRequest::get(format!("http://{addr}/redirect"), 2_000);
        let resp = execute_blocking(r2).unwrap();
        assert_eq!(resp.status, 302);
        handle.join().unwrap();
    }

    fn handle_keep_alive_connection(mut stream: std::net::TcpStream) {
        use std::io::{Read, Write};
        use std::time::Duration;
        let _ = stream.set_nonblocking(false);
        let _ = stream.set_read_timeout(Some(Duration::from_millis(500)));
        let mut buf = Vec::new();
        let mut tmp = [0u8; 1024];
        loop {
            let header_end = loop {
                if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                    break Some(pos + 4);
                }
                match stream.read(&mut tmp) {
                    Ok(0) => break None,
                    Ok(n) => buf.extend_from_slice(&tmp[..n]),
                    Err(ref e)
                        if e.kind() == std::io::ErrorKind::WouldBlock
                            || e.kind() == std::io::ErrorKind::TimedOut =>
                    {
                        break None;
                    }
                    Err(_) => break None,
                }
            };
            let Some(header_end) = header_end else {
                break;
            };
            buf.drain(..header_end);
            let response =
                "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: keep-alive\r\n\r\nok";
            if stream.write_all(response.as_bytes()).is_err() {
                break;
            }
            let _ = stream.flush();
        }
    }

    #[test]
    fn shared_agent_reuses_single_tcp_connection_across_sequential_requests() {
        use std::net::TcpListener;
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
        use std::thread;
        use std::time::Duration;

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        listener.set_nonblocking(true).unwrap();
        let accept_count = Arc::new(AtomicUsize::new(0));
        let stop = Arc::new(AtomicBool::new(false));
        let server = {
            let accept_count = Arc::clone(&accept_count);
            let stop = Arc::clone(&stop);
            thread::spawn(move || {
                let mut handlers = Vec::new();
                while !stop.load(Ordering::SeqCst) {
                    match listener.accept() {
                        Ok((stream, _)) => {
                            accept_count.fetch_add(1, Ordering::SeqCst);
                            handlers.push(thread::spawn(move || {
                                handle_keep_alive_connection(stream);
                            }));
                        }
                        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                            thread::sleep(Duration::from_millis(2));
                        }
                        Err(_) => break,
                    }
                }
                for handler in handlers {
                    let _ = handler.join();
                }
            })
        };

        let first = HttpRequest::get(format!("http://{addr}/one"), 2_000);
        let resp1 = execute_blocking(first).unwrap();
        assert_eq!(resp1.status, 200);
        assert_eq!(resp1.body.as_slice(), &b"ok"[..]);

        let second = HttpRequest::get(format!("http://{addr}/two"), 2_000);
        let resp2 = execute_blocking(second).unwrap();
        assert_eq!(resp2.status, 200);
        assert_eq!(resp2.body.as_slice(), &b"ok"[..]);

        stop.store(true, Ordering::SeqCst);
        server.join().unwrap();
        assert_eq!(accept_count.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn shared_agent_applies_per_request_timeout_and_recovers_for_later_requests() {
        use std::net::TcpListener;
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::thread;
        use std::time::Duration;

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        listener.set_nonblocking(true).unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let server = {
            let stop = Arc::clone(&stop);
            thread::spawn(move || {
                use std::io::{Read, Write};
                let mut handlers = Vec::new();
                while !stop.load(Ordering::SeqCst) {
                    match listener.accept() {
                        Ok((mut stream, _)) => {
                            handlers.push(thread::spawn(move || {
                                let _ = stream.set_nonblocking(false);
                                let _ = stream.set_read_timeout(Some(Duration::from_millis(500)));
                                let mut req = [0u8; 2048];
                                let n = stream.read(&mut req).unwrap_or(0);
                                let text = String::from_utf8_lossy(&req[..n]);
                                if text.contains("/slow") {
                                    thread::sleep(Duration::from_millis(250));
                                }
                                let _ = stream.write_all(
                                    b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                                );
                            }));
                        }
                        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                            thread::sleep(Duration::from_millis(2));
                        }
                        Err(_) => break,
                    }
                }
                for handler in handlers {
                    let _ = handler.join();
                }
            })
        };

        let slow = execute_blocking(HttpRequest::get(format!("http://{addr}/slow"), 50))
            .unwrap_err();
        assert!(matches!(slow, CoreError::Timeout(_)), "{slow:?}");

        let fast = execute_blocking(HttpRequest::get(format!("http://{addr}/fast"), 2_000)).unwrap();
        assert_eq!(fast.status, 200);
        assert_eq!(fast.body.as_slice(), &b"ok"[..]);

        stop.store(true, Ordering::SeqCst);
        server.join().unwrap();
    }

    #[test]
    fn shared_agent_does_not_follow_redirects_to_location_target() {
        use std::io::{Read, Write};
        use std::net::TcpListener;
        use std::thread;

        let target_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let target_addr = target_listener.local_addr().unwrap();
        target_listener.set_nonblocking(true).unwrap();

        let redirect_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let redirect_addr = redirect_listener.local_addr().unwrap();
        let redirect_target = format!("http://{target_addr}/evil");
        let server = thread::spawn(move || {
            let (mut stream, _) = redirect_listener.accept().unwrap();
            let mut req = [0u8; 1024];
            let _ = stream.read(&mut req);
            let resp = format!(
                "HTTP/1.1 302 Found\r\nLocation: {redirect_target}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            );
            let _ = stream.write_all(resp.as_bytes());
        });

        let req = HttpRequest::get(format!("http://{redirect_addr}/redirect"), 2_000);
        let resp = execute_blocking(req).unwrap();
        assert_eq!(resp.status, 302);
        server.join().unwrap();

        // Following the redirect would have connected to the target before
        // execute_blocking returned, leaving a connection in its backlog.
        match target_listener.accept() {
            Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
            other => panic!("redirect target was contacted: {other:?}"),
        }
    }
}
