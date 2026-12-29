//! Know-Your-Transaction (KYT) address screening gateway.
//!
//! Matches the Uniswap / Aave / Morpho frontend screening posture:
//! - strict Basechain (`wc = 0`) canonical validation (`T-08`; masterchain and
//!   malformed addresses are rejected before any provider lookup),
//! - pluggable providers: offline local JSON denylist (default), Chainalysis
//!   Address Screening API v2, TRM Labs Screening v2 and a generic custom HTTPS
//!   webhook (Elliptic / Crystal / generic),
//! - HTTPS-only remote endpoints, no redirects (`redirects(0)` via the shared
//!   hardened HTTP transport), hard 4 MiB response/file caps, bounded timeout,
//! - fail-closed default (`KytFailMode::Closed`) with optional fail-open,
//! - bounded TTL cache (max 4096 entries, oldest eviction),
//! - strict secret redaction: `KYT_API_KEY` never appears in errors, logs or
//!   JSON responses.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fmt;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use base64::Engine;
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};

use crate::address::canonicalize_basechain;
use crate::env::{
    optional_env, parse_boolean_env, parse_u64_env, validate_path_env, EnvMap,
};
use crate::error::{CoreError, CoreResult};
use crate::http::{
    redact_secret, validate_https_url, HttpRequest, HttpTransport, MAX_RESPONSE_BYTES_HARD_CAP,
};

/// Hard 4 MiB (4 * 1024 * 1024) cap for local denylist files and any outbound
/// KYT HTTP response. HTTP requests are additionally clamped to the shared
/// transport hard cap (`MAX_RESPONSE_BYTES_HARD_CAP`).
pub const KYT_MAX_RESPONSE_BYTES: usize = 4 * 1024 * 1024;
/// Hard 4 MiB cap for the local JSON denylist file.
pub const KYT_DENYLIST_MAX_BYTES: u64 = 4 * 1024 * 1024;
/// Maximum number of cached screening results.
pub const KYT_MAX_CACHE_ENTRIES: usize = 4096;
pub const DEFAULT_KYT_CACHE_TTL_SEC: u64 = 300;
pub const DEFAULT_KYT_TIMEOUT_MS: u64 = 5000;
pub const MAX_KYT_DENYLIST_ENTRIES: usize = 100_000;
pub const KYT_REASON_MAX_CHARS: usize = 300;
/// Explicit startup warning emitted when `KYT_ENABLED=true` +
/// `KYT_PROVIDER=local_denylist` loads zero entries (API-M-04).
pub const EMPTY_DENYLIST_WARNING: &str =
    "local_denylist has 0 entries — sanctions screening inactive until KYT_DENYLIST_PATH or remote KYT_PROVIDER is configured";
/// Canonical synthetic demo denylist address shipped in
/// `infra/kyt-denylist.example.json`.
pub const DEMO_DENYLIST_ADDRESS: &str =
    "0:deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef";
/// Explicit startup warning emitted when the local denylist is detected as
/// the synthetic demo fixture and `KYT_ALLOW_DEMO_DENYLIST` is false.
pub const SYNTHETIC_DEMO_DENYLIST_WARNING: &str =
    "local_denylist contains synthetic demo entries — screening fails closed until a vetted production denylist is configured or KYT_ALLOW_DEMO_DENYLIST=true is explicitly set for testnet/dev";
/// Stable client-facing reason when a synthetic demo denylist is loaded
/// without the explicit `KYT_ALLOW_DEMO_DENYLIST` opt-in.
pub const KYT_SYNTHETIC_DEMO_DENYLIST_CLOSED_REASON: &str =
    "KYT local denylist is synthetic demo data (fail-closed)";
/// Stable client-facing reason for remote KYT provider failures (API-L-06).
pub const KYT_PROVIDER_UNAVAILABLE_CLOSED_REASON: &str =
    "KYT provider unavailable (fail-closed)";
pub const KYT_PROVIDER_UNAVAILABLE_OPEN_REASON: &str =
    "KYT provider unavailable (fail-open)";
/// Stable client-facing reason when `local_denylist` is enabled with 0 loaded
/// entries: screening is unavailable and must fail closed, never allow.
pub const KYT_EMPTY_DENYLIST_CLOSED_REASON: &str =
    "KYT local denylist is empty (fail-closed)";

const CHAINALYSIS_DEFAULT_BASE_URL: &str = "https://api.chainalysis.com";
const TRM_DEFAULT_BASE_URL: &str = "https://api.trmlabs.com";

fn kyt_http_response_cap() -> usize {
    KYT_MAX_RESPONSE_BYTES.min(MAX_RESPONSE_BYTES_HARD_CAP)
}

fn system_now_sec() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

// ============================================================================
// Configuration
// ============================================================================

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KytProviderKind {
    LocalDenylist,
    Chainalysis,
    Trm,
    Custom,
}

impl KytProviderKind {
    pub fn as_str(self) -> &'static str {
        match self {
            KytProviderKind::LocalDenylist => "local_denylist",
            KytProviderKind::Chainalysis => "chainalysis",
            KytProviderKind::Trm => "trm",
            KytProviderKind::Custom => "custom",
        }
    }

    fn parse(raw: &str) -> CoreResult<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "local_denylist" | "local-denylist" | "local" | "denylist" => {
                Ok(KytProviderKind::LocalDenylist)
            }
            "chainalysis" => Ok(KytProviderKind::Chainalysis),
            "trm" | "trm_labs" | "trm-labs" => Ok(KytProviderKind::Trm),
            "custom" | "elliptic" | "crystal" | "webhook" => Ok(KytProviderKind::Custom),
            _ => Err(CoreError::Config(
                "KYT_PROVIDER must be one of local_denylist, chainalysis, trm, custom".to_string(),
            )),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum KytFailMode {
    Closed,
    Open,
}

impl KytFailMode {
    fn parse(raw: &str) -> CoreResult<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "closed" | "fail_closed" | "fail-closed" => Ok(KytFailMode::Closed),
            "open" | "fail_open" | "fail-open" => Ok(KytFailMode::Open),
            _ => Err(CoreError::Config(
                "KYT_FAIL_MODE must be closed or open".to_string(),
            )),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum KytBlockSeverity {
    Severe,
    High,
}

impl KytBlockSeverity {
    fn parse(raw: &str) -> CoreResult<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "severe" => Ok(KytBlockSeverity::Severe),
            "high" => Ok(KytBlockSeverity::High),
            _ => Err(CoreError::Config(
                "KYT_BLOCK_SEVERITY must be severe or high".to_string(),
            )),
        }
    }
}

#[derive(Clone)]
pub struct KytConfig {
    pub enabled: bool,
    pub provider: KytProviderKind,
    pub api_key: String,
    pub endpoint_url: Option<String>,
    pub denylist_path: Option<PathBuf>,
    pub fail_mode: KytFailMode,
    pub block_severity: KytBlockSeverity,
    pub cache_ttl_sec: u64,
    pub timeout_ms: u64,
    /// When true, fail startup if `local_denylist` loads zero entries.
    pub require_nonempty_denylist: bool,
    /// Explicit testnet/dev opt-in allowing the synthetic demo denylist
    /// (`infra/kyt-denylist.example.json`) to be treated as operational.
    /// Defaults to false so production fails closed / reports not-ready.
    pub allow_demo_denylist: bool,
}

impl Default for KytConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            provider: KytProviderKind::LocalDenylist,
            api_key: String::new(),
            endpoint_url: None,
            denylist_path: None,
            fail_mode: KytFailMode::Closed,
            block_severity: KytBlockSeverity::Severe,
            cache_ttl_sec: DEFAULT_KYT_CACHE_TTL_SEC,
            timeout_ms: DEFAULT_KYT_TIMEOUT_MS,
            require_nonempty_denylist: false,
            allow_demo_denylist: false,
        }
    }
}

impl fmt::Debug for KytConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KytConfig")
            .field("enabled", &self.enabled)
            .field("provider", &self.provider)
            .field(
                "api_key",
                &if self.api_key.is_empty() {
                    "<empty>"
                } else {
                    "<redacted>"
                },
            )
            .field("endpoint_url", &self.endpoint_url)
            .field("denylist_path", &self.denylist_path)
            .field("fail_mode", &self.fail_mode)
            .field("block_severity", &self.block_severity)
            .field("cache_ttl_sec", &self.cache_ttl_sec)
            .field("timeout_ms", &self.timeout_ms)
            .field(
                "require_nonempty_denylist",
                &self.require_nonempty_denylist,
            )
            .field("allow_demo_denylist", &self.allow_demo_denylist)
            .finish()
    }
}

impl KytConfig {
    /// Loads and validates KYT configuration from an env map. All errors name
    /// variables only and never echo `KYT_API_KEY`.
    pub fn from_env(env: &EnvMap) -> CoreResult<Self> {
        let enabled = parse_boolean_env(env, "KYT_ENABLED", true)?;
        let provider = KytProviderKind::parse(&optional_env(
            env,
            "KYT_PROVIDER",
            "local_denylist",
        )?)?;
        let api_key = optional_env(env, "KYT_API_KEY", "")?;
        let endpoint_raw = optional_env(env, "KYT_ENDPOINT_URL", "")?;
        let endpoint_url = if endpoint_raw.is_empty() {
            None
        } else {
            let url = validate_https_url(&endpoint_raw, "KYT_ENDPOINT_URL", false)?;
            Some(url.as_str().trim_end_matches('/').to_string())
        };
        let denylist_raw = optional_env(env, "KYT_DENYLIST_PATH", "")?;
        let denylist_path = if denylist_raw.is_empty() {
            None
        } else {
            Some(PathBuf::from(validate_path_env(
                &denylist_raw,
                "KYT_DENYLIST_PATH",
            )?))
        };
        let fail_mode = KytFailMode::parse(&optional_env(env, "KYT_FAIL_MODE", "closed")?)?;
        let block_severity =
            KytBlockSeverity::parse(&optional_env(env, "KYT_BLOCK_SEVERITY", "severe")?)?;
        let cache_ttl_sec = parse_u64_env(
            env,
            "KYT_CACHE_TTL_SEC",
            DEFAULT_KYT_CACHE_TTL_SEC,
            0,
            86_400,
        )?;
        let timeout_ms = parse_u64_env(env, "KYT_TIMEOUT_MS", DEFAULT_KYT_TIMEOUT_MS, 100, 120_000)?;
        let require_nonempty_denylist =
            parse_boolean_env(env, "KYT_REQUIRE_NONEMPTY_DENYLIST", false)?;
        let allow_demo_denylist =
            parse_boolean_env(env, "KYT_ALLOW_DEMO_DENYLIST", false)?;

        let config = Self {
            enabled,
            provider,
            api_key,
            endpoint_url,
            denylist_path,
            fail_mode,
            block_severity,
            cache_ttl_sec,
            timeout_ms,
            require_nonempty_denylist,
            allow_demo_denylist,
        };
        config.validate()?;
        Ok(config)
    }

    /// Convenience wrapper reading the current process environment.
    pub fn from_process_env() -> CoreResult<Self> {
        Self::from_env(&crate::env::env_from_process())
    }

    /// Validates endpoint HTTPS-only, timeout/cache bounds and provider
    /// credential requirements. Never includes secret values in errors.
    pub fn validate(&self) -> CoreResult<()> {
        if let Some(url) = &self.endpoint_url {
            validate_https_url(url, "KYT_ENDPOINT_URL", false)?;
        }
        if self.api_key.len() > 4096 {
            return Err(CoreError::Config(
                "KYT_API_KEY exceeds max length 4096".to_string(),
            ));
        }
        if self.api_key.chars().any(|c| c.is_control()) {
            return Err(CoreError::Config(
                "KYT_API_KEY contains forbidden control characters".to_string(),
            ));
        }
        if self.api_key.trim() != self.api_key {
            return Err(CoreError::Config(
                "KYT_API_KEY must not contain leading or trailing whitespace".to_string(),
            ));
        }
        if self.timeout_ms == 0 || self.timeout_ms > 120_000 {
            return Err(CoreError::Config(
                "KYT_TIMEOUT_MS must be in [100, 120000]".to_string(),
            ));
        }
        if self.cache_ttl_sec > 86_400 {
            return Err(CoreError::Config(
                "KYT_CACHE_TTL_SEC must be in [0, 86400]".to_string(),
            ));
        }
        if self.enabled {
            match self.provider {
                KytProviderKind::LocalDenylist => {}
                KytProviderKind::Chainalysis | KytProviderKind::Trm => {
                    if self.api_key.trim().is_empty() {
                        return Err(CoreError::Config(format!(
                            "KYT_API_KEY is required for KYT_PROVIDER={}",
                            self.provider.as_str()
                        )));
                    }
                }
                KytProviderKind::Custom => {
                    if self.endpoint_url.is_none() {
                        return Err(CoreError::Config(
                            "KYT_ENDPOINT_URL is required for KYT_PROVIDER=custom".to_string(),
                        ));
                    }
                    if self.api_key.trim().is_empty() {
                        return Err(CoreError::Config(
                            "KYT_API_KEY is required for KYT_PROVIDER=custom".to_string(),
                        ));
                    }
                }
            }
        }
        Ok(())
    }
}

// ============================================================================
// Wire types
// ============================================================================

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum KytRiskLevel {
    Low,
    Medium,
    High,
    Severe,
    Unavailable,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct KytScreenResult {
    pub address: String,
    pub allowed: bool,
    pub risk_level: KytRiskLevel,
    pub categories: Vec<String>,
    pub provider: String,
    pub screened_at: u64,
    pub cached: bool,
    pub reason: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KytVerdict {
    pub risk_level: KytRiskLevel,
    pub categories: Vec<String>,
    pub reason: Option<String>,
    /// Provider explicitly asserted the address must be blocked (denylist
    /// hit, `sanctioned: true`, `allowed: false`). Always blocks.
    pub explicit_blocked: bool,
}

impl KytVerdict {
    pub fn clear(reason: impl Into<String>) -> Self {
        Self {
            risk_level: KytRiskLevel::Low,
            categories: Vec::new(),
            reason: Some(reason.into()),
            explicit_blocked: false,
        }
    }
}

// ============================================================================
// Secret redaction + sanitization
// ============================================================================

fn truncate_chars(text: &str, max_chars: usize) -> String {
    if text.chars().count() <= max_chars {
        return text.to_string();
    }
    let mut out: String = text.chars().take(max_chars.saturating_sub(1)).collect();
    out.push('…');
    out
}

fn sanitize_reason(raw: &str) -> String {
    let cleaned: String = raw
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    let collapsed = cleaned.split_whitespace().collect::<Vec<_>>().join(" ");
    truncate_chars(&collapsed, KYT_REASON_MAX_CHARS)
}

/// Redacts the raw API key, its URL-encoded form and its HTTP Basic token
/// from error/log text, then strips control characters and bounds length.
pub fn redact_kyt_secret(text: &str, api_key: &str) -> String {
    let mut out = redact_secret(text, api_key);
    if !api_key.is_empty() {
        let basic =
            base64::engine::general_purpose::STANDARD.encode(format!("{api_key}:"));
        if !basic.is_empty() && out.contains(&basic) {
            out = out.replace(&basic, "[REDACTED]");
        }
        let raw_b64 = base64::engine::general_purpose::STANDARD.encode(api_key.as_bytes());
        if !raw_b64.is_empty() && out.contains(&raw_b64) {
            out = out.replace(&raw_b64, "[REDACTED]");
        }
    }
    truncate_chars(&sanitize_reason(&out), KYT_REASON_MAX_CHARS)
}

fn normalize_category(raw: &str) -> String {
    let mapped: String = raw
        .trim()
        .to_ascii_lowercase()
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '_' })
        .collect();
    let trimmed = mapped.trim_matches('_').to_string();
    if trimmed.len() > 64 {
        trimmed[..64].trim_end_matches('_').to_string()
    } else {
        trimmed
    }
}

fn push_category(raw: &str, out: &mut Vec<String>) {
    if out.len() >= 32 {
        return;
    }
    let normalized = normalize_category(raw);
    if normalized.is_empty() || out.iter().any(|c| c == &normalized) {
        return;
    }
    out.push(normalized);
}

/// Blocking categories per the Uniswap / Aave / Morpho screening standard:
/// OFAC/sanctions, stolen funds and exploit/hack-related designations.
pub fn is_blocking_category(raw: &str) -> bool {
    let normalized = normalize_category(raw);
    if normalized.is_empty() {
        return false;
    }
    const BLOCKING: &[&str] = &[
        "sanction",
        "ofac",
        "sdn",
        "stolen",
        "exploit",
        "hack",
        "terror",
        "darknet",
        "ransom",
        "mixer",
    ];
    BLOCKING.iter().any(|needle| normalized.contains(needle))
}

// ============================================================================
// Provider abstraction + local denylist provider
// ============================================================================

#[async_trait]
pub trait KytProvider: Send + Sync {
    fn kind(&self) -> KytProviderKind;
    async fn lookup(&self, canonical_address: &str) -> CoreResult<KytVerdict>;
    /// Number of loaded local denylist entries, when backed by a denylist.
    fn denylist_entry_count(&self) -> Option<usize> {
        None
    }
    /// True when the loaded local denylist is the synthetic demo fixture.
    fn is_synthetic_demo_denylist(&self) -> bool {
        false
    }
}

/// Reads a local denylist file with symlink, 4 MiB size and post-open fstat
/// checks (rejects symlink swap/TOCTOU). Zero network calls.
fn read_denylist_file(path: &Path) -> CoreResult<Vec<u8>> {
    let pre = std::fs::symlink_metadata(path).map_err(|e| {
        CoreError::Config(format!("KYT_DENYLIST_PATH cannot be read: {e}"))
    })?;
    if pre.file_type().is_symlink() {
        return Err(CoreError::Config(
            "KYT_DENYLIST_PATH must not be a symlink".to_string(),
        ));
    }
    if !pre.file_type().is_file() {
        return Err(CoreError::Config(
            "KYT_DENYLIST_PATH must be a regular file".to_string(),
        ));
    }
    if pre.len() > KYT_DENYLIST_MAX_BYTES {
        return Err(CoreError::Config(format!(
            "KYT_DENYLIST_PATH exceeds hard cap of {KYT_DENYLIST_MAX_BYTES} bytes"
        )));
    }
    let file = std::fs::File::open(path).map_err(|e| {
        CoreError::Config(format!("KYT_DENYLIST_PATH cannot be opened: {e}"))
    })?;
    // Post-open fstat: verify the opened handle is the same regular file and
    // still within the byte cap (defeats symlink swaps between stat and open).
    let post = file.metadata().map_err(|e| {
        CoreError::Config(format!("KYT_DENYLIST_PATH fstat failed: {e}"))
    })?;
    if !post.is_file() {
        return Err(CoreError::Config(
            "KYT_DENYLIST_PATH must be a regular file".to_string(),
        ));
    }
    if post.len() > KYT_DENYLIST_MAX_BYTES {
        return Err(CoreError::Config(format!(
            "KYT_DENYLIST_PATH exceeds hard cap of {KYT_DENYLIST_MAX_BYTES} bytes"
        )));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if pre.dev() != post.dev() || pre.ino() != post.ino() {
            return Err(CoreError::Config(
                "KYT_DENYLIST_PATH changed during open (symlink/TOCTOU refused)".to_string(),
            ));
        }
    }
    let mut buf = Vec::new();
    file.take(KYT_DENYLIST_MAX_BYTES + 1)
        .read_to_end(&mut buf)
        .map_err(|e| CoreError::Config(format!("KYT_DENYLIST_PATH read failed: {e}")))?;
    if buf.len() as u64 > KYT_DENYLIST_MAX_BYTES {
        return Err(CoreError::Config(format!(
            "KYT_DENYLIST_PATH exceeds hard cap of {KYT_DENYLIST_MAX_BYTES} bytes"
        )));
    }
    Ok(buf)
}

#[derive(Deserialize)]
#[serde(untagged)]
enum DenylistFile {
    Wrapped {
        #[serde(alias = "denylist", alias = "addresses")]
        entries: Vec<DenylistRawEntry>,
    },
    Bare(Vec<DenylistRawEntry>),
}

#[derive(Deserialize)]
#[serde(untagged)]
enum DenylistRawEntry {
    Simple(String),
    Detailed {
        address: String,
        #[serde(default)]
        categories: Vec<String>,
        #[serde(
            default,
            rename = "riskLevel",
            alias = "risk_level",
            alias = "severity"
        )]
        risk_level: Option<String>,
        #[serde(default)]
        reason: Option<String>,
    },
}

struct LocalDenylistProvider {
    entries: HashMap<String, KytVerdict>,
    synthetic_demo: bool,
}

fn is_synthetic_demo_text(text: &str) -> bool {
    text.to_ascii_lowercase().contains("synthetic demo")
}

impl LocalDenylistProvider {
    fn new(path: Option<&Path>) -> CoreResult<Self> {
        let mut entries = HashMap::new();
        let Some(path) = path else {
            // Blank KYT_DENYLIST_PATH => empty denylist (dev/default offline
            // mode), no file access and no crash.
            return Ok(Self {
                entries,
                synthetic_demo: false,
            });
        };
        let bytes = read_denylist_file(path)?;
        let raw_value: Value = serde_json::from_slice(&bytes).map_err(|e| {
            CoreError::Config(format!("KYT_DENYLIST_PATH JSON is malformed: {e}"))
        })?;
        let notice_is_synthetic_demo = raw_value
            .get("notice")
            .and_then(|v| v.as_str())
            .map(is_synthetic_demo_text)
            .unwrap_or(false);
        let parsed: DenylistFile = serde_json::from_value(raw_value).map_err(|e| {
            CoreError::Config(format!("KYT_DENYLIST_PATH JSON is malformed: {e}"))
        })?;
        let raw_entries = match parsed {
            DenylistFile::Wrapped { entries } => entries,
            DenylistFile::Bare(entries) => entries,
        };
        let mut synthetic_demo = notice_is_synthetic_demo;
        if raw_entries.len() > MAX_KYT_DENYLIST_ENTRIES {
            return Err(CoreError::Config(format!(
                "KYT_DENYLIST_PATH exceeds {MAX_KYT_DENYLIST_ENTRIES} entries"
            )));
        }
        for (idx, raw) in raw_entries.into_iter().enumerate() {
            let (address, raw_categories, raw_risk, raw_reason) = match raw {
                DenylistRawEntry::Simple(address) => (address, Vec::new(), None, None),
                DenylistRawEntry::Detailed {
                    address,
                    categories,
                    risk_level,
                    reason,
                } => (address, categories, risk_level, reason),
            };
            let canonical = canonicalize_basechain(&address).map_err(|e| {
                CoreError::Config(format!(
                    "KYT_DENYLIST_PATH entry {idx} is not a valid Basechain (wc=0) address: {e}"
                ))
            })?;
            if canonical == DEMO_DENYLIST_ADDRESS
                || raw_reason
                    .as_deref()
                    .map(is_synthetic_demo_text)
                    .unwrap_or(false)
            {
                synthetic_demo = true;
            }
            let risk_level = match raw_risk {
                Some(text) => {
                    let level = parse_risk_level_value(&Value::String(text)).ok_or_else(|| {
                        CoreError::Config(format!(
                            "KYT_DENYLIST_PATH entry {idx} has an invalid riskLevel"
                        ))
                    })?;
                    if level == KytRiskLevel::Unavailable {
                        return Err(CoreError::Config(format!(
                            "KYT_DENYLIST_PATH entry {idx} has an invalid riskLevel"
                        )));
                    }
                    level
                }
                None => KytRiskLevel::Severe,
            };
            let mut categories = Vec::new();
            for category in raw_categories {
                push_category(&category, &mut categories);
            }
            let reason = raw_reason
                .map(|r| sanitize_reason(&r))
                .filter(|r| !r.is_empty())
                .unwrap_or_else(|| "Address matched local KYT denylist".to_string());
            entries.insert(
                canonical,
                KytVerdict {
                    risk_level,
                    categories,
                    reason: Some(reason),
                    // A denylist entry is an explicit block regardless of the
                    // configured block severity threshold.
                    explicit_blocked: true,
                },
            );
        }
        Ok(Self {
            entries,
            synthetic_demo,
        })
    }
}

#[async_trait]
impl KytProvider for LocalDenylistProvider {
    fn kind(&self) -> KytProviderKind {
        KytProviderKind::LocalDenylist
    }

    async fn lookup(&self, canonical_address: &str) -> CoreResult<KytVerdict> {
        if let Some(verdict) = self.entries.get(canonical_address) {
            return Ok(verdict.clone());
        }
        Ok(KytVerdict::clear("No local KYT denylist match"))
    }

    fn denylist_entry_count(&self) -> Option<usize> {
        Some(self.entries.len())
    }

    fn is_synthetic_demo_denylist(&self) -> bool {
        self.synthetic_demo
    }
}

// ============================================================================
// Provider response parsing helpers
// ============================================================================

fn parse_risk_level_value(value: &Value) -> Option<KytRiskLevel> {
    match value {
        Value::String(text) => {
            let normalized: String = text
                .trim()
                .to_ascii_lowercase()
                .chars()
                .map(|c| if c.is_ascii_alphanumeric() { c } else { '_' })
                .collect();
            let trimmed = normalized.trim_matches('_');
            match trimmed {
                "low" | "clear" | "clean" | "none" | "safe" | "ok" => Some(KytRiskLevel::Low),
                "medium" | "moderate" | "mid" | "caution" => Some(KytRiskLevel::Medium),
                "high" | "elevated" => Some(KytRiskLevel::High),
                "severe" | "critical" | "sanctioned" | "ofac" | "blocked" | "prohibited" => {
                    Some(KytRiskLevel::Severe)
                }
                "unavailable" => Some(KytRiskLevel::Unavailable),
                other => {
                    if let Ok(numeric) = other.parse::<f64>() {
                        number_to_risk_level(numeric)
                    } else {
                        None
                    }
                }
            }
        }
        Value::Number(num) => num.as_f64().and_then(number_to_risk_level),
        _ => None,
    }
}

fn number_to_risk_level(value: f64) -> Option<KytRiskLevel> {
    if !value.is_finite() || value < 0.0 {
        return None;
    }
    // Supports both 0..=10 and 0..=100 provider scoring scales.
    let level = if value <= 10.0 {
        if value >= 8.0 {
            KytRiskLevel::Severe
        } else if value >= 5.0 {
            KytRiskLevel::High
        } else if value >= 2.0 {
            KytRiskLevel::Medium
        } else {
            KytRiskLevel::Low
        }
    } else if value >= 80.0 {
        KytRiskLevel::Severe
    } else if value >= 50.0 {
        KytRiskLevel::High
    } else if value >= 20.0 {
        KytRiskLevel::Medium
    } else {
        KytRiskLevel::Low
    };
    Some(level)
}

fn json_bool_any(obj: &Map<String, Value>, keys: &[&str]) -> Option<bool> {
    for key in keys {
        if let Some(Value::Bool(value)) = obj.get(*key) {
            return Some(*value);
        }
    }
    None
}

fn json_string_any<'a>(obj: &'a Map<String, Value>, keys: &[&str]) -> Option<&'a str> {
    for key in keys {
        if let Some(Value::String(value)) = obj.get(*key) {
            if !value.trim().is_empty() {
                return Some(value.as_str());
            }
        }
    }
    None
}

fn risk_level_rank(level: KytRiskLevel) -> Option<u8> {
    match level {
        KytRiskLevel::Low => Some(0),
        KytRiskLevel::Medium => Some(1),
        KytRiskLevel::High => Some(2),
        KytRiskLevel::Severe => Some(3),
        KytRiskLevel::Unavailable => None,
    }
}

fn extract_risk_level(obj: &Map<String, Value>) -> CoreResult<Option<KytRiskLevel>> {
    let sanctioned = json_bool_any(
        obj,
        &[
            "sanctioned",
            "isSanctioned",
            "is_sanctioned",
            "sanctionedAddress",
            "sanctioned_address",
            "ofacSanctioned",
            "ofac_sanctioned",
        ],
    );
    // A sanctioned flag always forces Severe before any risk field (including
    // an "unavailable" risk level) can fail the response closed as malformed.
    if sanctioned == Some(true) {
        return Ok(Some(KytRiskLevel::Severe));
    }
    const RISK_KEYS: &[&str] = &[
        "riskLevel",
        "risk_level",
        "risk",
        "severity",
        "addressRiskLevel",
        "address_risk_level",
        "riskRating",
        "risk_rating",
        "addressRiskScore",
        "address_risk_score",
        "riskScore",
        "risk_score",
        "score",
    ];
    let mut best: Option<(KytRiskLevel, u8)> = None;
    for key in RISK_KEYS {
        if let Some(value) = obj.get(*key) {
            if let Some(level) = parse_risk_level_value(value) {
                let rank = risk_level_rank(level).ok_or_else(|| {
                    CoreError::Protocol(format!(
                        "KYT provider reported an unavailable risk level in field {key}"
                    ))
                })?;
                if best.map_or(true, |(_, best_rank)| rank > best_rank) {
                    best = Some((level, rank));
                }
            }
        }
    }
    Ok(best.map(|(level, _)| level))
}

fn push_category_value(value: &Value, out: &mut Vec<String>) {
    match value {
        Value::String(text) => push_category(text, out),
        Value::Array(items) => {
            for item in items {
                push_category_value(item, out);
            }
        }
        Value::Object(obj) => {
            const CATEGORY_KEYS: &[&str] = &[
                "category",
                "categories",
                "name",
                "label",
                "type",
                "indicator",
                "riskCategory",
                "risk_category",
                "tag",
                "code",
            ];
            for key in CATEGORY_KEYS {
                if let Some(inner) = obj.get(*key) {
                    push_category_value(inner, out);
                    break;
                }
            }
        }
        _ => {}
    }
}

fn collect_categories(obj: &Map<String, Value>) -> Vec<String> {
    const CATEGORY_KEYS: &[&str] = &[
        "categories",
        "category",
        "tags",
        "labels",
        "flags",
        "riskCategories",
        "risk_categories",
        "addressCategories",
        "address_categories",
        "identifications",
        "riskIndicators",
        "risk_indicators",
        "exposures",
        "exposure",
        "alerts",
        "signals",
    ];
    let mut out = Vec::new();
    for key in CATEGORY_KEYS {
        if let Some(value) = obj.get(*key) {
            push_category_value(value, &mut out);
        }
    }
    out
}

fn extract_reason(obj: &Map<String, Value>) -> Option<String> {
    json_string_any(
        obj,
        &[
            "riskReason",
            "risk_reason",
            "reason",
            "message",
            "description",
            "detail",
            "riskDescription",
            "risk_description",
            "note",
        ],
    )
    .map(sanitize_reason)
    .filter(|s| !s.is_empty())
}

fn ensure_echo_address(obj: &Map<String, Value>, expected: &str) -> CoreResult<()> {
    if let Some(value) = obj.get("address") {
        let Some(raw) = value.as_str() else {
            return Err(CoreError::Protocol(
                "KYT provider response address is not a string".to_string(),
            ));
        };
        let canonical = canonicalize_basechain(raw).map_err(|_| {
            CoreError::Protocol("KYT provider response contains a malformed address".to_string())
        })?;
        if canonical != expected {
            return Err(CoreError::Protocol(
                "KYT provider response address mismatch".to_string(),
            ));
        }
    }
    Ok(())
}

fn verdict_from_object(
    obj: &Map<String, Value>,
    expected_address: &str,
) -> CoreResult<KytVerdict> {
    ensure_echo_address(obj, expected_address)?;
    let sanctioned = json_bool_any(
        obj,
        &[
            "sanctioned",
            "isSanctioned",
            "is_sanctioned",
            "sanctionedAddress",
            "sanctioned_address",
            "ofacSanctioned",
            "ofac_sanctioned",
        ],
    ) == Some(true);
    let allowed_flag = json_bool_any(obj, &["allowed", "isAllowed", "is_allowed"]);
    let blocked_flag = json_bool_any(
        obj,
        &["blocked", "isBlocked", "is_blocked", "denied", "prohibited"],
    ) == Some(true);
    let explicit_blocked = sanctioned || blocked_flag || allowed_flag == Some(false);

    let mut risk = if sanctioned {
        Some(KytRiskLevel::Severe)
    } else {
        extract_risk_level(obj)?
    };
    if !sanctioned && risk.is_none() {
        if explicit_blocked {
            risk = Some(KytRiskLevel::Severe);
        } else if allowed_flag == Some(true) {
            risk = Some(KytRiskLevel::Low);
        }
    }
    let risk_level = risk.ok_or_else(|| {
        CoreError::Protocol("KYT provider response is missing a risk level".to_string())
    })?;
    if risk_level == KytRiskLevel::Unavailable {
        return Err(CoreError::Protocol(
            "KYT provider reported an unavailable risk level".to_string(),
        ));
    }

    let mut categories = collect_categories(obj);
    if sanctioned && !categories.iter().any(|c| normalize_category(c) == "sanctions") {
        push_category("sanctions", &mut categories);
    }

    Ok(KytVerdict {
        risk_level,
        categories,
        reason: extract_reason(obj),
        explicit_blocked,
    })
}

fn select_screening_object<'a>(
    value: &'a Value,
    expected_address: &str,
) -> CoreResult<&'a Map<String, Value>> {
    match value {
        Value::Array(items) => select_from_array(items, expected_address),
        Value::Object(obj) => {
            for key in ["addresses", "results", "screenings"] {
                if let Some(Value::Array(items)) = obj.get(key) {
                    return select_from_array(items, expected_address);
                }
            }
            if !obj.keys().any(|k| {
                matches!(
                    k.as_str(),
                    "riskLevel"
                        | "risk_level"
                        | "risk"
                        | "severity"
                        | "addressRiskLevel"
                        | "address_risk_level"
                        | "riskScore"
                        | "risk_score"
                        | "score"
                        | "sanctioned"
                        | "isSanctioned"
                        | "is_sanctioned"
                        | "allowed"
                )
            }) {
                for key in ["data", "result", "screening"] {
                    if let Some(inner @ Value::Object(_)) = obj.get(key) {
                        return select_screening_object(inner, expected_address);
                    }
                }
            }
            Ok(obj)
        }
        _ => Err(CoreError::Protocol(
            "KYT provider response must be a JSON object or array".to_string(),
        )),
    }
}

fn select_from_array<'a>(
    items: &'a [Value],
    expected_address: &str,
) -> CoreResult<&'a Map<String, Value>> {
    if items.is_empty() {
        return Err(CoreError::Protocol(
            "KYT provider returned an empty result list".to_string(),
        ));
    }
    let mut matched: Option<&'a Map<String, Value>> = None;
    let mut saw_address = false;
    for item in items {
        let obj = item.as_object().ok_or_else(|| {
            CoreError::Protocol("KYT provider list entry must be a JSON object".to_string())
        })?;
        match obj.get("address") {
            Some(Value::String(addr)) => {
                saw_address = true;
                let canonical = canonicalize_basechain(addr).map_err(|_| {
                    CoreError::Protocol(
                        "KYT provider response contains a malformed address".to_string(),
                    )
                })?;
                if canonical == expected_address {
                    if matched.is_some() {
                        return Err(CoreError::Protocol(
                            "KYT provider response contains duplicate entries for the requested address"
                                .to_string(),
                        ));
                    }
                    matched = Some(obj);
                }
            }
            Some(_) => {
                return Err(CoreError::Protocol(
                    "KYT provider response address is not a string".to_string(),
                ));
            }
            None => {}
        }
    }
    if let Some(obj) = matched {
        return Ok(obj);
    }
    if saw_address {
        return Err(CoreError::Protocol(
            "KYT provider response address mismatch".to_string(),
        ));
    }
    // Address-less fallback is only safe for a single-result response.
    if items.len() == 1 {
        if let Some(obj) = items[0].as_object() {
            return Ok(obj);
        }
    }
    Err(CoreError::Protocol(
        "KYT provider response did not include the requested address".to_string(),
    ))
}

/// Parses a Chainalysis Address Screening API v2 response.
pub fn parse_chainalysis_response(
    body: &[u8],
    expected_address: &str,
) -> CoreResult<KytVerdict> {
    let value: Value = serde_json::from_slice(body)?;
    let obj = value.as_object().ok_or_else(|| {
        CoreError::Protocol("Chainalysis response must be a JSON object".to_string())
    })?;
    verdict_from_object(obj, expected_address)
}

/// Parses a TRM Labs Screening v2 response (array, wrapped list or object).
pub fn parse_trm_response(body: &[u8], expected_address: &str) -> CoreResult<KytVerdict> {
    let value: Value = serde_json::from_slice(body)?;
    let obj = select_screening_object(&value, expected_address)?;
    verdict_from_object(obj, expected_address)
}

/// Parses a generic custom webhook response (Elliptic / Crystal / generic).
pub fn parse_custom_response(body: &[u8], expected_address: &str) -> CoreResult<KytVerdict> {
    let value: Value = serde_json::from_slice(body)?;
    let obj = select_screening_object(&value, expected_address)?;
    verdict_from_object(obj, expected_address)
}

// ============================================================================
// Remote HTTP provider
// ============================================================================

struct RemoteKytProvider {
    kind: KytProviderKind,
    base_url: String,
    api_key: String,
    timeout_ms: u64,
    http: Arc<dyn HttpTransport>,
}

impl fmt::Debug for RemoteKytProvider {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RemoteKytProvider")
            .field("kind", &self.kind)
            .field("base_url", &self.base_url)
            .field("api_key", &"<redacted>")
            .field("timeout_ms", &self.timeout_ms)
            .finish()
    }
}

impl RemoteKytProvider {
    fn new(
        kind: KytProviderKind,
        endpoint_url: Option<&str>,
        api_key: &str,
        timeout_ms: u64,
        http: Arc<dyn HttpTransport>,
    ) -> CoreResult<Self> {
        let default_url = match kind {
            KytProviderKind::Chainalysis => Some(CHAINALYSIS_DEFAULT_BASE_URL),
            KytProviderKind::Trm => Some(TRM_DEFAULT_BASE_URL),
            KytProviderKind::Custom => None,
            KytProviderKind::LocalDenylist => {
                return Err(CoreError::Config(
                    "local_denylist is not a remote KYT provider".to_string(),
                ))
            }
        };
        let raw_url = endpoint_url
            .or(default_url)
            .ok_or_else(|| CoreError::Config("KYT_ENDPOINT_URL is required".to_string()))?;
        let url = validate_https_url(raw_url, "KYT_ENDPOINT_URL", false)?;
        let base_url = url.as_str().trim_end_matches('/').to_string();
        let key = api_key;
        if key.is_empty() {
            return Err(CoreError::Config(
                "KYT_API_KEY is required for remote KYT providers".to_string(),
            ));
        }
        if key.len() > 4096 || key.chars().any(|c| c.is_control()) {
            return Err(CoreError::Config(
                "KYT_API_KEY is too long or invalid".to_string(),
            ));
        }
        if key.trim() != key {
            return Err(CoreError::Config(
                "KYT_API_KEY must not contain leading or trailing whitespace".to_string(),
            ));
        }
        if timeout_ms == 0 || timeout_ms > 120_000 {
            return Err(CoreError::Config(
                "KYT_TIMEOUT_MS must be in [100, 120000]".to_string(),
            ));
        }
        Ok(Self {
            kind,
            base_url,
            api_key: key.to_string(),
            timeout_ms,
            http,
        })
    }

    fn basic_auth_token(&self) -> String {
        base64::engine::general_purpose::STANDARD
            .encode(format!("{}:", self.api_key))
    }

    fn redact(&self, text: &str) -> String {
        redact_kyt_secret(text, &self.api_key)
    }

    fn build_request(&self, canonical_address: &str) -> CoreResult<HttpRequest> {
        let cap = kyt_http_response_cap();
        let req = match self.kind {
            KytProviderKind::Chainalysis => {
                let url = format!(
                    "{}/api/v2/address/{}",
                    self.base_url, canonical_address
                );
                let mut req = HttpRequest::get(url, self.timeout_ms);
                req.max_response_bytes = cap;
                req = req.header("accept", "application/json");
                req = req.header("X-API-Key", &self.api_key);
                req
            }
            KytProviderKind::Trm => {
                let url = format!("{}/public/v2/screening/addresses", self.base_url);
                let body = serde_json::to_vec(&json!({
                    "addresses": [{
                        "address": canonical_address,
                        "chain": "ton"
                    }]
                }))?;
                let mut req = HttpRequest::post_json(url, body, self.timeout_ms, cap);
                req = req.header("accept", "application/json");
                req = req.header("X-API-Key", &self.api_key);
                req = req.header(
                    "Authorization",
                    format!("Basic {}", self.basic_auth_token()),
                );
                req
            }
            KytProviderKind::Custom => {
                let body = serde_json::to_vec(&json!({
                    "address": canonical_address,
                    "chain": "ton",
                    "provider": "custom"
                }))?;
                let mut req =
                    HttpRequest::post_json(self.base_url.clone(), body, self.timeout_ms, cap);
                req = req.header("accept", "application/json");
                req = req.header("X-API-Key", &self.api_key);
                req = req.header("Authorization", format!("Bearer {}", self.api_key));
                req
            }
            KytProviderKind::LocalDenylist => {
                return Err(CoreError::Config(
                    "local KYT provider does not perform HTTP requests".to_string(),
                ));
            }
        };
        Ok(req)
    }
}

#[async_trait]
impl KytProvider for RemoteKytProvider {
    fn kind(&self) -> KytProviderKind {
        self.kind
    }

    async fn lookup(&self, canonical_address: &str) -> CoreResult<KytVerdict> {
        let request = self.build_request(canonical_address)?;
        let cap = kyt_http_response_cap();
        let response = self.http.send(request).await.map_err(|err| {
            CoreError::Http(format!(
                "KYT {} request failed: {}",
                self.kind.as_str(),
                self.redact(&err.to_string())
            ))
        })?;
        if !(200..300).contains(&response.status) {
            let detail = if (300..400).contains(&response.status) {
                format!("redirect refused (HTTP {})", response.status)
            } else {
                format!("HTTP status {}", response.status)
            };
            return Err(CoreError::Http(format!(
                "KYT {} endpoint: {detail}",
                self.kind.as_str()
            )));
        }
        if response.body.len() > KYT_MAX_RESPONSE_BYTES || response.body.len() > cap {
            return Err(CoreError::Http(format!(
                "KYT {} response exceeds hard cap of {KYT_MAX_RESPONSE_BYTES} bytes",
                self.kind.as_str()
            )));
        }
        let verdict = match self.kind {
            KytProviderKind::Chainalysis => {
                parse_chainalysis_response(&response.body, canonical_address)
            }
            KytProviderKind::Trm => parse_trm_response(&response.body, canonical_address),
            KytProviderKind::Custom => parse_custom_response(&response.body, canonical_address),
            KytProviderKind::LocalDenylist => Err(CoreError::Config(
                "local KYT provider has no HTTP response".to_string(),
            )),
        }
        .map_err(|err| {
            CoreError::Protocol(format!(
                "KYT {} response rejected: {}",
                self.kind.as_str(),
                self.redact(&err.to_string())
            ))
        })?;
        Ok(verdict)
    }
}

// ============================================================================
// Bounded TTL cache + gateway
// ============================================================================

struct CacheEntry {
    result: KytScreenResult,
    expires_at: u64,
    sequence: u64,
}

struct KytCache {
    entries: HashMap<String, CacheEntry>,
    /// `(expires_at, sequence)` sorted index for incremental expiry purges.
    by_expiry: BTreeSet<(u64, u64)>,
    /// `sequence -> address` sorted index for oldest-sequence eviction.
    by_seq: BTreeMap<u64, String>,
    max_entries: usize,
    next_seq: u64,
}

impl KytCache {
    fn remove_address(&mut self, address: &str) -> Option<CacheEntry> {
        let entry = self.entries.remove(address)?;
        self.by_expiry.remove(&(entry.expires_at, entry.sequence));
        self.by_seq.remove(&entry.sequence);
        Some(entry)
    }

    fn evict_oldest(&mut self) {
        if let Some((_, address)) = self.by_seq.pop_first() {
            if let Some(entry) = self.entries.remove(&address) {
                self.by_expiry.remove(&(entry.expires_at, entry.sequence));
            }
        }
    }

    fn purge_expired(&mut self, now_sec: u64) {
        while let Some(&(expires_at, sequence)) = self.by_expiry.first() {
            if now_sec < expires_at {
                break;
            }
            self.by_expiry.pop_first();
            if let Some(address) = self.by_seq.remove(&sequence) {
                self.entries.remove(&address);
            }
        }
    }
}

pub struct KytGateway {
    config: KytConfig,
    provider: Arc<dyn KytProvider>,
    cache: Mutex<KytCache>,
}

impl fmt::Debug for KytGateway {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KytGateway")
            .field("config", &self.config)
            .field("provider", &self.provider.kind())
            .field("cache_len", &self.cache_len())
            .finish()
    }
}

impl KytGateway {
    /// Builds the gateway and validates provider configuration eagerly.
    /// With `KYT_PROVIDER=local_denylist` and a blank `KYT_DENYLIST_PATH`
    /// this constructs an empty offline denylist without touching the network.
    pub fn new(config: KytConfig, http: Arc<dyn HttpTransport>) -> CoreResult<Self> {
        config.validate()?;
        let provider: Arc<dyn KytProvider> = if !config.enabled {
            // Disabled KYT must never construct a remote client or require
            // provider credentials; `screen_at` returns early before lookup.
            Arc::new(LocalDenylistProvider {
                entries: HashMap::new(),
                synthetic_demo: false,
            })
        } else {
            match config.provider {
                KytProviderKind::LocalDenylist => Arc::new(LocalDenylistProvider::new(
                    config.denylist_path.as_deref(),
                )?),
                kind => Arc::new(RemoteKytProvider::new(
                    kind,
                    config.endpoint_url.as_deref(),
                    &config.api_key,
                    config.timeout_ms,
                    http,
                )?),
            }
        };
        // API-M-04 / H2: make an empty or synthetic-demo local denylist loudly
        // visible and fail closed at startup when operators opt in (default
        // production posture KYT_REQUIRE_NONEMPTY_DENYLIST=true).
        if config.enabled && config.provider == KytProviderKind::LocalDenylist {
            let entry_count = provider.denylist_entry_count().unwrap_or(0);
            let demo_blocked =
                provider.is_synthetic_demo_denylist() && !config.allow_demo_denylist;
            if entry_count == 0 {
                if config.require_nonempty_denylist {
                    return Err(CoreError::Config(
                        "KYT_PROVIDER=local_denylist has 0 entries and KYT_REQUIRE_NONEMPTY_DENYLIST=true; configure KYT_DENYLIST_PATH with at least one entry or a remote KYT_PROVIDER".to_string(),
                    ));
                }
                crate::daemon::log_warn("aegis-indexer", EMPTY_DENYLIST_WARNING);
            } else if demo_blocked {
                if config.require_nonempty_denylist {
                    return Err(CoreError::Config(
                        "KYT_DENYLIST_PATH contains synthetic demo entries and KYT_REQUIRE_NONEMPTY_DENYLIST=true; replace with a vetted production denylist or set KYT_ALLOW_DEMO_DENYLIST=true only for testnet/dev".to_string(),
                    ));
                }
                crate::daemon::log_warn("aegis-indexer", SYNTHETIC_DEMO_DENYLIST_WARNING);
            }
        }
        Ok(Self::from_validated_provider(config, provider))
    }

    /// Builds a gateway with an injected provider (tests/embeddings).
    pub fn from_provider(
        config: KytConfig,
        provider: Arc<dyn KytProvider>,
    ) -> CoreResult<Self> {
        config.validate()?;
        Ok(Self::from_validated_provider(config, provider))
    }

    fn from_validated_provider(
        config: KytConfig,
        provider: Arc<dyn KytProvider>,
    ) -> Self {
        Self {
            config,
            provider,
            cache: Mutex::new(KytCache {
                entries: HashMap::new(),
                by_expiry: BTreeSet::new(),
                by_seq: BTreeMap::new(),
                max_entries: KYT_MAX_CACHE_ENTRIES,
                next_seq: 1,
            }),
        }
    }

    /// Default dev/offline gateway: enabled, local denylist with no file and
    /// zero network calls.
    pub fn offline_empty() -> Self {
        let config = KytConfig::default();
        Self::from_validated_provider(
            config,
            Arc::new(LocalDenylistProvider {
                entries: HashMap::new(),
                synthetic_demo: false,
            }),
        )
    }

    pub fn config(&self) -> &KytConfig {
        &self.config
    }

    pub fn is_enabled(&self) -> bool {
        self.config.enabled
    }

    /// Configured provider label for health/telemetry (`disabled` when KYT is off).
    pub fn provider_name(&self) -> &'static str {
        if self.config.enabled {
            self.provider.kind().as_str()
        } else {
            "disabled"
        }
    }

    /// Number of loaded local denylist entries (0 for remote/disabled providers).
    pub fn denylist_entry_count(&self) -> usize {
        self.provider.denylist_entry_count().unwrap_or(0)
    }

    fn demo_denylist_blocked(&self) -> bool {
        self.config.enabled
            && self.config.provider == KytProviderKind::LocalDenylist
            && self.provider.is_synthetic_demo_denylist()
            && !self.config.allow_demo_denylist
    }

    /// Whether KYT screening is operational (R-H3): disabled by config,
    /// backed by a remote provider, or backed by a non-empty local denylist
    /// that is not the synthetic demo fixture without explicit opt-in.
    pub fn is_ready(&self) -> bool {
        if !self.config.enabled {
            return true;
        }
        match self.config.provider {
            KytProviderKind::LocalDenylist => {
                self.denylist_entry_count() > 0 && !self.demo_denylist_blocked()
            }
            KytProviderKind::Chainalysis | KytProviderKind::Trm | KytProviderKind::Custom => true,
        }
    }

    /// Startup warnings that operators/tests can surface or assert on.
    pub fn startup_warnings(&self) -> Vec<String> {
        if self.config.enabled && self.config.provider == KytProviderKind::LocalDenylist {
            if self.denylist_entry_count() == 0 {
                return vec![EMPTY_DENYLIST_WARNING.to_string()];
            }
            if self.demo_denylist_blocked() {
                return vec![SYNTHETIC_DEMO_DENYLIST_WARNING.to_string()];
            }
        }
        Vec::new()
    }

    pub fn cache_len(&self) -> usize {
        self.cache
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .entries
            .len()
    }

    /// Bounds the cache capacity in `[1, KYT_MAX_CACHE_ENTRIES]` (4096).
    pub fn with_max_cache_entries(self, max_entries: usize) -> Self {
        let bounded = max_entries.clamp(1, KYT_MAX_CACHE_ENTRIES);
        {
            let mut cache = self.cache.lock().unwrap_or_else(|e| e.into_inner());
            cache.max_entries = bounded;
            while cache.entries.len() > bounded {
                if cache.by_seq.is_empty() {
                    break;
                }
                cache.evict_oldest();
            }
        }
        self
    }

    fn finalize_reason(&self, raw: &str) -> String {
        redact_kyt_secret(raw, &self.config.api_key)
    }

    fn verdict_allowed(&self, verdict: &KytVerdict) -> bool {
        if verdict.explicit_blocked {
            return false;
        }
        if verdict.risk_level == KytRiskLevel::Unavailable {
            return false;
        }
        let severity_blocked = match self.config.block_severity {
            KytBlockSeverity::Severe => verdict.risk_level == KytRiskLevel::Severe,
            KytBlockSeverity::High => matches!(
                verdict.risk_level,
                KytRiskLevel::High | KytRiskLevel::Severe
            ),
        };
        if severity_blocked {
            return false;
        }
        !verdict
            .categories
            .iter()
            .any(|category| is_blocking_category(category))
    }

    fn cache_get(&self, canonical_address: &str, now_sec: u64) -> Option<KytScreenResult> {
        if self.config.cache_ttl_sec == 0 {
            return None;
        }
        let mut cache = self.cache.lock().unwrap_or_else(|e| e.into_inner());
        let expired = match cache.entries.get_mut(canonical_address) {
            Some(entry) => {
                if now_sec >= entry.expires_at {
                    true
                } else {
                    let mut result = entry.result.clone();
                    result.cached = true;
                    return Some(result);
                }
            }
            None => return None,
        };
        if expired {
            cache.remove_address(canonical_address);
        }
        None
    }

    fn cache_insert(&self, canonical_address: String, result: KytScreenResult, now_sec: u64) {
        if self.config.cache_ttl_sec == 0 || result.risk_level == KytRiskLevel::Unavailable {
            return;
        }
        let expires_at = now_sec.saturating_add(self.config.cache_ttl_sec);
        let mut cache = self.cache.lock().unwrap_or_else(|e| e.into_inner());
        cache.purge_expired(now_sec);
        let existed = cache.entries.contains_key(&canonical_address);
        if !existed && cache.entries.len() >= cache.max_entries {
            cache.evict_oldest();
        }
        if existed {
            cache.remove_address(&canonical_address);
        }
        let sequence = cache.next_seq;
        cache.next_seq = cache.next_seq.wrapping_add(1);
        cache.by_expiry.insert((expires_at, sequence));
        cache.by_seq.insert(sequence, canonical_address.clone());
        cache.entries.insert(
            canonical_address,
            CacheEntry {
                result,
                expires_at,
                sequence,
            },
        );
    }

    /// Screens a Basechain address using the current wall clock.
    pub async fn screen(&self, address: &str) -> CoreResult<KytScreenResult> {
        self.screen_at(address, system_now_sec()).await
    }

    /// Screens a Basechain address at an explicit unix timestamp (testable).
    /// Invalid/masterchain addresses return `CoreError::Address`; provider and
    /// network failures are converted per `KytFailMode`.
    pub async fn screen_at(
        &self,
        address: &str,
        now_sec: u64,
    ) -> CoreResult<KytScreenResult> {
        // T-08: canonical Basechain (wc=0) validation happens before any
        // cache lookup or provider network call.
        let canonical = canonicalize_basechain(address)?;
        if !self.config.enabled {
            return Ok(KytScreenResult {
                address: canonical,
                allowed: true,
                risk_level: KytRiskLevel::Low,
                categories: Vec::new(),
                provider: "disabled".to_string(),
                screened_at: now_sec,
                cached: false,
                reason: "KYT screening disabled by configuration (KYT_ENABLED=false)".to_string(),
            });
        }
        if let Some(hit) = self.cache_get(&canonical, now_sec) {
            return Ok(hit);
        }
        let provider_kind = self.provider.kind();
        let provider_name = provider_kind.as_str().to_string();
        // P1-5: an enabled local_denylist with 0 entries has no screening data.
        // Fail closed (unavailable) instead of reporting every address as clear.
        if provider_kind == KytProviderKind::LocalDenylist
            && self.provider.denylist_entry_count().unwrap_or(0) == 0
        {
            let result = KytScreenResult {
                address: canonical.clone(),
                allowed: false,
                risk_level: KytRiskLevel::Unavailable,
                categories: vec!["provider_unavailable".to_string()],
                provider: provider_name,
                screened_at: now_sec,
                cached: false,
                reason: KYT_EMPTY_DENYLIST_CLOSED_REASON.to_string(),
            };
            self.cache_insert(canonical, result.clone(), now_sec);
            return Ok(result);
        }
        // H2: synthetic demo denylist data must never be treated as a vetted
        // production sanctions list unless explicitly opted in for testnet/dev.
        if self.demo_denylist_blocked() {
            let result = KytScreenResult {
                address: canonical.clone(),
                allowed: false,
                risk_level: KytRiskLevel::Unavailable,
                categories: vec!["provider_unavailable".to_string()],
                provider: provider_name,
                screened_at: now_sec,
                cached: false,
                reason: KYT_SYNTHETIC_DEMO_DENYLIST_CLOSED_REASON.to_string(),
            };
            self.cache_insert(canonical, result.clone(), now_sec);
            return Ok(result);
        }
        let result = match self.provider.lookup(&canonical).await {
            Ok(verdict) => {
                let allowed = self.verdict_allowed(&verdict);
                let raw_reason = verdict
                    .reason
                    .filter(|r| !r.trim().is_empty())
                    .unwrap_or_else(|| {
                        if allowed {
                            "Address is clear".to_string()
                        } else {
                            "Address blocked by KYT policy".to_string()
                        }
                    });
                KytScreenResult {
                    address: canonical.clone(),
                    allowed,
                    risk_level: verdict.risk_level,
                    categories: verdict.categories,
                    provider: provider_name.clone(),
                    screened_at: now_sec,
                    cached: false,
                    reason: self.finalize_reason(&raw_reason),
                }
            }
            Err(err) => {
                let fail_open = self.config.fail_mode == KytFailMode::Open;
                // API-L-06: detailed, secret-redacted diagnostics stay in
                // server logs only; the client-facing reason is a stable code.
                let detail = self.finalize_reason(&err.to_string());
                crate::daemon::log_warn(
                    "aegis-indexer",
                    &format!(
                        "KYT provider {provider_name} lookup failed ({}): {detail}",
                        if fail_open { "fail-open" } else { "fail-closed" }
                    ),
                );
                let reason = if fail_open {
                    KYT_PROVIDER_UNAVAILABLE_OPEN_REASON.to_string()
                } else {
                    KYT_PROVIDER_UNAVAILABLE_CLOSED_REASON.to_string()
                };
                KytScreenResult {
                    address: canonical.clone(),
                    allowed: fail_open,
                    risk_level: KytRiskLevel::Unavailable,
                    categories: vec!["provider_unavailable".to_string()],
                    provider: provider_name.clone(),
                    screened_at: now_sec,
                    cached: false,
                    reason,
                }
            }
        };
        self.cache_insert(canonical, result.clone(), now_sec);
        Ok(result)
    }
}

// ============================================================================
// Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use crate::address::TonAddress;
    use crate::http::{HttpResponse, HttpTransport};
    use serde_json::json;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tempfile::tempdir;

    const SYNTHETIC_SANCTIONED: &str =
        "0:deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef";
    const CLEAN_ADDR: &str =
        "0:1111111111111111111111111111111111111111111111111111111111111111";

    struct MockHttp {
        requests: Mutex<Vec<HttpRequest>>,
        responses: Mutex<std::collections::VecDeque<CoreResult<HttpResponse>>>,
        calls: AtomicUsize,
    }

    impl MockHttp {
        fn new(responses: Vec<CoreResult<HttpResponse>>) -> Self {
            Self {
                requests: Mutex::new(Vec::new()),
                responses: Mutex::new(responses.into()),
                calls: AtomicUsize::new(0),
            }
        }

        fn ok_json(value: Value) -> CoreResult<HttpResponse> {
            Ok(HttpResponse {
                status: 200,
                body: serde_json::to_vec(&value).unwrap(),
                headers: Vec::new(),
            })
        }

        fn status_json(status: u16, value: Value) -> CoreResult<HttpResponse> {
            Ok(HttpResponse {
                status,
                body: serde_json::to_vec(&value).unwrap(),
                headers: Vec::new(),
            })
        }

        fn requests(&self) -> Vec<HttpRequest> {
            self.requests.lock().unwrap().clone()
        }
    }

    #[async_trait]
    impl HttpTransport for MockHttp {
        async fn send(&self, request: HttpRequest) -> CoreResult<HttpResponse> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            self.requests.lock().unwrap().push(request);
            self.responses
                .lock()
                .unwrap()
                .pop_front()
                .unwrap_or_else(|| Err(CoreError::Http("no mock response queued".to_string())))
        }
    }

    fn env(pairs: &[(&str, &str)]) -> EnvMap {
        pairs
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect()
    }

    fn write_denylist(dir: &Path, content: &str) -> PathBuf {
        let path = dir.join("denylist.json");
        std::fs::write(&path, content).unwrap();
        path
    }

    fn sample_denylist() -> String {
        json!({
            "version": 1,
            "notice": "SYNTHETIC DEMO DENYLIST",
            "entries": [{
                "address": SYNTHETIC_SANCTIONED,
                "categories": ["sanctions", "exploit"],
                "riskLevel": "severe",
                "reason": "Synthetic demo sanctioned/exploit address"
            }]
        })
        .to_string()
    }

    fn local_gateway(dir: &Path) -> KytGateway {
        let path = write_denylist(dir, &sample_denylist());
        let config = KytConfig {
            denylist_path: Some(path),
            allow_demo_denylist: true,
            ..KytConfig::default()
        };
        KytGateway::new(config, Arc::new(MockHttp::new(vec![]))).unwrap()
    }

    fn remote_config(kind: KytProviderKind, fail_mode: KytFailMode) -> KytConfig {
        KytConfig {
            provider: kind,
            api_key: "test-secret-key-12345".to_string(),
            endpoint_url: if kind == KytProviderKind::Custom {
                Some("https://kyt.example.com/screen".to_string())
            } else {
                None
            },
            fail_mode,
            ..KytConfig::default()
        }
    }

    #[test]
    fn env_config_defaults_and_validation_are_safe() {
        let cfg = KytConfig::from_env(&EnvMap::new()).unwrap();
        assert!(cfg.enabled);
        assert_eq!(cfg.provider, KytProviderKind::LocalDenylist);
        assert!(cfg.api_key.is_empty());
        assert!(cfg.endpoint_url.is_none());
        assert!(cfg.denylist_path.is_none());
        assert_eq!(cfg.fail_mode, KytFailMode::Closed);
        assert_eq!(cfg.block_severity, KytBlockSeverity::Severe);
        assert_eq!(cfg.cache_ttl_sec, 300);
        assert_eq!(cfg.timeout_ms, 5000);
        assert!(!cfg.require_nonempty_denylist);
        assert!(!cfg.allow_demo_denylist);

        let cfg = KytConfig::from_env(&env(&[
            ("KYT_ENABLED", "false"),
            ("KYT_PROVIDER", "trm"),
            ("KYT_API_KEY", "super-secret-kyt-key"),
            ("KYT_FAIL_MODE", "open"),
            ("KYT_BLOCK_SEVERITY", "high"),
            ("KYT_CACHE_TTL_SEC", "60"),
            ("KYT_TIMEOUT_MS", "2500"),
            ("KYT_REQUIRE_NONEMPTY_DENYLIST", "true"),
            ("KYT_ALLOW_DEMO_DENYLIST", "true"),
        ]))
        .unwrap();
        assert!(!cfg.enabled);
        assert_eq!(cfg.provider, KytProviderKind::Trm);
        assert_eq!(cfg.fail_mode, KytFailMode::Open);
        assert_eq!(cfg.block_severity, KytBlockSeverity::High);
        assert_eq!(cfg.cache_ttl_sec, 60);
        assert_eq!(cfg.timeout_ms, 2500);
        assert!(cfg.require_nonempty_denylist);
        assert!(cfg.allow_demo_denylist);
        assert!(KytConfig::from_env(&env(&[(
            "KYT_REQUIRE_NONEMPTY_DENYLIST",
            "maybe"
        )]))
        .is_err());
        let dbg = format!("{cfg:?}");
        assert!(!dbg.contains("super-secret-kyt-key"));
        assert!(dbg.contains("<redacted>"));

        // HTTPS-only remote endpoints (even loopback HTTP is rejected).
        for bad_url in [
            "http://api.example.com",
            "http://127.0.0.1:8080",
            "ftp://api.example.com",
            "https://user:pass@api.example.com",
            "not a url",
        ] {
            let err = KytConfig::from_env(&env(&[
                ("KYT_PROVIDER", "custom"),
                ("KYT_API_KEY", "secret-value"),
                ("KYT_ENDPOINT_URL", bad_url),
            ]))
            .unwrap_err();
            assert!(!err.to_string().contains("secret-value"));
        }
        assert!(KytConfig::from_env(&env(&[("KYT_PROVIDER", "custom")])).is_err());
        assert!(KytConfig::from_env(&env(&[
            ("KYT_PROVIDER", "chainalysis"),
            ("KYT_API_KEY", ""),
        ]))
        .is_err());
        assert!(KytConfig::from_env(&env(&[("KYT_PROVIDER", "bogus")])).is_err());
        assert!(KytConfig::from_env(&env(&[("KYT_FAIL_MODE", "maybe")])).is_err());
        assert!(KytConfig::from_env(&env(&[("KYT_BLOCK_SEVERITY", "low")])).is_err());
        assert!(KytConfig::from_env(&env(&[("KYT_TIMEOUT_MS", "0")])).is_err());
        assert!(KytConfig::from_env(&env(&[("KYT_CACHE_TTL_SEC", "999999")])).is_err());
        let https = KytConfig::from_env(&env(&[
            ("KYT_PROVIDER", "custom"),
            ("KYT_API_KEY", "secret-value"),
            ("KYT_ENDPOINT_URL", "https://kyt.example.com/screen"),
            ("KYT_DENYLIST_PATH", "/tmp/not-used.json"),
        ]))
        .unwrap();
        assert_eq!(
            https.endpoint_url.as_deref(),
            Some("https://kyt.example.com/screen")
        );
        assert_eq!(
            https.denylist_path.as_deref(),
            Some(Path::new("/tmp/not-used.json"))
        );
    }

    #[tokio::test]
    async fn local_denylist_hit_miss_canonicalization_and_t08() {
        let dir = tempdir().unwrap();
        let gateway = local_gateway(dir.path());

        let blocked = gateway.screen(SYNTHETIC_SANCTIONED).await.unwrap();
        assert_eq!(blocked.address, SYNTHETIC_SANCTIONED);
        assert!(!blocked.allowed);
        assert_eq!(blocked.risk_level, KytRiskLevel::Severe);
        assert_eq!(blocked.categories, vec!["sanctions", "exploit"]);
        assert_eq!(blocked.provider, "local_denylist");
        assert!(!blocked.cached);
        assert!(blocked.reason.contains("Synthetic demo"));

        // Friendly (Basechain) form canonicalizes to the same denylist hit.
        let friendly = TonAddress::parse_basechain(SYNTHETIC_SANCTIONED)
            .unwrap()
            .to_friendly(true, false);
        let blocked_friendly = gateway.screen(&friendly).await.unwrap();
        assert!(!blocked_friendly.allowed);
        assert_eq!(blocked_friendly.address, SYNTHETIC_SANCTIONED);

        let clear = gateway.screen(CLEAN_ADDR).await.unwrap();
        assert!(clear.allowed);
        assert_eq!(clear.risk_level, KytRiskLevel::Low);
        assert!(clear.categories.is_empty());
        assert_eq!(clear.provider, "local_denylist");
        assert_eq!(clear.reason, "No local KYT denylist match");

        // T-08: masterchain and malformed addresses are rejected.
        for bad in [
            format!("-1:{}", "11".repeat(32)),
            format!("2:{}", "11".repeat(32)),
            "not-an-address".to_string(),
            "0:1234".to_string(),
            format!("0:{}", "zz".repeat(32)),
        ] {
            let err = gateway.screen(&bad).await.unwrap_err();
            assert!(matches!(err, CoreError::Address(_)), "{bad}: {err}");
        }
        // Masterchain friendly form rejected too.
        let mc = TonAddress::new(-1, [0x55; 32]).to_friendly(true, false);
        assert!(matches!(
            gateway.screen(&mc).await.unwrap_err(),
            CoreError::Address(_)
        ));
    }

    #[tokio::test]
    async fn local_denylist_blank_path_fails_closed_unavailable() {
        let config = KytConfig::default();
        let gateway = KytGateway::new(config, Arc::new(MockHttp::new(vec![]))).unwrap();
        assert!(!gateway.is_ready());
        assert_eq!(gateway.denylist_entry_count(), 0);
        let result = gateway.screen(CLEAN_ADDR).await.unwrap();
        assert!(!result.allowed);
        assert_eq!(result.risk_level, KytRiskLevel::Unavailable);
        assert_eq!(result.categories, vec!["provider_unavailable"]);
        assert_eq!(result.provider, "local_denylist");
        assert_eq!(result.reason, KYT_EMPTY_DENYLIST_CLOSED_REASON);
        // Unavailable/outage results must never be cached.
        assert_eq!(gateway.cache_len(), 0);

        // Offline default gateway (empty local denylist) is also fail-closed.
        let offline = KytGateway::offline_empty();
        assert!(!offline.is_ready());
        let offline_result = offline.screen(CLEAN_ADDR).await.unwrap();
        assert!(!offline_result.allowed);
        assert_eq!(offline_result.risk_level, KytRiskLevel::Unavailable);
        assert_eq!(offline_result.provider, "local_denylist");
        assert_eq!(offline_result.reason, KYT_EMPTY_DENYLIST_CLOSED_REASON);

        // A populated local denylist still clears non-listed addresses.
        let dir = tempdir().unwrap();
        let populated = local_gateway(dir.path());
        assert!(populated.is_ready());
        let clear = populated.screen(CLEAN_ADDR).await.unwrap();
        assert!(clear.allowed);
        assert_eq!(clear.risk_level, KytRiskLevel::Low);
    }

    #[tokio::test]
    async fn synthetic_demo_denylist_requires_explicit_opt_in_and_fails_closed() {
        let dir = tempdir().unwrap();
        let path = write_denylist(dir.path(), &sample_denylist());

        // Default (no opt-in): gateway constructs but is NOT ready, screening
        // fails closed as unavailable, and a startup warning is surfaced.
        let gateway = KytGateway::new(
            KytConfig {
                denylist_path: Some(path.clone()),
                ..KytConfig::default()
            },
            Arc::new(MockHttp::new(vec![])),
        )
        .unwrap();
        assert!(gateway.is_enabled());
        assert_eq!(gateway.denylist_entry_count(), 1);
        assert!(!gateway.is_ready());
        assert_eq!(
            gateway.startup_warnings(),
            vec![SYNTHETIC_DEMO_DENYLIST_WARNING.to_string()]
        );
        let blocked = gateway.screen(SYNTHETIC_SANCTIONED).await.unwrap();
        assert!(!blocked.allowed);
        assert_eq!(blocked.risk_level, KytRiskLevel::Unavailable);
        assert_eq!(blocked.reason, KYT_SYNTHETIC_DEMO_DENYLIST_CLOSED_REASON);
        let clean = gateway.screen(CLEAN_ADDR).await.unwrap();
        assert!(!clean.allowed);
        assert_eq!(clean.risk_level, KytRiskLevel::Unavailable);

        // Production strict posture fails startup instead of running with demo data.
        let err = KytGateway::new(
            KytConfig {
                denylist_path: Some(path.clone()),
                require_nonempty_denylist: true,
                ..KytConfig::default()
            },
            Arc::new(MockHttp::new(vec![])),
        )
        .unwrap_err();
        assert!(err.to_string().contains("KYT_ALLOW_DEMO_DENYLIST"), "{err}");

        // Explicit opt-in (testnet/dev): demo list works and reports ready.
        let opted_in = KytGateway::new(
            KytConfig {
                denylist_path: Some(path),
                allow_demo_denylist: true,
                require_nonempty_denylist: true,
                ..KytConfig::default()
            },
            Arc::new(MockHttp::new(vec![])),
        )
        .unwrap();
        assert!(opted_in.is_ready());
        assert!(opted_in.startup_warnings().is_empty());
        let blocked = opted_in.screen(SYNTHETIC_SANCTIONED).await.unwrap();
        assert!(!blocked.allowed);
        assert_eq!(blocked.risk_level, KytRiskLevel::Severe);

        // Detection also triggers on the demo sentinel address alone (no notice).
        let sentinel_only = write_denylist(
            dir.path(),
            &json!({ "entries": [SYNTHETIC_SANCTIONED] }).to_string(),
        );
        let gateway = KytGateway::new(
            KytConfig {
                denylist_path: Some(sentinel_only),
                ..KytConfig::default()
            },
            Arc::new(MockHttp::new(vec![])),
        )
        .unwrap();
        assert!(!gateway.is_ready());
        assert!(gateway.screen(CLEAN_ADDR).await.unwrap().reason
            == KYT_SYNTHETIC_DEMO_DENYLIST_CLOSED_REASON);

        // A real non-demo denylist is unaffected.
        let real_path = write_denylist(
            dir.path(),
            &json!({ "entries": [{ "address": CLEAN_ADDR, "riskLevel": "severe" }] }).to_string(),
        );
        let real = KytGateway::new(
            KytConfig {
                denylist_path: Some(real_path),
                ..KytConfig::default()
            },
            Arc::new(MockHttp::new(vec![])),
        )
        .unwrap();
        assert!(real.is_ready());
    }

    #[tokio::test]
    async fn local_denylist_refuses_symlink_oversize_and_malformed_files() {
        let dir = tempdir().unwrap();
        let target = write_denylist(dir.path(), &sample_denylist());

        #[cfg(unix)]
        {
            let link = dir.path().join("denylist-link.json");
            std::os::unix::fs::symlink(&target, &link).unwrap();
            let config = KytConfig {
                denylist_path: Some(link),
                ..KytConfig::default()
            };
            let err = KytGateway::new(config, Arc::new(MockHttp::new(vec![]))).unwrap_err();
            assert!(err.to_string().contains("symlink"), "{err}");
        }

        // Oversized file (> 4 MiB) rejected based on metadata cap.
        let huge = dir.path().join("huge.json");
        {
            let file = std::fs::File::create(&huge).unwrap();
            file.set_len(KYT_DENYLIST_MAX_BYTES + 1).unwrap();
        }
        let err = KytGateway::new(
            KytConfig {
                denylist_path: Some(huge),
                ..KytConfig::default()
            },
            Arc::new(MockHttp::new(vec![])),
        )
        .unwrap_err();
        assert!(err.to_string().contains("cap"), "{err}");

        // Malformed JSON and masterchain entries are rejected.
        let bad_json = dir.path().join("bad.json");
        std::fs::write(&bad_json, "{not-json").unwrap();
        assert!(KytGateway::new(
            KytConfig {
                denylist_path: Some(bad_json),
                ..KytConfig::default()
            },
            Arc::new(MockHttp::new(vec![])),
        )
        .is_err());

        let masterchain = dir.path().join("mc.json");
        std::fs::write(
            &masterchain,
            json!({ "entries": [{ "address": format!("-1:{}", "11".repeat(32)) }] })
                .to_string(),
        )
        .unwrap();
        assert!(KytGateway::new(
            KytConfig {
                denylist_path: Some(masterchain),
                ..KytConfig::default()
            },
            Arc::new(MockHttp::new(vec![])),
        )
        .is_err());
    }

    #[tokio::test]
    async fn chainalysis_v2_parsing_request_shape_and_secret_redaction() {
        let http = Arc::new(MockHttp::new(vec![
            MockHttp::ok_json(json!({
                "address": CLEAN_ADDR,
                "risk": "Low",
                "riskReason": null
            })),
            MockHttp::ok_json(json!({
                "address": SYNTHETIC_SANCTIONED,
                "risk": "Severe",
                "riskReason": "OFAC SDN match",
                "identifications": [{
                    "category": "sanctions",
                    "name": "OFAC SDN"
                }],
                "sanctioned": true
            })),
            Err(CoreError::Http(format!(
                "upstream failed with key test-secret-key-12345 encoded test-secret-key-12345"
            ))),
        ]));
        let gateway = KytGateway::new(
            remote_config(KytProviderKind::Chainalysis, KytFailMode::Closed),
            http.clone(),
        )
        .unwrap();

        let clean = gateway.screen(CLEAN_ADDR).await.unwrap();
        assert!(clean.allowed);
        assert_eq!(clean.risk_level, KytRiskLevel::Low);
        assert_eq!(clean.provider, "chainalysis");
        assert_eq!(clean.reason, "Address is clear");

        let req = &http.requests()[0];
        assert_eq!(req.method, "GET");
        assert_eq!(
            req.url,
            format!("https://api.chainalysis.com/api/v2/address/{CLEAN_ADDR}")
        );
        assert!(req
            .headers
            .iter()
            .any(|(k, v)| k.eq_ignore_ascii_case("x-api-key")
                && v == "test-secret-key-12345"));
        assert!(req.max_response_bytes <= KYT_MAX_RESPONSE_BYTES);
        assert_eq!(req.max_response_bytes, kyt_http_response_cap());
        assert_eq!(req.timeout_ms, 5000);

        let blocked = gateway.screen(SYNTHETIC_SANCTIONED).await.unwrap();
        assert!(!blocked.allowed);
        assert_eq!(blocked.risk_level, KytRiskLevel::Severe);
        assert!(blocked.categories.contains(&"sanctions".to_string()));
        assert_eq!(blocked.reason, "OFAC SDN match");

        let failed = gateway.screen("0:2222222222222222222222222222222222222222222222222222222222222222").await.unwrap();
        assert!(!failed.allowed);
        assert_eq!(failed.risk_level, KytRiskLevel::Unavailable);
        // API-L-06: stable fail-closed reason with zero internal detail leaks.
        assert_eq!(failed.reason, KYT_PROVIDER_UNAVAILABLE_CLOSED_REASON);
        assert_eq!(failed.reason, "KYT provider unavailable (fail-closed)");
        assert!(!failed.reason.contains("test-secret-key-12345"));
        assert!(!failed.reason.contains("[REDACTED]"));
        assert!(!failed.reason.contains("upstream failed"));
        assert!(!failed.reason.contains("chainalysis.com"));
        let serialized = serde_json::to_string(&failed).unwrap();
        assert!(!serialized.contains("test-secret-key-12345"));
        for key in [
            "address",
            "allowed",
            "riskLevel",
            "categories",
            "provider",
            "screenedAt",
            "cached",
            "reason",
        ] {
            assert!(serialized.contains(&format!("\"{key}\"")), "missing {key}");
        }
        assert!(serialized.contains("\"riskLevel\":\"unavailable\""));
    }

    #[tokio::test]
    async fn trm_v2_parsing_request_shape_and_blocking() {
        let http = Arc::new(MockHttp::new(vec![
            MockHttp::ok_json(json!([{
                "address": CLEAN_ADDR,
                "chain": "ton",
                "addressRiskLevel": "Low",
                "addressRiskScore": 1,
                "riskIndicators": []
            }])),
            MockHttp::ok_json(json!({
                "addresses": [{
                    "address": SYNTHETIC_SANCTIONED,
                    "chain": "ton",
                    "addressRiskLevel": "Severe",
                    "riskIndicators": [
                        { "category": "sanctions" },
                        { "category": "exploit" }
                    ]
                }]
            })),
        ]));
        let gateway = KytGateway::new(
            remote_config(KytProviderKind::Trm, KytFailMode::Closed),
            http.clone(),
        )
        .unwrap();

        let clean = gateway.screen(CLEAN_ADDR).await.unwrap();
        assert!(clean.allowed);
        assert_eq!(clean.risk_level, KytRiskLevel::Low);
        assert_eq!(clean.provider, "trm");
        let req = &http.requests()[0];
        assert_eq!(req.method, "POST");
        assert_eq!(
            req.url,
            "https://api.trmlabs.com/public/v2/screening/addresses"
        );
        assert!(req
            .headers
            .iter()
            .any(|(k, v)| k.eq_ignore_ascii_case("x-api-key")
                && v == "test-secret-key-12345"));
        assert!(req
            .headers
            .iter()
            .any(|(k, v)| k.eq_ignore_ascii_case("authorization")
                && v.starts_with("Basic ")));
        let body: Value = serde_json::from_slice(req.body.as_ref().unwrap()).unwrap();
        assert_eq!(body["addresses"][0]["address"], CLEAN_ADDR);
        assert_eq!(body["addresses"][0]["chain"], "ton");

        let blocked = gateway.screen(SYNTHETIC_SANCTIONED).await.unwrap();
        assert!(!blocked.allowed);
        assert_eq!(blocked.risk_level, KytRiskLevel::Severe);
        assert!(blocked.categories.contains(&"sanctions".to_string()));
        assert!(blocked.categories.contains(&"exploit".to_string()));
    }

    #[tokio::test]
    async fn custom_provider_parses_elliptic_crystal_and_generic_shapes() {
        let http = Arc::new(MockHttp::new(vec![
            // Elliptic-style snake_case risk + sanction flag.
            MockHttp::ok_json(json!({
                "address": CLEAN_ADDR,
                "risk_score": "low",
                "is_sanctioned": false
            })),
            // Crystal-style severe risk with categories.
            MockHttp::ok_json(json!({
                "address": SYNTHETIC_SANCTIONED,
                "risk": "severe",
                "categories": ["sanctions", "stolen_funds"]
            })),
            // Generic webhook explicit block + sanction flag.
            MockHttp::ok_json(json!({
                "address": "0:3333333333333333333333333333333333333333333333333333333333333333",
                "sanctioned": true,
                "reason": "provider block"
            })),
            // Explicit allowed=false override.
            MockHttp::ok_json(json!({
                "address": "0:4444444444444444444444444444444444444444444444444444444444444444",
                "allowed": false,
                "reason": "manual block"
            })),
        ]));
        let gateway = KytGateway::new(
            remote_config(KytProviderKind::Custom, KytFailMode::Closed),
            http.clone(),
        )
        .unwrap();

        let clean = gateway.screen(CLEAN_ADDR).await.unwrap();
        assert!(clean.allowed);
        assert_eq!(clean.risk_level, KytRiskLevel::Low);
        assert_eq!(clean.provider, "custom");
        let req = &http.requests()[0];
        assert_eq!(req.method, "POST");
        assert_eq!(req.url, "https://kyt.example.com/screen");
        assert!(req
            .headers
            .iter()
            .any(|(k, v)| k.eq_ignore_ascii_case("x-api-key")
                && v == "test-secret-key-12345"));
        assert!(req
            .headers
            .iter()
            .any(|(k, v)| k.eq_ignore_ascii_case("authorization")
                && v == "Bearer test-secret-key-12345"));
        let body: Value = serde_json::from_slice(req.body.as_ref().unwrap()).unwrap();
        assert_eq!(body["address"], CLEAN_ADDR);

        let crystal = gateway.screen(SYNTHETIC_SANCTIONED).await.unwrap();
        assert!(!crystal.allowed);
        assert_eq!(crystal.risk_level, KytRiskLevel::Severe);
        assert!(crystal.categories.contains(&"sanctions".to_string()));
        assert!(crystal.categories.contains(&"stolen_funds".to_string()));

        let sanctioned = gateway
            .screen("0:3333333333333333333333333333333333333333333333333333333333333333")
            .await
            .unwrap();
        assert!(!sanctioned.allowed);
        assert_eq!(sanctioned.risk_level, KytRiskLevel::Severe);
        assert!(sanctioned.categories.contains(&"sanctions".to_string()));
        assert_eq!(sanctioned.reason, "provider block");

        let explicit = gateway
            .screen("0:4444444444444444444444444444444444444444444444444444444444444444")
            .await
            .unwrap();
        assert!(!explicit.allowed);
        assert_eq!(explicit.risk_level, KytRiskLevel::Severe);
        assert_eq!(explicit.reason, "manual block");
    }

    #[tokio::test]
    async fn fail_closed_vs_fail_open_and_http_errors() {
        let error_responses = || {
            vec![
                Err(CoreError::Http("network down".to_string())),
                MockHttp::status_json(503, json!({ "error": "unavailable" })),
                MockHttp::status_json(302, json!({})),
                MockHttp::ok_json(json!({ "unexpected": true })),
                MockHttp::ok_json(json!({ "address": "-1:0000000000000000000000000000000000000000000000000000000000000001", "risk": "Low" })),
            ]
        };
        let http = Arc::new(MockHttp::new(error_responses()));
        let closed = KytGateway::new(
            remote_config(KytProviderKind::Chainalysis, KytFailMode::Closed),
            http,
        )
        .unwrap();
        for i in 0..5 {
            let addr = format!("0:{:064x}", i + 1);
            let result = closed.screen(&addr).await.unwrap();
            assert!(!result.allowed, "case {i}");
            assert_eq!(result.risk_level, KytRiskLevel::Unavailable);
            assert_eq!(result.reason, "KYT provider unavailable (fail-closed)");
            assert!(!result.reason.contains("network down"), "{i}");
            assert!(!result.reason.contains("http"), "{i}");
            assert_eq!(result.categories, vec!["provider_unavailable"]);
        }

        let http_open = Arc::new(MockHttp::new(vec![Err(CoreError::Timeout(
            "request timed out".to_string(),
        ))]));
        let open = KytGateway::new(
            remote_config(KytProviderKind::Chainalysis, KytFailMode::Open),
            http_open,
        )
        .unwrap();
        let result = open.screen(CLEAN_ADDR).await.unwrap();
        assert!(result.allowed);
        assert_eq!(result.risk_level, KytRiskLevel::Unavailable);
        assert_eq!(result.reason, "KYT provider unavailable (fail-open)");
        assert!(!result.reason.contains("timed out"));

        // API-L-06: internal endpoint URLs, OS socket errors and secrets are
        // never exposed in client-facing KytScreenResult.reason.
        let leaky = Arc::new(MockHttp::new(vec![Err(CoreError::Http(
            "https://internal.kyt.local:8443/screen: Connection refused (os error 61) key=topsecret".to_string(),
        ))]));
        let leaky_gateway = KytGateway::new(
            remote_config(KytProviderKind::Custom, KytFailMode::Closed),
            leaky,
        )
        .unwrap();
        let leaky_result = leaky_gateway
            .screen("0:5555555555555555555555555555555555555555555555555555555555555555")
            .await
            .unwrap();
        assert!(!leaky_result.allowed);
        assert_eq!(
            leaky_result.reason,
            "KYT provider unavailable (fail-closed)"
        );
        assert!(!leaky_result.reason.contains("internal.kyt.local"));
        assert!(!leaky_result.reason.contains("os error"));
        assert!(!leaky_result.reason.contains("Connection refused"));
        assert!(!leaky_result.reason.contains("topsecret"));
        let serialized = serde_json::to_string(&leaky_result).unwrap();
        assert!(!serialized.contains("internal.kyt.local"));
        assert!(!serialized.contains("os error"));
        assert!(!serialized.contains("topsecret"));
    }

    #[tokio::test]
    async fn empty_local_denylist_warns_and_require_flag_fails_startup() {
        // Default: enabled local denylist with no path loads 0 entries, emits
        // the explicit startup warning and exposes count for health fields.
        let gateway =
            KytGateway::new(KytConfig::default(), Arc::new(MockHttp::new(vec![]))).unwrap();
        assert!(gateway.is_enabled());
        assert_eq!(gateway.provider_name(), "local_denylist");
        assert_eq!(gateway.denylist_entry_count(), 0);
        assert!(!gateway.is_ready());
        assert_eq!(
            gateway.startup_warnings(),
            vec![EMPTY_DENYLIST_WARNING.to_string()]
        );
        assert!(EMPTY_DENYLIST_WARNING.contains("local_denylist has 0 entries"));
        assert!(EMPTY_DENYLIST_WARNING.contains("KYT_DENYLIST_PATH"));
        assert!(EMPTY_DENYLIST_WARNING.contains("remote KYT_PROVIDER"));

        // KYT_REQUIRE_NONEMPTY_DENYLIST=true fails startup on 0 entries.
        let required = KytConfig {
            require_nonempty_denylist: true,
            ..KytConfig::default()
        };
        let err = KytGateway::new(required, Arc::new(MockHttp::new(vec![]))).unwrap_err();
        assert!(err.to_string().contains("KYT_REQUIRE_NONEMPTY_DENYLIST"), "{err}");
        assert!(err.to_string().contains("0 entries"), "{err}");

        // Empty JSON array file also fails when required.
        let dir = tempdir().unwrap();
        let empty_path = write_denylist(dir.path(), "[]");
        let err = KytGateway::new(
            KytConfig {
                denylist_path: Some(empty_path),
                require_nonempty_denylist: true,
                ..KytConfig::default()
            },
            Arc::new(MockHttp::new(vec![])),
        )
        .unwrap_err();
        assert!(err.to_string().contains("KYT_REQUIRE_NONEMPTY_DENYLIST"), "{err}");

        // A loaded non-empty denylist has no warning and satisfies the flag.
        let nonempty = local_gateway(dir.path());
        assert_eq!(nonempty.denylist_entry_count(), 1);
        assert!(nonempty.is_ready());
        assert!(nonempty.startup_warnings().is_empty());
        assert_eq!(nonempty.provider_name(), "local_denylist");
        let strict_ok = KytGateway::new(
            KytConfig {
                denylist_path: Some(write_denylist(dir.path(), &sample_denylist())),
                require_nonempty_denylist: true,
                allow_demo_denylist: true,
                ..KytConfig::default()
            },
            Arc::new(MockHttp::new(vec![])),
        );
        assert!(strict_ok.is_ok());

        // Disabled KYT never warns/fails even with an empty denylist.
        let disabled = KytGateway::new(
            KytConfig {
                enabled: false,
                require_nonempty_denylist: true,
                ..KytConfig::default()
            },
            Arc::new(MockHttp::new(vec![])),
        )
        .unwrap();
        assert!(!disabled.is_enabled());
        assert_eq!(disabled.provider_name(), "disabled");
        assert!(disabled.is_ready());
        assert!(disabled.startup_warnings().is_empty());

        // Remote provider is ready once configured.
        let remote = KytGateway::new(
            remote_config(KytProviderKind::Chainalysis, KytFailMode::Closed),
            Arc::new(MockHttp::new(vec![])),
        )
        .unwrap();
        assert!(remote.is_ready());
    }

    #[tokio::test]
    async fn block_severity_blocks_high_only_when_configured_and_categories_always_block() {
        let http = Arc::new(MockHttp::new(vec![
            // High risk, no blocking categories.
            MockHttp::ok_json(json!({ "address": CLEAN_ADDR, "riskLevel": "High" })),
            // Low risk but sanctions category (always blocks).
            MockHttp::ok_json(json!({
                "address": SYNTHETIC_SANCTIONED,
                "riskLevel": "Low",
                "categories": ["OFAC sanctions"]
            })),
        ]));
        let severe_cfg = KytGateway::new(
            remote_config(KytProviderKind::Custom, KytFailMode::Closed),
            http.clone(),
        )
        .unwrap();
        let high_allowed = severe_cfg.screen(CLEAN_ADDR).await.unwrap();
        assert!(high_allowed.allowed);
        assert_eq!(high_allowed.risk_level, KytRiskLevel::High);

        let category_blocked = severe_cfg.screen(SYNTHETIC_SANCTIONED).await.unwrap();
        assert!(!category_blocked.allowed);
        assert_eq!(category_blocked.risk_level, KytRiskLevel::Low);
        assert!(category_blocked
            .categories
            .iter()
            .any(|c| is_blocking_category(c)));

        let http2 = Arc::new(MockHttp::new(vec![MockHttp::ok_json(
            json!({ "address": SYNTHETIC_SANCTIONED, "riskLevel": "High" }),
        )]));
        let high_cfg = KytGateway::new(
            KytConfig {
                block_severity: KytBlockSeverity::High,
                ..remote_config(KytProviderKind::Custom, KytFailMode::Closed)
            },
            http2,
        )
        .unwrap();
        let high_blocked = high_cfg.screen(SYNTHETIC_SANCTIONED).await.unwrap();
        assert!(!high_blocked.allowed);
        assert_eq!(high_blocked.risk_level, KytRiskLevel::High);
    }

    #[tokio::test]
    async fn bounded_cache_hits_expire_and_evict_oldest() {
        let dir = tempdir().unwrap();
        let gateway = local_gateway(dir.path()).with_max_cache_entries(3);

        let first = gateway.screen_at(CLEAN_ADDR, 1_000).await.unwrap();
        assert!(!first.cached);
        assert_eq!(first.screened_at, 1_000);
        let second = gateway.screen_at(CLEAN_ADDR, 1_100).await.unwrap();
        assert!(second.cached);
        assert_eq!(second.screened_at, 1_000);
        assert_eq!(gateway.cache_len(), 1);

        // Expiry at ttl boundary (default ttl 300).
        let expired = gateway.screen_at(CLEAN_ADDR, 1_300).await.unwrap();
        assert!(!expired.cached);
        assert_eq!(expired.screened_at, 1_300);
        assert_eq!(gateway.cache_len(), 1);

        // Fill 4 distinct addresses into a max-3 cache => oldest evicted.
        let addresses: Vec<String> = (0..4)
            .map(|i| format!("0:{:064x}", 0xa0u64 + i))
            .collect();
        for addr in &addresses {
            let res = gateway.screen_at(addr, 2_000).await.unwrap();
            assert!(!res.cached);
        }
        assert_eq!(gateway.cache_len(), 3);
        let newer = gateway.screen_at(&addresses[1], 2_001).await.unwrap();
        assert!(newer.cached, "newer entries remain cached");
        let oldest = gateway.screen_at(&addresses[0], 2_001).await.unwrap();
        assert!(!oldest.cached, "oldest entry must have been evicted");
        // Re-inserting the evicted entry evicts the next-oldest, not newer ones.
        let still_cached = gateway.screen_at(&addresses[2], 2_002).await.unwrap();
        assert!(still_cached.cached, "remaining newer entries stay cached");
        assert_eq!(gateway.cache_len(), 3);
        assert_eq!(gateway.with_max_cache_entries(0).cache_len(), 1);
    }

    #[tokio::test]
    async fn response_parse_helpers_reject_malformed_and_mismatched_addresses() {
        assert!(parse_chainalysis_response(b"not json", CLEAN_ADDR).is_err());
        assert!(parse_chainalysis_response(b"[]", CLEAN_ADDR).is_err());
        assert!(parse_chainalysis_response(b"{}", CLEAN_ADDR).is_err());
        assert!(parse_trm_response(
            br#"[{"address":"0:1111111111111111111111111111111111111111111111111111111111111112","addressRiskLevel":"Low"}]"#,
            CLEAN_ADDR
        )
        .is_err());
        let good = parse_chainalysis_response(
            br#"{"address":"0:1111111111111111111111111111111111111111111111111111111111111111","risk":"Low"}"#,
            CLEAN_ADDR,
        )
        .unwrap();
        assert_eq!(good.risk_level, KytRiskLevel::Low);

        let redacted = redact_kyt_secret(
            "key=topsecret plus basic dG9wc2VjcmV0Og== and top%73ecret",
            "topsecret",
        );
        assert!(!redacted.contains("topsecret"));
        assert!(!redacted.contains("dG9wc2VjcmV0Og=="));
        assert!(redacted.contains("[REDACTED]"));
    }

    #[tokio::test]
    async fn disabled_kyt_allows_without_provider_call() {
        let http = Arc::new(MockHttp::new(vec![]));
        let config = KytConfig {
            enabled: false,
            provider: KytProviderKind::Chainalysis,
            api_key: String::new(),
            ..KytConfig::default()
        };
        let gateway = KytGateway::new(config, http.clone()).unwrap();
        let result = gateway.screen(CLEAN_ADDR).await.unwrap();
        assert!(result.allowed);
        assert_eq!(result.provider, "disabled");
        assert_eq!(http.calls.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn select_from_array_requires_unambiguous_address_or_single_item_fallback() {
        // Single address-less object remains a valid fallback.
        let single = parse_trm_response(br#"[{"addressRiskLevel":"Low"}]"#, CLEAN_ADDR).unwrap();
        assert_eq!(single.risk_level, KytRiskLevel::Low);

        // Multi-item list with no addresses must fail closed, not use item 0.
        let ambiguous = br#"[{"addressRiskLevel":"Low"},{"addressRiskLevel":"Severe"}]"#;
        let err = parse_trm_response(ambiguous, CLEAN_ADDR).unwrap_err();
        assert!(
            matches!(err, CoreError::Protocol(_)),
            "expected protocol error, got {err:?}"
        );

        // Mixed addressed mismatch + address-less entry also fails closed.
        let mixed = format!(
            r#"[{{"address":"{SYNTHETIC_SANCTIONED}","addressRiskLevel":"Low"}},{{"addressRiskLevel":"Low"}}]"#
        );
        assert!(matches!(
            parse_trm_response(mixed.as_bytes(), CLEAN_ADDR),
            Err(CoreError::Protocol(_))
        ));

        // An explicit address match in a multi-item list is selected.
        let matched = format!(
            r#"[{{"address":"{SYNTHETIC_SANCTIONED}","addressRiskLevel":"Low"}},{{"addressRiskLevel":"Severe"}}]"#
        );
        let verdict = parse_trm_response(matched.as_bytes(), SYNTHETIC_SANCTIONED).unwrap();
        assert_eq!(verdict.risk_level, KytRiskLevel::Low);

        // Duplicate entries for the requested address are ambiguous.
        let duplicate = format!(
            r#"[{{"address":"{CLEAN_ADDR}","addressRiskLevel":"Low"}},{{"address":"{CLEAN_ADDR}","addressRiskLevel":"Severe"}}]"#
        );
        assert!(matches!(
            parse_trm_response(duplicate.as_bytes(), CLEAN_ADDR),
            Err(CoreError::Protocol(_))
        ));
    }

    #[tokio::test]
    async fn extract_risk_level_takes_max_severity_and_rejects_unavailable() {
        let worst_numeric = format!(
            r#"{{"address":"{CLEAN_ADDR}","riskLevel":"Low","severity":"Medium","riskScore":95}}"#
        );
        let verdict = parse_custom_response(worst_numeric.as_bytes(), CLEAN_ADDR).unwrap();
        assert_eq!(verdict.risk_level, KytRiskLevel::Severe);

        let medium = format!(
            r#"{{"address":"{CLEAN_ADDR}","riskLevel":"Low","severity":"Medium"}}"#
        );
        let verdict = parse_custom_response(medium.as_bytes(), CLEAN_ADDR).unwrap();
        assert_eq!(verdict.risk_level, KytRiskLevel::Medium);

        let unavailable = format!(
            r#"{{"address":"{CLEAN_ADDR}","riskLevel":"Low","severity":"unavailable"}}"#
        );
        assert!(matches!(
            parse_custom_response(unavailable.as_bytes(), CLEAN_ADDR),
            Err(CoreError::Protocol(_))
        ));

        let sanctioned = format!(
            r#"{{"address":"{CLEAN_ADDR}","riskLevel":"Low","sanctioned":true}}"#
        );
        let verdict = parse_custom_response(sanctioned.as_bytes(), CLEAN_ADDR).unwrap();
        assert_eq!(verdict.risk_level, KytRiskLevel::Severe);
        assert!(verdict.explicit_blocked);
    }

    #[tokio::test]
    async fn sanctioned_true_forces_severe_and_blocks_with_unavailable_risk_in_both_fail_modes() {
        for fail_mode in [KytFailMode::Closed, KytFailMode::Open] {
            let http = Arc::new(MockHttp::new(vec![MockHttp::ok_json(json!({
                "address": CLEAN_ADDR,
                "sanctioned": true,
                "riskLevel": "unavailable"
            }))]));
            let gateway =
                KytGateway::new(remote_config(KytProviderKind::Custom, fail_mode), http).unwrap();
            let result = gateway.screen(CLEAN_ADDR).await.unwrap();
            assert!(!result.allowed, "{fail_mode:?}: sanctioned must block");
            assert_eq!(result.risk_level, KytRiskLevel::Severe, "{fail_mode:?}");
            assert!(
                result.categories.iter().any(|c| c == "sanctions"),
                "{fail_mode:?}: sanctions category missing"
            );
        }

        let body = format!(
            r#"{{"address":"{CLEAN_ADDR}","sanctioned":true,"riskLevel":"unavailable"}}"#
        );
        let verdict = parse_custom_response(body.as_bytes(), CLEAN_ADDR).unwrap();
        assert_eq!(verdict.risk_level, KytRiskLevel::Severe);
        assert!(verdict.explicit_blocked);
        assert!(verdict.categories.iter().any(|c| c == "sanctions"));
    }

    #[tokio::test]
    async fn sanctioned_true_with_unavailable_severity_blocks_under_fail_open() {
        let http = Arc::new(MockHttp::new(vec![MockHttp::ok_json(json!({
            "address": CLEAN_ADDR,
            "sanctioned": true,
            "severity": "unavailable",
            "riskLevel": "low"
        }))]));
        let gateway = KytGateway::new(
            remote_config(KytProviderKind::Custom, KytFailMode::Open),
            http,
        )
        .unwrap();
        let result = gateway.screen(CLEAN_ADDR).await.unwrap();
        assert!(!result.allowed);
        assert_eq!(result.risk_level, KytRiskLevel::Severe);
        assert!(result.categories.iter().any(|c| c == "sanctions"));
    }

    #[test]
    fn unsanctioned_unavailable_risk_level_still_returns_protocol_error() {
        let body = format!(
            r#"{{"address":"{CLEAN_ADDR}","sanctioned":false,"riskLevel":"unavailable"}}"#
        );
        let err = parse_custom_response(body.as_bytes(), CLEAN_ADDR).unwrap_err();
        assert!(matches!(err, CoreError::Protocol(_)), "unexpected {err:?}");
    }

    #[tokio::test]
    async fn unavailable_results_are_not_cached_and_fail_open_recovers_immediately() {
        let http = Arc::new(MockHttp::new(vec![
            Err(CoreError::Http("network down".to_string())),
            MockHttp::ok_json(json!({"address": CLEAN_ADDR, "riskLevel": "Low"})),
        ]));
        let gateway = KytGateway::new(
            remote_config(KytProviderKind::Chainalysis, KytFailMode::Open),
            http.clone(),
        )
        .unwrap();

        let outage = gateway.screen_at(CLEAN_ADDR, 1_000).await.unwrap();
        assert!(outage.allowed);
        assert_eq!(outage.risk_level, KytRiskLevel::Unavailable);
        assert!(!outage.cached);
        assert_eq!(gateway.cache_len(), 0);
        assert_eq!(http.calls.load(Ordering::SeqCst), 1);

        let recovered = gateway.screen_at(CLEAN_ADDR, 1_001).await.unwrap();
        assert!(recovered.allowed);
        assert_eq!(recovered.risk_level, KytRiskLevel::Low);
        assert!(!recovered.cached);
        assert_eq!(gateway.cache_len(), 1);
        assert_eq!(http.calls.load(Ordering::SeqCst), 2);

        let cached = gateway.screen_at(CLEAN_ADDR, 1_002).await.unwrap();
        assert!(cached.cached);
        assert_eq!(cached.risk_level, KytRiskLevel::Low);
        assert_eq!(http.calls.load(Ordering::SeqCst), 2);
    }

    #[test]
    fn api_key_surrounding_whitespace_is_rejected_without_leaking_secret() {
        let config = KytConfig {
            api_key: "  test-secret-key-12345  ".to_string(),
            ..remote_config(KytProviderKind::Chainalysis, KytFailMode::Closed)
        };
        let err = KytGateway::new(config, Arc::new(MockHttp::new(vec![]))).unwrap_err();
        assert!(matches!(err, CoreError::Config(_)), "unexpected {err:?}");
        assert!(!err.to_string().contains("test-secret-key-12345"));

        // A directly-constructed config with internal-only content is accepted.
        let ok = KytConfig {
            api_key: "test-secret-key-12345".to_string(),
            ..remote_config(KytProviderKind::Chainalysis, KytFailMode::Closed)
        };
        assert!(KytGateway::new(ok, Arc::new(MockHttp::new(vec![]))).is_ok());
    }
}
