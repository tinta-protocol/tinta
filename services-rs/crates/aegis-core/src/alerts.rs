//! Telegram Bot / Webhook alert dispatcher with per-key cooldown
//! deduplication and operational alert derivation.

use std::collections::BTreeMap;
use std::fmt;
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::env::{optional_env, parse_integer_env, EnvMap};
use crate::error::{CoreError, CoreResult};
use crate::http::{
    redact_secret, redact_url_for_log, redact_urls_in_text, validate_https_url, HttpRequest,
    HttpTransport,
};
use crate::oracle::sources::system_now_sec;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AlertSeverity {
    Info,
    Warning,
    Critical,
}

impl AlertSeverity {
    pub fn as_upper(self) -> &'static str {
        match self {
            AlertSeverity::Info => "INFO",
            AlertSeverity::Warning => "WARNING",
            AlertSeverity::Critical => "CRITICAL",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum AlertKind {
    CircuitBreakerTripped,
    QuarantineActive,
    OracleEpochStale,
    BadDebtSocialized,
    MarketPaused,
    MarketHaltedInsolvent,
    LowTonGasReserve,
    SolvencyBreach,
    UtilizationBreach,
    WtonBackingDeficit,
    LstDepeg,
    StableDepeg,
    PriceJump,
    BadDebtDrop,
    EscrowStale,
    GovQueue,
    GovExecute,
    GovInstantPause,
    GovUnpause,
    GovCancel,
    GovRegisterMarket,
    GovRotateGuardian,
    MonitoringDegraded,
}

impl AlertKind {
    pub fn as_str(self) -> &'static str {
        match self {
            AlertKind::CircuitBreakerTripped => "CIRCUIT_BREAKER_TRIPPED",
            AlertKind::QuarantineActive => "QUARANTINE_ACTIVE",
            AlertKind::OracleEpochStale => "ORACLE_EPOCH_STALE",
            AlertKind::BadDebtSocialized => "BAD_DEBT_SOCIALIZED",
            AlertKind::MarketPaused => "MARKET_PAUSED",
            AlertKind::MarketHaltedInsolvent => "MARKET_HALTED_INSOLVENT",
            AlertKind::LowTonGasReserve => "LOW_TON_GAS_RESERVE",
            AlertKind::SolvencyBreach => "SOLVENCY_BREACH",
            AlertKind::UtilizationBreach => "UTILIZATION_BREACH",
            AlertKind::WtonBackingDeficit => "WTON_BACKING_DEFICIT",
            AlertKind::LstDepeg => "LST_DEPEG",
            AlertKind::StableDepeg => "STABLE_DEPEG",
            AlertKind::PriceJump => "PRICE_JUMP",
            AlertKind::BadDebtDrop => "BAD_DEBT_DROP",
            AlertKind::EscrowStale => "ESCROW_STALE",
            AlertKind::GovQueue => "GOV_QUEUE",
            AlertKind::GovExecute => "GOV_EXECUTE",
            AlertKind::GovInstantPause => "GOV_INSTANT_PAUSE",
            AlertKind::GovUnpause => "GOV_UNPAUSE",
            AlertKind::GovCancel => "GOV_CANCEL",
            AlertKind::GovRegisterMarket => "GOV_REGISTER_MARKET",
            AlertKind::GovRotateGuardian => "GOV_ROTATE_GUARDIAN",
            AlertKind::MonitoringDegraded => "MONITORING_DEGRADED",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AlertEvent {
    pub key: String,
    pub kind: AlertKind,
    pub severity: AlertSeverity,
    pub message: String,
    pub timestamp: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub market_id: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub details: Option<BTreeMap<String, Value>>,
}

pub fn format_alert_text(alert: &AlertEvent) -> String {
    let mut lines = vec![
        format!(
            "[AEGIS {}] {}",
            alert.severity.as_upper(),
            alert.kind.as_str()
        ),
        alert.message.clone(),
        format!("key={}", alert.key),
        format!("ts={}", alert.timestamp),
    ];
    if let Some(market_id) = alert.market_id {
        lines.push(format!("marketId={market_id}"));
    }
    if let Some(details) = &alert.details {
        for (k, v) in details {
            let text = match v {
                Value::Null => "null".to_string(),
                Value::String(s) => s.clone(),
                other => other.to_string(),
            };
            lines.push(format!("{k}={text}"));
        }
    }
    lines.join("\n")
}

/// Truncates a string to at most `max_chars` Unicode scalar values so error
/// logging/alert details can never panic on a UTF-8 byte boundary.
pub fn truncate_chars(text: &str, max_chars: usize) -> String {
    if text.chars().count() <= max_chars {
        return text.to_string();
    }
    let mut out: String = text.chars().take(max_chars).collect();
    out.push('…');
    out
}

#[async_trait]
pub trait AlertSender: Send + Sync {
    async fn send(&self, alert: &AlertEvent) -> CoreResult<()>;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DispatchStatus {
    Sent,
    Suppressed,
    Failed,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DispatchResult {
    pub key: String,
    pub status: DispatchStatus,
    pub retry_after_sec: Option<u64>,
    pub error: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DispatchBatchResult {
    pub sent: usize,
    pub suppressed: usize,
    pub failed: usize,
    pub results: Vec<DispatchResult>,
}

/// Maximum tolerated clock skew for future-dated cooldown timestamps.
/// Timestamps beyond `now + 300s` (including `u64::MAX`) are treated as
/// corrupted/expired so they can never silence critical alerts indefinitely.
const MAX_FUTURE_COOLDOWN_SKEW_SECS: u64 = 300;

fn cooldown_timestamp_is_valid(ts: u64, now: u64) -> bool {
    ts <= now.saturating_add(MAX_FUTURE_COOLDOWN_SKEW_SECS)
}

pub struct AlertDispatcher {
    sender: Arc<dyn AlertSender>,
    cooldown_sec: u64,
    max_keys: usize,
    last_sent_by_key: Mutex<BTreeMap<String, u64>>,
}

impl AlertDispatcher {
    pub fn new(sender: Arc<dyn AlertSender>, cooldown_sec: u64) -> CoreResult<Self> {
        if cooldown_sec > 86_400 {
            return Err(CoreError::invalid(
                "AlertDispatcher cooldownSec must be in [0, 86400]",
            ));
        }
        Ok(Self {
            sender,
            cooldown_sec,
            max_keys: 4096,
            last_sent_by_key: Mutex::new(BTreeMap::new()),
        })
    }

    pub fn with_max_keys(mut self, max_keys: usize) -> Self {
        self.max_keys = max_keys.max(1);
        self
    }

    pub fn with_initial_cooldowns(self, initial: BTreeMap<String, u64>) -> Self {
        {
            let mut map = self.last_sent_by_key.lock().unwrap_or_else(|e| e.into_inner());
            for (k, v) in initial {
                map.insert(k, v);
            }
            Self::bound_map(&mut map, self.max_keys);
        }
        self
    }

    fn bound_map(map: &mut BTreeMap<String, u64>, max_keys: usize) {
        while map.len() > max_keys.max(1) {
            let oldest = map
                .iter()
                .min_by_key(|(_, ts)| **ts)
                .map(|(k, _)| k.clone());
            match oldest {
                Some(k) => {
                    map.remove(&k);
                }
                None => break,
            }
        }
    }

    fn prune(&self, map: &mut BTreeMap<String, u64>, now: u64) {
        map.retain(|_, ts| {
            cooldown_timestamp_is_valid(*ts, now)
                && (*ts > now || now.saturating_sub(*ts) < self.cooldown_sec)
        });
        while map.len() > self.max_keys {
            let oldest = map
                .iter()
                .min_by_key(|(_, ts)| **ts)
                .map(|(k, _)| k.clone());
            match oldest {
                Some(k) => {
                    map.remove(&k);
                }
                None => break,
            }
        }
    }

    pub async fn dispatch(
        &self,
        alert: &AlertEvent,
        now_ts: Option<u64>,
    ) -> CoreResult<DispatchResult> {
        if alert.key.trim().is_empty() {
            return Err(CoreError::invalid("Alert event requires a non-empty key"));
        }
        let now = now_ts.unwrap_or_else(system_now_sec);
        {
            let map = self.last_sent_by_key.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(&last) = map.get(&alert.key) {
                if cooldown_timestamp_is_valid(last, now) {
                    let elapsed = now.saturating_sub(last);
                    if elapsed < self.cooldown_sec {
                        return Ok(DispatchResult {
                            key: alert.key.clone(),
                            status: DispatchStatus::Suppressed,
                            retry_after_sec: Some(self.cooldown_sec - elapsed),
                            error: None,
                        });
                    }
                }
            }
        }
        let mut to_send = alert.clone();
        if to_send.timestamp == 0 {
            to_send.timestamp = now;
        }
        match self.sender.send(&to_send).await {
            Ok(()) => {
                {
                    let mut map = self.last_sent_by_key.lock().unwrap_or_else(|e| e.into_inner());
                    map.insert(alert.key.clone(), now);
                    self.prune(&mut map, now);
                }
                Ok(DispatchResult {
                    key: alert.key.clone(),
                    status: DispatchStatus::Sent,
                    retry_after_sec: None,
                    error: None,
                })
            }
            Err(err) => {
                // Do NOT advance cooldown on failure so the next tick retries.
                let msg = truncate_chars(&err.to_string(), 300);
                Ok(DispatchResult {
                    key: alert.key.clone(),
                    status: DispatchStatus::Failed,
                    retry_after_sec: None,
                    error: Some(msg),
                })
            }
        }
    }

    pub async fn dispatch_many(
        &self,
        alerts: &[AlertEvent],
        now_ts: Option<u64>,
    ) -> CoreResult<DispatchBatchResult> {
        let mut results = Vec::with_capacity(alerts.len());
        for alert in alerts {
            results.push(self.dispatch(alert, now_ts).await?);
        }
        let sent = results
            .iter()
            .filter(|r| r.status == DispatchStatus::Sent)
            .count();
        let suppressed = results
            .iter()
            .filter(|r| r.status == DispatchStatus::Suppressed)
            .count();
        let failed = results
            .iter()
            .filter(|r| r.status == DispatchStatus::Failed)
            .count();
        Ok(DispatchBatchResult {
            sent,
            suppressed,
            failed,
            results,
        })
    }

    pub fn export_cooldowns(&self) -> BTreeMap<String, u64> {
        self.last_sent_by_key.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }

    pub fn restore_cooldowns(&self, state: BTreeMap<String, u64>) {
        let now = system_now_sec();
        let mut map = self.last_sent_by_key.lock().unwrap_or_else(|e| e.into_inner());
        for (k, v) in state {
            if k.len() <= 512 && cooldown_timestamp_is_valid(v, now) {
                map.insert(k, v);
            }
        }
        Self::bound_map(&mut map, self.max_keys);
    }
}

// ============================================================================
// HTTP alert senders
// ============================================================================

pub struct TelegramBotSender {
    bot_token: String,
    chat_id: String,
    api_base_url: String,
    timeout_ms: u64,
    http: Arc<dyn HttpTransport>,
}

impl fmt::Debug for TelegramBotSender {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TelegramBotSender")
            .field("bot_token", &"<redacted>")
            .field("chat_id", &self.chat_id)
            .field("api_base_url", &self.api_base_url)
            .finish()
    }
}

fn validate_timeout(timeout_ms: u64) -> CoreResult<()> {
    if timeout_ms == 0 || timeout_ms > 120_000 {
        return Err(CoreError::invalid("timeoutMs must be in (0, 120000]"));
    }
    Ok(())
}

impl TelegramBotSender {
    pub fn new(
        bot_token: &str,
        chat_id: &str,
        api_base_url: Option<&str>,
        timeout_ms: u64,
        http: Arc<dyn HttpTransport>,
    ) -> CoreResult<Self> {
        let token = bot_token.trim();
        let valid_token = token
            .split_once(':')
            .map(|(a, b)| {
                !a.is_empty()
                    && a.chars().all(|c| c.is_ascii_digit())
                    && b.len() >= 8
                    && b.chars()
                        .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
            })
            .unwrap_or(false);
        if !valid_token || token.len() > 256 {
            return Err(CoreError::Config(
                "TelegramBotSender: invalid botToken format".to_string(),
            ));
        }
        let chat_id = chat_id.trim();
        if chat_id.is_empty()
            || chat_id.len() > 128
            || chat_id.chars().any(|c| c.is_whitespace() || c.is_control())
        {
            return Err(CoreError::Config(
                "TelegramBotSender: invalid chatId".to_string(),
            ));
        }
        let base_raw = api_base_url.unwrap_or("https://api.telegram.org");
        let base = validate_https_url(base_raw.trim(), "telegram apiBaseUrl", true)?;
        let api_base_url = base.as_str().trim_end_matches('/').to_string();
        validate_timeout(timeout_ms)?;
        Ok(Self {
            bot_token: token.to_string(),
            chat_id: chat_id.to_string(),
            api_base_url,
            timeout_ms,
            http,
        })
    }
}

#[async_trait]
impl AlertSender for TelegramBotSender {
    async fn send(&self, alert: &AlertEvent) -> CoreResult<()> {
        let url = format!("{}/bot{}/sendMessage", self.api_base_url, self.bot_token);
        let body = serde_json::to_vec(&json!({
            "chat_id": self.chat_id,
            "text": format_alert_text(alert),
            "disable_web_page_preview": true
        }))?;
        let req = HttpRequest::post_json(url, body, self.timeout_ms, 1_000_000);
        let resp = self.http.send(req).await.map_err(|e| {
            let msg = redact_secret(&e.to_string(), &self.bot_token);
            let msg = truncate_chars(&redact_urls_in_text(&msg), 300);
            CoreError::Http(format!("Telegram alert failed: {msg}"))
        })?;
        if resp.status < 200 || resp.status >= 300 {
            return Err(CoreError::Http(format!(
                "Telegram alert: HTTP status {}",
                resp.status
            )));
        }
        Ok(())
    }
}

pub struct WebhookSender {
    webhook_url: String,
    bearer_token: Option<String>,
    timeout_ms: u64,
    http: Arc<dyn HttpTransport>,
}

impl fmt::Debug for WebhookSender {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WebhookSender")
            .field("webhook_url", &redact_url_for_log(&self.webhook_url))
            .field("bearer_token", &self.bearer_token.as_ref().map(|_| "<redacted>"))
            .finish()
    }
}

impl WebhookSender {
    pub fn new(
        webhook_url: &str,
        bearer_token: Option<String>,
        timeout_ms: u64,
        http: Arc<dyn HttpTransport>,
    ) -> CoreResult<Self> {
        let url = validate_https_url(webhook_url.trim(), "webhookUrl", true)?;
        let webhook_url = url.as_str().to_string();
        if let Some(t) = &bearer_token {
            if t.len() > 4096 || t.chars().any(|c| c.is_control()) {
                return Err(CoreError::Config(
                    "WebhookSender: invalid bearerToken".to_string(),
                ));
            }
        }
        validate_timeout(timeout_ms)?;
        Ok(Self {
            webhook_url,
            bearer_token,
            timeout_ms,
            http,
        })
    }
}

#[async_trait]
impl AlertSender for WebhookSender {
    async fn send(&self, alert: &AlertEvent) -> CoreResult<()> {
        let body = serde_json::to_vec(alert)?;
        let mut req =
            HttpRequest::post_json(self.webhook_url.clone(), body, self.timeout_ms, 1_000_000);
        if let Some(token) = &self.bearer_token {
            if !token.is_empty() {
                req = req.header("authorization", format!("Bearer {token}"));
            }
        }
        let resp = self.http.send(req).await.map_err(|e| {
            let mut msg = redact_secret(&e.to_string(), &self.webhook_url);
            if let Some(t) = &self.bearer_token {
                msg = redact_secret(&msg, t);
            }
            let msg = truncate_chars(&redact_urls_in_text(&msg), 300);
            CoreError::Http(format!("Webhook alert failed: {msg}"))
        })?;
        if resp.status < 200 || resp.status >= 300 {
            return Err(CoreError::Http(format!(
                "Webhook alert: HTTP status {}",
                resp.status
            )));
        }
        Ok(())
    }
}

pub struct MultiSender {
    senders: Vec<Arc<dyn AlertSender>>,
}

impl MultiSender {
    pub fn new(senders: Vec<Arc<dyn AlertSender>>) -> Self {
        Self { senders }
    }
}

#[async_trait]
impl AlertSender for MultiSender {
    async fn send(&self, alert: &AlertEvent) -> CoreResult<()> {
        let futures = self.senders.iter().map(|s| s.send(alert));
        let settled = futures::future::join_all(futures).await;
        if settled.iter().any(|r| r.is_ok()) {
            return Ok(());
        }
        let first_err = settled
            .into_iter()
            .find_map(|r| r.err())
            .map(|e| e.to_string())
            .unwrap_or_else(|| "All alert senders failed".to_string());
        Err(CoreError::Http(first_err))
    }
}

pub fn validate_alert_env(env: &EnvMap) -> CoreResult<()> {
    parse_integer_env(env, "ALERT_COOLDOWN_SEC", 300, 0, 86_400)?;
    parse_integer_env(env, "ALERT_TIMEOUT_MS", 5_000, 100, 120_000)?;
    let bot_token = env
        .get("TELEGRAM_BOT_TOKEN")
        .map(|s| s.trim())
        .unwrap_or("");
    let chat_id = env.get("TELEGRAM_CHAT_ID").map(|s| s.trim()).unwrap_or("");
    if !bot_token.is_empty() || !chat_id.is_empty() {
        if bot_token.is_empty() || chat_id.is_empty() {
            return Err(CoreError::Config(
                "TELEGRAM_BOT_TOKEN and TELEGRAM_CHAT_ID must both be set (or both unset)"
                    .to_string(),
            ));
        }
        let api_base = optional_env(env, "TELEGRAM_API_BASE_URL", "https://api.telegram.org")?;
        // Validate token/chat/base URL format without network.
        let _ = validate_https_url(&api_base, "TELEGRAM_API_BASE_URL", true)?;
        let valid_token = bot_token
            .split_once(':')
            .map(|(a, b)| {
                !a.is_empty()
                    && a.chars().all(|c| c.is_ascii_digit())
                    && b.len() >= 8
                    && b.chars()
                        .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
            })
            .unwrap_or(false);
        if !valid_token || bot_token.len() > 256 {
            return Err(CoreError::Config(
                "TelegramBotSender: invalid botToken format".to_string(),
            ));
        }
        if chat_id.len() > 128 || chat_id.chars().any(|c| c.is_whitespace() || c.is_control()) {
            return Err(CoreError::Config(
                "TelegramBotSender: invalid chatId".to_string(),
            ));
        }
    }
    let webhook = env.get("ALERT_WEBHOOK_URL").map(|s| s.trim()).unwrap_or("");
    if !webhook.is_empty() {
        let _ = validate_https_url(webhook, "ALERT_WEBHOOK_URL", true)?;
    }
    Ok(())
}

pub fn create_alert_dispatcher_from_env(
    env: &EnvMap,
    http: Arc<dyn HttpTransport>,
) -> CoreResult<Option<Arc<AlertDispatcher>>> {
    validate_alert_env(env)?;
    let cooldown_sec = parse_integer_env(env, "ALERT_COOLDOWN_SEC", 300, 0, 86_400)? as u64;
    let timeout_ms = parse_integer_env(env, "ALERT_TIMEOUT_MS", 5_000, 100, 120_000)? as u64;
    let mut senders: Vec<Arc<dyn AlertSender>> = Vec::new();
    let bot_token = env
        .get("TELEGRAM_BOT_TOKEN")
        .map(|s| s.trim())
        .unwrap_or("");
    let chat_id = env.get("TELEGRAM_CHAT_ID").map(|s| s.trim()).unwrap_or("");
    if !bot_token.is_empty() || !chat_id.is_empty() {
        if bot_token.is_empty() || chat_id.is_empty() {
            return Err(CoreError::Config(
                "TELEGRAM_BOT_TOKEN and TELEGRAM_CHAT_ID must both be set (or both unset)"
                    .to_string(),
            ));
        }
        let api_base = optional_env(env, "TELEGRAM_API_BASE_URL", "https://api.telegram.org")?;
        senders.push(Arc::new(TelegramBotSender::new(
            bot_token,
            chat_id,
            Some(&api_base),
            timeout_ms,
            http.clone(),
        )?));
    }
    let webhook = env.get("ALERT_WEBHOOK_URL").map(|s| s.trim()).unwrap_or("");
    if !webhook.is_empty() {
        let bearer = env
            .get("ALERT_WEBHOOK_BEARER_TOKEN")
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        senders.push(Arc::new(WebhookSender::new(
            webhook,
            bearer,
            timeout_ms,
            http.clone(),
        )?));
    }
    if senders.is_empty() {
        return Ok(None);
    }
    let sender: Arc<dyn AlertSender> = if senders.len() == 1 {
        senders.remove(0)
    } else {
        Arc::new(MultiSender::new(senders))
    };
    Ok(Some(Arc::new(AlertDispatcher::new(sender, cooldown_sec)?)))
}

// ============================================================================
// Operational alert derivation
// ============================================================================

#[derive(Clone, Debug)]
pub struct MarketAlertSnapshot {
    pub market_id: u32,
    pub name: String,
    pub paused: bool,
    pub halted_insolvent: bool,
    pub bad_debt_socialized: u128,
    pub cb_triggered: bool,
    pub cb_utilization_pct: Option<f64>,
    pub quarantined_count: u64,
    pub quarantine_amount_loan: u128,
    pub oracle_age_sec: i64,
    pub max_oracle_age_sec: u64,
}

#[derive(Clone, Debug)]
pub struct GasAlertSnapshot {
    pub account: String,
    pub gas_reserve_nano: u128,
    pub min_gas_reserve_nano: u128,
}

#[derive(Clone, Debug)]
pub struct OperationalSnapshot {
    pub now_ts: u64,
    pub markets: Vec<MarketAlertSnapshot>,
    pub gas: Vec<GasAlertSnapshot>,
}

pub fn format_nano_ton(nano: u128) -> String {
    let whole = nano / 1_000_000_000;
    let frac = format!("{:09}", nano % 1_000_000_000);
    let trimmed = frac.trim_end_matches('0');
    if trimmed.is_empty() {
        format!("{whole} TON")
    } else {
        format!("{whole}.{trimmed} TON")
    }
}

pub fn derive_operational_alerts(snapshot: &OperationalSnapshot) -> CoreResult<Vec<AlertEvent>> {
    let now_ts = snapshot.now_ts;
    let mut alerts = Vec::new();
    for m in &snapshot.markets {
        if m.cb_triggered {
            let pct = match m.cb_utilization_pct {
                Some(p) if p.is_finite() => format!(" ({p:.1}% of threshold)"),
                _ => String::new(),
            };
            let mut details = BTreeMap::new();
            details.insert(
                "cbUtilizationPct".to_string(),
                match m.cb_utilization_pct {
                    Some(p) if p.is_finite() => json!(p),
                    _ => Value::Null,
                },
            );
            alerts.push(AlertEvent {
                key: format!("cb-trip:{}", m.market_id),
                kind: AlertKind::CircuitBreakerTripped,
                severity: AlertSeverity::Critical,
                message: format!(
                    "{} EWMA circuit breaker triggered{}. Borrows & large withdrawals blocked.",
                    m.name, pct
                ),
                timestamp: now_ts,
                market_id: Some(m.market_id),
                details: Some(details),
            });
        }
        if m.quarantined_count > 0 {
            let mut details = BTreeMap::new();
            details.insert("quarantinedCount".to_string(), json!(m.quarantined_count));
            details.insert(
                "quarantineAmountLoan".to_string(),
                json!(m.quarantine_amount_loan.to_string()),
            );
            alerts.push(AlertEvent {
                key: format!("quarantine:{}", m.market_id),
                kind: AlertKind::QuarantineActive,
                severity: AlertSeverity::Warning,
                message: format!(
                    "{} has {} quarantined 2PC op(s) ({} loan units). Guardian reconciliation required.",
                    m.name, m.quarantined_count, m.quarantine_amount_loan
                ),
                timestamp: now_ts,
                market_id: Some(m.market_id),
                details: Some(details),
            });
        }
        let oracle_invalid = m.oracle_age_sec < 0;
        if oracle_invalid || m.oracle_age_sec as u64 > m.max_oracle_age_sec {
            let severity = if oracle_invalid
                || (m.oracle_age_sec as u64) > m.max_oracle_age_sec.saturating_mul(2)
            {
                AlertSeverity::Critical
            } else {
                AlertSeverity::Warning
            };
            let age_text = if oracle_invalid {
                "invalid".to_string()
            } else {
                format!("{}s", m.oracle_age_sec)
            };
            let mut details = BTreeMap::new();
            details.insert("oracleAgeSec".to_string(), json!(m.oracle_age_sec));
            details.insert("maxOracleAgeSec".to_string(), json!(m.max_oracle_age_sec));
            alerts.push(AlertEvent {
                key: format!("oracle-stale:{}", m.market_id),
                kind: AlertKind::OracleEpochStale,
                severity,
                message: format!(
                    "{} oracle epoch is stale (age {}, max {}s).",
                    m.name, age_text, m.max_oracle_age_sec
                ),
                timestamp: now_ts,
                market_id: Some(m.market_id),
                details: Some(details),
            });
        }
        if m.bad_debt_socialized > 0 {
            let mut details = BTreeMap::new();
            details.insert(
                "badDebtSocialized".to_string(),
                json!(m.bad_debt_socialized.to_string()),
            );
            alerts.push(AlertEvent {
                key: format!("bad-debt:{}", m.market_id),
                kind: AlertKind::BadDebtSocialized,
                severity: AlertSeverity::Critical,
                message: format!(
                    "{} bad debt socialized: {} loan units (Tier 1 R_reserve / Tier 2 S_total).",
                    m.name, m.bad_debt_socialized
                ),
                timestamp: now_ts,
                market_id: Some(m.market_id),
                details: Some(details),
            });
        }
        if m.paused {
            alerts.push(AlertEvent {
                key: format!("paused:{}", m.market_id),
                kind: AlertKind::MarketPaused,
                severity: AlertSeverity::Warning,
                message: format!(
                    "{} is paused. Supply/Borrow/Withdraw blocked; Repay/Liquidate remain open.",
                    m.name
                ),
                timestamp: now_ts,
                market_id: Some(m.market_id),
                details: None,
            });
        }
        if m.halted_insolvent {
            alerts.push(AlertEvent {
                key: format!("insolvent:{}", m.market_id),
                kind: AlertKind::MarketHaltedInsolvent,
                severity: AlertSeverity::Critical,
                message: format!(
                    "{} is halted insolvent (S_total exhausted by bad debt socialization).",
                    m.name
                ),
                timestamp: now_ts,
                market_id: Some(m.market_id),
                details: None,
            });
        }
    }
    for g in &snapshot.gas {
        if g.gas_reserve_nano < g.min_gas_reserve_nano {
            let severity = if g.gas_reserve_nano == 0 {
                AlertSeverity::Critical
            } else {
                AlertSeverity::Warning
            };
            let mut details = BTreeMap::new();
            details.insert(
                "gasReserveNano".to_string(),
                json!(g.gas_reserve_nano.to_string()),
            );
            details.insert(
                "minGasReserveNano".to_string(),
                json!(g.min_gas_reserve_nano.to_string()),
            );
            alerts.push(AlertEvent {
                key: format!("gas:{}", g.account),
                kind: AlertKind::LowTonGasReserve,
                severity,
                message: format!(
                    "{} TON gas reserve is {} (below minimum {}).",
                    g.account,
                    format_nano_ton(g.gas_reserve_nano),
                    format_nano_ton(g.min_gas_reserve_nano)
                ),
                timestamp: now_ts,
                market_id: None,
                details: Some(details),
            });
        }
    }
    Ok(alerts)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::http::{HttpRequest, HttpResponse};
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct MockSender {
        sent: Mutex<Vec<AlertEvent>>,
        fail_next: AtomicUsize,
    }

    impl MockSender {
        fn new() -> Self {
            Self {
                sent: Mutex::new(Vec::new()),
                fail_next: AtomicUsize::new(0),
            }
        }
    }

    #[async_trait]
    impl AlertSender for MockSender {
        async fn send(&self, alert: &AlertEvent) -> CoreResult<()> {
            if self.fail_next.load(Ordering::SeqCst) > 0 {
                self.fail_next.fetch_sub(1, Ordering::SeqCst);
                return Err(CoreError::Http("mock send failed".to_string()));
            }
            self.sent.lock().unwrap().push(alert.clone());
            Ok(())
        }
    }

    fn sample_alert(key: &str) -> AlertEvent {
        AlertEvent {
            key: key.to_string(),
            kind: AlertKind::CircuitBreakerTripped,
            severity: AlertSeverity::Critical,
            message: "test message".to_string(),
            timestamp: 1000,
            market_id: Some(0),
            details: None,
        }
    }

    #[tokio::test]
    async fn dispatcher_dedups_by_key_with_cooldown_and_retries_failures() {
        let sender = Arc::new(MockSender::new());
        let dispatcher = AlertDispatcher::new(sender.clone(), 300).unwrap();
        let alert = sample_alert("cb-trip:0");
        let r1 = dispatcher.dispatch(&alert, Some(1000)).await.unwrap();
        assert_eq!(r1.status, DispatchStatus::Sent);
        let r2 = dispatcher.dispatch(&alert, Some(1100)).await.unwrap();
        assert_eq!(r2.status, DispatchStatus::Suppressed);
        assert_eq!(r2.retry_after_sec, Some(200));
        // Different key is not suppressed.
        let r_other = dispatcher
            .dispatch(&sample_alert("cb-trip:1"), Some(1100))
            .await
            .unwrap();
        assert_eq!(r_other.status, DispatchStatus::Sent);
        // After cooldown it sends again.
        let r3 = dispatcher.dispatch(&alert, Some(1300)).await.unwrap();
        assert_eq!(r3.status, DispatchStatus::Sent);
        assert_eq!(sender.sent.lock().unwrap().len(), 3);
        assert_eq!(dispatcher.export_cooldowns().get("cb-trip:0"), Some(&1300));
        // Failure does not advance cooldown.
        sender.fail_next.store(1, Ordering::SeqCst);
        let r_fail = dispatcher
            .dispatch(&sample_alert("bad-debt:2"), Some(2000))
            .await
            .unwrap();
        assert_eq!(r_fail.status, DispatchStatus::Failed);
        assert!(r_fail.error.is_some());
        let r_retry = dispatcher
            .dispatch(&sample_alert("bad-debt:2"), Some(2001))
            .await
            .unwrap();
        assert_eq!(r_retry.status, DispatchStatus::Sent);
        let exported = dispatcher.export_cooldowns();
        assert_eq!(exported.get("bad-debt:2"), Some(&2001));
        // Old cooldown entries were pruned once expired.
        assert!(!exported.contains_key("cb-trip:0"));
    }

    #[tokio::test]
    async fn dispatcher_batch_counts_and_cooldown_map_bounded() {
        let sender = Arc::new(MockSender::new());
        let dispatcher = AlertDispatcher::new(sender.clone(), 60)
            .unwrap()
            .with_max_keys(2);
        let alerts = vec![sample_alert("a"), sample_alert("b"), sample_alert("c")];
        let batch = dispatcher.dispatch_many(&alerts, Some(100)).await.unwrap();
        assert_eq!(batch.sent, 3);
        assert_eq!(batch.suppressed, 0);
        // max_keys=2 means the oldest entry was pruned; keys map bounded.
        assert!(dispatcher.export_cooldowns().len() <= 2);
        // Re-dispatch of pruned key 'a' at same time sends again because map bounded.
        let r = dispatcher
            .dispatch(&sample_alert("a"), Some(101))
            .await
            .unwrap();
        assert_eq!(r.status, DispatchStatus::Sent);
    }

    #[test]
    fn derives_all_operational_alert_kinds_with_stable_keys() {
        let snap = OperationalSnapshot {
            now_ts: 1_700_000_000,
            markets: vec![MarketAlertSnapshot {
                market_id: 0,
                name: "TON / USDT".to_string(),
                paused: true,
                halted_insolvent: true,
                bad_debt_socialized: 123,
                cb_triggered: true,
                cb_utilization_pct: Some(105.0),
                quarantined_count: 2,
                quarantine_amount_loan: 500,
                oracle_age_sec: 250,
                max_oracle_age_sec: 120,
            }],
            gas: vec![GasAlertSnapshot {
                account: "pool-0".to_string(),
                gas_reserve_nano: 100_000_000,
                min_gas_reserve_nano: 500_000_000,
            }],
        };
        let alerts = derive_operational_alerts(&snap).unwrap();
        let keys: Vec<&str> = alerts.iter().map(|a| a.key.as_str()).collect();
        assert_eq!(
            keys,
            vec![
                "cb-trip:0",
                "quarantine:0",
                "oracle-stale:0",
                "bad-debt:0",
                "paused:0",
                "insolvent:0",
                "gas:pool-0"
            ]
        );
        let stale = alerts.iter().find(|a| a.key == "oracle-stale:0").unwrap();
        assert_eq!(stale.severity, AlertSeverity::Critical); // > 2*max
        let gas = alerts.iter().find(|a| a.key == "gas:pool-0").unwrap();
        assert!(gas.message.contains("0.1 TON"));
        assert!(gas.message.contains("0.5 TON"));
        assert_eq!(format_nano_ton(0), "0 TON");
        assert_eq!(format_nano_ton(1_500_000_000), "1.5 TON");
        // Healthy snapshot yields no alerts.
        let healthy = OperationalSnapshot {
            now_ts: 1,
            markets: vec![MarketAlertSnapshot {
                market_id: 1,
                name: "tsTON / USDT".to_string(),
                paused: false,
                halted_insolvent: false,
                bad_debt_socialized: 0,
                cb_triggered: false,
                cb_utilization_pct: Some(10.0),
                quarantined_count: 0,
                quarantine_amount_loan: 0,
                oracle_age_sec: 10,
                max_oracle_age_sec: 120,
            }],
            gas: vec![],
        };
        assert!(derive_operational_alerts(&healthy).unwrap().is_empty());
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
                return Ok(HttpResponse {
                    status: 200,
                    body: b"{\"ok\":true}".to_vec(),
                    headers: Vec::new(),
                });
            }
            Ok(responses.remove(0))
        }
    }

    #[tokio::test]
    async fn telegram_and_webhook_senders_format_requests_and_redact_secrets() {
        let http = Arc::new(MockHttp::default());
        let token = "123456:ABCDEF_secret-token";
        let telegram = TelegramBotSender::new(token, "-100123", None, 5_000, http.clone()).unwrap();
        let dbg = format!("{telegram:?}");
        assert!(!dbg.contains(token));
        let alert = sample_alert("quarantine:0");
        telegram.send(&alert).await.unwrap();
        {
            let reqs = http.requests.lock().unwrap();
            assert_eq!(reqs.len(), 1);
            assert!(reqs[0]
                .url
                .starts_with("https://api.telegram.org/bot123456:"));
            assert!(reqs[0].url.ends_with("/sendMessage"));
            let body: Value = serde_json::from_slice(reqs[0].body.as_ref().unwrap()).unwrap();
            assert_eq!(body["chat_id"], "-100123");
            assert!(body["text"].as_str().unwrap().contains("AEGIS CRITICAL"));
            assert_eq!(body["disable_web_page_preview"], true);
        }
        // Failure error must not leak the bot token.
        *http.responses.lock().unwrap() = vec![HttpResponse {
            status: 500,
            body: Vec::new(),
            headers: Vec::new(),
        }];
        let err = telegram.send(&alert).await.unwrap_err();
        assert!(!err.to_string().contains(token));

        let webhook = WebhookSender::new(
            "https://hooks.example.com/aegis",
            Some("bearer-secret".to_string()),
            5_000,
            http.clone(),
        )
        .unwrap();
        webhook.send(&alert).await.unwrap();
        let reqs = http.requests.lock().unwrap();
        let req = reqs.last().unwrap();
        assert_eq!(req.url, "https://hooks.example.com/aegis");
        assert!(req
            .headers
            .iter()
            .any(|(k, v)| k == "authorization" && v == "Bearer bearer-secret"));
        let body: Value = serde_json::from_slice(req.body.as_ref().unwrap()).unwrap();
        assert_eq!(body["key"], "quarantine:0");
        assert_eq!(body["kind"], "CIRCUIT_BREAKER_TRIPPED");
        assert_eq!(body["severity"], "critical");

        assert!(TelegramBotSender::new("bad token", "chat", None, 5_000, http.clone()).is_err());
        assert!(TelegramBotSender::new(token, "bad chat", None, 5_000, http.clone()).is_err());
        assert!(
            WebhookSender::new("http://hooks.example.com/x", None, 5_000, http.clone()).is_err()
        );
        assert!(
            WebhookSender::new("https://u:p@hooks.example.com/x", None, 5_000, http.clone())
                .is_err()
        );
    }

    #[test]
    fn alert_env_validation_and_factory() {
        let mut env = EnvMap::new();
        env.insert("ALERT_COOLDOWN_SEC".to_string(), "120".to_string());
        env.insert(
            "TELEGRAM_BOT_TOKEN".to_string(),
            "123456:ABCDEF_gh".to_string(),
        );
        env.insert("TELEGRAM_CHAT_ID".to_string(), "-1001".to_string());
        assert!(validate_alert_env(&env).is_ok());
        let http: Arc<dyn HttpTransport> = Arc::new(MockHttp::default());
        let dispatcher = create_alert_dispatcher_from_env(&env, http)
            .unwrap()
            .unwrap();
        assert_eq!(dispatcher.export_cooldowns().len(), 0);
        // Partial Telegram config rejected without echoing token.
        let mut bad = EnvMap::new();
        bad.insert(
            "TELEGRAM_BOT_TOKEN".to_string(),
            "123456:ABCDEF_gh".to_string(),
        );
        let err = validate_alert_env(&bad).unwrap_err();
        assert!(err.to_string().contains("TELEGRAM_CHAT_ID"));
        assert!(!err.to_string().contains("ABCDEF_gh"));
        // Both channels disabled => None dispatcher.
        let http2: Arc<dyn HttpTransport> = Arc::new(MockHttp::default());
        assert!(create_alert_dispatcher_from_env(&EnvMap::new(), http2)
            .unwrap()
            .is_none());
    }
    #[test]
    fn utf8_error_truncation_never_panics_and_cooldown_maps_stay_bounded() {
        let long = "é".repeat(500);
        let truncated = truncate_chars(&long, 300);
        assert!(truncated.chars().count() <= 301);
        assert!(truncated.ends_with('…'));

        struct UnicodeFailSender;
        #[async_trait]
        impl AlertSender for UnicodeFailSender {
            async fn send(&self, _alert: &AlertEvent) -> CoreResult<()> {
                Err(CoreError::Http(format!("失败{}", "💥".repeat(400))))
            }
        }
        // Exercise blocking dispatch outside async for error path formatting via
        // a tiny runtime; dispatch must not panic on multibyte truncation.
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let dispatcher = AlertDispatcher::new(Arc::new(UnicodeFailSender), 60)
            .unwrap()
            .with_max_keys(3);
        let res = rt
            .block_on(dispatcher.dispatch(&sample_alert("k"), Some(10)))
            .unwrap();
        assert_eq!(res.status, DispatchStatus::Failed);
        assert!(res.error.unwrap().chars().count() <= 301);

        // Restoring an oversized / hostile cooldown map is bounded and future
        // timestamps never underflow prune arithmetic.
        let mut big = BTreeMap::new();
        for i in 0..100u64 {
            big.insert(format!("key-{i}"), 1000 + i);
        }
        big.insert("future".to_string(), u64::MAX);
        big.insert("x".repeat(600), 500);
        dispatcher.restore_cooldowns(big);
        let exported = dispatcher.export_cooldowns();
        assert!(exported.len() <= 3);
        // SA-11: u64::MAX future timestamp is expired, never retained.
        assert!(!exported.contains_key("future"));
        assert!(!exported.keys().any(|k| k.len() > 512));
        // Time moving backwards must not panic or crash.
        let _ = dispatcher.dispatch(&sample_alert("k2"), Some(1));
    }

    #[tokio::test]
    async fn future_cooldown_timestamps_cannot_silence_critical_keys() {
        let sender = Arc::new(MockSender::new());
        let dispatcher = AlertDispatcher::new(sender.clone(), 300).unwrap();
        // A poisoned/forward-clock timestamp (u64::MAX or > now+300) must not
        // suppress dispatch even when present in the in-memory map.
        let mut initial = BTreeMap::new();
        initial.insert("cb-trip:0".to_string(), u64::MAX);
        initial.insert("cb-trip:1".to_string(), 1_000 + 301);
        let dispatcher = dispatcher.with_initial_cooldowns(initial);
        let r = dispatcher
            .dispatch(&sample_alert("cb-trip:0"), Some(1_000))
            .await
            .unwrap();
        assert_eq!(r.status, DispatchStatus::Sent);
        let r2 = dispatcher
            .dispatch(&sample_alert("cb-trip:1"), Some(1_000))
            .await
            .unwrap();
        assert_eq!(r2.status, DispatchStatus::Sent);
        // restore_cooldowns also drops u64::MAX and far-future timestamps.
        let mut restored = BTreeMap::new();
        restored.insert("cb-trip:2".to_string(), u64::MAX);
        restored.insert("cb-trip:3".to_string(), system_now_sec() + 10_000);
        dispatcher.restore_cooldowns(restored);
        let exported = dispatcher.export_cooldowns();
        assert!(!exported.contains_key("cb-trip:2"));
        assert!(!exported.contains_key("cb-trip:3"));
        let r3 = dispatcher
            .dispatch(&sample_alert("cb-trip:2"), Some(1_000))
            .await
            .unwrap();
        assert_eq!(r3.status, DispatchStatus::Sent);
        // Normal cooldown immediately after send still suppresses.
        let r4 = dispatcher
            .dispatch(&sample_alert("cb-trip:0"), Some(1_010))
            .await
            .unwrap();
        assert_eq!(r4.status, DispatchStatus::Suppressed);
        // Future timestamp within 300s clock-skew tolerance expires after skew.
        let r5 = dispatcher
            .dispatch(&sample_alert("cb-trip:0"), Some(1_310))
            .await
            .unwrap();
        assert_eq!(r5.status, DispatchStatus::Sent);
    }

    #[tokio::test]
    async fn webhook_debug_and_error_paths_redact_url_and_secrets() {
        struct FailHttp;
        #[async_trait]
        impl HttpTransport for FailHttp {
            async fn send(&self, request: HttpRequest) -> CoreResult<HttpResponse> {
                Err(CoreError::Http(format!(
                    "connect failed for {} authorization={}",
                    request.url, "Bearer super-secret-bearer"
                )))
            }
        }
        let webhook = WebhookSender::new(
            "https://hooks.example.com/services/T000/B000/very-secret-path?token=query-secret",
            Some("super-secret-bearer".to_string()),
            5_000,
            Arc::new(FailHttp),
        )
        .unwrap();
        let dbg = format!("{webhook:?}");
        for secret in [
            "very-secret-path",
            "query-secret",
            "super-secret-bearer",
        ] {
            assert!(!dbg.contains(secret), "debug leaked {secret}: {dbg}");
        }
        assert!(dbg.contains("hooks.example.com"));
        let err = webhook
            .send(&sample_alert("quarantine:0"))
            .await
            .unwrap_err()
            .to_string();
        for secret in [
            "very-secret-path",
            "query-secret",
            "super-secret-bearer",
        ] {
            assert!(!err.contains(secret), "error leaked {secret}: {err}");
        }
        assert!(!err.contains("hooks.example.com"), "{err}");
    }

}
