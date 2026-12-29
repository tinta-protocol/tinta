//! Strict sentinel environment configuration. Error messages never echo
//! secret values; all addresses are validated as Basechain (`wc = 0`, T-08).

use std::fmt;
use std::path::PathBuf;

use aegis_core::address::TonAddress;
use aegis_core::env::{
    optional_env, parse_boolean_env, parse_checkpoint_path_env, parse_healthcheck_path_env,
    parse_integer_env, parse_ton_to_nano_env, parse_u64_env, parse_wad_decimal_env,
    validate_path_env, EnvMap,
};
use aegis_core::error::{CoreError, CoreResult};
use aegis_core::math::WAD;
use aegis_core::ton::lite::TonNetwork;
use aegis_core::ton::rpc::{
    parse_daemon_rpc_env, TonRpcSource, DEFAULT_TON_ADNL_MAX_CONNECTIONS,
    DEFAULT_TON_ADNL_TIMEOUT_MS, MAX_TON_ADNL_MAX_CONNECTIONS, MAX_TON_ADNL_TIMEOUT_MS,
    MIN_TON_ADNL_MAX_CONNECTIONS, MIN_TON_ADNL_TIMEOUT_MS,
};

pub const DEFAULT_LST_DEPEG_BPS: u16 = 200; // 2%
pub const DEFAULT_STABLE_DEPEG_BPS: u16 = 100; // 1%
pub const DEFAULT_PRICE_JUMP_BPS: u16 = 1500; // 15% Moonwell-class anomaly
pub const DEFAULT_S_TOTAL_DROP_BPS: u16 = 500; // 5%
pub const DEFAULT_MAX_ORACLE_AGE_SEC: u64 = 120;
/// Maximum age used for `ORACLE_EPOCH_STALE` evaluation. Defaults to the
/// 120s feed-freshness threshold but can be raised (up to 7 days) for manual
/// testnet epochs that do not advance frequently.
pub const DEFAULT_ORACLE_STALE_MAX_AGE_SEC: u64 = DEFAULT_MAX_ORACLE_AGE_SEC;
pub const MAX_ORACLE_STALE_MAX_AGE_SEC: u64 = 604_800;
pub const DEFAULT_MAX_ESCROW_IN: u64 = 32;
pub const DEFAULT_MAX_ESCROW_OUT: u64 = 32;
pub const DEFAULT_GOV_PAGE_SIZE: usize = 50;
pub const DEFAULT_GOV_MAX_PAGES_PER_POLL: usize = 4;
pub const DEFAULT_POLL_INTERVAL_MS: u64 = 30_000;
pub const DEFAULT_INCIDENT_DIR: &str = "./data/incidents";
pub const DEFAULT_CHECKPOINT_PATH: &str = "./data/sentinel-state.json";
/// On-chain `MIN_STORAGE_RESERVE` (0.05 TON) used as the default 1:1 wTON
/// backing buffer.
pub const DEFAULT_MIN_WTON_RESERVE_NANO: u128 = 50_000_000;
/// Dynamic off-chain market ceiling: markets 0..=31 are supported.
pub const MAX_MARKET_COUNT: usize = 32;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PriceMode {
    File,
    Live,
    None,
}

#[derive(Clone)]
pub struct SentinelConfig {
    pub checkpoint_path: PathBuf,
    pub incident_dir: PathBuf,
    pub poll_interval_ms: u64,
    pub max_consecutive_errors: u32,
    pub healthcheck_path: Option<PathBuf>,
    pub rpc_endpoint: Option<String>,
    pub rpc_api_key: Option<String>,
    pub rpc_fallback_endpoints: Vec<String>,
    pub ton_rpc_source: TonRpcSource,
    pub ton_network: TonNetwork,
    pub ton_liteserver_config_path: Option<PathBuf>,
    pub ton_adnl_max_connections: usize,
    pub ton_adnl_timeout_ms: u64,
    /// Dynamic marketId-indexed static pools (0..=31).
    pub pool_addresses: Vec<Option<TonAddress>>,
    pub protocol_registry_address: Option<TonAddress>,
    pub guardian_timelock_address: Option<TonAddress>,
    pub wton_master_address: Option<TonAddress>,
    pub network_id: i32,
    pub max_oracle_age_sec: u64,
    pub oracle_stale_max_age_sec: u64,
    pub allow_stale_oracle: bool,
    pub allow_log_only_alerts: bool,
    pub max_lst_depeg_bps: u16,
    pub max_stable_depeg_bps: u16,
    pub max_price_jump_bps: u16,
    pub max_s_total_drop_bps: u16,
    pub max_escrow_in: u64,
    pub max_escrow_out: u64,
    pub min_wton_reserve_nano: u128,
    /// When true (`TSTON_TON_ANCHOR=auto`), prefer Market 2 SecurityGuards
    /// anchors or bootstrap from the first healthy observed tsTON/TON ratio.
    pub lst_anchor_auto: bool,
    pub lst_anchor_ratio_wad: u128,
    pub stable_anchor_wad: u128,
    pub price_feed_file: Option<PathBuf>,
    pub price_mode: PriceMode,
    pub gov_page_size: usize,
    pub gov_max_pages_per_poll: usize,
}

impl fmt::Debug for SentinelConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SentinelConfig")
            .field("checkpoint_path", &self.checkpoint_path)
            .field("incident_dir", &self.incident_dir)
            .field("poll_interval_ms", &self.poll_interval_ms)
            .field("max_consecutive_errors", &self.max_consecutive_errors)
            .field("rpc_endpoint", &self.rpc_endpoint)
            .field("rpc_fallback_endpoints", &self.rpc_fallback_endpoints)
            .field("ton_rpc_source", &self.ton_rpc_source)
            .field("ton_network", &self.ton_network)
            .field(
                "ton_liteserver_config_path",
                &self.ton_liteserver_config_path,
            )
            .field("ton_adnl_max_connections", &self.ton_adnl_max_connections)
            .field("ton_adnl_timeout_ms", &self.ton_adnl_timeout_ms)
            .field("pool_addresses", &self.pool_addresses)
            .field(
                "protocol_registry_address",
                &self.protocol_registry_address,
            )
            .field(
                "guardian_timelock_address",
                &self.guardian_timelock_address,
            )
            .field("wton_master_address", &self.wton_master_address)
            .field("network_id", &self.network_id)
            .field("max_oracle_age_sec", &self.max_oracle_age_sec)
            .field("oracle_stale_max_age_sec", &self.oracle_stale_max_age_sec)
            .field("allow_stale_oracle", &self.allow_stale_oracle)
            .field("allow_log_only_alerts", &self.allow_log_only_alerts)
            .field("max_lst_depeg_bps", &self.max_lst_depeg_bps)
            .field("max_stable_depeg_bps", &self.max_stable_depeg_bps)
            .field("max_price_jump_bps", &self.max_price_jump_bps)
            .field("max_s_total_drop_bps", &self.max_s_total_drop_bps)
            .field(
                "rpc_api_key",
                &self.rpc_api_key.as_ref().map(|_| "<redacted>"),
            )
            .finish_non_exhaustive()
    }
}

impl SentinelConfig {
    pub fn validate(&self) -> CoreResult<()> {
        if self.poll_interval_ms < 100 || self.poll_interval_ms > 3_600_000 {
            return Err(CoreError::config(
                "SENTINEL_POLL_INTERVAL_MS must be in [100, 3600000]",
            ));
        }
        if self.max_consecutive_errors == 0 || self.max_consecutive_errors > 1_000 {
            return Err(CoreError::config(
                "MAX_CONSECUTIVE_ERRORS must be in [1, 1000]",
            ));
        }
        if self.checkpoint_path.as_os_str().is_empty() {
            return Err(CoreError::config("CHECKPOINT_PATH must not be empty"));
        }
        if self.incident_dir.as_os_str().is_empty() {
            return Err(CoreError::config("SENTINEL_INCIDENT_DIR must not be empty"));
        }
        if self.max_oracle_age_sec == 0 || self.max_oracle_age_sec > 86_400 {
            return Err(CoreError::config(
                "MAX_ORACLE_AGE_SEC must be in [1, 86400]",
            ));
        }
        if self.oracle_stale_max_age_sec == 0
            || self.oracle_stale_max_age_sec > MAX_ORACLE_STALE_MAX_AGE_SEC
        {
            return Err(CoreError::config(format!(
                "SENTINEL_ORACLE_STALE_MAX_AGE_SEC must be in [1, {MAX_ORACLE_STALE_MAX_AGE_SEC}]"
            )));
        }
        if !self.has_any_monitored_target() {
            return Err(CoreError::config(
                "No monitored targets configured: set POOL_ADDRESS_MARKET_0..2 (or legacy POOL_ADDRESS), PROTOCOL_REGISTRY_ADDRESS, GUARDIAN_TIMELOCK_ADDRESS, or WTON_MASTER_ADDRESS",
            ));
        }
        if !self.lst_anchor_auto && self.lst_anchor_ratio_wad == 0 {
            return Err(CoreError::config("TSTON_TON_ANCHOR must be > 0"));
        }
        if self.stable_anchor_wad == 0 {
            return Err(CoreError::config("USDT_USD_ANCHOR must be > 0"));
        }
        if self.gov_page_size == 0 || self.gov_page_size > 256 {
            return Err(CoreError::config(
                "SENTINEL_GOV_PAGE_SIZE must be in [1, 256]",
            ));
        }
        if self.gov_max_pages_per_poll == 0 || self.gov_max_pages_per_poll > 64 {
            return Err(CoreError::config(
                "SENTINEL_GOV_MAX_PAGES_PER_POLL must be in [1, 64]",
            ));
        }
        if self.ton_adnl_max_connections < MIN_TON_ADNL_MAX_CONNECTIONS
            || self.ton_adnl_max_connections > MAX_TON_ADNL_MAX_CONNECTIONS
        {
            return Err(CoreError::config(format!(
                "TON_ADNL_MAX_CONNECTIONS must be in [{MIN_TON_ADNL_MAX_CONNECTIONS}, {MAX_TON_ADNL_MAX_CONNECTIONS}]"
            )));
        }
        if self.ton_adnl_timeout_ms < MIN_TON_ADNL_TIMEOUT_MS
            || self.ton_adnl_timeout_ms > MAX_TON_ADNL_TIMEOUT_MS
        {
            return Err(CoreError::config(format!(
                "TON_ADNL_TIMEOUT_MS must be in [{MIN_TON_ADNL_TIMEOUT_MS}, {MAX_TON_ADNL_TIMEOUT_MS}]"
            )));
        }
        for (i, slot) in self.pool_addresses.iter().enumerate() {
            if let Some(a) = slot {
                if !a.is_basechain() {
                    return Err(CoreError::Address(format!(
                        "pool address for market {i} must be Basechain (wc=0)"
                    )));
                }
            }
        }
        if let Some(a) = &self.protocol_registry_address {
            if !a.is_basechain() {
                return Err(CoreError::Address(
                    "PROTOCOL_REGISTRY_ADDRESS must be Basechain (wc=0)".to_string(),
                ));
            }
        }
        if let Some(a) = &self.guardian_timelock_address {
            if !a.is_basechain() {
                return Err(CoreError::Address(
                    "GUARDIAN_TIMELOCK_ADDRESS must be Basechain (wc=0)".to_string(),
                ));
            }
        }
        if let Some(a) = &self.wton_master_address {
            if !a.is_basechain() {
                return Err(CoreError::Address(
                    "WTON_MASTER_ADDRESS must be Basechain (wc=0)".to_string(),
                ));
            }
        }
        if self.price_mode == PriceMode::File && self.price_feed_file.is_none() {
            return Err(CoreError::config(
                "SENTINEL_PRICE_MODE=file requires SENTINEL_PRICE_FEEDS_FILE or ORACLE_BUNDLE_PATH",
            ));
        }
        Ok(())
    }

    pub fn has_static_pools(&self) -> bool {
        self.pool_addresses.iter().any(|p| p.is_some())
    }

    pub fn has_any_monitored_target(&self) -> bool {
        self.has_static_pools()
            || self.protocol_registry_address.is_some()
            || self.guardian_timelock_address.is_some()
            || self.wton_master_address.is_some()
    }

    pub fn static_pools(&self) -> Vec<(u16, TonAddress)> {
        let mut out = Vec::new();
        for (i, slot) in self.pool_addresses.iter().enumerate() {
            if let Some(a) = slot {
                out.push((i as u16, *a));
            }
        }
        out
    }
}

fn optional_basechain_env(env: &EnvMap, name: &str) -> CoreResult<Option<TonAddress>> {
    let raw = env
        .get(name)
        .map(|s| s.trim().to_string())
        .unwrap_or_default();
    if raw.is_empty() {
        return Ok(None);
    }
    let addr = TonAddress::parse_basechain(&raw)
        .map_err(|e| CoreError::Config(format!("Environment variable {name}: {e}")))?;
    Ok(Some(addr))
}

fn optional_path(env: &EnvMap, names: &[&str]) -> CoreResult<Option<PathBuf>> {
    for name in names {
        let raw = env
            .get(*name)
            .map(|s| s.trim().to_string())
            .unwrap_or_default();
        if raw.is_empty() {
            continue;
        }
        return Ok(Some(PathBuf::from(validate_path_env(&raw, name)?)));
    }
    Ok(None)
}

fn parse_bps_env(
    env: &EnvMap,
    name: &str,
    fallback: u16,
    max_bps: u16,
) -> CoreResult<u16> {
    let v = parse_u64_env(env, name, fallback as u64, 0, max_bps as u64)?;
    Ok(v as u16)
}

pub fn load_sentinel_config(env: &EnvMap) -> CoreResult<SentinelConfig> {
    let checkpoint_path = PathBuf::from(parse_checkpoint_path_env(
        env,
        DEFAULT_CHECKPOINT_PATH,
    )?);
    let incident_dir_raw = optional_env(env, "SENTINEL_INCIDENT_DIR", DEFAULT_INCIDENT_DIR)?;
    let incident_dir = PathBuf::from(validate_path_env(
        &incident_dir_raw,
        "SENTINEL_INCIDENT_DIR",
    )?);
    let healthcheck_path = parse_healthcheck_path_env(env)?.map(PathBuf::from);

    let poll_interval_ms = {
        let primary_set = env
            .get("SENTINEL_POLL_INTERVAL_MS")
            .map(|s| !s.trim().is_empty())
            .unwrap_or(false);
        if primary_set {
            parse_u64_env(
                env,
                "SENTINEL_POLL_INTERVAL_MS",
                DEFAULT_POLL_INTERVAL_MS,
                100,
                3_600_000,
            )?
        } else {
            parse_u64_env(
                env,
                "POLL_INTERVAL_MS",
                DEFAULT_POLL_INTERVAL_MS,
                100,
                3_600_000,
            )?
        }
    };
    let max_consecutive_errors = parse_u64_env(env, "MAX_CONSECUTIVE_ERRORS", 10, 1, 1_000)? as u32;
    let max_oracle_age_sec = parse_u64_env(
        env,
        "MAX_ORACLE_AGE_SEC",
        DEFAULT_MAX_ORACLE_AGE_SEC,
        1,
        86_400,
    )?;
    let oracle_stale_max_age_sec = parse_u64_env(
        env,
        "SENTINEL_ORACLE_STALE_MAX_AGE_SEC",
        max_oracle_age_sec,
        1,
        MAX_ORACLE_STALE_MAX_AGE_SEC,
    )?;
    let allow_stale_oracle = parse_boolean_env(env, "SENTINEL_ALLOW_STALE_ORACLE", false)?;
    let allow_log_only_alerts =
        parse_boolean_env(env, "SENTINEL_ALLOW_LOG_ONLY_ALERTS", false)?;
    let max_lst_depeg_bps = parse_bps_env(
        env,
        "MAX_LST_DEPEG_BPS",
        DEFAULT_LST_DEPEG_BPS,
        10_000,
    )?;
    let max_stable_depeg_bps = parse_bps_env(
        env,
        "MAX_STABLE_DEPEG_BPS",
        DEFAULT_STABLE_DEPEG_BPS,
        10_000,
    )?;
    let max_price_jump_bps = parse_bps_env(
        env,
        "MAX_PRICE_JUMP_BPS",
        DEFAULT_PRICE_JUMP_BPS,
        u16::MAX,
    )?;
    let max_s_total_drop_bps = parse_bps_env(
        env,
        "MAX_S_TOTAL_DROP_BPS",
        DEFAULT_S_TOTAL_DROP_BPS,
        10_000,
    )?;
    let max_escrow_in = parse_u64_env(env, "MAX_ESCROW_IN", DEFAULT_MAX_ESCROW_IN, 0, 1_000_000_000)?;
    let max_escrow_out = parse_u64_env(
        env,
        "MAX_ESCROW_OUT",
        DEFAULT_MAX_ESCROW_OUT,
        0,
        1_000_000_000,
    )?;
    let min_wton_reserve_nano =
        parse_ton_to_nano_env(env, "MIN_WTON_RESERVE_TON", "0.05")?;
    let lst_anchor_raw = env
        .get("TSTON_TON_ANCHOR")
        .map(|s| s.trim().to_string())
        .unwrap_or_default();
    let (lst_anchor_auto, lst_anchor_ratio_wad) =
        if lst_anchor_raw.is_empty() || lst_anchor_raw.eq_ignore_ascii_case("auto") {
            (true, WAD)
        } else {
            (
                false,
                parse_wad_decimal_env(env, "TSTON_TON_ANCHOR", "1.0", false)?,
            )
        };
    let stable_anchor_wad = parse_wad_decimal_env(env, "USDT_USD_ANCHOR", "1.0", false)?;

    let protocol_registry_address =
        optional_basechain_env(env, "PROTOCOL_REGISTRY_ADDRESS")?;
    let guardian_timelock_address = match optional_basechain_env(env, "GUARDIAN_TIMELOCK_ADDRESS")? {
        Some(a) => Some(a),
        None => optional_basechain_env(env, "GUARDIAN_ADDRESS")?,
    };
    let wton_master_address = optional_basechain_env(env, "WTON_MASTER_ADDRESS")?;

    let pool_names: Vec<String> = (0..MAX_MARKET_COUNT)
        .map(|i| format!("POOL_ADDRESS_MARKET_{i}"))
        .collect();
    let values: Vec<String> = pool_names
        .iter()
        .map(|n| {
            env.get(n)
                .map(|s| s.trim().to_string())
                .unwrap_or_default()
        })
        .collect();
    let any = values.iter().any(|v| !v.is_empty());
    let core_all = (0..3).all(|i| !values[i].is_empty());
    if any && !core_all {
        return Err(CoreError::Config(
            "POOL_ADDRESS_MARKET_0, POOL_ADDRESS_MARKET_1 and POOL_ADDRESS_MARKET_2 must all be set"
                .to_string(),
        ));
    }
    let mut pool_addresses: Vec<Option<TonAddress>> = vec![None; MAX_MARKET_COUNT];
    if any {
        for (i, raw) in values.iter().enumerate() {
            if raw.is_empty() {
                continue;
            }
            pool_addresses[i] = Some(TonAddress::parse_basechain(raw).map_err(|e| {
                CoreError::Config(format!("Environment variable {}: {e}", pool_names[i]))
            })?);
        }
    } else if let Some(legacy) = optional_basechain_env(env, "POOL_ADDRESS")? {
        pool_addresses[0] = Some(legacy);
    }

    let sentinel_network_id_raw = env
        .get("SENTINEL_NETWORK_ID")
        .map(|s| s.trim())
        .unwrap_or("");
    let ton_network_raw = env.get("TON_NETWORK").map(|s| s.trim()).unwrap_or("");
    let explicit_network_id = if !sentinel_network_id_raw.is_empty() {
        Some(parse_integer_env(
            env,
            "SENTINEL_NETWORK_ID",
            -239,
            i32::MIN as i64,
            i32::MAX as i64,
        )? as i32)
    } else {
        None
    };
    let ton_network_hint = if !ton_network_raw.is_empty() {
        Some(TonNetwork::parse(ton_network_raw)?)
    } else {
        None
    };
    // SENT-05: when both TON_NETWORK and SENTINEL_NETWORK_ID are blank, pass
    // `None` so parse_daemon_rpc_env can auto-detect the network from the RPC
    // endpoint host (e.g. testnet.toncenter.com => testnet/-3) instead of
    // forcing the mainnet -239 hint and failing closed on testnet endpoints.
    let network_id_hint = explicit_network_id
        .or_else(|| ton_network_hint.map(|n| n.network_id()));
    let parsed_rpc_env = parse_daemon_rpc_env(env, network_id_hint)?;
    let rpc_endpoint = parsed_rpc_env.rpc_endpoint.clone();
    let rpc_api_key = parsed_rpc_env.rpc_api_key.clone();
    let explicit_adnl = parsed_rpc_env.explicit_adnl;
    let rpc_stack_cfg = parsed_rpc_env.stack_config;
    let network_id = explicit_network_id.unwrap_or_else(|| rpc_stack_cfg.network.network_id());

    let price_feed_file = optional_path(
        env,
        &[
            "SENTINEL_PRICE_FEEDS_FILE",
            "ORACLE_BUNDLE_PATH",
            "ORACLE_CHECKPOINT_PATH",
            "SENTINEL_FEED_SNAPSHOTS_PATH",
        ],
    )?;
    let mode_raw = env
        .get("SENTINEL_PRICE_MODE")
        .map(|s| s.trim().to_ascii_lowercase())
        .unwrap_or_default();
    let price_mode = match mode_raw.as_str() {
        "" => {
            if price_feed_file.is_some() {
                PriceMode::File
            } else {
                PriceMode::Live
            }
        }
        "file" => PriceMode::File,
        "live" => PriceMode::Live,
        "none" | "off" | "disabled" => PriceMode::None,
        _ => {
            return Err(CoreError::Config(
                "SENTINEL_PRICE_MODE must be one of file|live|none".to_string(),
            ))
        }
    };

    let gov_page_size = parse_u64_env(
        env,
        "SENTINEL_GOV_PAGE_SIZE",
        DEFAULT_GOV_PAGE_SIZE as u64,
        1,
        256,
    )? as usize;
    let gov_max_pages_per_poll = parse_u64_env(
        env,
        "SENTINEL_GOV_MAX_PAGES_PER_POLL",
        DEFAULT_GOV_MAX_PAGES_PER_POLL as u64,
        1,
        64,
    )? as usize;

    aegis_core::alerts::validate_alert_env(env)?;

    let config = SentinelConfig {
        checkpoint_path,
        incident_dir,
        poll_interval_ms,
        max_consecutive_errors,
        healthcheck_path,
        rpc_endpoint,
        rpc_api_key,
        rpc_fallback_endpoints: rpc_stack_cfg.rpc_fallback_endpoints,
        ton_rpc_source: rpc_stack_cfg.source,
        ton_network: rpc_stack_cfg.network,
        ton_liteserver_config_path: rpc_stack_cfg.liteserver_config_path,
        ton_adnl_max_connections: rpc_stack_cfg.adnl_max_connections,
        ton_adnl_timeout_ms: rpc_stack_cfg.adnl_timeout_ms,
        pool_addresses,
        protocol_registry_address,
        guardian_timelock_address,
        wton_master_address,
        network_id,
        max_oracle_age_sec,
        oracle_stale_max_age_sec,
        allow_stale_oracle,
        allow_log_only_alerts,
        max_lst_depeg_bps,
        max_stable_depeg_bps,
        max_price_jump_bps,
        max_s_total_drop_bps,
        max_escrow_in,
        max_escrow_out,
        min_wton_reserve_nano,
        lst_anchor_auto,
        lst_anchor_ratio_wad,
        stable_anchor_wad,
        price_feed_file,
        price_mode,
        gov_page_size,
        gov_max_pages_per_poll,
    };
    config.validate()?;
    if !explicit_adnl {
        if config.protocol_registry_address.is_some() && config.rpc_endpoint.is_none() {
            return Err(CoreError::Config(
                "PROTOCOL_REGISTRY_ADDRESS requires RPC_ENDPOINT".to_string(),
            ));
        }
        if config.has_any_monitored_target() && config.rpc_endpoint.is_none() {
            return Err(CoreError::Config(
                "RPC_ENDPOINT is required when any monitored address is configured".to_string(),
            ));
        }
    }
    Ok(config)
}

pub fn default_test_config(dir: &std::path::Path) -> SentinelConfig {
    SentinelConfig {
        checkpoint_path: dir.join("sentinel-state.json"),
        incident_dir: dir.join("incidents"),
        poll_interval_ms: 1_000,
        max_consecutive_errors: 10,
        healthcheck_path: None,
        rpc_endpoint: Some("https://toncenter.example.com/api/v2/jsonRPC".to_string()),
        rpc_api_key: None,
        rpc_fallback_endpoints: Vec::new(),
        ton_rpc_source: TonRpcSource::AdnlWithHttpFallback,
        ton_network: TonNetwork::Mainnet,
        ton_liteserver_config_path: None,
        ton_adnl_max_connections: DEFAULT_TON_ADNL_MAX_CONNECTIONS,
        ton_adnl_timeout_ms: DEFAULT_TON_ADNL_TIMEOUT_MS,
        pool_addresses: vec![None; MAX_MARKET_COUNT],
        protocol_registry_address: None,
        guardian_timelock_address: None,
        wton_master_address: None,
        network_id: -239,
        max_oracle_age_sec: DEFAULT_MAX_ORACLE_AGE_SEC,
        oracle_stale_max_age_sec: DEFAULT_ORACLE_STALE_MAX_AGE_SEC,
        allow_stale_oracle: false,
        allow_log_only_alerts: false,
        max_lst_depeg_bps: DEFAULT_LST_DEPEG_BPS,
        max_stable_depeg_bps: DEFAULT_STABLE_DEPEG_BPS,
        max_price_jump_bps: DEFAULT_PRICE_JUMP_BPS,
        max_s_total_drop_bps: DEFAULT_S_TOTAL_DROP_BPS,
        max_escrow_in: DEFAULT_MAX_ESCROW_IN,
        max_escrow_out: DEFAULT_MAX_ESCROW_OUT,
        min_wton_reserve_nano: DEFAULT_MIN_WTON_RESERVE_NANO,
        lst_anchor_auto: true,
        lst_anchor_ratio_wad: WAD,
        stable_anchor_wad: WAD,
        price_feed_file: None,
        price_mode: PriceMode::Live,
        gov_page_size: DEFAULT_GOV_PAGE_SIZE,
        gov_max_pages_per_poll: DEFAULT_GOV_MAX_PAGES_PER_POLL,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn env(pairs: &[(&str, &str)]) -> EnvMap {
        pairs
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect()
    }

    #[test]
    fn config_defaults_thresholds_and_redacts_secrets() {
        let defaults = env(&[
            ("RPC_ENDPOINT", "https://toncenter.example.com/api/v2/jsonRPC"),
            ("PROTOCOL_REGISTRY_ADDRESS", "EQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAM9c"),
        ]);
        let cfg = load_sentinel_config(&defaults).unwrap();
        assert_eq!(cfg.max_lst_depeg_bps, 200);
        assert!(cfg.lst_anchor_auto, "TSTON_TON_ANCHOR defaults to auto");
        assert_eq!(cfg.max_stable_depeg_bps, 100);
        assert_eq!(cfg.max_price_jump_bps, 1500);
        assert_eq!(cfg.max_s_total_drop_bps, 500);
        assert_eq!(cfg.min_wton_reserve_nano, 50_000_000);
        assert_eq!(cfg.network_id, -239);
        assert_eq!(cfg.oracle_stale_max_age_sec, 120);
        assert!(!cfg.allow_stale_oracle);
        assert!(!cfg.allow_log_only_alerts);
        assert_eq!(cfg.incident_dir, PathBuf::from(DEFAULT_INCIDENT_DIR));

        let e = env(&[
            ("RPC_ENDPOINT", "https://toncenter.example.com/api/v2/jsonRPC"),
            ("RPC_API_KEY", "super-secret-key"),
            ("PROTOCOL_REGISTRY_ADDRESS", "EQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAM9c"),
            ("WTON_MASTER_ADDRESS", "0:1111111111111111111111111111111111111111111111111111111111111111"),
            ("SENTINEL_INCIDENT_DIR", "/tmp/aegis-incidents"),
            ("SENTINEL_POLL_INTERVAL_MS", "5000"),
            ("MAX_LST_DEPEG_BPS", "250"),
            ("MAX_STABLE_DEPEG_BPS", "75"),
            ("MAX_PRICE_JUMP_BPS", "1200"),
            ("MAX_S_TOTAL_DROP_BPS", "400"),
            ("MAX_ESCROW_IN", "7"),
            ("MAX_ESCROW_OUT", "9"),
            ("MIN_WTON_RESERVE_TON", "0.5"),
            ("TSTON_TON_ANCHOR", "1.05"),
            ("USDT_USD_ANCHOR", "0.999"),
            ("SENTINEL_GOV_PAGE_SIZE", "25"),
            ("SENTINEL_GOV_MAX_PAGES_PER_POLL", "2"),
        ]);
        let cfg = load_sentinel_config(&e).unwrap();
        assert_eq!(cfg.max_lst_depeg_bps, 250);
        assert_eq!(cfg.max_stable_depeg_bps, 75);
        assert_eq!(cfg.max_price_jump_bps, 1200);
        assert_eq!(cfg.max_s_total_drop_bps, 400);
        assert_eq!(cfg.max_escrow_in, 7);
        assert_eq!(cfg.max_escrow_out, 9);
        assert_eq!(cfg.min_wton_reserve_nano, 500_000_000);
        assert_eq!(cfg.lst_anchor_ratio_wad, 1_050_000_000_000_000_000);
        assert_eq!(cfg.stable_anchor_wad, 999_000_000_000_000_000);
        assert_eq!(cfg.gov_page_size, 25);
        assert_eq!(cfg.gov_max_pages_per_poll, 2);
        assert!(cfg.protocol_registry_address.is_some());
        assert!(cfg.wton_master_address.is_some());
        let dbg = format!("{cfg:?}");
        assert!(!dbg.contains("super-secret-key"));
        assert!(dbg.contains("redacted"));
    }

    #[test]
    fn config_rejects_masterchain_partial_pools_and_bad_modes() {
        let mc = format!("-1:{}", "00".repeat(32));
        let base = "0:{}";
        let e = env(&[
            ("RPC_ENDPOINT", "https://toncenter.example.com/api/v2/jsonRPC"),
            ("POOL_ADDRESS_MARKET_0", "EQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAM9c"),
        ]);
        assert!(load_sentinel_config(&e).is_err()); // partial pools
        let e = env(&[
            ("RPC_ENDPOINT", "https://toncenter.example.com/api/v2/jsonRPC"),
            ("PROTOCOL_REGISTRY_ADDRESS", &mc),
        ]);
        assert!(load_sentinel_config(&e).is_err()); // T-08
        let e = env(&[("PROTOCOL_REGISTRY_ADDRESS", "EQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAM9c")]);
        assert!(load_sentinel_config(&e).is_err()); // missing RPC
        let e = env(&[("SENTINEL_PRICE_MODE", "bogus")]);
        assert!(load_sentinel_config(&e).is_err());
        let e = env(&[("SENTINEL_PRICE_MODE", "file")]);
        assert!(load_sentinel_config(&e).is_err());
        let e = env(&[
            ("RPC_ENDPOINT", "https://toncenter.example.com/api/v2/jsonRPC"),
            ("POOL_ADDRESS_MARKET_0", &base.replace("{}", &"11".repeat(32))),
            ("POOL_ADDRESS_MARKET_1", &base.replace("{}", &"22".repeat(32))),
            ("POOL_ADDRESS_MARKET_2", &base.replace("{}", &"33".repeat(32))),
        ]);
        let cfg = load_sentinel_config(&e).unwrap();
        assert_eq!(cfg.static_pools().len(), 3);
        // Optional market 3..31 pools are accepted when 0..2 are present.
        let e4 = env(&[
            ("RPC_ENDPOINT", "https://toncenter.example.com/api/v2/jsonRPC"),
            ("POOL_ADDRESS_MARKET_0", &format!("0:{}", "11".repeat(32))),
            ("POOL_ADDRESS_MARKET_1", &format!("0:{}", "22".repeat(32))),
            ("POOL_ADDRESS_MARKET_2", &format!("0:{}", "33".repeat(32))),
            ("POOL_ADDRESS_MARKET_3", &format!("0:{}", "44".repeat(32))),
            ("POOL_ADDRESS_MARKET_31", &format!("0:{}", "55".repeat(32))),
        ]);
        let cfg4 = load_sentinel_config(&e4).unwrap();
        let pools4 = cfg4.static_pools();
        assert_eq!(pools4.len(), 5);
        assert!(pools4.iter().any(|(id, a)| *id == 3 && *a == TonAddress::new(0, [0x44; 32])));
        assert!(pools4.iter().any(|(id, _)| *id == 31));
        // Extra market without required canonical 0..2 is rejected.
        let e_extra_only = env(&[
            ("RPC_ENDPOINT", "https://toncenter.example.com/api/v2/jsonRPC"),
            ("POOL_ADDRESS_MARKET_3", &format!("0:{}", "44".repeat(32))),
        ]);
        assert!(load_sentinel_config(&e_extra_only).is_err());
        assert!(load_sentinel_config(&env(&[("MAX_LST_DEPEG_BPS", "20000")])).is_err());
        assert!(load_sentinel_config(&env(&[("MAX_ORACLE_AGE_SEC", "0")])).is_err());
    }

    #[test]
    fn config_supports_explicit_adnl_without_rpc_endpoint_and_preserves_legacy_errors() {
        let registry = "EQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAM9c";
        let pool0 = format!("0:{}", "11".repeat(32));
        let pool1 = format!("0:{}", "22".repeat(32));
        let pool2 = format!("0:{}", "33".repeat(32));

        // Explicit TON_RPC_SOURCE=adnl allows registry and monitored pools without RPC_ENDPOINT.
        let cfg = load_sentinel_config(&env(&[
            ("TON_RPC_SOURCE", " ADNL "),
            ("PROTOCOL_REGISTRY_ADDRESS", registry),
            ("POOL_ADDRESS_MARKET_0", &pool0),
            ("POOL_ADDRESS_MARKET_1", &pool1),
            ("POOL_ADDRESS_MARKET_2", &pool2),
            ("WTON_MASTER_ADDRESS", &format!("0:{}", "44".repeat(32))),
        ]))
        .unwrap();
        assert_eq!(cfg.ton_rpc_source, TonRpcSource::Adnl);
        assert_eq!(cfg.ton_network, TonNetwork::Mainnet);
        assert!(cfg.rpc_endpoint.is_none());
        assert_eq!(cfg.ton_adnl_max_connections, DEFAULT_TON_ADNL_MAX_CONNECTIONS);
        assert_eq!(cfg.ton_adnl_timeout_ms, DEFAULT_TON_ADNL_TIMEOUT_MS);

        // Blank TON_RPC_SOURCE preserves verbatim RPC_ENDPOINT errors.
        let err = load_sentinel_config(&env(&[("PROTOCOL_REGISTRY_ADDRESS", registry)]))
            .unwrap_err();
        assert_eq!(
            err.to_string(),
            CoreError::Config("PROTOCOL_REGISTRY_ADDRESS requires RPC_ENDPOINT".to_string())
                .to_string()
        );
        let err = load_sentinel_config(&env(&[
            ("POOL_ADDRESS_MARKET_0", &pool0),
            ("POOL_ADDRESS_MARKET_1", &pool1),
            ("POOL_ADDRESS_MARKET_2", &pool2),
        ]))
        .unwrap_err();
        assert_eq!(
            err.to_string(),
            CoreError::Config(
                "RPC_ENDPOINT is required when any monitored address is configured".to_string()
            )
            .to_string()
        );

        // Explicit adnl_with_http_fallback also preserves verbatim RPC_ENDPOINT errors.
        let err = load_sentinel_config(&env(&[
            ("TON_RPC_SOURCE", "adnl_with_http_fallback"),
            ("PROTOCOL_REGISTRY_ADDRESS", registry),
        ]))
        .unwrap_err();
        assert_eq!(
            err.to_string(),
            CoreError::Config("PROTOCOL_REGISTRY_ADDRESS requires RPC_ENDPOINT".to_string())
                .to_string()
        );
        let err = load_sentinel_config(&env(&[
            ("TON_RPC_SOURCE", "adnl_with_http_fallback"),
            ("WTON_MASTER_ADDRESS", &format!("0:{}", "44".repeat(32))),
        ]))
        .unwrap_err();
        assert_eq!(
            err.to_string(),
            CoreError::Config(
                "RPC_ENDPOINT is required when any monitored address is configured".to_string()
            )
            .to_string()
        );

        // Explicit TON_RPC_SOURCE=http rejects missing RPC_ENDPOINT.
        let err = load_sentinel_config(&env(&[("TON_RPC_SOURCE", "http")])).unwrap_err();
        assert_eq!(
            err.to_string(),
            CoreError::Config("TON_RPC_SOURCE=http requires RPC_ENDPOINT".to_string()).to_string()
        );
    }

    #[test]
    fn config_validates_ton_network_fallbacks_and_adnl_bounds() {
        // Explicit SENTINEL_NETWORK_ID conflicting with TON_NETWORK fails closed.
        assert!(load_sentinel_config(&env(&[
            ("TON_NETWORK", "testnet"),
            ("SENTINEL_NETWORK_ID", "-239"),
        ]))
        .is_err());
        assert!(load_sentinel_config(&env(&[
            ("TON_NETWORK", "mainnet"),
            ("SENTINEL_NETWORK_ID", "-3"),
        ]))
        .is_err());

        // Matching testnet network_id and TON_NETWORK succeeds with fallbacks and boundary values.
        let cfg = load_sentinel_config(&env(&[
            ("TON_NETWORK", "testnet"),
            ("SENTINEL_NETWORK_ID", "-3"),
            ("TON_RPC_SOURCE", "adnl_with_http_fallback"),
            ("RPC_ENDPOINT", "https://testnet.toncenter.com/api/v2/jsonRPC"),
            ("WTON_MASTER_ADDRESS", &format!("0:{}", "44".repeat(32))),
            (
                "RPC_FALLBACK_ENDPOINTS",
                "https://fallback.example.com/api/v2/jsonRPC/, http://127.0.0.1:8081/jsonRPC",
            ),
            ("TON_ADNL_MAX_CONNECTIONS", "1"),
            ("TON_ADNL_TIMEOUT_MS", "1000"),
        ]))
        .unwrap();
        assert_eq!(cfg.network_id, -3);
        assert_eq!(cfg.ton_network, TonNetwork::Testnet);
        assert_eq!(cfg.ton_rpc_source, TonRpcSource::AdnlWithHttpFallback);
        assert_eq!(
            cfg.rpc_fallback_endpoints,
            vec![
                "https://fallback.example.com/api/v2/jsonRPC".to_string(),
                "http://127.0.0.1:8081/jsonRPC".to_string(),
            ]
        );
        assert_eq!(cfg.ton_adnl_max_connections, 1);
        assert_eq!(cfg.ton_adnl_timeout_ms, 1_000);

        let upper_cfg = load_sentinel_config(&env(&[
            ("RPC_ENDPOINT", "https://toncenter.example.com/api/v2/jsonRPC"),
            ("WTON_MASTER_ADDRESS", &format!("0:{}", "44".repeat(32))),
            ("TON_ADNL_MAX_CONNECTIONS", "20"),
            ("TON_ADNL_TIMEOUT_MS", "60000"),
        ]))
        .unwrap();
        assert_eq!(upper_cfg.ton_adnl_max_connections, 20);
        assert_eq!(upper_cfg.ton_adnl_timeout_ms, 60_000);

        // Out-of-bounds ADNL values and remote plaintext HTTP fallback URLs are rejected.
        assert!(load_sentinel_config(&env(&[("TON_ADNL_MAX_CONNECTIONS", "0")])).is_err());
        assert!(load_sentinel_config(&env(&[("TON_ADNL_MAX_CONNECTIONS", "21")])).is_err());
        assert!(load_sentinel_config(&env(&[("TON_ADNL_TIMEOUT_MS", "999")])).is_err());
        assert!(load_sentinel_config(&env(&[("TON_ADNL_TIMEOUT_MS", "60001")])).is_err());
        assert!(load_sentinel_config(&env(&[
            ("RPC_FALLBACK_ENDPOINTS", "http://example.com/api/v2/jsonRPC"),
        ]))
        .is_err());
    }

    #[test]
    fn ton_network_testnet_auto_aligns_blank_sentinel_network_id() {
        let wton = format!("0:{}", "44".repeat(32));
        let default_cfg = load_sentinel_config(&env(&[
            ("RPC_ENDPOINT", "https://toncenter.example.com/api/v2/jsonRPC"),
            ("WTON_MASTER_ADDRESS", &wton),
        ]))
        .unwrap();
        assert_eq!(default_cfg.network_id, -239);
        assert_eq!(default_cfg.ton_network, TonNetwork::Mainnet);

        // TON_NETWORK=testnet with blank/unset SENTINEL_NETWORK_ID derives -3.
        let auto_unset = load_sentinel_config(&env(&[
            ("TON_NETWORK", "testnet"),
            ("TON_RPC_SOURCE", "adnl"),
            ("WTON_MASTER_ADDRESS", &wton),
        ]))
        .unwrap();
        assert_eq!(auto_unset.network_id, -3);
        assert_eq!(auto_unset.ton_network, TonNetwork::Testnet);

        let auto_blank = load_sentinel_config(&env(&[
            ("TON_NETWORK", "testnet"),
            ("SENTINEL_NETWORK_ID", ""),
            ("TON_RPC_SOURCE", "adnl"),
            ("WTON_MASTER_ADDRESS", &wton),
        ]))
        .unwrap();
        assert_eq!(auto_blank.network_id, -3);
        assert_eq!(auto_blank.ton_network, TonNetwork::Testnet);

        let auto_whitespace = load_sentinel_config(&env(&[
            ("TON_NETWORK", "testnet"),
            ("SENTINEL_NETWORK_ID", "   "),
            ("TON_RPC_SOURCE", "adnl"),
            ("WTON_MASTER_ADDRESS", &wton),
        ]))
        .unwrap();
        assert_eq!(auto_whitespace.network_id, -3);
        assert_eq!(auto_whitespace.ton_network, TonNetwork::Testnet);

        // SENT-05: both TON_NETWORK and SENTINEL_NETWORK_ID blank => pass None
        // hint so the testnet RPC endpoint host is auto-detected and network_id
        // aligns to -3 instead of forcing mainnet -239.
        let auto_endpoint = load_sentinel_config(&env(&[
            ("RPC_ENDPOINT", "https://testnet.toncenter.com/api/v2/jsonRPC"),
            ("WTON_MASTER_ADDRESS", &wton),
        ]))
        .unwrap();
        assert_eq!(auto_endpoint.network_id, -3);
        assert_eq!(auto_endpoint.ton_network, TonNetwork::Testnet);

        // Explicit SENTINEL_NETWORK_ID=-239 + TON_NETWORK=testnet still fails closed.
        let err = load_sentinel_config(&env(&[
            ("TON_NETWORK", "testnet"),
            ("SENTINEL_NETWORK_ID", "-239"),
        ]))
        .unwrap_err();
        assert!(err.to_string().contains("conflicts"), "{err}");
    }

    #[test]
    fn config_parses_stale_oracle_and_log_only_controls() {
        let wton = format!("0:{}", "44".repeat(32));
        let cfg = load_sentinel_config(&env(&[
            ("RPC_ENDPOINT", "https://toncenter.example.com/api/v2/jsonRPC"),
            ("WTON_MASTER_ADDRESS", &wton),
            ("SENTINEL_ORACLE_STALE_MAX_AGE_SEC", "604800"),
            ("SENTINEL_ALLOW_STALE_ORACLE", "true"),
            ("SENTINEL_ALLOW_LOG_ONLY_ALERTS", "1"),
        ]))
        .unwrap();
        assert_eq!(cfg.oracle_stale_max_age_sec, 604_800);
        assert!(cfg.allow_stale_oracle);
        assert!(cfg.allow_log_only_alerts);
        assert!(load_sentinel_config(&env(&[
            ("RPC_ENDPOINT", "https://toncenter.example.com/api/v2/jsonRPC"),
            ("WTON_MASTER_ADDRESS", &wton),
            ("SENTINEL_ORACLE_STALE_MAX_AGE_SEC", "604801"),
        ]))
        .is_err());
        assert!(load_sentinel_config(&env(&[
            ("RPC_ENDPOINT", "https://toncenter.example.com/api/v2/jsonRPC"),
            ("WTON_MASTER_ADDRESS", &wton),
            ("SENTINEL_ALLOW_STALE_ORACLE", "maybe"),
        ]))
        .is_err());
    }

    #[test]
    fn sent10_empty_env_with_zero_targets_fails_closed() {
        let err = load_sentinel_config(&EnvMap::new()).unwrap_err();
        assert!(
            err.to_string().to_lowercase().contains("no monitored targets"),
            "{err}"
        );
    }
}
