//! Indexer daemon configuration, RPC telemetry fetcher, atomic checkpointing,
//! alert dispatch, axum server lifecycle and graceful SIGINT/SIGTERM shutdown.

use std::collections::BTreeSet;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, RwLock};

use aegis_core::address::canonicalize_basechain;
use aegis_core::address::TonAddress;
use aegis_core::alerts::{create_alert_dispatcher_from_env, AlertDispatcher, GasAlertSnapshot};
use aegis_core::checkpoint::CheckpointStore;
use aegis_core::daemon::{log_error, log_info, log_warn, run_daemon_loop};
use aegis_core::env::{
    parse_boolean_env, parse_checkpoint_path_env, parse_healthcheck_path_env, parse_host_env,
    parse_port_env, parse_ton_to_nano_env, parse_u64_env, parse_url_env, EnvMap,
};
use aegis_core::error::{CoreError, CoreResult};
use aegis_core::http::{HttpTransport, UreqHttpTransport};
use aegis_core::kyt::{KytConfig, KytGateway};
use aegis_core::oracle::sources::system_now_sec;
use aegis_core::ton::lite::{LiteClientPool, TonNetwork};
use aegis_core::ton::registry::{
    resolve_registry_markets_selected, ProtocolRegistryClient, RegistrySnapshot,
};
use aegis_core::ton::rpc::{
    build_ton_rpc_stack, parse_daemon_rpc_env, AegisTonRpc, BuiltTonRpcStack, TonRpcSource,
    TonRpcStackConfig, TonRpcTransport, TonTransportTelemetry,
};
use aegis_core::liquidation::{
    scan_position, FeedSnapshot, PoolStateSnapshot, PositionSnapshot,
};
use aegis_core::math::{to_assets_ceil, to_assets_floor, HF_INFINITE_WAD};
use aegis_core::oracle::bundle::{load_feed_snapshots_from_file, load_feed_snapshots_with_epoch};
use aegis_core::ton::payloads::pack_dual_oracle_proof_cell;
use aegis_core::OracleBundle;
use aegis_core::ton::discovery::{
    DiscoveredPosition, DiscoveryConfig, DiscoveryPollResult, DiscoveryState, PoolSubscription,
    PositionDiscovery, DEFAULT_DISCOVERY_PAGE_SIZE, DEFAULT_MAX_PAGES_PER_POLL,
    DEFAULT_MAX_TRACKED_POSITIONS,
};
use aegis_core::u256::mul_div_floor_u128;
use aegis_core::WAD;
use async_trait::async_trait;
use tokio::net::TcpListener;

use crate::ohlcv::{
    OhlcvRuntime, OhlcvRuntimeConfig, OhlcvSyncSource, DEFAULT_ADNL_MAX_CONNECTIONS,
    DEFAULT_ADNL_TIMEOUT_MS, DEFAULT_ANONYMOUS_MIN_SPACING_MS, DEFAULT_API_KEY_MIN_SPACING_MS,
    DEFAULT_BACKFILL_DAYS, DEFAULT_CHECKPOINT_INTERVAL_SEC, DEFAULT_SYNC_INTERVAL_SEC,
    MAX_ADNL_MAX_CONNECTIONS, MAX_ADNL_TIMEOUT_MS, MAX_BACKFILL_DAYS, MIN_ADNL_MAX_CONNECTIONS,
    MIN_ADNL_TIMEOUT_MS, MIN_BACKFILL_DAYS, TONCENTER_BASE_URL,
};
use crate::server::{build_router, CorsConfig, IndexerServerState, RateLimiter, MAX_URL_LENGTH};
use crate::ton_gateway::TonReadGateway;
use crate::state::{
    compute_market_irm_aprs, create_default_indexer_state, create_empty_live_indexer_state,
    create_empty_market_telemetry, derive_indexer_alerts, market_config_for_offchain,
    validate_indexer_state, DeviceSlotTelemetry, IndexerState, MarketTelemetry,
    OracleProofTelemetry, PositionTelemetry, PqAccountMetadata, RegistryTelemetry,
    SecurityGuardsTelemetry, UserAccountRecord, UserPositionRecord, MAX_MARKET_COUNT,
};

/// Per-store checkpoint JSON cap for the indexer state (32 MiB). The core
/// default 4 MiB cap is preserved for small daemons; large indexer states
/// (accounts + history) exceed 4 MiB and now load/save under this cap with a
/// previous-good `.bak` fallback.
pub const INDEXER_CHECKPOINT_MAX_BYTES: usize = 32 * 1024 * 1024;

// ============================================================================
// Configuration
// ============================================================================

#[derive(Clone)]
pub struct IndexerConfig {
    pub host: String,
    pub port: u16,
    pub cors_origins: Vec<String>,
    pub cors_allow_credentials: bool,
    pub checkpoint_path: PathBuf,
    pub poll_interval_ms: u64,
    pub max_consecutive_errors: u32,
    pub healthcheck_path: Option<PathBuf>,
    pub epoch_max_age_sec: u64,
    /// When true, `/health` fails readiness (503) while the oracle epoch is
    /// stale/missing (`INDEXER_HEALTH_REQUIRE_FRESH_ORACLE`). Default false so
    /// testnet manual-epoch operation keeps serving while degraded fields are
    /// still surfaced.
    pub health_require_fresh_oracle: bool,
    pub min_gas_reserve_nano: u128,
    pub rpc_endpoint: Option<String>,
    pub rpc_api_key: Option<String>,
    /// Optional ordered comma-separated fallback RPC endpoints (`RPC_FALLBACK_ENDPOINTS`).
    pub rpc_fallback_endpoints: Vec<String>,
    /// Primary/fallback TON RPC transport source (`TON_RPC_SOURCE`).
    pub ton_rpc_source: TonRpcSource,
    /// Target TON network (`TON_NETWORK`), inferred from `RPC_ENDPOINT` when unset.
    pub ton_network: TonNetwork,
    /// Optional bounded TON global config JSON path (`TON_LITESERVER_CONFIG_PATH`).
    pub ton_liteserver_config_path: Option<PathBuf>,
    /// Maximum concurrent ADNL liteserver connections (`TON_ADNL_MAX_CONNECTIONS`).
    pub ton_adnl_max_connections: usize,
    /// Per-query ADNL liteserver timeout in milliseconds (`TON_ADNL_TIMEOUT_MS`).
    pub ton_adnl_timeout_ms: u64,
    /// Configured static `(market_id, pool_address)` pairs (markets 0..=31).
    pub pool_addresses: Option<Vec<(u16, TonAddress)>>,
    pub rate_limit_per_sec: f64,
    pub rate_limit_burst: f64,
    pub rate_limit_max_ips: usize,
    pub trust_proxy: bool,
    pub trust_cloudflare_header: bool,
    pub trusted_proxy_hops: usize,
    pub max_url_length: usize,
    pub oracle_epoch_address: Option<TonAddress>,
    pub guardian_timelock_address: Option<TonAddress>,
    pub liquidator_address: Option<TonAddress>,
    pub oracle_bundle_path: Option<PathBuf>,
    pub protocol_registry_address: Option<TonAddress>,
    pub discovery_config: DiscoveryConfig,
    pub kyt: KytConfig,
    pub demo_seed: bool,
    pub jetton_metadata: JettonMetadataConfig,
    /// Clean-room on-chain STON.fi OHLCV candle sync/API (disabled by default).
    pub ohlcv_enabled: bool,
    pub ohlcv_data_dir: Option<PathBuf>,
    pub ohlcv_sync_interval_sec: u64,
    pub ohlcv_checkpoint_interval_sec: u64,
    pub ohlcv_backfill_days: u32,
    pub ohlcv_tonapi_api_key: Option<String>,
    pub ohlcv_tonapi_min_spacing_ms: u64,
    /// Toncenter v3 base URL used by the OHLCV live sync failover client.
    pub ohlcv_toncenter_url: String,
    /// Optional Toncenter v3 mainnet API key (redacted in `Debug`).
    pub ohlcv_toncenter_api_key: Option<String>,
    /// Best-effort history seeding for long-horizon `1h`/`1d` charts.
    pub ohlcv_seed_history: bool,
    /// Live-sync source: direct ADNL, ADNL with HTTP fallback, or HTTP.
    pub ohlcv_sync_source: OhlcvSyncSource,
    /// Optional bounded TON global config JSON path for public liteservers.
    pub ohlcv_liteserver_config_path: Option<PathBuf>,
    /// Maximum concurrent direct ADNL liteserver connections.
    pub ohlcv_adnl_max_connections: usize,
    /// Per-query direct ADNL liteserver timeout in milliseconds.
    pub ohlcv_adnl_timeout_ms: u64,
}

/// Optional live jetton derivation metadata exposed on `/api/v1/markets/:id`
/// so the TMA can derive user jetton wallet addresses for TON Connect routing.
#[derive(Clone, Debug, Default)]
pub struct JettonMetadataConfig {
    pub usdt_master: Option<String>,
    pub usdt_wallet_code_boc: Option<String>,
    pub usdt_layout: u8,
    pub tston_master: Option<String>,
    pub tston_wallet_code_boc: Option<String>,
    pub tston_layout: u8,
    pub tston_silent_bounce_flag: bool,
    pub wton_master: Option<String>,
    pub wton_wallet_code_boc: Option<String>,
    pub wton_layout: u8,
    pub wton_silent_bounce_flag: bool,
}

impl std::fmt::Debug for IndexerConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IndexerConfig")
            .field("host", &self.host)
            .field("port", &self.port)
            .field("cors_origins", &self.cors_origins)
            .field("checkpoint_path", &self.checkpoint_path)
            .field("poll_interval_ms", &self.poll_interval_ms)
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
            .field("protocol_registry_address", &self.protocol_registry_address)
            .field(
                "rpc_api_key",
                &self.rpc_api_key.as_ref().map(|_| "<redacted>"),
            )
            .field("kyt", &self.kyt)
            .field("ohlcv_enabled", &self.ohlcv_enabled)
            .field("ohlcv_data_dir", &self.ohlcv_data_dir)
            .field("ohlcv_sync_interval_sec", &self.ohlcv_sync_interval_sec)
            .field(
                "ohlcv_checkpoint_interval_sec",
                &self.ohlcv_checkpoint_interval_sec,
            )
            .field("ohlcv_backfill_days", &self.ohlcv_backfill_days)
            .field(
                "ohlcv_tonapi_api_key",
                &self.ohlcv_tonapi_api_key.as_ref().map(|_| "<redacted>"),
            )
            .field(
                "ohlcv_tonapi_min_spacing_ms",
                &self.ohlcv_tonapi_min_spacing_ms,
            )
            .field("ohlcv_toncenter_url", &self.ohlcv_toncenter_url)
            .field(
                "ohlcv_toncenter_api_key",
                &self.ohlcv_toncenter_api_key.as_ref().map(|_| "<redacted>"),
            )
            .field("ohlcv_seed_history", &self.ohlcv_seed_history)
            .field("ohlcv_sync_source", &self.ohlcv_sync_source)
            .field(
                "ohlcv_liteserver_config_path",
                &self.ohlcv_liteserver_config_path,
            )
            .field(
                "ohlcv_adnl_max_connections",
                &self.ohlcv_adnl_max_connections,
            )
            .field("ohlcv_adnl_timeout_ms", &self.ohlcv_adnl_timeout_ms)
            .finish_non_exhaustive()
    }
}

fn parse_poll_interval(
    env: &EnvMap,
    primary: &str,
    fallback_name: &str,
    default: u64,
) -> CoreResult<u64> {
    let primary_set = env
        .get(primary)
        .map(|s| !s.trim().is_empty())
        .unwrap_or(false);
    if primary_set {
        parse_u64_env(env, primary, default, 100, 3_600_000)
    } else {
        parse_u64_env(env, fallback_name, default, 100, 3_600_000)
    }
}

fn parse_f64_env(env: &EnvMap, name: &str, fallback: f64) -> CoreResult<f64> {
    let raw = env
        .get(name)
        .map(|s| s.trim().to_string())
        .unwrap_or_default();
    if raw.is_empty() {
        return Ok(fallback);
    }
    let v: f64 = raw
        .parse()
        .map_err(|_| CoreError::Config(format!("Environment variable {name} must be a number")))?;
    if !v.is_finite() || v <= 0.0 {
        return Err(CoreError::Config(format!(
            "Environment variable {name} must be a positive finite number"
        )));
    }
    Ok(v)
}

fn optional_basechain_env_alias_indexer(
    env: &EnvMap,
    names: &[&str],
    label: &str,
) -> CoreResult<Option<TonAddress>> {
    for name in names {
        let raw = env
            .get(*name)
            .map(|s| s.trim().to_string())
            .unwrap_or_default();
        if raw.is_empty() {
            continue;
        }
        let addr = TonAddress::parse_basechain(&raw).map_err(|e| {
            CoreError::Config(format!("Environment variable {name} ({label}): {e}"))
        })?;
        return Ok(Some(addr));
    }
    Ok(None)
}

fn optional_path_env_alias_indexer(
    env: &EnvMap,
    names: &[&str],
    label: &str,
) -> CoreResult<Option<PathBuf>> {
    for name in names {
        let raw = env
            .get(*name)
            .map(|s| s.trim().to_string())
            .unwrap_or_default();
        if raw.is_empty() {
            continue;
        }
        return Ok(Some(PathBuf::from(
            aegis_core::env::validate_path_env(&raw, label)?,
        )));
    }
    Ok(None)
}

pub fn load_indexer_config(env: &EnvMap) -> CoreResult<IndexerConfig> {
    let host = parse_host_env(env, "127.0.0.1")?;
    let port = parse_port_env(env, 8080)?;
    let cors_raw = env
        .get("CORS_ORIGINS")
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .or_else(|| {
            env.get("CORS_ORIGIN")
                .map(|s| s.trim())
                .filter(|s| !s.is_empty())
        })
        .map(str::to_string)
        .unwrap_or_else(|| "https://aegis-api.example.com".to_string());
    let allow_credentials = parse_boolean_env(env, "CORS_ALLOW_CREDENTIALS", true)?;
    let origins: Vec<String> = cors_raw
        .split(',')
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();
    let cors = CorsConfig::new(origins.clone(), allow_credentials)?;
    let cors_origins = cors.allowed_origins().to_vec();

    let checkpoint_path =
        PathBuf::from(parse_checkpoint_path_env(env, "./data/indexer-state.json")?);
    let healthcheck_path = parse_healthcheck_path_env(env)?.map(PathBuf::from);
    let poll_interval_ms =
        parse_poll_interval(env, "INDEXER_POLL_INTERVAL_MS", "POLL_INTERVAL_MS", 15_000)?;
    let max_consecutive_errors = parse_u64_env(env, "MAX_CONSECUTIVE_ERRORS", 10, 1, 1_000)? as u32;
    let epoch_max_age_sec = parse_u64_env(env, "EPOCH_MAX_AGE_SEC", 120, 1, 86_400)?;
    let health_require_fresh_oracle = parse_boolean_env(
        env,
        "INDEXER_HEALTH_REQUIRE_FRESH_ORACLE",
        false,
    )?;
    let min_gas_reserve_nano = parse_ton_to_nano_env(env, "MIN_GAS_RESERVE_TON", "0.5")?;

    // Trusted-operator allowlist. The primary RPC_API_KEY is forwarded only
    // to same-origin fallbacks (same scheme, ASCII case-insensitive host, and
    // effective port) via `rpc_fallback_api_key`; never to cross-network or
    // third-party hosts. Loopback HTTP URLs (localhost / 127.0.0.1 / [::1])
    // are intentionally accepted only for trusted operator-hosted local RPC
    // nodes.
    let parsed_rpc = parse_daemon_rpc_env(env, None)?;
    let explicit_adnl = parsed_rpc.explicit_adnl;
    let rpc_endpoint = parsed_rpc.rpc_endpoint;
    let rpc_api_key = parsed_rpc.rpc_api_key;
    let rpc_fallback_endpoints = parsed_rpc.rpc_fallback_endpoints;
    let ton_rpc_stack = parsed_rpc.stack_config;
    let names: Vec<String> = (0..MAX_MARKET_COUNT)
        .map(|i| format!("POOL_ADDRESS_MARKET_{i}"))
        .collect();
    let values: Vec<String> = names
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
    let protocol_registry_address = optional_basechain_env_alias_indexer(
        env,
        &["PROTOCOL_REGISTRY_ADDRESS"],
        "protocol registry address",
    )?;
    if !explicit_adnl && protocol_registry_address.is_some() && rpc_endpoint.is_none() {
        return Err(CoreError::Config(
            "PROTOCOL_REGISTRY_ADDRESS requires RPC_ENDPOINT".to_string(),
        ));
    }
    if rpc_endpoint.is_some() && !any && protocol_registry_address.is_none() {
        return Err(CoreError::Config(
            "RPC_ENDPOINT requires POOL_ADDRESS_MARKET_0..2 or PROTOCOL_REGISTRY_ADDRESS".to_string(),
        ));
    }
    if !explicit_adnl && rpc_endpoint.is_none() && any {
        return Err(CoreError::Config(
            "POOL_ADDRESS_MARKET_0..2 require RPC_ENDPOINT".to_string(),
        ));
    }
    let pool_addresses = if any {
        let mut pairs = Vec::new();
        for (i, raw) in values.iter().enumerate() {
            if raw.is_empty() {
                continue;
            }
            let addr = TonAddress::parse_basechain(raw).map_err(|e| {
                CoreError::Config(format!("Environment variable {}: {e}", names[i]))
            })?;
            pairs.push((i as u16, addr));
        }
        Some(pairs)
    } else {
        None
    };

    let rate_limit_per_sec = parse_f64_env(env, "RATE_LIMIT_PER_SEC", 10.0)?;
    let rate_limit_burst = parse_f64_env(env, "RATE_LIMIT_BURST", 60.0)?;
    let rate_limit_max_ips =
        parse_u64_env(env, "RATE_LIMIT_MAX_IPS", 10_000, 1, 1_000_000)? as usize;
    let trust_proxy = parse_boolean_env(env, "TRUST_PROXY", false)?;
    let trust_cloudflare_header = parse_boolean_env(env, "TRUST_CLOUDFLARE_HEADER", false)?;
    let trusted_proxy_hops = parse_u64_env(env, "TRUSTED_PROXY_HOPS", 1, 1, 32)? as usize;
    let max_url_length =
        parse_u64_env(env, "MAX_URL_LENGTH", MAX_URL_LENGTH as u64, 64, 8192)? as usize;
    // Validate rate limiter bounds eagerly.
    let _ = RateLimiter::new(rate_limit_per_sec, rate_limit_burst, rate_limit_max_ips)?;

    aegis_core::alerts::validate_alert_env(env)?;
    let kyt = KytConfig::from_env(env)?;
    let oracle_epoch_address = optional_basechain_env_alias_indexer(
        env,
        &["ORACLE_EPOCH_ADDRESS", "ORACLE_ADDRESS"],
        "oracle epoch address",
    )?;
    let guardian_timelock_address = optional_basechain_env_alias_indexer(
        env,
        &["GUARDIAN_TIMELOCK_ADDRESS", "GUARDIAN_ADDRESS"],
        "guardian timelock address",
    )?;
    let liquidator_address = optional_basechain_env_alias_indexer(
        env,
        &["LIQUIDATOR_ADDRESS", "LIQUIDATOR_WALLET_ADDRESS"],
        "liquidator address",
    )?;
    let oracle_bundle_path = optional_path_env_alias_indexer(
        env,
        &["ORACLE_BUNDLE_PATH", "ORACLE_CHECKPOINT_PATH", "ORACLE_FEEDS_PATH"],
        "ORACLE_BUNDLE_PATH",
    )?;
    let demo_seed = parse_boolean_env(env, "INDEXER_DEMO_SEED", false)?;
    let jetton_metadata = load_jetton_metadata_config(env)?;
    let discovery_config = DiscoveryConfig {
        page_size: parse_u64_env(
            env,
            "DISCOVERY_PAGE_SIZE",
            DEFAULT_DISCOVERY_PAGE_SIZE as u64,
            1,
            256,
        )? as usize,
        max_tracked_positions: parse_u64_env(
            env,
            "MAX_TRACKED_POSITIONS",
            DEFAULT_MAX_TRACKED_POSITIONS as u64,
            1,
            100_000,
        )? as usize,
        max_pages_per_poll: parse_u64_env(
            env,
            "DISCOVERY_MAX_PAGES_PER_POLL",
            DEFAULT_MAX_PAGES_PER_POLL as u64,
            1,
            64,
        )? as usize,
    };

    let ohlcv_enabled = parse_boolean_env(env, "INDEXER_OHLCV_ENABLED", false)?;
    let ohlcv_data_dir = optional_path_env_alias_indexer(
        env,
        &["INDEXER_OHLCV_DIR"],
        "INDEXER_OHLCV_DIR",
    )?;
    let ohlcv_sync_interval_sec = parse_u64_env(
        env,
        "INDEXER_OHLCV_SYNC_INTERVAL_SEC",
        DEFAULT_SYNC_INTERVAL_SEC,
        1,
        86_400,
    )?;
    let ohlcv_checkpoint_interval_sec = parse_u64_env(
        env,
        "INDEXER_OHLCV_CHECKPOINT_INTERVAL_SEC",
        DEFAULT_CHECKPOINT_INTERVAL_SEC,
        1,
        86_400,
    )?;
    let ohlcv_backfill_days = parse_u64_env(
        env,
        "INDEXER_OHLCV_BACKFILL_DAYS",
        u64::from(DEFAULT_BACKFILL_DAYS),
        u64::from(MIN_BACKFILL_DAYS),
        u64::from(MAX_BACKFILL_DAYS),
    )? as u32;
    let ohlcv_tonapi_api_key = env
        .get("TONAPI_API_KEY")
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    if let Some(key) = &ohlcv_tonapi_api_key {
        if key.len() > 512 || key.chars().any(|c| c == '\r' || c == '\n' || c == '\0') {
            return Err(CoreError::Config(
                "TONAPI_API_KEY is too long or invalid".to_string(),
            ));
        }
    }
    let default_ohlcv_spacing_ms = if ohlcv_tonapi_api_key.is_some() {
        DEFAULT_API_KEY_MIN_SPACING_MS
    } else {
        DEFAULT_ANONYMOUS_MIN_SPACING_MS
    };
    let ohlcv_tonapi_min_spacing_ms = parse_u64_env(
        env,
        "INDEXER_OHLCV_TONAPI_MIN_SPACING_MS",
        default_ohlcv_spacing_ms,
        0,
        60_000,
    )?;
    let ohlcv_sync_source = match env
        .get("INDEXER_OHLCV_SOURCE")
        .map(|s| s.trim())
        .unwrap_or("")
    {
        "" => OhlcvSyncSource::Adnl,
        raw => OhlcvSyncSource::parse(raw)?,
    };
    // Strict zero-HTTP ADNL mode defaults history seeding off; HTTP-capable
    // sources keep the one-time annual horizon seed enabled by default.
    let ohlcv_seed_history = parse_boolean_env(
        env,
        "INDEXER_OHLCV_SEED_HISTORY",
        ohlcv_sync_source != OhlcvSyncSource::Adnl,
    )?;
    let ohlcv_liteserver_config_path = optional_path_env_alias_indexer(
        env,
        &["INDEXER_OHLCV_LITESERVER_CONFIG_PATH"],
        "INDEXER_OHLCV_LITESERVER_CONFIG_PATH",
    )?;
    let ohlcv_adnl_max_connections = parse_u64_env(
        env,
        "INDEXER_OHLCV_ADNL_MAX_CONNECTIONS",
        DEFAULT_ADNL_MAX_CONNECTIONS as u64,
        MIN_ADNL_MAX_CONNECTIONS as u64,
        MAX_ADNL_MAX_CONNECTIONS as u64,
    )? as usize;
    let ohlcv_adnl_timeout_ms = parse_u64_env(
        env,
        "INDEXER_OHLCV_ADNL_TIMEOUT_MS",
        DEFAULT_ADNL_TIMEOUT_MS,
        MIN_ADNL_TIMEOUT_MS,
        MAX_ADNL_TIMEOUT_MS,
    )?;
    let ohlcv_toncenter_url = parse_url_env(
        env,
        "INDEXER_OHLCV_TONCENTER_URL",
        Some(TONCENTER_BASE_URL),
        true,
    )?;
    let ohlcv_toncenter_api_key =
        ["INDEXER_OHLCV_TONCENTER_API_KEY", "TONCENTER_MAINNET_API_KEY"]
            .iter()
            .find_map(|name| {
                env.get(*name)
                    .map(|value| value.trim().to_string())
                    .filter(|value| !value.is_empty())
            });
    if let Some(key) = &ohlcv_toncenter_api_key {
        if key.len() > 512 || key.chars().any(|c| c == '\r' || c == '\n' || c == '\0') {
            return Err(CoreError::Config(
                "Toncenter OHLCV API key is too long or invalid".to_string(),
            ));
        }
    }

    Ok(IndexerConfig {
        host,
        port,
        cors_origins,
        cors_allow_credentials: allow_credentials,
        checkpoint_path,
        poll_interval_ms,
        max_consecutive_errors,
        healthcheck_path,
        epoch_max_age_sec,
        health_require_fresh_oracle,
        min_gas_reserve_nano,
        rpc_endpoint,
        rpc_api_key,
        rpc_fallback_endpoints,
        ton_rpc_source: ton_rpc_stack.source,
        ton_network: ton_rpc_stack.network,
        ton_liteserver_config_path: ton_rpc_stack.liteserver_config_path,
        ton_adnl_max_connections: ton_rpc_stack.adnl_max_connections,
        ton_adnl_timeout_ms: ton_rpc_stack.adnl_timeout_ms,
        pool_addresses,
        rate_limit_per_sec,
        rate_limit_burst,
        rate_limit_max_ips,
        trust_proxy,
        trust_cloudflare_header,
        trusted_proxy_hops,
        max_url_length,
        oracle_epoch_address,
        guardian_timelock_address,
        liquidator_address,
        oracle_bundle_path,
        protocol_registry_address,
        discovery_config,
        kyt,
        demo_seed,
        jetton_metadata,
        ohlcv_enabled,
        ohlcv_data_dir,
        ohlcv_sync_interval_sec,
        ohlcv_checkpoint_interval_sec,
        ohlcv_backfill_days,
        ohlcv_tonapi_api_key,
        ohlcv_tonapi_min_spacing_ms,
        ohlcv_toncenter_url,
        ohlcv_toncenter_api_key,
        ohlcv_seed_history,
        ohlcv_sync_source,
        ohlcv_liteserver_config_path,
        ohlcv_adnl_max_connections,
        ohlcv_adnl_timeout_ms,
    })
}

fn default_ohlcv_data_dir(checkpoint_path: &std::path::Path) -> PathBuf {
    match checkpoint_path.parent().filter(|p| !p.as_os_str().is_empty()) {
        Some(parent) => parent.join("ohlcv"),
        None => PathBuf::from("data/ohlcv"),
    }
}

fn load_jetton_metadata_config(env: &EnvMap) -> CoreResult<JettonMetadataConfig> {
    let opt_addr = |name: &str| -> CoreResult<Option<String>> {
        let raw = env
            .get(name)
            .map(|s| s.trim().to_string())
            .unwrap_or_default();
        if raw.is_empty() {
            return Ok(None);
        }
        let addr = TonAddress::parse_basechain(&raw)
            .map_err(|e| CoreError::Config(format!("Environment variable {name}: {e}")))?;
        Ok(Some(addr.to_raw_string()))
    };
    let opt_code = |name: &str| -> CoreResult<Option<String>> {
        let Some(raw_value) = env.get(name) else {
            return Ok(None);
        };
        let raw = raw_value.trim();
        if raw.is_empty() {
            return Err(CoreError::Config(format!(
                "Environment variable {name} must be a valid base64/hex BOC cell"
            )));
        }
        if raw.len() > 4096
            || raw
                .chars()
                .any(|c| c == '\r' || c == '\n' || c == '\0' || c.is_whitespace())
        {
            return Err(CoreError::Config(format!(
                "Environment variable {name} must be a single base64/hex BOC string"
            )));
        }
        let decoded = {
            use base64::Engine;
            if let Some(hex_raw) = raw.strip_prefix("0x") {
                hex::decode(hex_raw)
            } else {
                base64::engine::general_purpose::STANDARD
                    .decode(raw.as_bytes())
                    .or_else(|_| {
                        base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(raw.as_bytes())
                    })
                    .or_else(|_| hex::decode(raw))
            }
        };
        let bytes = match decoded {
            Ok(bytes) => bytes,
            Err(_) => {
                return Err(CoreError::Config(format!(
                    "Environment variable {name} must be a base64/hex BOC cell"
                )));
            }
        };
        if bytes.is_empty() {
            return Err(CoreError::Config(format!(
                "Environment variable {name} must be a valid base64/hex BOC cell"
            )));
        }
        let roots = aegis_core::ton::cell::Cell::from_boc(&bytes).map_err(|_| {
            CoreError::Config(format!(
                "Environment variable {name} must be a valid base64/hex BOC cell"
            ))
        })?;
        if roots.len() != 1 {
            return Err(CoreError::Config(format!(
                "Environment variable {name} must be a valid base64/hex BOC cell"
            )));
        }
        let canonical = {
            use base64::Engine;
            base64::engine::general_purpose::STANDARD.encode(roots[0].to_boc())
        };
        Ok(Some(canonical))
    };
    let usdt_master = opt_addr("USDT_JETTON_MASTER")?;
    let tston_master = opt_addr("TSTON_JETTON_MASTER")?;
    let wton_master = opt_addr("WTON_MASTER_ADDRESS")?;
    let masters = [
        ("USDT_JETTON_MASTER", usdt_master.as_deref()),
        ("TSTON_JETTON_MASTER", tston_master.as_deref()),
        ("WTON_MASTER_ADDRESS", wton_master.as_deref()),
    ];
    for (i, (name_i, addr_i)) in masters.iter().enumerate() {
        let Some(addr_i) = addr_i else {
            continue;
        };
        for (name_j, addr_j) in masters.iter().skip(i + 1) {
            if addr_j.is_some_and(|addr_j| addr_j == *addr_i) {
                return Err(CoreError::Config(format!(
                    "Environment variables {name_i} and {name_j} must not configure the same jetton master address"
                )));
            }
        }
    }
    Ok(JettonMetadataConfig {
        usdt_master,
        usdt_wallet_code_boc: opt_code("USDT_JETTON_WALLET_CODE_BOC")?,
        usdt_layout: parse_u64_env(env, "USDT_JETTON_LAYOUT", 1, 0, 1)? as u8,
        tston_master,
        tston_wallet_code_boc: opt_code("TSTON_JETTON_WALLET_CODE_BOC")?,
        tston_layout: parse_u64_env(env, "TSTON_JETTON_LAYOUT", 0, 0, 1)? as u8,
        tston_silent_bounce_flag: parse_boolean_env(env, "TSTON_HAS_SILENT_BOUNCE_FLAG", false)?,
        wton_master,
        wton_wallet_code_boc: opt_code("WTON_JETTON_WALLET_CODE_BOC")?,
        wton_layout: parse_u64_env(env, "WTON_JETTON_LAYOUT", 0, 0, 1)? as u8,
        wton_silent_bounce_flag: parse_boolean_env(env, "WTON_HAS_SILENT_BOUNCE_FLAG", true)?,
    })
}

// ============================================================================
// Telemetry fetcher
// ============================================================================

#[derive(Clone, Debug, Default, PartialEq)]
pub struct MarketPatch {
    pub s_total: Option<String>,
    pub s_shares: Option<String>,
    pub b_total: Option<String>,
    pub b_shares: Option<String>,
    pub r_reserve: Option<String>,
    pub bad_debt_socialized: Option<String>,
    pub c_total: Option<String>,
    pub c_shares: Option<String>,
    pub utilization_pct: Option<f64>,
    pub ewma_outflow_wad: Option<String>,
    pub tvl_ref_ema_wad: Option<String>,
    pub cb_gamma_pct: Option<f64>,
    pub cb_utilization_pct: Option<f64>,
    pub quarantined_count: Option<u64>,
    pub oracle_age_sec: Option<u64>,
    pub halted_insolvent: Option<bool>,
    pub paused: Option<bool>,
    pub max_supply_cap: Option<String>,
    pub max_col_cap: Option<String>,
    pub sunset_mode: Option<bool>,
    pub registry_status: Option<String>,
    pub registry_version: Option<u16>,
    pub successor_addr: Option<String>,
    pub code_hash: Option<String>,
    pub migration_deadline: Option<u32>,
    pub max_price_jump_bps: Option<u16>,
    pub anchor_col_price_wad: Option<String>,
    pub anchor_loan_price_wad: Option<String>,
    pub max_single_borrow: Option<String>,
    pub max_single_withdraw: Option<String>,
    pub bad_debt_auto_pause_bps: Option<u16>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EpochTelemetry {
    pub epoch_id: u64,
    pub epoch_ts: u32,
    pub epoch_root_hex: String,
}

#[async_trait]
pub trait OracleFeedProvider: Send + Sync {
    async fn feed_snapshots(&self, now_ts: u64) -> CoreResult<Vec<FeedSnapshot>>;
}

pub struct StaticFeedProvider {
    feeds: Vec<FeedSnapshot>,
}

impl StaticFeedProvider {
    pub fn new(feeds: Vec<FeedSnapshot>) -> Self {
        Self { feeds }
    }
}

#[async_trait]
impl OracleFeedProvider for StaticFeedProvider {
    async fn feed_snapshots(&self, _now_ts: u64) -> CoreResult<Vec<FeedSnapshot>> {
        Ok(self.feeds.clone())
    }
}

pub struct FileFeedProvider {
    path: PathBuf,
}

impl FileFeedProvider {
    pub fn new(path: PathBuf) -> Self {
        Self { path }
    }
}

#[async_trait]
impl OracleFeedProvider for FileFeedProvider {
    async fn feed_snapshots(&self, _now_ts: u64) -> CoreResult<Vec<FeedSnapshot>> {
        load_feed_snapshots_from_file(&self.path)
    }
}

#[derive(Clone, Debug, Default)]
pub struct TelemetryBatch {
    pub updates: Vec<(u16, MarketPatch)>,
    pub epoch: Option<EpochTelemetry>,
    pub gas: Vec<GasAlertSnapshot>,
    pub registry: Option<RegistrySnapshot>,
}

#[async_trait]
pub trait TelemetryFetcher: Send + Sync {
    async fn fetch(&self, now_ts: u64) -> CoreResult<TelemetryBatch>;

    /// Resolves live discovered positions against contract state / oracle
    /// feeds. Providers without position support return an empty vector.
    async fn fetch_positions(
        &self,
        _now_ts: u64,
        _positions: &[DiscoveredPosition],
    ) -> CoreResult<Vec<PositionTelemetry>> {
        Ok(Vec::new())
    }

    /// Polls live transaction discovery and returns the exported discovery
    /// state plus all tracked positions. Fetchers without discovery support
    /// return the persisted state unchanged.
    async fn poll_discovery(
        &self,
        _now_ts: u64,
        state: DiscoveryState,
    ) -> CoreResult<(DiscoveryState, Vec<DiscoveredPosition>)> {
        Ok((state, Vec::new()))
    }
}

const MAX_GAS_WATCH_ACCOUNTS: usize = 16;
const MAX_POSITIONS_PER_POSITION_POLL: usize = 2000;

/// Transport placeholder installed while a `PositionDiscovery` poll is in
/// flight on the daemon's injected discovery mutex. It is never used for
/// network calls; only pool/state reads can observe it while the real poller
/// is moved out of the lock. Every transport method fails closed instead of
/// inheriting permissive default implementations.
struct DiscoveryPlaceholderTransport;

impl DiscoveryPlaceholderTransport {
    fn unavailable(method: &str) -> CoreError {
        CoreError::RpcTransport(format!(
            "position discovery placeholder transport cannot service {method} while polling"
        ))
    }
}

#[async_trait]
impl TonRpcTransport for DiscoveryPlaceholderTransport {
    async fn run_get_method(
        &self,
        _address: &TonAddress,
        _method: &str,
        _stack: Vec<aegis_core::ton::stack::StackValue>,
    ) -> CoreResult<aegis_core::ton::stack::GetMethodResult> {
        Err(Self::unavailable("run_get_method"))
    }

    async fn send_boc(
        &self,
        _boc: &[u8],
    ) -> CoreResult<aegis_core::ton::stack::SendBocResult> {
        Err(Self::unavailable("send_boc"))
    }

    async fn get_address_balance(&self, _address: &TonAddress) -> CoreResult<Option<u128>> {
        Err(Self::unavailable("get_address_balance"))
    }

    async fn get_account_active(&self, _address: &TonAddress) -> CoreResult<Option<bool>> {
        Err(Self::unavailable("get_account_active"))
    }

    async fn get_transactions(
        &self,
        _address: &TonAddress,
        _limit: usize,
        _after_lt: Option<u64>,
        _after_hash: Option<&str>,
    ) -> CoreResult<Vec<aegis_core::ton::rpc::TonTransaction>> {
        Err(Self::unavailable("get_transactions"))
    }

    async fn get_transactions_before(
        &self,
        _address: &TonAddress,
        _limit: usize,
        _before_lt: u64,
        _before_hash: &str,
    ) -> CoreResult<Option<Vec<aegis_core::ton::rpc::TonTransaction>>> {
        Err(Self::unavailable("get_transactions_before"))
    }

    async fn get_latest_transactions(
        &self,
        _address: &TonAddress,
        _limit: usize,
    ) -> CoreResult<Vec<aegis_core::ton::rpc::TonTransaction>> {
        Err(Self::unavailable("get_latest_transactions"))
    }
}

/// Polls a transport-backed `PositionDiscovery` without holding the shared
/// discovery mutex across network awaits: snapshot pools/config/state under a
/// short lock, poll a temporary clone, then commit the result under another
/// short lock (retrying if pools/state changed concurrently).
async fn poll_position_discovery_with_transport(
    discovery: &tokio::sync::Mutex<PositionDiscovery>,
    transport: Arc<dyn TonRpcTransport>,
    now_ts: u64,
    restore: Option<DiscoveryState>,
) -> CoreResult<(DiscoveryPollResult, DiscoveryState)> {
    for attempt in 0..3 {
        let (base_state, pools, config) = {
            let mut disc = discovery.lock().await;
            if attempt == 0 {
                if let Some(state) = restore.clone() {
                    disc.restore_state(state)?;
                }
            }
            (
                disc.export_state(),
                disc.pools().to_vec(),
                disc.config().clone(),
            )
        };
        let mut local =
            PositionDiscovery::new(transport.clone(), pools.clone(), config)?;
        local.restore_state(base_state.clone())?;
        let poll = local.poll_once(now_ts).await?;
        let exported = local.export_state();
        let mut disc = discovery.lock().await;
        if disc.pools() == pools.as_slice() && disc.export_state() == base_state {
            disc.restore_state(exported.clone())?;
            return Ok((poll, exported));
        }
    }
    Err(CoreError::invalid(
        "position discovery state changed concurrently during poll; retry next tick",
    ))
}

/// Performs one serialized swapped poll. The gate is acquired before the real
/// poller is swapped out (outside the discovery mutex so state/pool readers
/// stay unblocked), and the real poller is always restored before the gate is
/// released.
async fn run_swapped_position_discovery_poll(
    discovery: Arc<tokio::sync::Mutex<PositionDiscovery>>,
    poll_gate: Arc<tokio::sync::Mutex<()>>,
    now_ts: u64,
    restore: Option<DiscoveryState>,
) -> CoreResult<(DiscoveryPollResult, DiscoveryState)> {
    let _poll_guard = poll_gate.lock().await;
    let mut disc = {
        let mut guard = discovery.lock().await;
        if let Some(state) = restore {
            guard.restore_state(state)?;
        }
        let mut placeholder = PositionDiscovery::new(
            Arc::new(DiscoveryPlaceholderTransport),
            guard.pools().to_vec(),
            guard.config().clone(),
        )?;
        placeholder.restore_state(guard.export_state())?;
        std::mem::replace(&mut *guard, placeholder)
    };
    let poll_result = disc.poll_once(now_ts).await;
    let mut guard = discovery.lock().await;
    let current_pools = guard.pools().to_vec();
    *guard = disc;
    if guard.pools() != current_pools.as_slice() {
        if let Err(err) = guard.set_pools(current_pools) {
            log_warn(
                "aegis-indexer",
                &format!("preserving discovery pool refresh after poll failed: {err}"),
            );
        }
    }
    let poll = poll_result?;
    let exported = guard.export_state();
    Ok((poll, exported))
}

/// Polls an injected `PositionDiscovery` without holding its shared mutex
/// across network awaits by swapping the object out behind a structurally
/// equivalent placeholder and restoring the polled object before returning.
/// The acquire + swap + poll + restore sequence runs in a spawned owner task
/// so cancelling this caller future cannot strand the placeholder or lose the
/// real poller.
async fn poll_position_discovery_swapped(
    discovery: &Arc<tokio::sync::Mutex<PositionDiscovery>>,
    poll_gate: &Arc<tokio::sync::Mutex<()>>,
    now_ts: u64,
    restore: Option<DiscoveryState>,
) -> CoreResult<(DiscoveryPollResult, DiscoveryState)> {
    let discovery = discovery.clone();
    let poll_gate = poll_gate.clone();
    let task = tokio::spawn(async move {
        run_swapped_position_discovery_poll(discovery, poll_gate, now_ts, restore).await
    });
    match task.await {
        Ok(result) => result,
        Err(err) => Err(CoreError::RpcTransport(format!(
            "position discovery poll task did not complete: {err}"
        ))),
    }
}

pub struct RpcTelemetryFetcher {
    transport: Arc<dyn TonRpcTransport>,
    pool_addresses: Mutex<Vec<(u16, TonAddress)>>,
    registry_client: Option<ProtocolRegistryClient>,
    /// Explicitly configured optional markets (3..=31) resolved from the
    /// ProtocolRegistry in addition to canonical 0..=2 (M1).
    optional_market_ids: BTreeSet<u16>,
    resolved_registry: Mutex<Option<RegistrySnapshot>>,
    min_gas_reserve_nano: u128,
    extra_gas_accounts: Vec<(String, TonAddress)>,
    feed_provider: Option<Arc<dyn OracleFeedProvider>>,
    /// Per-pool ledger snapshots keyed by canonical Basechain pool raw address
    /// (maintains separate V2 active and V1 sunset pool ratios — AUD2-M1).
    pool_cache: Mutex<std::collections::HashMap<String, PoolStateSnapshot>>,
    /// Rotating start index for fair position polling beyond the per-poll cap.
    position_cursor: AtomicUsize,
    discovery: tokio::sync::Mutex<PositionDiscovery>,
    discovery_config: DiscoveryConfig,
    discovery_initialized: AtomicBool,
    ton_network: Option<TonNetwork>,
}

impl RpcTelemetryFetcher {
    pub fn new<I>(
        transport: Arc<dyn TonRpcTransport>,
        pool_addresses: I,
    ) -> CoreResult<Self>
    where
        I: IntoIterator<Item = TonAddress>,
    {
        let pairs: Vec<(u16, TonAddress)> = pool_addresses
            .into_iter()
            .enumerate()
            .map(|(i, addr)| (i as u16, addr))
            .collect();
        Self::new_with_markets(transport, pairs)
    }

    /// Constructs a fetcher from explicit `(market_id, pool_address)` pairs
    /// (markets 0..=31, gaps allowed).
    pub fn new_with_markets(
        transport: Arc<dyn TonRpcTransport>,
        mut market_pools: Vec<(u16, TonAddress)>,
    ) -> CoreResult<Self> {
        let mut seen = std::collections::BTreeSet::new();
        for (market_id, _) in &market_pools {
            if (*market_id as usize) >= MAX_MARKET_COUNT {
                return Err(CoreError::Config(format!(
                    "marketId {market_id} out of supported range 0..=31"
                )));
            }
            if !seen.insert(*market_id) {
                return Err(CoreError::Config(format!(
                    "duplicate marketId {market_id} in static pool configuration"
                )));
            }
        }
        let optional_market_ids: BTreeSet<u16> = market_pools
            .iter()
            .filter_map(|(market_id, _)| {
                if (3..MAX_MARKET_COUNT as u16).contains(market_id) {
                    Some(*market_id)
                } else {
                    None
                }
            })
            .collect();
        market_pools.sort_by_key(|(id, _)| *id);
        let subscriptions: Vec<PoolSubscription> = market_pools
            .iter()
            .map(|(market_id, pool_address)| PoolSubscription {
                market_id: *market_id,
                pool_address: *pool_address,
            })
            .collect();
        let discovery =
            PositionDiscovery::new(transport.clone(), subscriptions, DiscoveryConfig::default())?;
        Ok(Self {
            transport,
            pool_addresses: Mutex::new(market_pools),
            registry_client: None,
            optional_market_ids,
            resolved_registry: Mutex::new(None),
            min_gas_reserve_nano: 0,
            extra_gas_accounts: Vec::new(),
            feed_provider: None,
            pool_cache: Mutex::new(std::collections::HashMap::new()),
            position_cursor: AtomicUsize::new(0),
            discovery: tokio::sync::Mutex::new(discovery),
            discovery_config: DiscoveryConfig::default(),
            discovery_initialized: AtomicBool::new(false),
            ton_network: None,
        })
    }

    /// Registry auto-discovery constructor: active/sunset pools for markets
    /// `0..=31` are resolved live from `ProtocolRegistry` on each fetch.
    pub fn new_with_registry(
        transport: Arc<dyn TonRpcTransport>,
        registry_address: TonAddress,
        discovery_config: DiscoveryConfig,
    ) -> CoreResult<Self> {
        let registry_client = ProtocolRegistryClient::new(transport.clone(), registry_address)?;
        let discovery =
            PositionDiscovery::new(transport.clone(), Vec::new(), discovery_config.clone())?;
        Ok(Self {
            transport,
            pool_addresses: Mutex::new(Vec::new()),
            registry_client: Some(registry_client),
            optional_market_ids: BTreeSet::new(),
            resolved_registry: Mutex::new(None),
            min_gas_reserve_nano: 0,
            extra_gas_accounts: Vec::new(),
            feed_provider: None,
            pool_cache: Mutex::new(std::collections::HashMap::new()),
            position_cursor: AtomicUsize::new(0),
            discovery: tokio::sync::Mutex::new(discovery),
            discovery_config,
            discovery_initialized: AtomicBool::new(false),
            ton_network: None,
        })
    }

    /// Explicitly opts optional market ids (3..=31) into ProtocolRegistry
    /// polling. Canonical markets 0..=2 are always polled; unlisted optional
    /// markets are never queried, avoiding the 29x NotFound RPC storm (M1).
    pub fn with_optional_markets<I>(mut self, market_ids: I) -> Self
    where
        I: IntoIterator<Item = u16>,
    {
        for market_id in market_ids {
            if (3..MAX_MARKET_COUNT as u16).contains(&market_id) {
                self.optional_market_ids.insert(market_id);
            }
        }
        self
    }

    pub fn with_protocol_registry(mut self, registry_address: TonAddress) -> CoreResult<Self> {
        self.registry_client =
            Some(ProtocolRegistryClient::new(self.transport.clone(), registry_address)?);
        *self.resolved_registry.lock().unwrap_or_else(|e| e.into_inner()) = None;
        Ok(self)
    }

    pub fn with_discovery_config(mut self, config: DiscoveryConfig) -> CoreResult<Self> {
        let current = self.pool_addresses.lock().unwrap_or_else(|e| e.into_inner()).clone();
        let subscriptions: Vec<PoolSubscription> = if self.registry_client.is_some() {
            Vec::new()
        } else {
            current
                .iter()
                .map(|(market_id, pool_address)| PoolSubscription {
                    market_id: *market_id,
                    pool_address: *pool_address,
                })
                .collect()
        };
        self.discovery = tokio::sync::Mutex::new(PositionDiscovery::new(
            self.transport.clone(),
            subscriptions,
            config.clone(),
        )?);
        self.discovery_config = config;
        self.discovery_initialized = AtomicBool::new(false);
        Ok(self)
    }

    /// Enables the live TON gas-reserve balance alert hook. When the configured
    /// RPC transport supports balance lookups (Toncenter v2 GET
    /// `/getAddressBalance` / v3 `addressInformation`), each polled pool
    /// balance is emitted as a `GasAlertSnapshot` and evaluated by
    /// `derive_indexer_alerts`. Transports without a balance endpoint return
    /// `Ok(None)` and are skipped cleanly.
    pub fn with_min_gas_reserve_nano(mut self, min_gas_reserve_nano: u128) -> Self {
        self.min_gas_reserve_nano = min_gas_reserve_nano;
        self
    }

    pub fn with_extra_gas_accounts(
        mut self,
        accounts: Vec<(String, TonAddress)>,
    ) -> CoreResult<Self> {
        if accounts.len() > MAX_GAS_WATCH_ACCOUNTS {
            return Err(CoreError::invalid(format!(
                "gas watch accounts exceed max {MAX_GAS_WATCH_ACCOUNTS}"
            )));
        }
        for (name, addr) in &accounts {
            if name.is_empty()
                || name.len() > 64
                || name.chars().any(|c| c.is_control())
            {
                return Err(CoreError::invalid("invalid gas watch account name"));
            }
            if !addr.is_basechain() {
                return Err(CoreError::Address(
                    "gas watch account must be Basechain (wc=0)".to_string(),
                ));
            }
        }
        self.extra_gas_accounts = accounts;
        Ok(self)
    }

    pub fn with_feed_provider(mut self, provider: Arc<dyn OracleFeedProvider>) -> Self {
        self.feed_provider = Some(provider);
        self
    }

    pub fn with_ton_network(mut self, network: TonNetwork) -> Self {
        self.ton_network = Some(network);
        self
    }

    fn cached_pool(&self, pool_key: &str) -> Option<PoolStateSnapshot> {
        self.pool_cache
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(pool_key)
            .cloned()
    }

    fn store_cached_pool(&self, pool_key: &str, pool: PoolStateSnapshot) {
        self.pool_cache
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(pool_key.to_string(), pool);
    }

    async fn resolve_pools(
        &self,
        refresh: bool,
    ) -> CoreResult<(Vec<(u16, TonAddress)>, Option<RegistrySnapshot>)> {
        if let Some(client) = &self.registry_client {
            let need = refresh || self.resolved_registry.lock().unwrap_or_else(|e| e.into_inner()).is_none();
            if need {
                let snapshot = resolve_registry_markets_selected(
                    client,
                    self.optional_market_ids.iter().copied(),
                    "aegis-indexer",
                )
                .await?;
                let mut active: Vec<(u16, TonAddress)> = Vec::new();
                let mut seen = std::collections::BTreeSet::new();
                for m in &snapshot.markets {
                    if (m.market_id as usize) < MAX_MARKET_COUNT
                        && seen.insert(m.market_id)
                    {
                        active.push((m.market_id, m.active.pool_addr));
                    }
                }
                active.sort_by_key(|(id, _)| *id);
                if !(0u16..3).all(|id| seen.contains(&id)) {
                    return Err(CoreError::Protocol(
                        "ProtocolRegistry did not resolve markets 0, 1 and 2".to_string(),
                    ));
                }
                *self.pool_addresses.lock().unwrap_or_else(|e| e.into_inner()) = active;
                *self.resolved_registry.lock().unwrap_or_else(|e| e.into_inner()) = Some(snapshot);
            }
            let snapshot = self.resolved_registry.lock().unwrap_or_else(|e| e.into_inner()).clone();
            let active = self.pool_addresses.lock().unwrap_or_else(|e| e.into_inner()).clone();
            Ok((active, snapshot))
        } else {
            Ok((self.pool_addresses.lock().unwrap_or_else(|e| e.into_inner()).clone(), None))
        }
    }

    async fn apply_registry_discovery_pools(
        &self,
        snapshot: &RegistrySnapshot,
    ) -> CoreResult<()> {
        let mut subscriptions = Vec::new();
        for m in &snapshot.markets {
            subscriptions.push(PoolSubscription {
                market_id: m.market_id,
                pool_address: m.active.pool_addr,
            });
            if let Some(sunset) = &m.sunset {
                subscriptions.push(PoolSubscription {
                    market_id: m.market_id,
                    pool_address: sunset.pool_addr,
                });
            }
        }
        let mut disc = self.discovery.lock().await;
        disc.set_pools(subscriptions)?;
        Ok(())
    }
}

#[async_trait]
impl TelemetryFetcher for RpcTelemetryFetcher {
    async fn fetch(&self, now_ts: u64) -> CoreResult<TelemetryBatch> {
        let (active, registry_snapshot) = self.resolve_pools(true).await?;
        if let Some(snapshot) = &registry_snapshot {
            self.apply_registry_discovery_pools(snapshot).await?;
        }
        self.pool_cache.lock().unwrap_or_else(|e| e.into_inner()).clear();
        let mut clients = Vec::with_capacity(active.len());
        for (market_id, addr) in &active {
            clients.push((
                *market_id,
                AegisTonRpc::new(self.transport.clone(), *addr, None, None)?,
            ));
        }
        let mut updates = Vec::with_capacity(active.len());
        let mut gas: Vec<GasAlertSnapshot> =
            Vec::with_capacity(active.len() + self.extra_gas_accounts.len());
        let mut newest_epoch: Option<EpochTelemetry> = None;
        for (idx, (market_id, rpc)) in clients.iter().enumerate() {
            let fetched = async {
                let pool = rpc.get_pool_state().await?;
                let oracle = rpc.get_oracle_state().await?;
                let escrow = rpc.get_escrow_counts().await?;
                let cb = rpc.get_circuit_breaker_state().await?;
                Ok::<_, CoreError>((pool, oracle, escrow, cb))
            }
            .await;
            let (pool, oracle, escrow, cb) = match fetched {
                Ok(v) => v,
                Err(err) if *market_id >= 3 => {
                    log_warn(
                        "aegis-indexer",
                        &format!(
                            "optional market {market_id} pool telemetry read failed: {err} — skipping optional market"
                        ),
                    );
                    continue;
                }
                Err(err) => return Err(err),
            };
            let balance = match rpc.get_address_balance().await {
                Ok(balance) => balance,
                Err(err) => {
                    log_warn(
                        "aegis-indexer",
                        &format!(
                            "getAddressBalance failed for pool-{market_id}: {err} (gas telemetry skipped)"
                        ),
                    );
                    None
                }
            };
            let pool_snapshot = PoolStateSnapshot {
                market_id: pool.market_id,
                c_total: pool.c_total,
                c_shares: pool.c_shares,
                b_total: pool.b_total,
                b_shares: pool.b_shares,
                s_total: pool.s_total,
                s_shares: pool.s_shares,
                r_reserve: pool.r_reserve,
                bad_debt_socialized: pool.bad_debt_socialized,
                halted_insolvent: pool.halted_insolvent,
                paused: pool.paused,
            };
            self.store_cached_pool(&active[idx].1.to_raw_string(), pool_snapshot);
            if let Some(balance) = balance {
                gas.push(GasAlertSnapshot {
                    account: format!("pool-{market_id}"),
                    gas_reserve_nano: balance,
                    min_gas_reserve_nano: self.min_gas_reserve_nano,
                });
            }
            let threshold = mul_div_floor_u128(cb.tvl_ref_ema, cb.cb_gamma_wad, WAD)?;
            let cb_util = if threshold > 0 {
                aegis_core::env::ratio_pct(cb.outflow_ewma, threshold, 2)
            } else {
                0.0
            };
            let oracle_age_sec = if oracle.epoch_ts == 0 {
                86_400
            } else {
                now_ts.saturating_sub(oracle.epoch_ts as u64)
            };
            updates.push((
                *market_id,
                MarketPatch {
                    s_total: Some(pool.s_total.to_string()),
                    s_shares: Some(pool.s_shares.to_string()),
                    b_total: Some(pool.b_total.to_string()),
                    b_shares: Some(pool.b_shares.to_string()),
                    r_reserve: Some(pool.r_reserve.to_string()),
                    bad_debt_socialized: Some(pool.bad_debt_socialized.to_string()),
                    c_total: Some(pool.c_total.to_string()),
                    c_shares: Some(pool.c_shares.to_string()),
                    utilization_pct: Some(aegis_core::env::ratio_pct(
                        pool.b_total,
                        pool.s_total,
                        2,
                    )),
                    ewma_outflow_wad: Some(cb.outflow_ewma.to_string()),
                    tvl_ref_ema_wad: Some(cb.tvl_ref_ema.to_string()),
                    cb_gamma_pct: Some(aegis_core::env::ratio_pct(cb.cb_gamma_wad, WAD, 2)),
                    cb_utilization_pct: Some(cb_util),
                    quarantined_count: Some(escrow.quarantine),
                    oracle_age_sec: Some(oracle_age_sec),
                    halted_insolvent: Some(pool.halted_insolvent),
                    paused: Some(pool.paused),
                    ..MarketPatch::default()
                },
            ));
            let epoch = EpochTelemetry {
                epoch_id: oracle.epoch_id,
                epoch_ts: oracle.epoch_ts,
                epoch_root_hex: oracle.epoch_price_root.to_hex_string(),
            };
            if newest_epoch
                .as_ref()
                .map(|e| epoch.epoch_id > e.epoch_id)
                .unwrap_or(true)
            {
                newest_epoch = Some(epoch);
            }
        }
        // Optional getters polled after base getters so transports/mocks that
        // predate `getCapState` / `getSecurityGuards` fall back gracefully.
        for (market_id, rpc) in clients.iter() {
            if !updates.iter().any(|(id, _)| id == market_id) {
                continue;
            }
            let cap = match rpc.get_cap_state_optional().await {
                Ok(Some(c)) => Some(c),
                // Missing getter / non-zero exit: leave existing caps intact.
                Ok(None) => None,
                // Malformed successful stack must never be silently masked
                // as zero caps (SIM-L3).
                Err(e) if e.to_string().contains("malformed stack") => {
                    if *market_id >= 3 {
                        log_warn(
                            "aegis-indexer",
                            &format!(
                                "optional market {market_id} cap state malformed: {e} — skipping optional getters"
                            ),
                        );
                        continue;
                    }
                    return Err(e);
                }
                // Transient RPC error: never fabricate CapState::default()
                // zeros over previously stored market caps.
                Err(e) => {
                    log_warn(
                        "aegis-indexer",
                        &format!(
                            "getCapState failed for market {market_id}: {e} (leaving previous caps unchanged)"
                        ),
                    );
                    None
                }
            };
            let guards = match rpc.get_security_guards_optional().await {
                Ok(g) => g,
                Err(e) if e.to_string().contains("malformed stack") => {
                    if *market_id >= 3 {
                        log_warn(
                            "aegis-indexer",
                            &format!(
                                "optional market {market_id} security guards malformed: {e} — skipping optional guards"
                            ),
                        );
                        None
                    } else {
                        return Err(e);
                    }
                }
                Err(_) => None,
            };
            if let Some((_, patch)) = updates.iter_mut().find(|(id, _)| id == market_id) {
                if let Some(cap) = cap {
                    patch.max_supply_cap = Some(cap.max_supply_cap.to_string());
                    patch.max_col_cap = Some(cap.max_col_cap.to_string());
                    patch.sunset_mode = Some(cap.sunset_mode);
                }
                if let Some(g) = guards {
                    patch.max_price_jump_bps = Some(g.max_price_jump_bps);
                    patch.anchor_col_price_wad = Some(g.anchor_col_price_wad.to_string());
                    patch.anchor_loan_price_wad = Some(g.anchor_loan_price_wad.to_string());
                    patch.max_single_borrow = Some(g.max_single_borrow.to_string());
                    patch.max_single_withdraw = Some(g.max_single_withdraw.to_string());
                    patch.bad_debt_auto_pause_bps = Some(g.bad_debt_auto_pause_bps);
                }
            }
        }
        for (name, addr) in &self.extra_gas_accounts {
            match self.transport.get_address_balance(addr).await {
                Ok(Some(balance)) => gas.push(GasAlertSnapshot {
                    account: name.clone(),
                    gas_reserve_nano: balance,
                    min_gas_reserve_nano: self.min_gas_reserve_nano,
                }),
                Ok(None) => {}
                Err(err) => log_warn(
                    "aegis-indexer",
                    &format!(
                        "getAddressBalance failed for {name}: {err} (gas telemetry skipped)"
                    ),
                ),
            }
        }
        Ok(TelemetryBatch {
            updates,
            epoch: newest_epoch,
            gas,
            registry: registry_snapshot,
        })
    }

    async fn fetch_positions(
        &self,
        now_ts: u64,
        positions: &[DiscoveredPosition],
    ) -> CoreResult<Vec<PositionTelemetry>> {
        if positions.is_empty() {
            return Ok(Vec::new());
        }
        let (active, registry_snapshot) = self.resolve_pools(false).await?;
        let subscribed: Vec<(u16, String)> = {
            let disc = self.discovery.lock().await;
            disc.pools()
                .iter()
                .map(|p| (p.market_id, p.pool_address.to_raw_string()))
                .collect()
        };
        let mut ordered: Vec<&DiscoveredPosition> = positions.iter().collect();
        ordered.sort_by(|a, b| {
            a.market_id
                .cmp(&b.market_id)
                .then_with(|| a.position_address.cmp(&b.position_address))
        });
        let total_positions = ordered.len();
        let window = MAX_POSITIONS_PER_POSITION_POLL.min(total_positions);
        if total_positions > window {
            let start = self
                .position_cursor
                .fetch_add(window, Ordering::Relaxed)
                % total_positions;
            ordered.rotate_left(start);
        }
        ordered.truncate(window);
        let feeds: Vec<FeedSnapshot> = match &self.feed_provider {
            Some(provider) => provider.feed_snapshots(now_ts).await?,
            None => Vec::new(),
        };
        let mut out = Vec::new();
        for d in ordered {
            let market_id = d.market_id;
            if (market_id as usize) >= MAX_MARKET_COUNT {
                continue;
            }
            let Some(market) = market_config_for_offchain(market_id) else {
                aegis_core::daemon::log_warn(
                    "aegis-indexer",
                    &format!(
                        "skipping risk scan for position in market {market_id}: no explicit risk/feed/decimals config (degraded fail-closed)"
                    ),
                );
                continue;
            };
            let Ok(pos_addr) = TonAddress::parse_basechain(&d.position_address) else {
                continue;
            };
            let active_pool = active
                .iter()
                .find(|(id, _)| *id == market_id)
                .map(|(_, addr)| *addr);
            // Resolve the originating pool (active V2 or sunset V1) per
            // position, never assuming the active pool for V1 sunset debt
            // (AUD2-M1).
            let expected_pool = if d.pool_address.trim().is_empty() {
                let Some(addr) = active_pool else {
                    continue;
                };
                addr
            } else {
                let Ok(pool) = TonAddress::parse_basechain(&d.pool_address) else {
                    continue;
                };
                let active_match = active_pool == Some(pool);
                let registry_match = registry_snapshot
                    .as_ref()
                    .map(|snap| {
                        snap.markets.iter().any(|m| {
                            m.market_id == market_id
                                && (m.active.pool_addr == pool
                                    || m.sunset
                                        .as_ref()
                                        .map(|s| s.pool_addr == pool)
                                        .unwrap_or(false))
                        })
                    })
                    .unwrap_or(false);
                let pool_raw = pool.to_raw_string();
                let subscription_match = subscribed
                    .iter()
                    .any(|(mid, addr)| *mid == market_id && addr == &pool_raw);
                // With registry metadata available, only registry active/sunset
                // pools are eligible; old redeployed-pool ghosts are skipped.
                let allowed = if registry_snapshot.is_some() {
                    registry_match
                } else {
                    active_match || subscription_match
                };
                if !allowed {
                    continue;
                }
                pool
            };
            // Compute isSunset from the registry's sunset pools (fallback to
            // non-active pool comparison for static/legacy non-registry mode).
            let is_sunset = match registry_snapshot.as_ref() {
                Some(snap) => snap.markets.iter().any(|m| {
                    m.market_id == market_id
                        && m.sunset
                            .as_ref()
                            .map(|s| s.pool_addr == expected_pool)
                            .unwrap_or(false)
                }),
                None => active_pool != Some(expected_pool),
            };
            let Ok(rpc) = AegisTonRpc::new(self.transport.clone(), expected_pool, None, None)
            else {
                continue;
            };
            let ps = match rpc.get_position_state(&pos_addr).await {
                Ok(ps) => ps,
                Err(err) => {
                    // Transient RPC failure: preserve existing telemetry rather
                    // than overwriting with zeros (AUD2-M6).
                    aegis_core::daemon::log_warn(
                        "aegis-indexer",
                        &format!(
                            "getPositionState failed for {}: {} (preserving previous telemetry)",
                            pos_addr.to_raw_string(),
                            err
                        ),
                    );
                    continue;
                }
            };
            let refund = match rpc.get_pending_refund(ps.owner_hash).await {
                Ok(v) => Some(v),
                Err(err) => {
                    aegis_core::daemon::log_warn(
                        "aegis-indexer",
                        &format!(
                            "getRefundBalances failed for {}: {} (preserving previous refund balances)",
                            pos_addr.to_raw_string(),
                            err
                        ),
                    );
                    None
                }
            };
            let refunds_known = refund.is_some();
            let (refund_l, refund_c) = refund.unwrap_or((0, 0));
            if ps.pool_addr != expected_pool {
                aegis_core::daemon::log_warn(
                    "aegis-indexer",
                    &format!(
                        "position {} reports pool {} != expected {}; skipping",
                        pos_addr.to_raw_string(),
                        ps.pool_addr.to_raw_string(),
                        expected_pool.to_raw_string()
                    ),
                );
                continue;
            }
            let initialized = ps.initialized;
            let col_shares = ps.col_shares;
            let sup_shares = ps.sup_shares;
            let debt_shares = ps.debt_shares;
            let pending_wd_col = ps.pending_wd_col;
            let pending_wd_sup = ps.pending_wd_sup;
            let owner_from_state = if initialized {
                Some(TonAddress::new(0, ps.owner_hash.to_be_bytes()).to_raw_string())
            } else {
                None
            };
            // Real PQ metadata via getPqState(pos_addr); missing/uninitialized
            // getter degrades gracefully to telemetry-only metadata (AUD2-H3).
            // Transient errors keep `pq_state_known = false` so previously
            // stored `pqInitialized` / account PQ metadata is preserved.
            let (pq, pq_state_known) = match rpc.get_pq_state(&pos_addr).await {
                Ok(pq) => {
                    let network_ok = match self.ton_network {
                        Some(net) => {
                            let expected = net.network_id();
                            let initialized = pq.xmss_height > 0 && !pq.xmss_root.is_zero();
                            if initialized {
                                pq.network_id == expected
                            } else {
                                pq.network_id == 0 || pq.network_id == expected
                            }
                        }
                        None => true,
                    };
                    if network_ok {
                        (pq_state_to_metadata(&pq), true)
                    } else {
                        aegis_core::daemon::log_warn(
                            "aegis-indexer",
                            &format!(
                                "getPqState network_id mismatch for {}: got {} expected {} (preserving previous telemetry)",
                                pos_addr.to_raw_string(),
                                pq.network_id,
                                self.ton_network
                                    .map(|n| n.network_id().to_string())
                                    .unwrap_or_else(|| "unknown".to_string())
                            ),
                        );
                        (None, false)
                    }
                }
                Err(err) => match self.transport.get_account_active(&pos_addr).await {
                    // Merkle-proven absent/uninitialized account: genuinely
                    // uninitialized rather than a transient RPC failure.
                    Ok(Some(false)) => (None, true),
                    _ => {
                        aegis_core::daemon::log_warn(
                            "aegis-indexer",
                            &format!(
                                "getPqState failed for {}: {} (preserving previous PQ telemetry)",
                                pos_addr.to_raw_string(),
                                err
                            ),
                        );
                        (None, false)
                    }
                },
            };
            let owner = match owner_from_state {
                Some(o) => o,
                None => match d.owner.as_deref().and_then(|o| canonicalize_basechain(o).ok()) {
                    Some(o) => o,
                    None => continue,
                },
            };
            if !initialized
                && col_shares == 0
                && sup_shares == 0
                && debt_shares == 0
                && pending_wd_col == 0
                && pending_wd_sup == 0
            {
                out.push(PositionTelemetry {
                    market_id,
                    owner,
                    position_address: pos_addr.to_raw_string(),
                    pool_address: expected_pool.to_raw_string(),
                    is_sunset,
                    col_amount: "0".to_string(),
                    sup_amount: "0".to_string(),
                    debt_amount: "0".to_string(),
                    health_factor: 0.0,
                    health_factor_wad: "0".to_string(),
                    effective_col_shares: "0".to_string(),
                    pending_wd_col: "0".to_string(),
                    pending_wd_sup: "0".to_string(),
                    col_shares: "0".to_string(),
                    supply_shares: "0".to_string(),
                    debt_shares: "0".to_string(),
                    is_liquidatable: false,
                    refund_l: refund_l.to_string(),
                    refund_c: refund_c.to_string(),
                    pq,
                    refunds_known: Some(refunds_known),
                    pq_state_known: Some(pq_state_known),
                });
                continue;
            }
            let pool_key = expected_pool.to_raw_string();
            let pool_snapshot = match self.cached_pool(&pool_key) {
                Some(v) => v,
                None => {
                    let ps = match rpc.get_pool_state().await {
                        Ok(ps) => ps,
                        Err(err) => {
                            log_warn(
                                "aegis-indexer",
                                &format!(
                                    "getPoolState failed for pool {pool_key} during position poll: {err} (skipping positions for this pool)"
                                ),
                            );
                            continue;
                        }
                    };
                    if ps.market_id != market_id {
                        continue;
                    }
                    let snap = PoolStateSnapshot {
                        market_id: ps.market_id,
                        c_total: ps.c_total,
                        c_shares: ps.c_shares,
                        b_total: ps.b_total,
                        b_shares: ps.b_shares,
                        s_total: ps.s_total,
                        s_shares: ps.s_shares,
                        r_reserve: ps.r_reserve,
                        bad_debt_socialized: ps.bad_debt_socialized,
                        halted_insolvent: ps.halted_insolvent,
                        paused: ps.paused,
                    };
                    self.store_cached_pool(&pool_key, snap.clone());
                    snap
                }
            };
            if pool_snapshot.market_id != market_id {
                continue;
            }
            let col_amount =
                to_assets_floor(col_shares, pool_snapshot.c_total, pool_snapshot.c_shares)
                    .unwrap_or(0);
            let sup_amount =
                to_assets_floor(sup_shares, pool_snapshot.s_total, pool_snapshot.s_shares)
                    .unwrap_or(0);
            let debt_amount = if debt_shares == 0 {
                0
            } else {
                to_assets_ceil(debt_shares, pool_snapshot.b_total, pool_snapshot.b_shares)
                    .unwrap_or(0)
            };
            let effective_col_shares = col_shares.saturating_add(pending_wd_col);
            let col_feed = feeds.iter().find(|f| f.feed_id == market.col_feed_id);
            let loan_feed = feeds.iter().find(|f| f.feed_id == market.loan_feed_id);
            let (health_factor_wad, is_liquidatable) = match (col_feed, loan_feed) {
                (Some(cf), Some(lf)) if pool_snapshot.b_shares > 0 && pool_snapshot.c_shares > 0 => {
                    let pos = PositionSnapshot {
                        market_id,
                        owner: owner.clone(),
                        col_shares,
                        sup_shares,
                        debt_shares,
                        pending_wd_col,
                        pending_wd_sup,
                    };
                    match scan_position(&market, &pool_snapshot, &pos, cf, lf, now_ts) {
                        Ok(scan) => (scan.health_factor_wad, scan.is_liquidatable),
                        Err(_) => (0, false),
                    }
                }
                _ => {
                    if debt_shares == 0 {
                        (HF_INFINITE_WAD, false)
                    } else {
                        (0, false)
                    }
                }
            };
            out.push(PositionTelemetry {
                market_id,
                owner,
                position_address: pos_addr.to_raw_string(),
                pool_address: expected_pool.to_raw_string(),
                is_sunset,
                col_amount: col_amount.to_string(),
                sup_amount: sup_amount.to_string(),
                debt_amount: debt_amount.to_string(),
                health_factor: aegis_core::env::wad_to_f64(health_factor_wad),
                health_factor_wad: health_factor_wad.to_string(),
                effective_col_shares: effective_col_shares.to_string(),
                pending_wd_col: pending_wd_col.to_string(),
                pending_wd_sup: pending_wd_sup.to_string(),
                col_shares: col_shares.to_string(),
                supply_shares: sup_shares.to_string(),
                debt_shares: debt_shares.to_string(),
                is_liquidatable,
                refund_l: refund_l.to_string(),
                refund_c: refund_c.to_string(),
                pq,
                refunds_known: Some(refunds_known),
                pq_state_known: Some(pq_state_known),
            });
        }
        Ok(out)
    }

    async fn poll_discovery(
        &self,
        now_ts: u64,
        state: DiscoveryState,
    ) -> CoreResult<(DiscoveryState, Vec<DiscoveredPosition>)> {
        let (_, snapshot) = self.resolve_pools(false).await?;
        if let Some(snapshot) = &snapshot {
            self.apply_registry_discovery_pools(snapshot).await?;
        }
        let restore = if !self.discovery_initialized.swap(true, Ordering::SeqCst) {
            Some(state)
        } else {
            None
        };
        let (_poll, exported) = poll_position_discovery_with_transport(
            &self.discovery,
            self.transport.clone(),
            now_ts,
            restore,
        )
        .await?;
        let positions = exported.positions.clone();
        Ok((exported, positions))
    }
}

// ============================================================================
// Daemon
// ============================================================================

fn apply_patch(market: &mut MarketTelemetry, patch: &MarketPatch) {
    if let Some(v) = &patch.s_total {
        market.s_total = v.clone();
    }
    if let Some(v) = &patch.s_shares {
        market.s_shares = v.clone();
    }
    if let Some(v) = &patch.b_total {
        market.b_total = v.clone();
    }
    if let Some(v) = &patch.b_shares {
        market.b_shares = v.clone();
    }
    if let Some(v) = &patch.r_reserve {
        market.r_reserve = v.clone();
    }
    if let Some(v) = &patch.bad_debt_socialized {
        market.bad_debt_socialized = v.clone();
    }
    if let Some(v) = &patch.c_total {
        market.c_total = v.clone();
    }
    if let Some(v) = &patch.c_shares {
        market.c_shares = v.clone();
    }
    if let Some(v) = patch.utilization_pct {
        market.utilization_pct = v;
    }
    if let Some(v) = &patch.ewma_outflow_wad {
        market.ewma_outflow_wad = v.clone();
    }
    if let Some(v) = &patch.tvl_ref_ema_wad {
        market.tvl_ref_ema_wad = v.clone();
    }
    if let Some(v) = patch.cb_gamma_pct {
        market.cb_gamma_pct = v;
    }
    if let Some(v) = patch.cb_utilization_pct {
        market.cb_utilization_pct = v;
    }
    if let Some(v) = patch.quarantined_count {
        market.quarantined_count = v;
        if v == 0 {
            market.quarantine_amount_loan = "0".to_string();
        }
    }
    if let Some(v) = patch.oracle_age_sec {
        market.oracle_age_sec = v;
    }
    if let Some(v) = patch.halted_insolvent {
        market.halted_insolvent = v;
    }
    if let Some(v) = patch.paused {
        market.paused = v;
    }
    if let Some(v) = &patch.max_supply_cap {
        market.max_supply_cap = v.clone();
    }
    if let Some(v) = &patch.max_col_cap {
        market.max_col_cap = v.clone();
    }
    if let Some(v) = patch.sunset_mode {
        market.sunset_mode = v;
    }
    if let Some(v) = &patch.registry_status {
        market.registry_status = Some(v.clone());
    }
    if let Some(v) = patch.registry_version {
        market.registry_version = Some(v);
    }
    if let Some(v) = patch.successor_addr.clone() {
        market.successor_addr = Some(v);
    }
    if let Some(v) = patch.code_hash.clone() {
        market.code_hash = Some(v);
    }
    if let Some(v) = patch.migration_deadline {
        market.migration_deadline = Some(v);
    }
    if let Some(v) = patch.max_price_jump_bps {
        market.max_price_jump_bps = Some(v);
    }
    if let Some(v) = patch.anchor_col_price_wad.clone() {
        market.anchor_col_price_wad = Some(v);
    }
    if let Some(v) = patch.anchor_loan_price_wad.clone() {
        market.anchor_loan_price_wad = Some(v);
    }
    if let Some(v) = patch.max_single_borrow.clone() {
        market.max_single_borrow = Some(v);
    }
    if let Some(v) = patch.max_single_withdraw.clone() {
        market.max_single_withdraw = Some(v);
    }
    if let Some(v) = patch.bad_debt_auto_pause_bps {
        market.bad_debt_auto_pause_bps = Some(v);
    }
    // Mirror the guard fields into the nested SecurityGuards object (SIM-M2)
    // while retaining the legacy top-level fields for backward compatibility.
    let has_any_guard = market.max_price_jump_bps.is_some()
        || market.anchor_col_price_wad.is_some()
        || market.anchor_loan_price_wad.is_some()
        || market.max_single_borrow.is_some()
        || market.max_single_withdraw.is_some()
        || market.bad_debt_auto_pause_bps.is_some();
    if has_any_guard {
        market.security_guards = Some(SecurityGuardsTelemetry {
            max_price_jump_bps: market.max_price_jump_bps,
            anchor_col_price_wad: market.anchor_col_price_wad.clone(),
            anchor_loan_price_wad: market.anchor_loan_price_wad.clone(),
            max_single_borrow: market.max_single_borrow.clone(),
            max_single_withdraw: market.max_single_withdraw.clone(),
            bad_debt_auto_pause_bps: market.bad_debt_auto_pause_bps,
        });
    }
}

fn market_name_for(state: &IndexerState, market_id: u16) -> String {
    state
        .markets
        .iter()
        .find(|m| m.market_id == market_id)
        .map(|m| m.name.clone())
        .or_else(|| market_config_for_offchain(market_id).map(|m| m.name))
        .unwrap_or_else(|| format!("Market {market_id}"))
}

fn pq_state_to_metadata(pq: &aegis_core::ton::stack::PqState) -> Option<PqAccountMetadata> {
    if pq.xmss_root.is_zero() || !(2..=16).contains(&pq.xmss_height) {
        return None;
    }
    let capacity = 1u32 << (pq.xmss_height - 2);
    let mut slots = Vec::with_capacity(4);
    for (i, s) in pq.slots.iter().enumerate() {
        let next_leaf = s.next_leaf as u32;
        if next_leaf > capacity {
            return None;
        }
        slots.push(DeviceSlotTelemetry {
            slot: i as u8,
            next_leaf,
            capacity,
            remaining: capacity - next_leaf,
        });
    }
    let backup = if pq.tep911_backup_hash.is_zero() {
        None
    } else {
        Some(hex::encode(pq.tep911_backup_hash.to_be_bytes()))
    };
    Some(PqAccountMetadata {
        xmss_height: pq.xmss_height,
        xmss_root_hex: hex::encode(pq.xmss_root.to_be_bytes()),
        network_id: Some(pq.network_id),
        tep911_backup_hash: backup,
        slots,
    })
}

/// Returns active/sunset canonical pool raw addresses when a registry snapshot
/// with at least one configured pool is present. `None` means registry
/// metadata is unavailable/empty and positions must not be pruned.
fn registry_pool_sets(state: &IndexerState) -> Option<(BTreeSet<String>, BTreeSet<String>)> {
    let registry = state.registry.as_ref()?;
    let mut active = BTreeSet::new();
    let mut sunset = BTreeSet::new();
    for m in &registry.markets {
        let active_addr = m.active_pool_addr.trim();
        if !active_addr.is_empty() {
            active.insert(active_addr.to_string());
        }
        if let Some(sunset_addr) = m.sunset_pool_addr.as_deref().map(str::trim) {
            if !sunset_addr.is_empty() {
                sunset.insert(sunset_addr.to_string());
            }
        }
    }
    if active.is_empty() && sunset.is_empty() {
        None
    } else {
        Some((active, sunset))
    }
}

fn pool_allowed_by_registry(state: &IndexerState, pool_address: &str) -> Option<bool> {
    let (active, sunset) = registry_pool_sets(state)?;
    let pool = pool_address.trim();
    if pool.is_empty() {
        // Legacy/static records without pool attribution are kept.
        return Some(true);
    }
    Some(active.contains(pool) || sunset.contains(pool))
}

fn registry_marks_sunset(state: &IndexerState, pool_address: &str) -> Option<bool> {
    let (_, sunset) = registry_pool_sets(state)?;
    let pool = pool_address.trim();
    if pool.is_empty() {
        return None;
    }
    Some(sunset.contains(pool))
}

/// Prunes account and discovery positions whose pool_address is not in the
/// current active/sunset registry pool set. Only prunes when the registry has
/// configured pools (empty registry leaves state untouched). Also refreshes
/// account-level `is_sunset` flags from the registry sunset set. Returns
/// `(changed, owners_with_pruned_positions)`.
fn prune_stale_pool_positions(state: &mut IndexerState) -> (bool, BTreeSet<String>) {
    let Some((active, sunset)) = registry_pool_sets(state) else {
        return (false, BTreeSet::new());
    };
    let mut allowed = active;
    allowed.extend(sunset.iter().cloned());
    let mut changed = false;
    let mut pruned_owners = BTreeSet::new();
    for (owner, account) in state.accounts.iter_mut() {
        let before = account.positions.len();
        account.positions.retain(|p| {
            let pool = p.pool_address.trim();
            pool.is_empty() || allowed.contains(pool)
        });
        if account.positions.len() != before {
            changed = true;
            pruned_owners.insert(owner.clone());
        }
        for p in &mut account.positions {
            let pool = p.pool_address.trim();
            if !pool.is_empty() {
                let is_sunset = sunset.contains(pool);
                if p.is_sunset != is_sunset {
                    p.is_sunset = is_sunset;
                    changed = true;
                }
            }
        }
    }
    let before_discovery = state.discovery.positions.len();
    state.discovery.positions.retain(|p| {
        let pool = p.pool_address.trim();
        pool.is_empty() || allowed.contains(pool)
    });
    if state.discovery.positions.len() != before_discovery {
        changed = true;
    }
    (changed, pruned_owners)
}

fn account_has_initialized_pq(account: &UserAccountRecord) -> bool {
    (2..=16).contains(&account.xmss_height) && !account.xmss_root_hex.trim().is_empty()
}

fn pq_metadata_initialized(pq: &PqAccountMetadata) -> bool {
    (2..=16).contains(&pq.xmss_height) && !pq.xmss_root_hex.trim().is_empty()
}

/// Clears account-level PQ metadata fields when no remaining live position has
/// initialized PQ metadata (prevents stale Testnet `networkId: -239`).
fn clear_account_pq(account: &mut UserAccountRecord) -> bool {
    let mut changed = false;
    if account.network_id.is_some() {
        account.network_id = None;
        changed = true;
    }
    if account.xmss_height != 0 {
        account.xmss_height = 0;
        changed = true;
    }
    if !account.xmss_root_hex.is_empty() {
        account.xmss_root_hex.clear();
        changed = true;
    }
    if account.tep911_backup_hash.is_some() {
        account.tep911_backup_hash = None;
        changed = true;
    }
    if !account.slots.is_empty() {
        account.slots.clear();
        changed = true;
    }
    changed
}

fn reconcile_account_pq_metadata(
    state: &mut IndexerState,
    live_owners: &BTreeSet<String>,
    live_pq_owners: &BTreeSet<String>,
    pruned_owners: &BTreeSet<String>,
) -> bool {
    let mut changed = false;
    for (owner, account) in state.accounts.iter_mut() {
        let live_has_pq = live_pq_owners.contains(owner);
        let touched = live_owners.contains(owner) || pruned_owners.contains(owner);
        let no_positions = account.positions.is_empty();
        if !live_has_pq
            && (touched || no_positions || !account_has_initialized_pq(account))
            && clear_account_pq(account)
        {
            changed = true;
        }
    }
    changed
}

/// Returns true only when the account map actually mutated (R-H4).
fn upsert_live_position(state: &mut IndexerState, telemetry: PositionTelemetry) -> bool {
    let market_id = telemetry.market_id;
    let Ok(owner_addr) = TonAddress::parse_basechain(&telemetry.owner) else {
        return false;
    };
    let canonical = owner_addr.to_raw_string();
    let pool_address = telemetry.pool_address.trim().to_string();
    // Prune/ignore ghost telemetry from pools no longer in the active/sunset
    // registry set (pool redeploy hygiene).
    if pool_allowed_by_registry(state, &pool_address) == Some(false) {
        let mut changed = false;
        if let Some(account) = state.accounts.get_mut(&canonical) {
            let before = account.positions.len();
            account.positions.retain(|p| {
                !(p.market_id == market_id && p.pool_address.trim() == pool_address)
            });
            if account.positions.len() != before {
                changed = true;
                if account.positions.is_empty() && clear_account_pq(account) {
                    changed = true;
                }
            }
        }
        return changed;
    }
    let is_sunset = registry_marks_sunset(state, &pool_address).unwrap_or(telemetry.is_sunset);
    let market_name = market_name_for(state, market_id);
    let pq = telemetry.pq.clone();
    let pq_state_known = telemetry.pq_state_known.unwrap_or(true);
    let refunds_known = telemetry.refunds_known.unwrap_or(true);
    let mut record = telemetry.into_user_position_record(&market_name);
    record.pq_initialized = if pq_state_known {
        Some(pq.is_some())
    } else {
        None
    };
    record.pool_address = pool_address;
    record.is_sunset = is_sunset;
    let account = state
        .accounts
        .entry(canonical)
        .or_insert_with(|| UserAccountRecord {
            address: owner_addr.to_friendly(false, false),
            xmss_height: 0,
            xmss_root_hex: String::new(),
            network_id: None,
            tep911_backup_hash: None,
            slots: Vec::new(),
            positions: Vec::new(),
        });
    // Preserve previously stored telemetry when a transient RPC error left a
    // field unknown instead of overwriting it with zeros / `pqInitialized:false`.
    let existing_record = account
        .positions
        .iter()
        .find(|p| {
            p.market_id == market_id
                && (p.pool_address == record.pool_address
                    || (p.pool_address.is_empty()
                        && p.position_address == record.position_address))
        })
        .cloned();
    if let Some(existing) = existing_record {
        if !refunds_known {
            record.refund_l = existing.refund_l;
            record.refund_c = existing.refund_c;
        }
        if !pq_state_known {
            record.pq_initialized = existing.pq_initialized;
        }
    }
    let mut changed = false;
    if pq_state_known {
        match pq.as_ref() {
            Some(pq) if pq_metadata_initialized(pq) => {
                if account.xmss_height != pq.xmss_height {
                    account.xmss_height = pq.xmss_height;
                    changed = true;
                }
                if account.xmss_root_hex != pq.xmss_root_hex {
                    account.xmss_root_hex = pq.xmss_root_hex.clone();
                    changed = true;
                }
                if account.network_id != pq.network_id {
                    account.network_id = pq.network_id;
                    changed = true;
                }
                if account.tep911_backup_hash != pq.tep911_backup_hash {
                    account.tep911_backup_hash = pq.tep911_backup_hash.clone();
                    changed = true;
                }
                if account.slots != pq.slots {
                    account.slots = pq.slots.clone();
                    changed = true;
                }
            }
            _ => {
                // Uninitialized/missing PQ metadata must never leave a stale
                // networkId behind.
                if !account_has_initialized_pq(account) && clear_account_pq(account) {
                    changed = true;
                }
            }
        }
    }
    // Key live positions by (marketId, poolAddress) so V1 SUNSET and V2 ACTIVE
    // UserPositions coexist (SIM-H2).
    if let Some(existing) = account.positions.iter_mut().find(|p| {
        p.market_id == market_id
            && (p.pool_address == record.pool_address
                || (p.pool_address.is_empty() && p.position_address == record.position_address))
    }) {
        if *existing != record {
            *existing = record;
            changed = true;
        }
    } else {
        account.positions.push(record);
        changed = true;
    }
    if changed {
        account.positions.sort_by(|a, b| {
            a.market_id
                .cmp(&b.market_id)
                .then_with(|| a.pool_address.cmp(&b.pool_address))
                .then_with(|| a.position_address.cmp(&b.position_address))
        });
    }
    changed
}

/// Bounds `state.accounts` consistently with discovery capacity: evicts
/// inactive accounts (no current discovered position) first, then oldest
/// activity / lexicographically smallest, until within `max_accounts` (AUD2-L13).
fn bound_accounts_map(state: &mut IndexerState, max_accounts: usize) {
    let cap = max_accounts.max(1);
    if state.accounts.len() <= cap {
        return;
    }
    let mut activity: std::collections::BTreeMap<String, u64> =
        std::collections::BTreeMap::new();
    for d in &state.discovery.positions {
        if let Some(owner) = d.owner.as_deref() {
            if let Ok(addr) = TonAddress::parse_basechain(owner) {
                let key = addr.to_raw_string();
                activity
                    .entry(key)
                    .and_modify(|v| *v = (*v).max(d.last_seen_ts))
                    .or_insert(d.last_seen_ts);
            }
        }
    }
    let mut ranked: Vec<(u64, String)> = state
        .accounts
        .keys()
        .map(|k| (*activity.get(k).unwrap_or(&0), k.clone()))
        .collect();
    ranked.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
    let excess = state.accounts.len() - cap;
    for (_, key) in ranked.into_iter().take(excess) {
        state.accounts.remove(&key);
    }
}

/// Returns true only when the account map actually mutated (R-H4).
fn merge_discovered_minimal_positions(
    state: &mut IndexerState,
    discovered: &[DiscoveredPosition],
) -> bool {
    let mut changed = false;
    for d in discovered {
        let Some(owner_raw) = d.owner.as_deref() else {
            continue;
        };
        let Ok(owner_addr) = TonAddress::parse_basechain(owner_raw) else {
            continue;
        };
        let canonical = owner_addr.to_raw_string();
        // Skip (and prune) discoveries from pools outside the active/sunset
        // registry set.
        if pool_allowed_by_registry(state, &d.pool_address) == Some(false) {
            if let Some(account) = state.accounts.get_mut(&canonical) {
                let before = account.positions.len();
                account.positions.retain(|p| {
                    !(p.market_id == d.market_id
                        && !d.pool_address.is_empty()
                        && p.pool_address == d.pool_address)
                });
                if account.positions.len() != before {
                    changed = true;
                    if account.positions.is_empty() && clear_account_pq(account) {
                        changed = true;
                    }
                }
            }
            continue;
        }
        // Compute is_sunset accurately from registry sunset pools.
        let is_sunset = registry_marks_sunset(state, &d.pool_address).unwrap_or(false);
        if let Some(account) = state.accounts.get_mut(&canonical) {
            if let Some(existing) = account.positions.iter_mut().find(|p| {
                p.market_id == d.market_id
                    && (p.position_address == d.position_address
                        || (!d.pool_address.is_empty() && p.pool_address == d.pool_address))
            }) {
                if existing.is_sunset != is_sunset {
                    existing.is_sunset = is_sunset;
                    changed = true;
                }
                continue;
            }
        }
        let market_name = market_name_for(state, d.market_id);
        let record = UserPositionRecord {
            market_id: d.market_id,
            market_name,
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
            position_address: d.position_address.clone(),
            pool_address: d.pool_address.clone(),
            is_sunset,
            refund_l: "0".to_string(),
            refund_c: "0".to_string(),
            pq_initialized: None,
        };
        let account = state
            .accounts
            .entry(canonical)
            .or_insert_with(|| UserAccountRecord {
                address: owner_addr.to_friendly(false, false),
                xmss_height: 0,
                xmss_root_hex: String::new(),
                network_id: None,
                tep911_backup_hash: None,
                slots: Vec::new(),
                positions: Vec::new(),
            });
        account.positions.push(record);
        account.positions.sort_by(|a, b| {
            a.market_id
                .cmp(&b.market_id)
                .then_with(|| a.pool_address.cmp(&b.pool_address))
                .then_with(|| a.position_address.cmp(&b.position_address))
        });
        changed = true;
    }
    changed
}

fn apply_jetton_metadata(state: &mut IndexerState, cfg: &JettonMetadataConfig) {
    for market in &mut state.markets {
        let (loan_master, loan_code, loan_layout, loan_silent, col_master, col_code, col_layout, col_silent) =
            match market.market_id {
                0 => (
                    cfg.usdt_master.clone(),
                    cfg.usdt_wallet_code_boc.clone(),
                    cfg.usdt_layout,
                    false,
                    cfg.wton_master.clone(),
                    cfg.wton_wallet_code_boc.clone(),
                    cfg.wton_layout,
                    cfg.wton_silent_bounce_flag,
                ),
                1 => (
                    cfg.usdt_master.clone(),
                    cfg.usdt_wallet_code_boc.clone(),
                    cfg.usdt_layout,
                    false,
                    cfg.tston_master.clone(),
                    cfg.tston_wallet_code_boc.clone(),
                    cfg.tston_layout,
                    cfg.tston_silent_bounce_flag,
                ),
                2 => (
                    cfg.wton_master.clone(),
                    cfg.wton_wallet_code_boc.clone(),
                    cfg.wton_layout,
                    cfg.wton_silent_bounce_flag,
                    cfg.tston_master.clone(),
                    cfg.tston_wallet_code_boc.clone(),
                    cfg.tston_layout,
                    cfg.tston_silent_bounce_flag,
                ),
                _ => continue,
            };
        market.loan_jetton_master = loan_master;
        market.loan_jetton_wallet_code_boc_base64 = loan_code;
        market.loan_jetton_layout = if market.loan_jetton_master.is_some()
            || market.loan_jetton_wallet_code_boc_base64.is_some()
        {
            Some(loan_layout)
        } else {
            None
        };
        market.loan_jetton_has_silent_bounce_flag = if market.loan_jetton_layout == Some(0) {
            Some(loan_silent)
        } else {
            None
        };
        market.col_jetton_master = col_master;
        market.col_jetton_wallet_code_boc_base64 = col_code;
        market.col_jetton_layout = if market.col_jetton_master.is_some()
            || market.col_jetton_wallet_code_boc_base64.is_some()
        {
            Some(col_layout)
        } else {
            None
        };
        market.col_jetton_has_silent_bounce_flag = if market.col_jetton_layout == Some(0) {
            Some(col_silent)
        } else {
            None
        };
    }
}

fn build_oracle_proof_telemetry(
    path: &std::path::Path,
    fallback_epoch_id: &str,
    market_ids: &[u16],
) -> CoreResult<(
    std::collections::BTreeMap<u16, OracleProofTelemetry>,
    std::collections::BTreeMap<u16, f64>,
)> {
    use base64::Engine;
    let (epoch_id, feeds) = load_feed_snapshots_with_epoch(path)?;
    let feed_prices_usd: std::collections::BTreeMap<u16, f64> = feeds
        .iter()
        .map(|f| (f.feed_id, aegis_core::env::wad_to_f64(f.price_wad)))
        .collect();
    let bundle = OracleBundle::from_feed_snapshots(&feeds)?;
    let epoch_id_str = epoch_id
        .map(|e| e.to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| fallback_epoch_id.to_string());
    let root_hex = bundle.root_hex();
    let mut out = std::collections::BTreeMap::new();
    for &market_id in market_ids {
        let Some(market) = market_config_for_offchain(market_id) else {
            aegis_core::daemon::log_warn(
                "aegis-indexer",
                &format!(
                    "skipping dual oracle proof for market {market_id}: no explicit risk/feed config (degraded fail-closed)"
                ),
            );
            continue;
        };
        let (Some(col_feed), Some(loan_feed)) = (
            feeds.iter().find(|f| f.feed_id == market.col_feed_id),
            feeds.iter().find(|f| f.feed_id == market.loan_feed_id),
        ) else {
            continue;
        };
        let (col_proof, loan_proof) = match (
            bundle.proof_for_feed(market.col_feed_id),
            bundle.proof_for_feed(market.loan_feed_id),
        ) {
            (Ok(c), Ok(l)) => (c, l),
            _ => continue,
        };
        let Ok(dual_cell) = pack_dual_oracle_proof_cell(&col_proof, &loan_proof) else {
            continue;
        };
        out.insert(
            market_id,
            OracleProofTelemetry {
                market_id,
                epoch_id: epoch_id_str.clone(),
                epoch_root_hex: root_hex.clone(),
                col_feed_id: market.col_feed_id,
                loan_feed_id: market.loan_feed_id,
                col_price_wad: col_feed.price_wad.to_string(),
                loan_price_wad: loan_feed.price_wad.to_string(),
                sample_ts: col_feed.sample_ts.max(loan_feed.sample_ts),
                dual_proof_boc_base64: base64::engine::general_purpose::STANDARD
                    .encode(dual_cell.to_boc()),
            },
        );
    }
    Ok((out, feed_prices_usd))
}

fn should_share_lite_pool_with_ohlcv(config: &IndexerConfig) -> bool {
    config.ton_network == TonNetwork::Mainnet
        && config.ton_liteserver_config_path.is_none()
        && config.ohlcv_liteserver_config_path.is_none()
}

fn shared_mainnet_ohlcv_pool(
    config: &IndexerConfig,
    ton_lite_pool: Option<&Arc<LiteClientPool>>,
) -> Option<Arc<LiteClientPool>> {
    if should_share_lite_pool_with_ohlcv(config) {
        ton_lite_pool.cloned()
    } else {
        None
    }
}

pub struct IndexerDaemon {
    config: IndexerConfig,
    store: CheckpointStore<IndexerState>,
    state: Arc<RwLock<IndexerState>>,
    dispatcher: Option<Arc<AlertDispatcher>>,
    fetcher: Option<Arc<dyn TelemetryFetcher>>,
    discovery: Option<Arc<tokio::sync::Mutex<PositionDiscovery>>>,
    discovery_poll_gate: Arc<tokio::sync::Mutex<()>>,
    discovery_restored: AtomicBool,
    cors: Arc<CorsConfig>,
    rate_limiter: Arc<RateLimiter>,
    max_accounts: usize,
    kyt: Arc<KytGateway>,
    oracle_proofs: Arc<RwLock<std::collections::BTreeMap<u16, OracleProofTelemetry>>>,
    ticks_completed: Arc<AtomicU64>,
    ready: Arc<AtomicBool>,
    ohlcv: Option<Arc<OhlcvRuntime>>,
    ton_transport: Option<Arc<dyn TonRpcTransport>>,
    ton_lite_pool: Option<Arc<LiteClientPool>>,
    ton_telemetry: Option<Arc<TonTransportTelemetry>>,
    ton_gateway: Option<Arc<TonReadGateway>>,
}

impl IndexerDaemon {
    pub fn new(
        config: IndexerConfig,
        fetcher: Option<Arc<dyn TelemetryFetcher>>,
        dispatcher: Option<Arc<AlertDispatcher>>,
    ) -> CoreResult<Self> {
        Self::new_inner(config, fetcher, dispatcher, None)
    }

    fn new_inner(
        config: IndexerConfig,
        fetcher: Option<Arc<dyn TelemetryFetcher>>,
        dispatcher: Option<Arc<AlertDispatcher>>,
        shared_mainnet_ohlcv_pool: Option<Arc<LiteClientPool>>,
    ) -> CoreResult<Self> {
        let store = CheckpointStore::new(config.checkpoint_path.clone())
            .with_max_bytes(INDEXER_CHECKPOINT_MAX_BYTES);
        let mut state = match store.load()? {
            Some(s) => {
                validate_indexer_state(&s)?;
                s
            }
            None => {
                if config.demo_seed {
                    create_default_indexer_state(system_now_sec())
                } else {
                    create_empty_live_indexer_state(system_now_sec())
                }
            }
        };
        if let Some(pools) = &config.pool_addresses {
            let ids: Vec<u16> = pools.iter().map(|(id, _)| *id).collect();
            if state.ensure_markets_for_ids(&ids) {
                validate_indexer_state(&state)?;
            }
        }
        // Enforce the account cap on checkpoint load as well as during ticks.
        bound_accounts_map(&mut state, config.discovery_config.max_tracked_positions);
        apply_jetton_metadata(&mut state, &config.jetton_metadata);
        // Pool-redeploy hygiene on restored checkpoints: prune ghost positions
        // from pools no longer in the active/sunset registry set and clear
        // stale PQ account metadata when no initialized PQ evidence remains.
        let (_, pruned_owners) = prune_stale_pool_positions(&mut state);
        for (owner, account) in state.accounts.iter_mut() {
            if !account_has_initialized_pq(account) || pruned_owners.contains(owner) {
                let _ = clear_account_pq(account);
            }
        }
        let cors = Arc::new(CorsConfig::new(
            config.cors_origins.clone(),
            config.cors_allow_credentials,
        )?);
        let max_accounts = config.discovery_config.max_tracked_positions;
        let rate_limiter = Arc::new(RateLimiter::new(
            config.rate_limit_per_sec,
            config.rate_limit_burst,
            config.rate_limit_max_ips,
        )?);
        // Offline default (blank KYT_DENYLIST_PATH) constructs an empty
        // denylist without any network or file access.
        let kyt = Arc::new(KytGateway::new(
            config.kyt.clone(),
            Arc::new(UreqHttpTransport),
        )?);
        // R-H3: loud structured warning when a non-demo production startup
        // runs with KYT enabled but an empty local denylist (screening inert).
        if !config.demo_seed && !kyt.is_ready() {
            aegis_core::daemon::log_warn(
                "aegis-indexer",
                &format!(
                    "kyt_not_ready provider={} denylistEntries={} reason=\"local denylist is empty; sanctions screening inactive\"",
                    kyt.provider_name(),
                    kyt.denylist_entry_count()
                ),
            );
        }
        // Clean-room OHLCV runtime is loaded independently of IndexerState so
        // candle checkpoints never pollute the lending state checkpoint.
        let ohlcv = if config.ohlcv_enabled {
            let data_dir = config
                .ohlcv_data_dir
                .clone()
                .unwrap_or_else(|| default_ohlcv_data_dir(&config.checkpoint_path));
            let mut runtime = OhlcvRuntime::new(OhlcvRuntimeConfig {
                data_dir,
                sync_interval_sec: config.ohlcv_sync_interval_sec,
                checkpoint_interval_sec: config.ohlcv_checkpoint_interval_sec,
                backfill_days: config.ohlcv_backfill_days,
                api_key: config.ohlcv_tonapi_api_key.clone(),
                min_spacing_ms: config.ohlcv_tonapi_min_spacing_ms,
                seed_history: config.ohlcv_seed_history,
                toncenter_base_url: config.ohlcv_toncenter_url.clone(),
                toncenter_api_key: config.ohlcv_toncenter_api_key.clone(),
                sync_source: config.ohlcv_sync_source,
                liteserver_config_path: config.ohlcv_liteserver_config_path.clone(),
                adnl_max_connections: config.ohlcv_adnl_max_connections,
                adnl_timeout_ms: config.ohlcv_adnl_timeout_ms,
            });
            if let Some(pool) = shared_mainnet_ohlcv_pool {
                runtime = runtime.with_shared_mainnet_pool(pool);
            }
            Some(Arc::new(runtime))
        } else {
            None
        };
        Ok(Self {
            config,
            store,
            state: Arc::new(RwLock::new(state)),
            dispatcher,
            fetcher,
            discovery: None,
            discovery_poll_gate: Arc::new(tokio::sync::Mutex::new(())),
            discovery_restored: AtomicBool::new(false),
            cors,
            rate_limiter,
            max_accounts,
            kyt,
            oracle_proofs: Arc::new(RwLock::new(std::collections::BTreeMap::new())),
            ticks_completed: Arc::new(AtomicU64::new(0)),
            ready: Arc::new(AtomicBool::new(false)),
            ohlcv,
            ton_transport: None,
            ton_lite_pool: None,
            ton_telemetry: None,
            ton_gateway: None,
        })
    }

    pub fn with_discovery(
        mut self,
        discovery: Arc<tokio::sync::Mutex<PositionDiscovery>>,
    ) -> Self {
        self.discovery = Some(discovery);
        self
    }

    /// Replaces the KYT gateway (tests / injected HTTP transport).
    pub fn with_kyt_gateway(mut self, kyt: Arc<KytGateway>) -> Self {
        self.kyt = kyt;
        self
    }

    /// Attaches an already constructed OHLCV runtime (tests / custom lifecycle).
    pub fn with_ohlcv(mut self, ohlcv: Arc<OhlcvRuntime>) -> Self {
        self.ohlcv = Some(ohlcv);
        self
    }

    /// Attaches the unified TON RPC transport and builds the cached
    /// singleflight read-only gateway backed by it.
    pub fn with_ton_transport(mut self, transport: Arc<dyn TonRpcTransport>) -> Self {
        let mut gateway = TonReadGateway::new(
            transport.clone(),
            self.config.ton_network,
            self.state.clone(),
        );
        if let Some(pools) = &self.config.pool_addresses {
            gateway = gateway.with_pool_addresses(pools.iter().copied().collect());
        }
        let configured_usdt = self
            .config
            .jetton_metadata
            .usdt_master
            .as_deref()
            .map(str::trim)
            .filter(|raw| !raw.is_empty())
            .and_then(|raw| TonAddress::parse_basechain(raw).ok());
        let configured_tston = self
            .config
            .jetton_metadata
            .tston_master
            .as_deref()
            .map(str::trim)
            .filter(|raw| !raw.is_empty())
            .and_then(|raw| TonAddress::parse_basechain(raw).ok());
        gateway = gateway.with_configured_jetton_masters(configured_usdt, configured_tston);
        self.ton_transport = Some(transport);
        self.ton_gateway = Some(Arc::new(gateway));
        self
    }

    /// Attaches the unified TON ADNL liteserver pool handle.
    pub fn with_ton_lite_pool(mut self, lite_pool: Arc<LiteClientPool>) -> Self {
        self.ton_lite_pool = Some(lite_pool);
        self
    }

    /// Attaches shared TON RPC transport telemetry for `/health` and `/metrics`.
    pub fn with_ton_telemetry(mut self, telemetry: Arc<TonTransportTelemetry>) -> Self {
        self.ton_telemetry = Some(telemetry);
        self
    }

    pub fn ohlcv(&self) -> Option<&Arc<OhlcvRuntime>> {
        self.ohlcv.as_ref()
    }

    pub fn server_state(&self) -> Arc<IndexerServerState> {
        let mut server_state = IndexerServerState::new(
            self.state.clone(),
            self.cors.clone(),
            self.rate_limiter.clone(),
            self.config.trust_proxy,
            self.config.trusted_proxy_hops,
            self.config.max_url_length,
        )
        .with_trust_cloudflare_header(self.config.trust_cloudflare_header)
        .with_kyt(self.kyt.clone())
        .with_oracle_proofs(self.oracle_proofs.clone())
        .with_live_health(self.ticks_completed.clone(), self.ready.clone())
        .with_health_policy(
            self.config.epoch_max_age_sec,
            self.config.health_require_fresh_oracle,
        );
        if let Some(ohlcv) = &self.ohlcv {
            server_state = server_state.with_ohlcv(ohlcv.clone());
        }
        if let Some(telemetry) = &self.ton_telemetry {
            server_state = server_state.with_ton_telemetry(telemetry.clone());
        }
        if let Some(gateway) = &self.ton_gateway {
            server_state = server_state.with_ton_gateway(gateway.clone());
        }
        Arc::new(server_state)
    }

    pub fn state_snapshot(&self) -> IndexerState {
        self.state.read().unwrap_or_else(|e| e.into_inner()).clone()
    }

    pub fn config(&self) -> &IndexerConfig {
        &self.config
    }

    pub async fn run_tick(&self, now_ts: u64) -> CoreResult<()> {
        let mut dirty = false;
        let mut gas: Vec<GasAlertSnapshot> = Vec::new();
        if let Some(fetcher) = &self.fetcher {
            let batch = fetcher.fetch(now_ts).await?;
            gas = batch.gas;
            {
                let mut state = self.state.write().unwrap_or_else(|e| e.into_inner());
                let before_markets = state.markets.clone();
                let before_epoch_id = state.epoch_id.clone();
                let before_epoch_ts = state.epoch_ts;
                let before_epoch_root_hex = state.epoch_root_hex.clone();
                let mut registry_changed = false;
                for (market_id, patch) in &batch.updates {
                    if *market_id as usize >= MAX_MARKET_COUNT {
                        aegis_core::daemon::log_warn(
                            "aegis-indexer",
                            &format!("ignoring telemetry for unsupported marketId {market_id}"),
                        );
                        continue;
                    }
                    if !state.markets.iter().any(|m| m.market_id == *market_id) {
                        state.markets.push(create_empty_market_telemetry(*market_id));
                        state.markets.sort_by_key(|m| m.market_id);
                    }
                    if let Some(market) =
                        state.markets.iter_mut().find(|m| m.market_id == *market_id)
                    {
                        apply_patch(market, patch);
                    }
                }
                if let Some(epoch) = &batch.epoch {
                    state.epoch_id = epoch.epoch_id.to_string();
                    state.epoch_ts = epoch.epoch_ts as u64;
                    state.epoch_root_hex = epoch.epoch_root_hex.clone();
                }
                if let Some(snapshot) = &batch.registry {
                    let refreshed = RegistryTelemetry::from_snapshot(snapshot, now_ts);
                    registry_changed = state
                        .registry
                        .as_ref()
                        .map(|existing| !existing.same_content(&refreshed))
                        .unwrap_or(true);
                    if registry_changed {
                        state.registry = Some(refreshed);
                    }
                    for rm in &snapshot.markets {
                        if (rm.market_id as usize) >= MAX_MARKET_COUNT {
                            continue;
                        }
                        if !state.markets.iter().any(|m| m.market_id == rm.market_id) {
                            state.markets.push(create_empty_market_telemetry(rm.market_id));
                            state.markets.sort_by_key(|m| m.market_id);
                        }
                        if let Some(market) =
                            state.markets.iter_mut().find(|m| m.market_id == rm.market_id)
                        {
                            market.registry_status = Some(rm.active.status.as_str().to_string());
                            market.registry_version = Some(rm.active.version);
                            market.successor_addr =
                                rm.active.successor_addr.map(|a| a.to_raw_string());
                            market.code_hash = Some(rm.active.code_hash.to_hex_string());
                            market.migration_deadline = Some(rm.latest.migration_deadline);
                        }
                    }
                }
                // R-H4: only mark checkpoint dirty when telemetry actually changed.
                if registry_changed
                    || state.markets != before_markets
                    || state.epoch_id != before_epoch_id
                    || state.epoch_ts != before_epoch_ts
                    || state.epoch_root_hex != before_epoch_root_hex
                {
                    dirty = true;
                }
            }
        }
        let mut discovered_positions: Vec<DiscoveredPosition> = Vec::new();
        if let Some(discovery) = &self.discovery {
            let persisted = self
                .state
                .read()
                .unwrap_or_else(|e| e.into_inner())
                .discovery
                .clone();
            let before = persisted.clone();
            let restore = if !self.discovery_restored.swap(true, Ordering::SeqCst) {
                Some(persisted)
            } else {
                None
            };
            let (poll, exported) = poll_position_discovery_swapped(
                discovery,
                &self.discovery_poll_gate,
                now_ts,
                restore,
            )
            .await?;
            discovered_positions = exported.positions.clone();
            let changed = exported != before
                || poll.new_positions > 0
                || poll.updated_owners > 0
                || poll.scanned_transactions > 0;
            if changed {
                self.state
                    .write()
                    .unwrap_or_else(|e| e.into_inner())
                    .discovery = exported;
                dirty = true;
            }
        }
        else if let Some(fetcher) = &self.fetcher {
            let persisted = self.state.read().unwrap_or_else(|e| e.into_inner()).discovery.clone();
            let (exported, positions) = fetcher.poll_discovery(now_ts, persisted.clone()).await?;
            discovered_positions = positions;
            if exported != persisted {
                self.state.write().unwrap_or_else(|e| e.into_inner()).discovery = exported;
                dirty = true;
            }
        }
        let live_positions = if !discovered_positions.is_empty() {
            match &self.fetcher {
                Some(fetcher) => fetcher.fetch_positions(now_ts, &discovered_positions).await?,
                None => Vec::new(),
            }
        } else {
            Vec::new()
        };
        let mut live_owners: BTreeSet<String> = BTreeSet::new();
        let mut live_pq_owners: BTreeSet<String> = BTreeSet::new();
        for telemetry in &live_positions {
            if let Ok(owner_addr) = TonAddress::parse_basechain(&telemetry.owner) {
                let key = owner_addr.to_raw_string();
                live_owners.insert(key.clone());
                let pq_known = telemetry.pq_state_known.unwrap_or(true);
                if !pq_known
                    || telemetry
                        .pq
                        .as_ref()
                        .map(pq_metadata_initialized)
                        .unwrap_or(false)
                {
                    // Treat unknown PQ state as live evidence so a transient
                    // getPqState error never clears persisted account metadata.
                    live_pq_owners.insert(key);
                }
            }
        }
        {
            let mut state = self.state.write().unwrap_or_else(|e| e.into_inner());
            let mut accounts_changed = false;
            for telemetry in live_positions {
                if upsert_live_position(&mut state, telemetry) {
                    accounts_changed = true;
                }
            }
            if merge_discovered_minimal_positions(&mut state, &discovered_positions) {
                accounts_changed = true;
            }
            let (pruned, pruned_owners) = prune_stale_pool_positions(&mut state);
            if pruned {
                accounts_changed = true;
            }
            if reconcile_account_pq_metadata(
                &mut state,
                &live_owners,
                &live_pq_owners,
                &pruned_owners,
            ) {
                accounts_changed = true;
            }
            let before_bound_len = state.accounts.len();
            bound_accounts_map(&mut state, self.max_accounts);
            if state.accounts.len() != before_bound_len {
                accounts_changed = true;
            }
            if accounts_changed {
                dirty = true;
            }
        }
        let mut feed_prices_usd: Option<std::collections::BTreeMap<u16, f64>> = None;
        if let Some(path) = &self.config.oracle_bundle_path {
            let (fallback_epoch, market_ids) = {
                let state = self.state.read().unwrap_or_else(|e| e.into_inner());
                (
                    state.epoch_id.clone(),
                    state.markets.iter().map(|m| m.market_id).collect::<Vec<_>>(),
                )
            };
            let (proofs, prices) =
                build_oracle_proof_telemetry(path, &fallback_epoch, &market_ids)?;
            *self.oracle_proofs.write().unwrap_or_else(|e| e.into_inner()) = proofs;
            feed_prices_usd = Some(prices);
        }
        // F4: enrich every market with optional live telemetry fields for
        // `/api/v1/markets` (serde skip_serializing_if keeps legacy checkpoint
        // and JSON shapes unchanged when fields are absent).
        {
            let mut state = self.state.write().unwrap_or_else(|e| e.into_inner());
            let before_enrichment = state.markets.clone();
            let network_id = self.config.ton_network.network_id();
            for market in &mut state.markets {
                market.network_id = Some(network_id);
                market.oracle_price_usd = None;
                market.pair_price = None;
                market.guarded_tvl_cap_usd = None;
                let (supply_apr_pct, borrow_apr_pct) =
                    compute_market_irm_aprs(market.market_id, market.utilization_pct);
                market.supply_apr_pct = supply_apr_pct.is_finite().then_some(supply_apr_pct);
                market.borrow_apr_pct = borrow_apr_pct.is_finite().then_some(borrow_apr_pct);
                if let Some(cfg) = market_config_for_offchain(market.market_id) {
                    market.col_decimals = u8::try_from(cfg.col_decimals).ok();
                    market.loan_decimals = u8::try_from(cfg.loan_decimals).ok();
                    if let Some(prices) = feed_prices_usd.as_ref() {
                        let col_price = prices
                            .get(&cfg.col_feed_id)
                            .copied()
                            .filter(|v| v.is_finite() && *v > 0.0);
                        let loan_price = prices
                            .get(&cfg.loan_feed_id)
                            .copied()
                            .filter(|v| v.is_finite() && *v > 0.0);
                        if let (Some(col_price), Some(loan_price)) = (col_price, loan_price) {
                            market.oracle_price_usd = Some(col_price);
                            let pair = col_price / loan_price;
                            market.pair_price = pair.is_finite().then_some(pair);
                            let cap_usd = market
                                .max_supply_cap
                                .trim()
                                .parse::<u128>()
                                .ok()
                                .filter(|cap| *cap > 0)
                                .map(|cap| {
                                    (cap as f64 / 10f64.powi(cfg.loan_decimals as i32))
                                        * loan_price
                                })
                                .filter(|v| v.is_finite() && *v >= 0.0);
                            market.guarded_tvl_cap_usd = cap_usd;
                        }
                    }
                }
            }
            if state.markets != before_enrichment {
                dirty = true;
            }
        }
        // Record genuine poll snapshots only on live fetcher ticks and only
        // with real oracle feed prices loaded from the configured bundle.
        if self.fetcher.is_some() {
            if let Some(prices) = feed_prices_usd.as_ref() {
                let mut state = self.state.write().unwrap_or_else(|e| e.into_inner());
                if state.record_market_history_snapshot(now_ts, Some(prices)) {
                    dirty = true;
                }
            }
        }
        // R-H1/R-H4: derive alerts and serialize checkpoints from a borrowed
        // read guard instead of cloning the full account map per tick.
        let alerts = {
            let state = self.state.read().unwrap_or_else(|e| e.into_inner());
            derive_indexer_alerts(&state, now_ts, self.config.epoch_max_age_sec, &gas)?
        };
        // Persist accepted state mutations before any external alert dispatch
        // so a slow/failing notification path can never lose durable state.
        if dirty {
            // A6: snapshot under lock, then move the blocking fsync/rename
            // checkpoint write off the Tokio worker thread.
            let snapshot = {
                let state = self.state.read().unwrap_or_else(|e| e.into_inner());
                state.clone()
            };
            save_indexer_checkpoint_off_thread(self.store.clone(), snapshot).await?;
        }
        if let Some(dispatcher) = &self.dispatcher {
            if !alerts.is_empty() {
                match dispatcher.dispatch_many(&alerts, Some(now_ts)).await {
                    Ok(result) => {
                        if result.failed > 0 {
                            aegis_core::daemon::log_warn(
                                "aegis-indexer",
                                &format!("{} alert(s) failed to send", result.failed),
                            );
                        }
                    }
                    Err(err) => aegis_core::daemon::log_warn(
                        "aegis-indexer",
                        &format!("alert dispatch failed: {err}"),
                    ),
                }
            }
        }
        self.ticks_completed.fetch_add(1, Ordering::SeqCst);
        self.ready.store(true, Ordering::SeqCst);
        Ok(())
    }

    pub async fn save_checkpoint(&self) -> CoreResult<()> {
        let snapshot = {
            let state = self.state.read().unwrap_or_else(|e| e.into_inner());
            validate_indexer_state(&state)?;
            state.clone()
        };
        save_indexer_checkpoint_off_thread(self.store.clone(), snapshot).await
    }
}

async fn run_blocking_checkpoint_task<T, F>(task: F) -> CoreResult<T>
where
    T: Send + 'static,
    F: FnOnce() -> CoreResult<T> + Send + 'static,
{
    tokio::task::spawn_blocking(task).await.map_err(|err| {
        CoreError::Io(format!("checkpoint save task failed: {err}"))
    })?
}

async fn save_indexer_checkpoint_off_thread(
    store: CheckpointStore<IndexerState>,
    snapshot: IndexerState,
) -> CoreResult<()> {
    run_blocking_checkpoint_task(move || store.save(&snapshot)).await
}

pub struct IndexerDaemonDeps {
    pub fetcher: Option<Arc<dyn TelemetryFetcher>>,
    pub dispatcher: Option<Arc<AlertDispatcher>>,
    pub discovery: Option<Arc<tokio::sync::Mutex<PositionDiscovery>>>,
    pub ton_transport: Option<Arc<dyn TonRpcTransport>>,
    pub ton_lite_pool: Option<Arc<LiteClientPool>>,
    pub ton_telemetry: Option<Arc<TonTransportTelemetry>>,
}

pub async fn run_indexer_daemon(config: IndexerConfig, deps: IndexerDaemonDeps) -> CoreResult<()> {
    let shared_ohlcv_pool = shared_mainnet_ohlcv_pool(&config, deps.ton_lite_pool.as_ref());
    let ton_lite_pool_for_shutdown = deps.ton_lite_pool.clone();
    let mut daemon_inner = IndexerDaemon::new_inner(
        config.clone(),
        deps.fetcher,
        deps.dispatcher,
        shared_ohlcv_pool,
    )?;
    if let Some(discovery) = deps.discovery {
        daemon_inner = daemon_inner.with_discovery(discovery);
    }
    if let Some(transport) = deps.ton_transport {
        daemon_inner = daemon_inner.with_ton_transport(transport);
    }
    if let Some(lite_pool) = deps.ton_lite_pool {
        daemon_inner = daemon_inner.with_ton_lite_pool(lite_pool);
    }
    if let Some(telemetry) = deps.ton_telemetry {
        daemon_inner = daemon_inner.with_ton_telemetry(telemetry);
    }
    let daemon = Arc::new(daemon_inner);
    let server_state = daemon.server_state();
    let router = build_router(server_state);
    let listener = TcpListener::bind((config.host.as_str(), config.port))
        .await
        .map_err(|e| CoreError::Io(format!("bind {}:{} failed: {e}", config.host, config.port)))?;
    let local_addr = listener
        .local_addr()
        .unwrap_or_else(|_| SocketAddr::from(([127, 0, 0, 1], config.port)));
    log_info("aegis-indexer", &format!("listening on {}", local_addr));
    let (shutdown_tx, mut shutdown_rx) = tokio::sync::watch::channel(false);
    let ohlcv_shutdown_rx = shutdown_tx.subscribe();
    let server = tokio::spawn(async move {
        axum::serve(
            listener,
            router.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .with_graceful_shutdown(async move {
            let _ = shutdown_rx.changed().await;
        })
        .await
    });
    let ohlcv_task = daemon.ohlcv().cloned().map(|runtime| {
        tokio::spawn(async move {
            runtime.run_sync_loop(ohlcv_shutdown_rx).await;
        })
    });
    let poll_interval_ms = config.poll_interval_ms;
    let max_errors = config.max_consecutive_errors;
    let healthcheck = config.healthcheck_path.clone();
    let final_daemon = daemon.clone();
    let loop_result = run_daemon_loop(
        "aegis-indexer",
        poll_interval_ms,
        max_errors,
        healthcheck,
        move || {
            let daemon = daemon.clone();
            async move { daemon.run_tick(system_now_sec()).await }
        },
    )
    .await;
    let _ = shutdown_tx.send(true);
    match server.await {
        Ok(Ok(())) => {}
        Ok(Err(e)) => log_error("aegis-indexer", &format!("server error: {e}")),
        Err(e) => log_error("aegis-indexer", &format!("server join error: {e}")),
    }
    if let Some(task) = ohlcv_task {
        match task.await {
            Ok(()) => {}
            Err(e) => log_error("aegis-indexer", &format!("ohlcv sync join error: {e}")),
        }
    }
    if let Some(pool) = ton_lite_pool_for_shutdown {
        pool.close_all();
    }
    finalize_indexer_shutdown(&final_daemon, loop_result).await
}

async fn finalize_indexer_shutdown(
    daemon: &IndexerDaemon,
    loop_result: CoreResult<()>,
) -> CoreResult<()> {
    if let Err(err) = daemon.save_checkpoint().await {
        log_warn(
            "aegis-indexer",
            &format!("final checkpoint flush on shutdown failed: {err}"),
        );
    }
    loop_result
}

#[allow(clippy::type_complexity)]
pub fn build_daemon_from_env(
    config: &IndexerConfig,
    env: &EnvMap,
    http: Arc<dyn HttpTransport>,
) -> CoreResult<IndexerDaemonDeps> {
    let dispatcher = create_alert_dispatcher_from_env(env, http.clone())?;
    let has_targets = config.pool_addresses.is_some() || config.protocol_registry_address.is_some();
    let should_build_transport = has_targets
        && (config.rpc_endpoint.is_some()
            || matches!(config.ton_rpc_source, TonRpcSource::Adnl | TonRpcSource::Http));
    let (fetcher, discovery, ton_transport, ton_lite_pool, ton_telemetry): (
        Option<Arc<dyn TelemetryFetcher>>,
        Option<Arc<tokio::sync::Mutex<PositionDiscovery>>>,
        Option<Arc<dyn TonRpcTransport>>,
        Option<Arc<LiteClientPool>>,
        Option<Arc<TonTransportTelemetry>>,
    ) = if should_build_transport {
        let stack_cfg = TonRpcStackConfig {
            source: config.ton_rpc_source,
            network: config.ton_network,
            rpc_endpoint: config.rpc_endpoint.clone(),
            rpc_api_key: config.rpc_api_key.clone(),
            rpc_fallback_endpoints: config.rpc_fallback_endpoints.clone(),
            liteserver_config_path: config.ton_liteserver_config_path.clone(),
            adnl_max_connections: config.ton_adnl_max_connections,
            adnl_timeout_ms: config.ton_adnl_timeout_ms,
        };
        let BuiltTonRpcStack {
            transport,
            lite_pool,
            telemetry,
        } = build_ton_rpc_stack(&stack_cfg, http.clone())?;
        let mut fetcher = match &config.pool_addresses {
            Some(pools) => {
                RpcTelemetryFetcher::new_with_markets(transport.clone(), pools.clone())?
            }
            None => RpcTelemetryFetcher::new_with_registry(
                transport.clone(),
                config.protocol_registry_address.ok_or_else(|| {
                    CoreError::Config(
                        "RPC_ENDPOINT requires POOL_ADDRESS_MARKET_0..2 or PROTOCOL_REGISTRY_ADDRESS"
                            .to_string(),
                    )
                })?,
                config.discovery_config.clone(),
            )?,
        };
        if let Some(registry) = config.protocol_registry_address {
            fetcher = fetcher.with_protocol_registry(registry)?;
        }
        fetcher = fetcher
            .with_min_gas_reserve_nano(config.min_gas_reserve_nano)
            .with_discovery_config(config.discovery_config.clone())?
            .with_ton_network(config.ton_network);
        if let Some(path) = &config.oracle_bundle_path {
            fetcher =
                fetcher.with_feed_provider(Arc::new(FileFeedProvider::new(path.clone())));
        }
        let mut extra_gas = Vec::new();
        if let Some(addr) = config.oracle_epoch_address {
            extra_gas.push(("oracle".to_string(), addr));
        }
        if let Some(addr) = config.guardian_timelock_address {
            extra_gas.push(("guardian".to_string(), addr));
        }
        if let Some(addr) = config.liquidator_address {
            extra_gas.push(("liquidator".to_string(), addr));
        }
        if !extra_gas.is_empty() {
            fetcher = fetcher.with_extra_gas_accounts(extra_gas)?;
        }
        (
            Some(Arc::new(fetcher)),
            None,
            Some(transport),
            lite_pool,
            Some(telemetry),
        )
    } else {
        (None, None, None, None, None)
    };
    Ok(IndexerDaemonDeps {
        fetcher,
        dispatcher,
        discovery,
        ton_transport,
        ton_lite_pool,
        ton_telemetry,
    })
}

pub async fn run_from_env(env: &EnvMap) -> CoreResult<()> {
    let config = load_indexer_config(env)?;
    let http: Arc<dyn HttpTransport> = Arc::new(UreqHttpTransport);
    let deps = build_daemon_from_env(&config, env, http)?;
    run_indexer_daemon(config, deps).await
}

// ============================================================================
// Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use aegis_core::alerts::{AlertEvent, AlertSender};
    use aegis_core::daemon::run_daemon_loop_with_shutdown;
    use aegis_core::ton::rpc::rpc_fallback_api_key;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Mutex;
    use tempfile::tempdir;

    fn base_config(dir: &std::path::Path) -> IndexerConfig {
        IndexerConfig {
            host: "127.0.0.1".to_string(),
            port: 8080,
            cors_origins: vec!["https://aegis-api.example.com".to_string()],
            cors_allow_credentials: true,
            checkpoint_path: dir.join("indexer-state.json"),
            poll_interval_ms: 15_000,
            max_consecutive_errors: 10,
            healthcheck_path: None,
            epoch_max_age_sec: 120,
            health_require_fresh_oracle: false,
            min_gas_reserve_nano: 500_000_000,
            rpc_endpoint: None,
            rpc_api_key: None,
            rpc_fallback_endpoints: Vec::new(),
            ton_rpc_source: TonRpcSource::Adnl,
            ton_network: TonNetwork::Mainnet,
            ton_liteserver_config_path: None,
            ton_adnl_max_connections: aegis_core::ton::rpc::DEFAULT_TON_ADNL_MAX_CONNECTIONS,
            ton_adnl_timeout_ms: aegis_core::ton::rpc::DEFAULT_TON_ADNL_TIMEOUT_MS,
            pool_addresses: None,
            rate_limit_per_sec: 10.0,
            rate_limit_burst: 60.0,
            rate_limit_max_ips: 10_000,
            trust_proxy: false,
            trust_cloudflare_header: false,
            trusted_proxy_hops: 1,
            max_url_length: MAX_URL_LENGTH,
            oracle_epoch_address: None,
            guardian_timelock_address: None,
            liquidator_address: None,
            oracle_bundle_path: None,
            protocol_registry_address: None,
            discovery_config: DiscoveryConfig::default(),
            kyt: KytConfig::default(),
            demo_seed: false,
            jetton_metadata: JettonMetadataConfig::default(),
            ohlcv_enabled: false,
            ohlcv_data_dir: None,
            ohlcv_sync_interval_sec: DEFAULT_SYNC_INTERVAL_SEC,
            ohlcv_checkpoint_interval_sec: DEFAULT_CHECKPOINT_INTERVAL_SEC,
            ohlcv_backfill_days: DEFAULT_BACKFILL_DAYS,
            ohlcv_tonapi_api_key: None,
            ohlcv_tonapi_min_spacing_ms: DEFAULT_ANONYMOUS_MIN_SPACING_MS,
            ohlcv_toncenter_url: TONCENTER_BASE_URL.to_string(),
            ohlcv_toncenter_api_key: None,
            ohlcv_seed_history: false,
            ohlcv_sync_source: OhlcvSyncSource::Adnl,
            ohlcv_liteserver_config_path: None,
            ohlcv_adnl_max_connections: DEFAULT_ADNL_MAX_CONNECTIONS,
            ohlcv_adnl_timeout_ms: DEFAULT_ADNL_TIMEOUT_MS,
        }
    }

    #[test]
    fn rpc_fallback_api_key_is_scoped_to_same_origin() {
        let key = Some("secret-rpc-key");

        // Same-origin v2 -> v3 failover keeps the key.
        assert_eq!(
            rpc_fallback_api_key(
                "https://toncenter.com/api/v2/jsonRPC",
                "https://toncenter.com/api/v3/jsonRPC",
                key
            ),
            Some("secret-rpc-key".to_string())
        );
        // Host comparison is ASCII case-insensitive.
        assert_eq!(
            rpc_fallback_api_key(
                "https://TONCENTER.COM/api/v2/jsonRPC",
                "https://toncenter.com/api/v3/jsonRPC",
                key
            ),
            Some("secret-rpc-key".to_string())
        );
        // Cross-network host (testnet vs mainnet) must not receive the key.
        assert_eq!(
            rpc_fallback_api_key(
                "https://testnet.toncenter.com/api/v2/jsonRPC",
                "https://toncenter.com/api/v3/jsonRPC",
                key
            ),
            None
        );
        // Third-party fallback host must not receive the key.
        assert_eq!(
            rpc_fallback_api_key(
                "https://toncenter.com/api/v2/jsonRPC",
                "https://rpc.thirdparty.example/api/v2/jsonRPC",
                key
            ),
            None
        );
        // Port mismatch must not receive the key.
        assert_eq!(
            rpc_fallback_api_key(
                "https://toncenter.com/api/v2/jsonRPC",
                "https://toncenter.com:8443/api/v3/jsonRPC",
                key
            ),
            None
        );
        // Scheme mismatch must not receive the key.
        assert_eq!(
            rpc_fallback_api_key(
                "https://toncenter.com/api/v2/jsonRPC",
                "http://toncenter.com/api/v3/jsonRPC",
                key
            ),
            None
        );
        // Same-origin loopback HTTP (trusted operator local node) keeps it.
        assert_eq!(
            rpc_fallback_api_key(
                "http://127.0.0.1:8080/api/v2/jsonRPC",
                "http://127.0.0.1:8080/api/v3/jsonRPC",
                key
            ),
            Some("secret-rpc-key".to_string())
        );
        // Missing key or unparsable URL yields None.
        assert_eq!(
            rpc_fallback_api_key(
                "https://toncenter.com/api/v2/jsonRPC",
                "https://toncenter.com/api/v3/jsonRPC",
                None
            ),
            None
        );
        assert_eq!(
            rpc_fallback_api_key(
                "not-a-url",
                "https://toncenter.com/api/v3/jsonRPC",
                key
            ),
            None
        );
        assert_eq!(
            rpc_fallback_api_key(
                "https://toncenter.com/api/v2/jsonRPC",
                "not-a-url",
                key
            ),
            None
        );
    }

    #[tokio::test(flavor = "current_thread")]
    async fn blocking_checkpoint_helper_runs_off_tokio_worker() {
        let heartbeat = Arc::new(AtomicBool::new(false));
        let heartbeat_task = {
            let flag = Arc::clone(&heartbeat);
            tokio::spawn(async move {
                tokio::time::sleep(std::time::Duration::from_millis(30)).await;
                flag.store(true, Ordering::SeqCst);
            })
        };
        let observed = run_blocking_checkpoint_task(move || {
            std::thread::sleep(std::time::Duration::from_millis(120));
            Ok(heartbeat.load(Ordering::SeqCst))
        })
        .await
        .unwrap();
        assert!(
            observed,
            "async worker must stay responsive while blocking checkpoint task runs"
        );
        heartbeat_task.abort();
        let _ = heartbeat_task.await;
    }

    #[tokio::test]
    async fn ohlcv_runtime_attaches_without_touching_lending_checkpoint() {
        let dir = tempdir().unwrap();
        let mut config = base_config(dir.path());
        config.ohlcv_enabled = true;
        config.ohlcv_data_dir = Some(dir.path().join("ohlcv-candles"));
        config.ohlcv_tonapi_api_key = Some("secret-tonapi-key".to_string());
        let daemon = IndexerDaemon::new(config, None, None).unwrap();
        assert!(daemon.ohlcv().is_some());
        let state = daemon.server_state();
        assert!(state.ohlcv.is_some());
        daemon.run_tick(1_700_000_000).await.unwrap();
        daemon.save_checkpoint().await.unwrap();
        let saved = std::fs::read_to_string(dir.path().join("indexer-state.json")).unwrap();
        assert!(!saved.contains("ohlcv"));
        assert!(!saved.contains("secret-tonapi-key"));
        assert!(!dir
            .path()
            .join("ohlcv-candles")
            .join("market-0.json")
            .exists());

        let mut disabled_config = base_config(dir.path());
        disabled_config.checkpoint_path = dir.path().join("disabled-state.json");
        let disabled = IndexerDaemon::new(disabled_config, None, None).unwrap();
        assert!(disabled.ohlcv().is_none());
        assert!(disabled.server_state().ohlcv.is_none());
    }

    #[test]
    fn config_env_alignment_security_and_t08() {
        let mut env = EnvMap::new();
        env.insert("HOST".to_string(), "0.0.0.0".to_string());
        env.insert("PORT".to_string(), "9090".to_string());
        env.insert(
            "CORS_ORIGIN".to_string(),
            "https://app.example.com,https://admin.example.com".to_string(),
        );
        env.insert(
            "CHECKPOINT_PATH".to_string(),
            "/tmp/indexer.json".to_string(),
        );
        env.insert("INDEXER_POLL_INTERVAL_MS".to_string(), "5000".to_string());
        env.insert("EPOCH_MAX_AGE_SEC".to_string(), "60".to_string());
        env.insert("MIN_GAS_RESERVE_TON".to_string(), "0.25".to_string());
        env.insert("RATE_LIMIT_PER_SEC".to_string(), "5".to_string());
        env.insert("RATE_LIMIT_BURST".to_string(), "10".to_string());
        env.insert("RATE_LIMIT_MAX_IPS".to_string(), "100".to_string());
        env.insert("TRUST_PROXY".to_string(), "true".to_string());
        env.insert("RPC_API_KEY".to_string(), "secret-indexer-key".to_string());
        env.insert(
            "RPC_ENDPOINT".to_string(),
            "https://toncenter.example.com/api/v2/jsonRPC".to_string(),
        );
        env.insert(
            "POOL_ADDRESS_MARKET_0".to_string(),
            "EQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAM9c".to_string(),
        );
        env.insert(
            "POOL_ADDRESS_MARKET_1".to_string(),
            "EQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAM9c".to_string(),
        );
        env.insert(
            "POOL_ADDRESS_MARKET_2".to_string(),
            "EQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAM9c".to_string(),
        );
        let cfg = load_indexer_config(&env).unwrap();
        assert_eq!(cfg.host, "0.0.0.0");
        assert_eq!(cfg.port, 9090);
        assert_eq!(cfg.cors_origins.len(), 2);
        assert_eq!(cfg.poll_interval_ms, 5000);
        assert_eq!(cfg.epoch_max_age_sec, 60);
        assert_eq!(cfg.min_gas_reserve_nano, 250_000_000);
        assert_eq!(cfg.rate_limit_per_sec, 5.0);
        assert_eq!(cfg.rate_limit_burst, 10.0);
        assert_eq!(cfg.rate_limit_max_ips, 100);
        assert!(cfg.trust_proxy);
        assert!(!cfg.trust_cloudflare_header);
        assert!(cfg.pool_addresses.is_some());
        let dbg = format!("{cfg:?}");
        assert!(!dbg.contains("secret-indexer-key"));
        assert!(dbg.contains("redacted"));
        // Wildcard CORS rejected.
        let mut wildcard = EnvMap::new();
        wildcard.insert("CORS_ORIGIN".to_string(), "*".to_string());
        assert!(load_indexer_config(&wildcard).is_err());
        // Partial pool addresses rejected.
        let mut partial = env.clone();
        partial.remove("POOL_ADDRESS_MARKET_2");
        assert!(load_indexer_config(&partial).is_err());
        // RPC without pools rejected.
        let mut no_pools = env.clone();
        no_pools.remove("POOL_ADDRESS_MARKET_0");
        no_pools.remove("POOL_ADDRESS_MARKET_1");
        no_pools.remove("POOL_ADDRESS_MARKET_2");
        assert!(load_indexer_config(&no_pools).is_err());
        // Masterchain pool address rejected (T-08).
        let mut mc = env.clone();
        mc.insert(
            "POOL_ADDRESS_MARKET_1".to_string(),
            format!("-1:{:064x}", 1),
        );
        assert!(load_indexer_config(&mc).is_err());
        // Empty/whitespace-only CORS_ORIGINS must fall back to CORS_ORIGIN,
        // not shadow it and revert to the default origin.
        for blank in ["", "   "] {
            let mut env = EnvMap::new();
            env.insert("CORS_ORIGINS".to_string(), blank.to_string());
            env.insert(
                "CORS_ORIGIN".to_string(),
                "https://tinta.example.com".to_string(),
            );
            let cfg = load_indexer_config(&env).unwrap();
            assert_eq!(cfg.cors_origins, vec!["https://tinta.example.com"]);
        }
        // Defaults: no RPC dry-run allowed.
        let cfg = load_indexer_config(&EnvMap::new()).unwrap();
        assert_eq!(cfg.host, "127.0.0.1");
        assert_eq!(cfg.port, 8080);
        assert!(cfg.rpc_endpoint.is_none());
        assert_eq!(cfg.cors_origins, vec!["https://aegis-api.example.com"]);
        assert_eq!(cfg.rate_limit_burst, 60.0);
        assert!(!cfg.health_require_fresh_oracle);
        // Strict oracle-freshness gate is configurable.
        let mut strict_json = env.clone();
        strict_json.insert(
            "INDEXER_HEALTH_REQUIRE_FRESH_ORACLE".to_string(),
            "true".to_string(),
        );
        assert!(load_indexer_config(&strict_json).unwrap().health_require_fresh_oracle);
    }

    #[test]
    fn blank_trust_proxy_env_defaults_to_false() {
        // R2-M4: infra/.env.example ships `TRUST_PROXY=` (blank) so bare-metal
        // indexer resolves blank to the fail-closed default and Docker Compose
        // `${TRUST_PROXY:-true}` resolves blank to true behind Caddy.
        let mut env = EnvMap::new();
        env.insert("TRUST_PROXY".to_string(), String::new());
        let cfg = load_indexer_config(&env).unwrap();
        assert!(!cfg.trust_proxy);
        // Explicit values still override in either direction.
        env.insert("TRUST_PROXY".to_string(), "true".to_string());
        assert!(load_indexer_config(&env).unwrap().trust_proxy);
        env.insert("TRUST_PROXY".to_string(), "false".to_string());
        assert!(!load_indexer_config(&env).unwrap().trust_proxy);
    }

    #[test]
    fn trust_cloudflare_header_env_defaults_false_and_parses_true() {
        let default_cfg = load_indexer_config(&EnvMap::new()).unwrap();
        assert!(!default_cfg.trust_cloudflare_header);

        let mut env = EnvMap::new();
        env.insert("TRUST_CLOUDFLARE_HEADER".to_string(), "true".to_string());
        let cfg = load_indexer_config(&env).unwrap();
        assert!(cfg.trust_cloudflare_header);

        // Daemon server state mirrors the config flag into the server.
        let dir = tempdir().unwrap();
        let mut daemon_config = base_config(dir.path());
        daemon_config.trust_proxy = true;
        daemon_config.trust_cloudflare_header = true;
        let daemon = IndexerDaemon::new(daemon_config, None, None).unwrap();
        let server_state = daemon.server_state();
        assert!(server_state.trust_proxy);
        assert!(server_state.trust_cloudflare_header);

        let default_daemon_config = base_config(dir.path());
        let default_daemon = IndexerDaemon::new(default_daemon_config, None, None).unwrap();
        assert!(!default_daemon.server_state().trust_cloudflare_header);
    }

    #[test]
    fn sim_h6_i1_demo_seed_and_checkpoint_alias_env() {
        let default_cfg = load_indexer_config(&EnvMap::new()).unwrap();
        assert!(!default_cfg.demo_seed);
        let mut env = EnvMap::new();
        env.insert("INDEXER_DEMO_SEED".to_string(), "true".to_string());
        env.insert(
            "ORACLE_CHECKPOINT_PATH".to_string(),
            "/tmp/oracle-checkpoint.json".to_string(),
        );
        let cfg = load_indexer_config(&env).unwrap();
        assert!(cfg.demo_seed);
        assert_eq!(
            cfg.oracle_bundle_path,
            Some(PathBuf::from("/tmp/oracle-checkpoint.json"))
        );
    }

    #[test]
    fn kyt_env_is_loaded_and_secret_is_redacted_from_debug() {
        let mut env = EnvMap::new();
        env.insert("KYT_ENABLED".to_string(), "true".to_string());
        env.insert("KYT_PROVIDER".to_string(), "chainalysis".to_string());
        env.insert("KYT_API_KEY".to_string(), "super-secret-kyt-key".to_string());
        env.insert("KYT_FAIL_MODE".to_string(), "closed".to_string());
        env.insert("KYT_BLOCK_SEVERITY".to_string(), "high".to_string());
        env.insert("KYT_CACHE_TTL_SEC".to_string(), "120".to_string());
        env.insert("KYT_TIMEOUT_MS".to_string(), "4000".to_string());
        let cfg = load_indexer_config(&env).unwrap();
        assert_eq!(cfg.kyt.provider, aegis_core::kyt::KytProviderKind::Chainalysis);
        assert_eq!(cfg.kyt.block_severity, aegis_core::kyt::KytBlockSeverity::High);
        assert_eq!(cfg.kyt.cache_ttl_sec, 120);
        assert_eq!(cfg.kyt.timeout_ms, 4000);
        let dbg = format!("{cfg:?}");
        assert!(!dbg.contains("super-secret-kyt-key"));
        assert!(dbg.contains("<redacted>"));
        // Blank KYT_DENYLIST_PATH + default provider keeps offline empty
        // denylist startup working with no crash and no secret.
        let defaults = load_indexer_config(&EnvMap::new()).unwrap();
        assert_eq!(
            defaults.kyt.provider,
            aegis_core::kyt::KytProviderKind::LocalDenylist
        );
        assert!(defaults.kyt.denylist_path.is_none());
        assert!(defaults.kyt.enabled);
        assert!(!defaults.kyt.require_nonempty_denylist);
        // API-M-04: KYT_REQUIRE_NONEMPTY_DENYLIST is parsed and enforced.
        let mut require_env = EnvMap::new();
        require_env.insert(
            "KYT_REQUIRE_NONEMPTY_DENYLIST".to_string(),
            "true".to_string(),
        );
        let require_loaded = load_indexer_config(&require_env).unwrap();
        assert!(require_loaded.kyt.require_nonempty_denylist);
        let require_dir = tempdir().unwrap();
        let mut require_cfg = base_config(require_dir.path());
        require_cfg.kyt.require_nonempty_denylist = true;
        let err = IndexerDaemon::new(require_cfg, None, None)
            .err()
            .expect("empty denylist must fail when required");
        assert!(err.to_string().contains("KYT_REQUIRE_NONEMPTY_DENYLIST"), "{err}");
        // Non-HTTPS and missing-key remote config fail eagerly without echo.
        let mut bad = EnvMap::new();
        bad.insert("KYT_PROVIDER".to_string(), "custom".to_string());
        bad.insert("KYT_API_KEY".to_string(), "ultra-secret".to_string());
        bad.insert(
            "KYT_ENDPOINT_URL".to_string(),
            "http://kyt.example.com/screen".to_string(),
        );
        let err = load_indexer_config(&bad).unwrap_err();
        assert!(!err.to_string().contains("ultra-secret"));
    }

    struct MockFetcher {
        calls: AtomicUsize,
    }

    #[async_trait]
    impl TelemetryFetcher for MockFetcher {
        async fn fetch(&self, now_ts: u64) -> CoreResult<TelemetryBatch> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            Ok(TelemetryBatch {
                updates: vec![(
                    0,
                    MarketPatch {
                        s_total: Some("1000".to_string()),
                        b_total: Some("900".to_string()),
                        utilization_pct: Some(90.0),
                        quarantined_count: Some(2),
                        halted_insolvent: Some(false),
                        paused: Some(true),
                        oracle_age_sec: Some(5),
                        ..MarketPatch::default()
                    },
                )],
                epoch: Some(EpochTelemetry {
                    epoch_id: 2000,
                    epoch_ts: (now_ts as u32).saturating_sub(5),
                    epoch_root_hex: "ab".repeat(32),
                }),
                gas: vec![GasAlertSnapshot {
                    account: "pool-0".to_string(),
                    gas_reserve_nano: 100_000_000,
                    min_gas_reserve_nano: 500_000_000,
                }],
                registry: None,
            })
        }
    }

    struct StaticFetcher;

    #[async_trait]
    impl TelemetryFetcher for StaticFetcher {
        async fn fetch(&self, _now_ts: u64) -> CoreResult<TelemetryBatch> {
            Ok(TelemetryBatch {
                updates: vec![(
                    0,
                    MarketPatch {
                        s_total: Some("1000".to_string()),
                        ..MarketPatch::default()
                    },
                )],
                epoch: Some(EpochTelemetry {
                    epoch_id: 2000,
                    epoch_ts: 1_700_000_000,
                    epoch_root_hex: "ab".repeat(32),
                }),
                gas: Vec::new(),
                registry: None,
            })
        }
    }

    struct MockSender {
        sent: Mutex<Vec<AlertEvent>>,
    }

    #[async_trait]
    impl AlertSender for MockSender {
        async fn send(&self, alert: &AlertEvent) -> CoreResult<()> {
            self.sent.lock().unwrap().push(alert.clone());
            Ok(())
        }
    }

    #[tokio::test]
    async fn tick_updates_state_checkpoints_and_dispatches_deduped_alerts() {
        let dir = tempdir().unwrap();
        let config = base_config(dir.path());
        let fetcher = Arc::new(MockFetcher {
            calls: AtomicUsize::new(0),
        });
        let sender = Arc::new(MockSender {
            sent: Mutex::new(Vec::new()),
        });
        let dispatcher = Arc::new(AlertDispatcher::new(sender.clone(), 300).unwrap());
        let daemon = IndexerDaemon::new(
            config.clone(),
            Some(fetcher.clone()),
            Some(dispatcher.clone()),
        )
        .unwrap();
        let now = 1_700_000_000u64;
        daemon.run_tick(now).await.unwrap();
        let state = daemon.state_snapshot();
        assert_eq!(state.markets[0].s_total, "1000");
        assert_eq!(state.markets[0].quarantined_count, 2);
        assert_eq!(state.epoch_id, "2000");
        assert_eq!(state.epoch_root_hex, "ab".repeat(32));
        // Checkpoint saved atomically with updated state.
        let store = CheckpointStore::<IndexerState>::new(&config.checkpoint_path);
        let saved = store.load().unwrap().unwrap();
        assert_eq!(saved.epoch_id, "2000");
        assert!(saved.markets[0].paused);
        // Alerts: quarantine:0, paused:0, gas:pool-0, oracle-stale? epoch age 5 <=120 => no stale.
        let count_after_first = {
            let sent = sender.sent.lock().unwrap();
            let keys: Vec<&str> = sent.iter().map(|a| a.key.as_str()).collect();
            assert!(keys.contains(&"quarantine:0"));
            assert!(keys.contains(&"paused:0"));
            assert!(keys.contains(&"gas:pool-0"));
            sent.len()
        };
        // Second tick within cooldown: alerts suppressed.
        daemon.run_tick(now + 10).await.unwrap();
        assert_eq!(sender.sent.lock().unwrap().len(), count_after_first);
        assert_eq!(fetcher.calls.load(Ordering::SeqCst), 2);
        // Restart loads checkpoint state.
        let daemon2 = IndexerDaemon::new(config, Some(fetcher), Some(dispatcher)).unwrap();
        let state2 = daemon2.state_snapshot();
        assert_eq!(state2.epoch_id, "2000");
        assert_eq!(state2.markets[0].s_total, "1000");
    }

    #[tokio::test]
    async fn rpc_fetcher_patches_from_mock_transport() {
        struct MockTransport {
            responses: Mutex<std::collections::VecDeque<aegis_core::ton::stack::GetMethodResult>>,
        }
        #[async_trait]
        impl TonRpcTransport for MockTransport {
            async fn run_get_method(
                &self,
                _address: &TonAddress,
                _method: &str,
                _stack: Vec<aegis_core::ton::stack::StackValue>,
            ) -> CoreResult<aegis_core::ton::stack::GetMethodResult> {
                self.responses
                    .lock()
                    .unwrap()
                    .pop_front()
                    .ok_or_else(|| CoreError::RpcTransport("no mock response".to_string()))
            }
            async fn send_boc(
                &self,
                _boc: &[u8],
            ) -> CoreResult<aegis_core::ton::stack::SendBocResult> {
                Ok(aegis_core::ton::stack::SendBocResult {
                    accepted: true,
                    hash: None,
                })
            }
        }
        use aegis_core::ton::stack::StackValue;
        let pool_stack = vec![
            StackValue::int(0),
            StackValue::bool(false),
            StackValue::bool(false),
            StackValue::int(1_000),
            StackValue::int(2_000),
            StackValue::int(500),
            StackValue::int(600),
            StackValue::int(10),
            StackValue::int(0),
            StackValue::int(100),
            StackValue::int(200),
            StackValue::int(0),
            StackValue::int(0),
        ];
        let oracle_stack = vec![
            StackValue::int_u64(1042),
            StackValue::int(1_700_000_000),
            StackValue::int(7),
        ];
        let escrow_stack = vec![
            StackValue::int(0),
            StackValue::int(0),
            StackValue::int(0),
            StackValue::int(1),
            StackValue::int(5),
        ];
        let cb_stack = vec![
            StackValue::int(1),
            StackValue::int(2),
            StackValue::int(3),
            StackValue::int(4),
            StackValue::int(3600),
            StackValue::int(5),
        ];
        let mut q = std::collections::VecDeque::new();
        for _ in 0..3 {
            q.push_back(aegis_core::ton::stack::GetMethodResult {
                exit_code: 0,
                stack: pool_stack.clone(),
                gas_used: None,
            });
            q.push_back(aegis_core::ton::stack::GetMethodResult {
                exit_code: 0,
                stack: oracle_stack.clone(),
                gas_used: None,
            });
            q.push_back(aegis_core::ton::stack::GetMethodResult {
                exit_code: 0,
                stack: escrow_stack.clone(),
                gas_used: None,
            });
            q.push_back(aegis_core::ton::stack::GetMethodResult {
                exit_code: 0,
                stack: cb_stack.clone(),
                gas_used: None,
            });
        }
        let transport: Arc<dyn TonRpcTransport> = Arc::new(MockTransport {
            responses: Mutex::new(q),
        });
        let addr = TonAddress::zero();
        let fetcher = RpcTelemetryFetcher::new(transport, [addr, addr, addr]).unwrap();
        let batch = fetcher.fetch(1_700_000_010).await.unwrap();
        assert_eq!(batch.updates.len(), 3);
        assert_eq!(batch.updates[0].1.s_total.as_deref(), Some("1000"));
        assert_eq!(batch.updates[0].1.quarantined_count, Some(1));
        assert_eq!(batch.epoch.as_ref().unwrap().epoch_id, 1042);
        assert_eq!(batch.epoch.as_ref().unwrap().epoch_ts, 1_700_000_000);
    }
    #[tokio::test]
    async fn rpc_gas_reserve_balance_polling_hook_emits_gas_alerts() {
        struct BalanceTransport;
        #[async_trait]
        impl TonRpcTransport for BalanceTransport {
            async fn run_get_method(
                &self,
                _address: &TonAddress,
                method: &str,
                _stack: Vec<aegis_core::ton::stack::StackValue>,
            ) -> CoreResult<aegis_core::ton::stack::GetMethodResult> {
                use aegis_core::ton::stack::StackValue;
                let stack = match method {
                    "getPoolState" => vec![
                        StackValue::int(0),
                        StackValue::bool(false),
                        StackValue::bool(false),
                        StackValue::int(1_000),
                        StackValue::int(2_000),
                        StackValue::int(500),
                        StackValue::int(600),
                        StackValue::int(10),
                        StackValue::int(0),
                        StackValue::int(100),
                        StackValue::int(200),
                        StackValue::int(0),
                        StackValue::int(0),
                    ],
                    "getOracleState" => vec![
                        StackValue::int_u64(1042),
                        StackValue::int(1_700_000_000),
                        StackValue::int(7),
                    ],
                    "getEscrowCounts" => vec![
                        StackValue::int(0),
                        StackValue::int(0),
                        StackValue::int(0),
                        StackValue::int(0),
                        StackValue::int(5),
                    ],
                    "getCircuitBreakerState" => vec![
                        StackValue::int(1),
                        StackValue::int(2),
                        StackValue::int(3),
                        StackValue::int(4),
                        StackValue::int(3600),
                        StackValue::int(5),
                    ],
                    other => return Err(CoreError::Protocol(format!("unexpected {other}"))),
                };
                Ok(aegis_core::ton::stack::GetMethodResult {
                    exit_code: 0,
                    stack,
                    gas_used: None,
                })
            }
            async fn send_boc(
                &self,
                _boc: &[u8],
            ) -> CoreResult<aegis_core::ton::stack::SendBocResult> {
                Ok(aegis_core::ton::stack::SendBocResult {
                    accepted: true,
                    hash: None,
                })
            }
            async fn get_address_balance(
                &self,
                _address: &TonAddress,
            ) -> CoreResult<Option<u128>> {
                Ok(Some(100_000_000))
            }
        }
        let transport: Arc<dyn TonRpcTransport> = Arc::new(BalanceTransport);
        let addr = TonAddress::zero();
        let fetcher = RpcTelemetryFetcher::new(transport, [addr, addr, addr])
            .unwrap()
            .with_min_gas_reserve_nano(500_000_000);
        let batch = fetcher.fetch(1_700_000_010).await.unwrap();
        assert_eq!(batch.gas.len(), 3);
        assert_eq!(batch.gas[0].account, "pool-0");
        assert_eq!(batch.gas[0].gas_reserve_nano, 100_000_000);
        assert_eq!(batch.gas[0].min_gas_reserve_nano, 500_000_000);
        // Gas snapshot derives LOW_TON_GAS_RESERVE via the alert pipeline.
        let alerts = aegis_core::alerts::derive_operational_alerts(
            &aegis_core::alerts::OperationalSnapshot {
                now_ts: 1_700_000_010,
                markets: Vec::new(),
                gas: batch.gas,
            },
        )
        .unwrap();
        assert_eq!(alerts.len(), 3);
        assert!(alerts.iter().all(|a| a.key.starts_with("gas:pool-")));
    }

    use aegis_core::ton::rpc::{TonMessage, TonTransaction};
    use aegis_core::ton::stack::{GetMethodResult, SendBocResult, StackValue, TonInt};
    use aegis_core::u256::U256;
    use std::collections::HashMap;
    use tower::ServiceExt;

    fn idx_addr_boc(addr: &TonAddress) -> Vec<u8> {
        aegis_core::CellBuilder::new()
            .store_address(addr)
            .unwrap()
            .build()
            .unwrap()
            .to_boc()
    }

    fn idx_pool_stack(market_id: u16) -> Vec<StackValue> {
        vec![
            StackValue::int(market_id as u128),
            StackValue::bool(false),
            StackValue::bool(false),
            StackValue::int(1_000_000_000_000_000_000), // sTotal
            StackValue::int(1_000_000_000_000_000_000), // sShares
            StackValue::int(1_000_000_000_000_000_000), // bTotal
            StackValue::int(1_000_000_000_000_000_000), // bShares
            StackValue::int(0),
            StackValue::int(0),
            StackValue::int(1_000_000_000_000_000_000), // cTotal
            StackValue::int(1_000_000_000_000_000_000), // cShares
            StackValue::int(0),
            StackValue::int(0),
        ]
    }

    fn idx_position_stack(
        pool: &TonAddress,
        owner_hash: [u8; 32],
        sup_shares: u128,
        col_shares: u128,
        debt_shares: u128,
        pending_col: u128,
        pending_sup: u128,
    ) -> Vec<StackValue> {
        vec![
            StackValue::bool(true),
            StackValue::Slice(idx_addr_boc(pool)),
            StackValue::Int(TonInt::from_u256(U256::from_be_bytes(owner_hash))),
            StackValue::int(sup_shares),
            StackValue::int(col_shares),
            StackValue::int(debt_shares),
            StackValue::int(pending_col),
            StackValue::int(pending_sup),
            StackValue::int_u64(0),
            StackValue::int(0),
            StackValue::int(0),
        ]
    }

    type RecordedTxCall = (String, Option<u64>, Option<String>);

    struct LiveMockTransport {
        pools: HashMap<String, u16>,
        pool_stacks: HashMap<String, Vec<StackValue>>,
        positions: HashMap<String, Vec<StackValue>>,
        pq_stacks: HashMap<String, Vec<StackValue>>,
        refunds: HashMap<String, (u128, u128)>,
        fail_positions_once: Mutex<std::collections::HashSet<String>>,
        fail_pq_once: Mutex<std::collections::HashSet<String>>,
        fail_refunds_once: Mutex<std::collections::HashSet<String>>,
        fail_caps_once: Mutex<std::collections::HashSet<String>>,
        fail_pool_state_once: Mutex<std::collections::HashSet<String>>,
        fail_balance_once: Mutex<std::collections::HashSet<String>>,
        oracle_state_calls: AtomicUsize,
        transactions: HashMap<String, Vec<TonTransaction>>,
        caps: HashMap<u16, (u128, u128, bool)>,
        balances: HashMap<String, u128>,
        default_balance: u128,
        tx_calls: Mutex<Vec<RecordedTxCall>>,
    }

    impl LiveMockTransport {
        fn new(pools: [TonAddress; 3]) -> Self {
            let mut pool_map = HashMap::new();
            for (i, p) in pools.iter().enumerate() {
                pool_map.insert(p.to_raw_string(), i as u16);
            }
            Self {
                pools: pool_map,
                pool_stacks: HashMap::new(),
                positions: HashMap::new(),
                pq_stacks: HashMap::new(),
                refunds: HashMap::new(),
                fail_positions_once: Mutex::new(std::collections::HashSet::new()),
                fail_pq_once: Mutex::new(std::collections::HashSet::new()),
                fail_refunds_once: Mutex::new(std::collections::HashSet::new()),
                fail_caps_once: Mutex::new(std::collections::HashSet::new()),
                fail_pool_state_once: Mutex::new(std::collections::HashSet::new()),
                fail_balance_once: Mutex::new(std::collections::HashSet::new()),
                oracle_state_calls: AtomicUsize::new(0),
                transactions: HashMap::new(),
                caps: HashMap::new(),
                balances: HashMap::new(),
                default_balance: 1_000_000_000,
                tx_calls: Mutex::new(Vec::new()),
            }
        }
    }

    #[async_trait]
    impl TonRpcTransport for LiveMockTransport {
        async fn run_get_method(
            &self,
            address: &TonAddress,
            method: &str,
            _stack: Vec<StackValue>,
        ) -> CoreResult<GetMethodResult> {
            let key = address.to_raw_string();
            match method {
                "getPoolState" => {
                    if self.fail_pool_state_once.lock().unwrap().remove(&key) {
                        return Err(CoreError::RpcTransport(format!(
                            "transient getPoolState RPC failure for {key}"
                        )));
                    }
                    if let Some(stack) = self.pool_stacks.get(&key) {
                        return Ok(GetMethodResult {
                            exit_code: 0,
                            stack: stack.clone(),
                            gas_used: None,
                        });
                    }
                    let market_id = *self
                        .pools
                        .get(&key)
                        .ok_or_else(|| CoreError::NotFound(format!("pool {key}")))?;
                    Ok(GetMethodResult {
                        exit_code: 0,
                        stack: idx_pool_stack(market_id),
                        gas_used: None,
                    })
                }
                "getOracleState" => {
                    self.oracle_state_calls.fetch_add(1, Ordering::SeqCst);
                    Ok(GetMethodResult {
                        exit_code: 0,
                        stack: vec![
                            StackValue::int_u64(1042),
                            StackValue::int(1_700_000_000u128),
                            StackValue::int(0),
                        ],
                        gas_used: None,
                    })
                }
                "getEscrowCounts" => Ok(GetMethodResult {
                    exit_code: 0,
                    stack: vec![
                        StackValue::int(0),
                        StackValue::int(0),
                        StackValue::int(0),
                        StackValue::int(0),
                        StackValue::int(0),
                    ],
                    gas_used: None,
                }),
                "getCircuitBreakerState" => Ok(GetMethodResult {
                    exit_code: 0,
                    stack: vec![
                        StackValue::int(0),
                        StackValue::int(1_000_000_000_000_000_000),
                        StackValue::int(0),
                        StackValue::int(150_000_000_000_000_000),
                        StackValue::int(3600),
                        StackValue::int(500_000_000_000_000_000),
                    ],
                    gas_used: None,
                }),
                "getPositionState" => {
                    if self.fail_positions_once.lock().unwrap().remove(&key) {
                        return Err(CoreError::RpcTransport(format!(
                            "transient getPositionState RPC failure for {key}"
                        )));
                    }
                    let stack = self
                        .positions
                        .get(&key)
                        .cloned()
                        .ok_or_else(|| CoreError::NotFound(format!("position {key}")))?;
                    Ok(GetMethodResult {
                        exit_code: 0,
                        stack,
                        gas_used: None,
                    })
                }
                "getPqState" => {
                    if self.fail_pq_once.lock().unwrap().remove(&key) {
                        return Err(CoreError::RpcTransport(format!(
                            "transient getPqState RPC failure for {key}"
                        )));
                    }
                    let stack = self
                        .pq_stacks
                        .get(&key)
                        .cloned()
                        .ok_or_else(|| CoreError::NotFound(format!("getPqState {key}")))?;
                    Ok(GetMethodResult {
                        exit_code: 0,
                        stack,
                        gas_used: None,
                    })
                }
                "getRefundBalances" => {
                    if self.fail_refunds_once.lock().unwrap().remove(&key) {
                        return Err(CoreError::RpcTransport(format!(
                            "transient getRefundBalances RPC failure for {key}"
                        )));
                    }
                    let (refund_l, refund_c) =
                        self.refunds.get(&key).copied().unwrap_or((0, 0));
                    Ok(GetMethodResult {
                        exit_code: 0,
                        stack: vec![StackValue::int(refund_l), StackValue::int(refund_c)],
                        gas_used: None,
                    })
                }
                "getCapState" => {
                    if self.fail_caps_once.lock().unwrap().remove(&key) {
                        return Err(CoreError::RpcTransport(format!(
                            "transient getCapState RPC failure for {key}"
                        )));
                    }
                    let market_id = *self
                        .pools
                        .get(&key)
                        .ok_or_else(|| CoreError::NotFound(format!("pool {key}")))?;
                    match self.caps.get(&market_id) {
                        Some((supply, col, sunset)) => Ok(GetMethodResult {
                            exit_code: 0,
                            stack: vec![
                                StackValue::int(*supply),
                                StackValue::int(*col),
                                StackValue::bool(*sunset),
                            ],
                            gas_used: None,
                        }),
                        None => Err(CoreError::RpcTransport(
                            "getCapState unavailable".to_string(),
                        )),
                    }
                }
                other => Err(CoreError::Protocol(format!("unexpected getter {other}"))),
            }
        }

        async fn send_boc(&self, _boc: &[u8]) -> CoreResult<SendBocResult> {
            Ok(SendBocResult {
                accepted: true,
                hash: None,
            })
        }

        async fn get_address_balance(&self, address: &TonAddress) -> CoreResult<Option<u128>> {
            let key = address.to_raw_string();
            if self.fail_balance_once.lock().unwrap().remove(&key) {
                return Err(CoreError::RpcTransport(format!(
                    "transient getAddressBalance RPC failure for {key}"
                )));
            }
            Ok(Some(
                *self.balances.get(&key).unwrap_or(&self.default_balance),
            ))
        }

        async fn get_transactions(
            &self,
            address: &TonAddress,
            _limit: usize,
            after_lt: Option<u64>,
            after_hash: Option<&str>,
        ) -> CoreResult<Vec<TonTransaction>> {
            let key = address.to_raw_string();
            self.tx_calls.lock().unwrap().push((
                key.clone(),
                after_lt,
                after_hash.map(|s| s.to_string()),
            ));
            Ok(self.transactions.get(&key).cloned().unwrap_or_default())
        }
    }

    fn idx_feeds(now_ts: u64) -> Vec<FeedSnapshot> {
        let ts = now_ts as u32;
        vec![
            FeedSnapshot {
                feed_id: 0,
                price_wad: WAD,
                sigma0_wad: 0,
                sample_ts: ts,
            },
            FeedSnapshot {
                feed_id: 1,
                price_wad: WAD,
                sigma0_wad: 0,
                sample_ts: ts,
            },
            FeedSnapshot {
                feed_id: 2,
                price_wad: WAD,
                sigma0_wad: 0,
                sample_ts: ts,
            },
        ]
    }

    fn idx_discovery_tx(
        pool: TonAddress,
        pos: TonAddress,
        owner_hash: [u8; 32],
        lt: u64,
    ) -> TonTransaction {
        let mut b = aegis_core::CellBuilder::new();
        b.store_uint_u64(0xae20_0001, 32).unwrap(); // OP_CREDIT_SUP
        b.store_uint_u64(1, 64).unwrap();
        b.store_uint_u64(100, 128).unwrap();
        b.store_bytes(&owner_hash).unwrap();
        let body = b.build().unwrap().to_boc();
        TonTransaction {
            account: pool,
            lt,
            hash: format!("h{lt}"),
            now: 1_700_000_000,
            in_msg: None,
            out_msgs: vec![TonMessage {
                source: Some(pool),
                destination: Some(pos),
                body_boc: body,
                created_lt: 1,
            }],
            success: true,
            aborted: false,
        }
    }

    #[tokio::test]
    async fn live_discovery_positions_are_polled_persisted_and_served_by_api() {
        let dir = tempdir().unwrap();
        let config = base_config(dir.path());
        let now = 1_700_000_000u64;
        let pools = [
            TonAddress::new(0, [0x11u8; 32]),
            TonAddress::new(0, [0x12u8; 32]),
            TonAddress::new(0, [0x13u8; 32]),
        ];
        let owner_hash = [0x31u8; 32];
        let owner_raw = TonAddress::new(0, owner_hash).to_raw_string();
        let pos = TonAddress::new(0, [0x21u8; 32]);
        let mut transport = LiveMockTransport::new(pools);
        transport.transactions.insert(
            pools[0].to_raw_string(),
            vec![idx_discovery_tx(pools[0], pos, owner_hash, 100)],
        );
        transport.positions.insert(
            pos.to_raw_string(),
            idx_position_stack(
                &pools[0],
                owner_hash,
                250_000_000,
                1_000_000_000_000,
                900_000_000,
                5_000_000,
                1_000_000,
            ),
        );
        // Market 0 advertises caps; markets 1/2 predate getCapState -> fallback (0,0,false).
        transport.caps.insert(0, (123_000, 456_000, true));
        let transport = Arc::new(transport);
        let fetcher = RpcTelemetryFetcher::new(transport.clone(), pools)
            .unwrap()
            .with_feed_provider(Arc::new(StaticFeedProvider::new(idx_feeds(now))));
        let daemon = IndexerDaemon::new(config.clone(), Some(Arc::new(fetcher)), None).unwrap();
        daemon.run_tick(now).await.unwrap();
        let state = daemon.state_snapshot();
        assert_eq!(state.discovery.positions.len(), 1);
        assert_eq!(
            state.discovery.positions[0].position_address,
            pos.to_raw_string()
        );
        assert_eq!(
            state.discovery.positions[0].owner.as_deref(),
            Some(owner_raw.as_str())
        );
        assert_eq!(
            state.discovery.cursors[&pools[0].to_raw_string()].last_lt,
            100
        );
        let account = state.accounts.get(&owner_raw).unwrap();
        assert_eq!(account.positions.len(), 1);
        let p = &account.positions[0];
        assert_eq!(p.market_id, 0);
        assert_eq!(p.col_shares, "1000000000000");
        assert_eq!(p.pending_wd_col, "5000000");
        assert_eq!(p.effective_col_shares, "1000005000000");
        assert_eq!(p.supply_shares, "250000000");
        assert_eq!(p.debt_shares, "900000000");
        assert!(p.is_liquidatable);
        let hf: u128 = p.health_factor_wad.parse().unwrap();
        assert!(hf > 0 && hf < WAD);
        assert_eq!(state.markets[0].max_supply_cap, "123000");
        assert_eq!(state.markets[0].max_col_cap, "456000");
        assert!(state.markets[0].sunset_mode);
        assert_eq!(state.markets[1].max_supply_cap, "0");
        assert_eq!(state.markets[1].max_col_cap, "0");
        assert!(!state.markets[1].sunset_mode);
        // Checkpoint persisted discovery cursors/positions + live account updates.
        let saved = CheckpointStore::<IndexerState>::new(&config.checkpoint_path)
            .load()
            .unwrap()
            .unwrap();
        assert_eq!(saved.discovery.positions.len(), 1);
        assert!(saved.accounts[&owner_raw].positions[0].is_liquidatable);
        // HTTP API serves live position with all required fields.
        let router = build_router(daemon.server_state());
        let resp = router
            .clone()
            .oneshot(
                axum::http::Request::builder()
                    .uri(format!("/api/v1/positions/{owner_raw}"))
                    .body(axum::body::Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), axum::http::StatusCode::OK);
        let bytes = axum::body::to_bytes(resp.into_body(), 1024 * 1024)
            .await
            .unwrap();
        let body: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        let jp = &body["positions"][0];
        assert_eq!(jp["marketId"], 0);
        assert_eq!(jp["healthFactorWad"], p.health_factor_wad);
        assert_eq!(jp["effectiveColShares"], "1000005000000");
        assert_eq!(jp["pendingWdCol"], "5000000");
        assert_eq!(jp["colShares"], "1000000000000");
        assert_eq!(jp["supplyShares"], "250000000");
        assert_eq!(jp["debtShares"], "900000000");
        assert_eq!(jp["isLiquidatable"], true);
        // Markets endpoints include cap fields (fallback + success).
        let resp = router
            .clone()
            .oneshot(
                axum::http::Request::builder()
                    .uri("/api/v1/markets")
                    .body(axum::body::Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let bytes = axum::body::to_bytes(resp.into_body(), 1024 * 1024)
            .await
            .unwrap();
        let body: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(body["markets"][0]["maxSupplyCap"], "123000");
        assert_eq!(body["markets"][0]["maxColCap"], "456000");
        assert_eq!(body["markets"][0]["sunsetMode"], true);
        assert_eq!(body["markets"][1]["maxSupplyCap"], "0");
        assert_eq!(body["markets"][1]["maxColCap"], "0");
        assert_eq!(body["markets"][1]["sunsetMode"], false);
        let resp = router
            .clone()
            .oneshot(
                axum::http::Request::builder()
                    .uri("/api/v1/markets/0/positions?liquidatable_only=true")
                    .body(axum::body::Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), axum::http::StatusCode::OK);
        let bytes = axum::body::to_bytes(resp.into_body(), 1024 * 1024)
            .await
            .unwrap();
        let body: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(body["total"], 1);
        assert_eq!(body["positions"][0]["owner"], owner_raw);
        // Second tick resumes cursor (passes last_lt/last_hash) and does not duplicate.
        daemon.run_tick(now + 1).await.unwrap();
        let calls = transport.tx_calls.lock().unwrap();
        let pool0_calls: Vec<_> = calls
            .iter()
            .filter(|(addr, _, _)| addr == &pools[0].to_raw_string())
            .collect();
        assert_eq!(pool0_calls.len(), 2);
        let last = pool0_calls.last().unwrap();
        assert_eq!(last.1, Some(100));
        assert_eq!(last.2.as_deref(), Some("h100"));
        drop(calls);
        assert_eq!(daemon.state_snapshot().discovery.positions.len(), 1);
    }

    fn idx_pq_stack(
        root: [u8; 32],
        backup: [u8; 32],
        height: u8,
        next_leaves: [u16; 4],
    ) -> Vec<StackValue> {
        let mut stack = vec![
            StackValue::Int(TonInt::from_u256(U256::from_be_bytes(root))),
            StackValue::Int(TonInt::from_u256(U256::from_be_bytes([0x55; 32]))),
            StackValue::int(height as u128),
            StackValue::int_i64(-239),
            StackValue::Int(TonInt::from_u256(U256::from_be_bytes(backup))),
        ];
        for next in next_leaves {
            stack.push(StackValue::int(next as u128));
            stack.push(StackValue::int(0));
        }
        stack
    }

    #[tokio::test]
    async fn m1_h3_sunset_pool_valuation_mismatch_skip_and_pq_metadata_enrichment() {
        let now = 1_700_000_000u64;
        let pools = [
            TonAddress::new(0, [0x11u8; 32]),
            TonAddress::new(0, [0x12u8; 32]),
            TonAddress::new(0, [0x13u8; 32]),
        ];
        let sunset = TonAddress::new(0, [0x14u8; 32]);
        let owner_hash = [0x31u8; 32];
        let owner2_hash = [0x32u8; 32];
        let pos = TonAddress::new(0, [0x21u8; 32]);
        let pos2 = TonAddress::new(0, [0x22u8; 32]);
        let mut transport = LiveMockTransport::new(pools);
        transport.pools.insert(sunset.to_raw_string(), 0);
        // Sunset pool has 0.5 cTotal/cShares ratio (V1) instead of the active
        // pool's 1:1 ratio, so mis-attributing the position to the active pool
        // would double its reported collateral.
        let mut sunset_stack = idx_pool_stack(0);
        sunset_stack[3] = StackValue::int(1_000);
        sunset_stack[4] = StackValue::int(1_000);
        sunset_stack[5] = StackValue::int(2_000);
        sunset_stack[6] = StackValue::int(1_000);
        sunset_stack[9] = StackValue::int(1_000);
        sunset_stack[10] = StackValue::int(2_000);
        transport
            .pool_stacks
            .insert(sunset.to_raw_string(), sunset_stack);
        transport.positions.insert(
            pos.to_raw_string(),
            idx_position_stack(&sunset, owner_hash, 0, 1_000_000, 100, 0, 0),
        );
        transport.positions.insert(
            pos2.to_raw_string(),
            // pool_addr mismatch: discovered under sunset but reports active pool.
            idx_position_stack(&pools[0], owner2_hash, 0, 1_000_000, 100, 0, 0),
        );
        transport.pq_stacks.insert(
            pos.to_raw_string(),
            idx_pq_stack([0xaa; 32], [0xbb; 32], 12, [7, 0, 0, 0]),
        );
        transport.transactions.insert(
            sunset.to_raw_string(),
            vec![
                idx_discovery_tx(sunset, pos, owner_hash, 10),
                idx_discovery_tx(sunset, pos2, owner2_hash, 11),
            ],
        );
        let transport = Arc::new(transport);
        let fetcher = RpcTelemetryFetcher::new(transport, pools)
            .unwrap()
            .with_feed_provider(Arc::new(StaticFeedProvider::new(idx_feeds(now))));
        {
            let mut disc = fetcher.discovery.lock().await;
            disc.set_pools(vec![PoolSubscription {
                market_id: 0,
                pool_address: sunset,
            }])
            .unwrap();
        }
        let (_, positions) = fetcher
            .poll_discovery(now, DiscoveryState::default())
            .await
            .unwrap();
        assert_eq!(positions.len(), 2);
        let telemetry = fetcher.fetch_positions(now, &positions).await.unwrap();
        assert_eq!(telemetry.len(), 1, "mismatched pool_addr must be skipped");
        let tp = &telemetry[0];
        assert_eq!(tp.position_address, pos.to_raw_string());
        // Values come from the sunset V1 pool snapshot (cTotal/cShares 0.5),
        // not the active V2 1:1 pool.
        let expected_col = to_assets_floor(1_000_000, 1_000, 2_000).unwrap();
        let expected_debt = to_assets_ceil(100, 2_000, 1_000).unwrap();
        let active_col = to_assets_floor(1_000_000, 1_000_000_000_000_000_000, 1_000_000_000_000_000_000).unwrap();
        assert_eq!(tp.col_amount, expected_col.to_string());
        assert_eq!(tp.debt_amount, expected_debt.to_string());
        assert_ne!(tp.col_amount, active_col.to_string());
        assert_eq!(tp.col_shares, "1000000");
        assert_eq!(tp.debt_shares, "100");
        // AUD2-H3: real getPqState metadata is attached to live telemetry.
        let pq = tp.pq.as_ref().expect("pq metadata");
        assert_eq!(pq.xmss_height, 12);
        assert_eq!(pq.xmss_root_hex, "aa".repeat(32));
        assert_eq!(pq.tep911_backup_hash.as_deref(), Some("bb".repeat(32).as_str()));
        assert_eq!(pq.slots.len(), 4);
        assert_eq!(pq.slots[0].next_leaf, 7);
        assert_eq!(pq.slots[0].capacity, 1024);
        assert_eq!(pq.slots[0].remaining, 1017);
        assert_eq!(pq.network_id, Some(-239));
        assert_eq!(tp.pool_address, sunset.to_raw_string());
        assert!(tp.is_sunset);
        assert_eq!(tp.refund_l, "0");
        assert_eq!(tp.refund_c, "0");
        assert!(!telemetry.iter().any(|p| p.position_address == pos2.to_raw_string()));
    }

    #[test]
    fn sim_h2_dual_v1_v2_positions_coexist_and_keep_refunds() {
        let mut state = create_empty_live_indexer_state(1_700_000_000);
        let owner = TonAddress::new(0, [0x31u8; 32]).to_raw_string();
        let v1_pool = TonAddress::new(0, [0x11u8; 32]).to_raw_string();
        let v2_pool = TonAddress::new(0, [0x12u8; 32]).to_raw_string();
        let base = PositionTelemetry {
            market_id: 0,
            owner: owner.clone(),
            position_address: TonAddress::new(0, [0x21u8; 32]).to_raw_string(),
            pool_address: v1_pool.clone(),
            is_sunset: true,
            col_amount: "100".to_string(),
            sup_amount: "2".to_string(),
            debt_amount: "3".to_string(),
            health_factor: 1.2,
            health_factor_wad: "1200000000000000000".to_string(),
            effective_col_shares: "100".to_string(),
            pending_wd_col: "0".to_string(),
            pending_wd_sup: "0".to_string(),
            col_shares: "100".to_string(),
            supply_shares: "2".to_string(),
            debt_shares: "3".to_string(),
            is_liquidatable: false,
            refund_l: "1500".to_string(),
            refund_c: "2500".to_string(),
            pq: None,
            refunds_known: None,
            pq_state_known: None,
        };
        upsert_live_position(&mut state, base.clone());
        let mut v2 = base.clone();
        v2.position_address = TonAddress::new(0, [0x22u8; 32]).to_raw_string();
        v2.pool_address = v2_pool.clone();
        v2.is_sunset = false;
        v2.col_amount = "50".to_string();
        v2.refund_l = "0".to_string();
        v2.refund_c = "0".to_string();
        upsert_live_position(&mut state, v2);
        let account = state.accounts.get(&owner).unwrap();
        assert_eq!(account.positions.len(), 2);
        let v1 = account
            .positions
            .iter()
            .find(|p| p.pool_address == v1_pool)
            .unwrap();
        assert!(v1.is_sunset);
        assert_eq!(v1.refund_l, "1500");
        assert_eq!(v1.refund_c, "2500");
        let v2 = account
            .positions
            .iter()
            .find(|p| p.pool_address == v2_pool)
            .unwrap();
        assert!(!v2.is_sunset);
        assert_eq!(v2.col_amount, "50");
        let json = serde_json::to_value(account).unwrap();
        assert_eq!(json["positions"].as_array().unwrap().len(), 2);
        assert!(json["positions"]
            .as_array()
            .unwrap()
            .iter()
            .all(|p| p["poolAddress"].is_string() && p["isSunset"].is_boolean()));
        assert_eq!(json["positions"][0]["refundL"], "1500");
        assert_eq!(json["positions"][0]["refundC"], "2500");
    }

    #[tokio::test]
    async fn sim_h6_clean_empty_live_start_degraded_health_until_tick() {
        let dir = tempdir().unwrap();
        let config = base_config(dir.path());
        assert!(!config.demo_seed);
        let daemon = IndexerDaemon::new(config.clone(), None, None).unwrap();
        let snapshot = daemon.state_snapshot();
        assert!(snapshot.accounts.is_empty());
        assert_eq!(snapshot.markets.len(), 3);
        assert!(snapshot
            .markets
            .iter()
            .all(|m| m.s_total == "0" && m.b_total == "0" && m.c_total == "0"));
        let router = crate::server::build_router(daemon.server_state());
        let resp = router
            .clone()
            .oneshot(
                axum::http::Request::builder()
                    .uri("/health")
                    .body(axum::body::Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), axum::http::StatusCode::SERVICE_UNAVAILABLE);
        let bytes = axum::body::to_bytes(resp.into_body(), 1024 * 1024)
            .await
            .unwrap();
        let body: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(body["status"], "degraded");
        assert_eq!(body["ready"], false);
        assert_eq!(body["ticksCompleted"], 0);
        assert_eq!(body["epochRootHex"], "0".repeat(64));
        // R-H3: default enabled local denylist with 0 entries is not ready.
        assert_eq!(body["kytEnabled"], true);
        assert_eq!(body["kytProvider"], "local_denylist");
        assert_eq!(body["kytDenylistEntries"], 0);
        assert_eq!(body["kytReady"], false);
        assert_eq!(body["degraded"], true);
        assert_eq!(body["oracleFresh"], false);
        assert!(body["degradedReasons"]
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r == "kyt_not_ready"));
        daemon.run_tick(1_700_000_000).await.unwrap();
        let resp = router
            .oneshot(
                axum::http::Request::builder()
                    .uri("/health")
                    .body(axum::body::Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        // KYT is enabled + fail-closed with an empty denylist, so readiness
        // stays 503 even after the first tick (M5 enforcement).
        assert_eq!(resp.status(), axum::http::StatusCode::SERVICE_UNAVAILABLE);
        let bytes = axum::body::to_bytes(resp.into_body(), 1024 * 1024)
            .await
            .unwrap();
        let body: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(body["status"], "degraded");
        assert_eq!(body["ready"], false);
        assert_eq!(body["ticksCompleted"], 1);
        assert_eq!(body["kytReady"], false);
        assert_eq!(body["degraded"], true);
        assert!(body["degradedReasons"]
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r == "kyt_not_ready"));
        // Demo seed only when explicitly enabled.
        let mut demo_cfg = base_config(&dir.path().join("demo"));
        demo_cfg.demo_seed = true;
        let demo_daemon = IndexerDaemon::new(demo_cfg, None, None).unwrap();
        assert_eq!(demo_daemon.state_snapshot().accounts.len(), 1);
        assert!(demo_daemon.state_snapshot().markets[0].s_total != "0");
    }

    #[tokio::test]
    async fn sim_c2_oracle_proof_endpoint_and_m2_nested_guards() {
        use base64::Engine;
        let dir = tempdir().unwrap();
        let feeds_path = dir.path().join("oracle-bundle.json");
        std::fs::write(
            &feeds_path,
            serde_json::json!({
                "epochId": 1042,
                "leaves": [
                    {"feed_id": 0, "price_wad": "5000000000000000000", "sigma_wad": "10000000000000000", "sample_ts": 1_700_000_000u64},
                    {"feed_id": 1, "price_wad": "1000000000000000000", "sigma_wad": "1000000000000000", "sample_ts": 1_700_000_000u64},
                    {"feed_id": 2, "price_wad": "5400000000000000000", "sigma_wad": "20000000000000000", "sample_ts": 1_700_000_001u64}
                ]
            })
            .to_string(),
        )
        .unwrap();
        let mut config = base_config(dir.path());
        config.oracle_bundle_path = Some(feeds_path.clone());
        // M2 nested guards emitted alongside legacy top-level fields.
        {
            let mut state = create_empty_live_indexer_state(1_700_000_000);
            apply_patch(
                &mut state.markets[0],
                &MarketPatch {
                    max_price_jump_bps: Some(1500),
                    anchor_col_price_wad: Some("5000000000000000000".to_string()),
                    anchor_loan_price_wad: Some("1000000000000000000".to_string()),
                    max_single_borrow: Some("100000000".to_string()),
                    max_single_withdraw: Some("200000000".to_string()),
                    bad_debt_auto_pause_bps: Some(500),
                    ..MarketPatch::default()
                },
            );
            let market_json = serde_json::to_value(&state.markets[0]).unwrap();
            assert_eq!(market_json["maxPriceJumpBps"], 1500);
            assert_eq!(market_json["securityGuards"]["maxPriceJumpBps"], 1500);
            assert_eq!(
                market_json["securityGuards"]["anchorColPriceWad"],
                "5000000000000000000"
            );
            assert_eq!(market_json["securityGuards"]["badDebtAutoPauseBps"], 500);
            assert_eq!(
                market_json["securityGuards"]["maxSingleBorrow"],
                "100000000"
            );
        }
        let daemon = IndexerDaemon::new(config, None, None).unwrap();
        daemon.run_tick(1_700_000_010).await.unwrap();
        let router = crate::server::build_router(daemon.server_state());
        let resp = router
            .clone()
            .oneshot(
                axum::http::Request::builder()
                    .uri("/api/v1/oracle/proof/0")
                    .body(axum::body::Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), axum::http::StatusCode::OK);
        let bytes = axum::body::to_bytes(resp.into_body(), 1024 * 1024)
            .await
            .unwrap();
        let body: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(body["marketId"], 0);
        assert_eq!(body["epochId"], "1042");
        assert_eq!(body["colFeedId"], 0);
        assert_eq!(body["loanFeedId"], 1);
        assert_eq!(body["colPriceWad"], "5000000000000000000");
        assert_eq!(body["loanPriceWad"], "1000000000000000000");
        assert_eq!(body["sampleTs"], 1_700_000_000u64);
        assert_eq!(body["epochRootHex"].as_str().unwrap().len(), 64);
        let boc = base64::engine::general_purpose::STANDARD
            .decode(body["dualProofBocBase64"].as_str().unwrap())
            .unwrap();
        let feeds = load_feed_snapshots_from_file(&feeds_path).unwrap();
        let bundle = OracleBundle::from_feed_snapshots(&feeds).unwrap();
        let expected = bundle.dual_proof_cell(0, 1).unwrap().to_boc();
        assert_eq!(boc, expected);
        // Market 2 proof uses col=2 loan=0.
        let resp = router
            .clone()
            .oneshot(
                axum::http::Request::builder()
                    .uri("/api/v1/oracle/proof/2")
                    .body(axum::body::Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), axum::http::StatusCode::OK);
        let bytes = axum::body::to_bytes(resp.into_body(), 1024 * 1024)
            .await
            .unwrap();
        let body: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(body["colFeedId"], 2);
        assert_eq!(body["loanFeedId"], 0);
        for (uri, status) in [
            ("/api/v1/oracle/proof/9", axum::http::StatusCode::NOT_FOUND),
            ("/api/v1/oracle/proof/abc", axum::http::StatusCode::BAD_REQUEST),
        ] {
            let resp = router
                .clone()
                .oneshot(
                    axum::http::Request::builder()
                        .uri(uri)
                        .body(axum::body::Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(resp.status(), status, "{uri}");
        }
    }

    #[tokio::test]
    async fn m6_transient_get_position_state_rpc_error_preserves_existing_telemetry() {
        let dir = tempdir().unwrap();
        let config = base_config(dir.path());
        let now = 1_700_000_000u64;
        let pools = [
            TonAddress::new(0, [0x11u8; 32]),
            TonAddress::new(0, [0x12u8; 32]),
            TonAddress::new(0, [0x13u8; 32]),
        ];
        let owner_hash = [0x31u8; 32];
        let owner_raw = TonAddress::new(0, owner_hash).to_raw_string();
        let pos = TonAddress::new(0, [0x21u8; 32]);
        let mut transport = LiveMockTransport::new(pools);
        transport.transactions.insert(
            pools[0].to_raw_string(),
            vec![idx_discovery_tx(pools[0], pos, owner_hash, 100)],
        );
        transport.positions.insert(
            pos.to_raw_string(),
            idx_position_stack(
                &pools[0],
                owner_hash,
                250_000_000,
                1_000_000_000_000,
                900_000_000,
                5_000_000,
                1_000_000,
            ),
        );
        let transport = Arc::new(transport);
        let fetcher = RpcTelemetryFetcher::new(transport.clone(), pools)
            .unwrap()
            .with_feed_provider(Arc::new(StaticFeedProvider::new(idx_feeds(now))));
        let daemon = IndexerDaemon::new(config, Some(Arc::new(fetcher)), None).unwrap();
        daemon.run_tick(now).await.unwrap();
        let before = daemon.state_snapshot();
        let saved = before.accounts[&owner_raw].positions[0].clone();
        assert_eq!(saved.col_shares, "1000000000000");
        assert_eq!(saved.debt_shares, "900000000");
        assert_ne!(saved.health_factor_wad, "0");

        // Next tick: getPositionState fails transiently; existing telemetry
        // must be preserved instead of overwritten with an all-zero record.
        transport
            .fail_positions_once
            .lock()
            .unwrap()
            .insert(pos.to_raw_string());
        daemon.run_tick(now + 1).await.unwrap();
        let after = daemon.state_snapshot();
        let kept = &after.accounts[&owner_raw].positions[0];
        assert_eq!(kept, &saved);
        assert_eq!(kept.col_amount, before.accounts[&owner_raw].positions[0].col_amount);
    }

    #[tokio::test]
    async fn f4_market_telemetry_emits_optional_enrichment_fields() {
        let dir = tempdir().unwrap();
        let feeds_path = dir.path().join("oracle-bundle.json");
        std::fs::write(
            &feeds_path,
            serde_json::json!({
                "epochId": 1042,
                "leaves": [
                    {"feed_id": 0, "price_wad": "5000000000000000000", "sigma_wad": "10000000000000000", "sample_ts": 1_700_000_000u64},
                    {"feed_id": 1, "price_wad": "1000000000000000000", "sigma_wad": "1000000000000000", "sample_ts": 1_700_000_000u64},
                    {"feed_id": 2, "price_wad": "5400000000000000000", "sigma_wad": "20000000000000000", "sample_ts": 1_700_000_001u64}
                ]
            })
            .to_string(),
        )
        .unwrap();
        let mut config = base_config(dir.path());
        config.oracle_bundle_path = Some(feeds_path);
        let mut state = create_empty_live_indexer_state(1_700_000_000);
        state.markets[0].max_supply_cap = "1000000000000".to_string(); // 1,000,000 USDT (6 decimals)
        state.markets[0].utilization_pct = 50.0;
        CheckpointStore::<IndexerState>::new(&config.checkpoint_path)
            .save(&state)
            .unwrap();
        let daemon = IndexerDaemon::new(config, None, None).unwrap();
        daemon.run_tick(1_700_000_010).await.unwrap();
        let snapshot = daemon.state_snapshot();
        let m0 = serde_json::to_value(&snapshot.markets[0]).unwrap();
        for key in [
            "oraclePriceUsd",
            "pairPrice",
            "supplyAprPct",
            "borrowAprPct",
            "guardedTvlCapUsd",
            "networkId",
            "colDecimals",
            "loanDecimals",
        ] {
            assert!(m0.get(key).is_some(), "missing {key} in {m0}");
        }
        assert_eq!(m0["networkId"], -239);
        assert_eq!(m0["colDecimals"], 9);
        assert_eq!(m0["loanDecimals"], 6);
        assert!((m0["oraclePriceUsd"].as_f64().unwrap() - 5.0).abs() < 1e-9);
        assert!((m0["pairPrice"].as_f64().unwrap() - 5.0).abs() < 1e-9);
        assert!((m0["guardedTvlCapUsd"].as_f64().unwrap() - 1_000_000.0).abs() < 1e-6);
        let (exp_supply, exp_borrow) = compute_market_irm_aprs(0, 50.0);
        assert!((m0["supplyAprPct"].as_f64().unwrap() - exp_supply).abs() < 1e-9);
        assert!((m0["borrowAprPct"].as_f64().unwrap() - exp_borrow).abs() < 1e-9);
        let m3_json = serde_json::to_value(create_empty_market_telemetry(3)).unwrap();
        assert!(m3_json.get("colDecimals").is_none());
    }

    #[tokio::test]
    async fn f4_market_telemetry_clears_stale_prices_when_feed_becomes_unavailable() {
        let dir = tempdir().unwrap();
        let feeds_path = dir.path().join("oracle-bundle.json");
        let write_bundle = |leaves: serde_json::Value| {
            std::fs::write(
                &feeds_path,
                serde_json::json!({
                    "epochId": 1042,
                    "leaves": leaves
                })
                .to_string(),
            )
            .unwrap();
        };
        let leaves_with_feed0 = |feed0_price: &str| {
            serde_json::json!([
                {"feed_id": 0, "price_wad": feed0_price, "sigma_wad": "10000000000000000", "sample_ts": 1_700_000_000u64},
                {"feed_id": 1, "price_wad": "1000000000000000000", "sigma_wad": "1000000000000000", "sample_ts": 1_700_000_000u64},
                {"feed_id": 2, "price_wad": "5400000000000000000", "sigma_wad": "20000000000000000", "sample_ts": 1_700_000_001u64}
            ])
        };
        write_bundle(leaves_with_feed0("5000000000000000000"));
        let mut config = base_config(dir.path());
        config.oracle_bundle_path = Some(feeds_path.clone());
        let mut state = create_empty_live_indexer_state(1_700_000_000);
        state.markets[0].max_supply_cap = "1000000000000".to_string();
        CheckpointStore::<IndexerState>::new(&config.checkpoint_path)
            .save(&state)
            .unwrap();
        let daemon = IndexerDaemon::new(config, None, None).unwrap();

        daemon.run_tick(1_700_000_010).await.unwrap();
        let enriched = daemon.state_snapshot();
        assert!((enriched.markets[0].oracle_price_usd.unwrap() - 5.0).abs() < 1e-9);
        assert!((enriched.markets[0].pair_price.unwrap() - 5.0).abs() < 1e-9);
        assert!(enriched.markets[0].guarded_tvl_cap_usd.is_some());

        // Non-positive oracle feed on a later tick clears all derived prices.
        write_bundle(leaves_with_feed0("0"));
        daemon.run_tick(1_700_000_020).await.unwrap();
        let cleared = daemon.state_snapshot();
        assert_eq!(cleared.markets[0].oracle_price_usd, None);
        assert_eq!(cleared.markets[0].pair_price, None);
        assert_eq!(cleared.markets[0].guarded_tvl_cap_usd, None);

        // Re-populate, then drop the feed from the bundle entirely.
        write_bundle(leaves_with_feed0("5000000000000000000"));
        daemon.run_tick(1_700_000_030).await.unwrap();
        let repopulated = daemon.state_snapshot();
        assert!(repopulated.markets[0].oracle_price_usd.is_some());
        assert!(repopulated.markets[0].pair_price.is_some());
        assert!(repopulated.markets[0].guarded_tvl_cap_usd.is_some());
        write_bundle(serde_json::json!([
            {"feed_id": 1, "price_wad": "1000000000000000000", "sigma_wad": "1000000000000000", "sample_ts": 1_700_000_040u64},
            {"feed_id": 2, "price_wad": "5400000000000000000", "sigma_wad": "20000000000000000", "sample_ts": 1_700_000_040u64}
        ]));
        daemon.run_tick(1_700_000_040).await.unwrap();
        let dropped = daemon.state_snapshot();
        assert_eq!(dropped.markets[0].oracle_price_usd, None);
        assert_eq!(dropped.markets[0].pair_price, None);
        assert_eq!(dropped.markets[0].guarded_tvl_cap_usd, None);
    }

    #[tokio::test]
    async fn f7_transient_pq_refund_and_cap_rpc_errors_preserve_stored_telemetry() {
        let dir = tempdir().unwrap();
        let config = base_config(dir.path());
        let now = 1_700_000_000u64;
        let pools = [
            TonAddress::new(0, [0x11u8; 32]),
            TonAddress::new(0, [0x12u8; 32]),
            TonAddress::new(0, [0x13u8; 32]),
        ];
        let owner_hash = [0x31u8; 32];
        let owner_raw = TonAddress::new(0, owner_hash).to_raw_string();
        let pos = TonAddress::new(0, [0x21u8; 32]);
        let mut transport = LiveMockTransport::new(pools);
        transport.transactions.insert(
            pools[0].to_raw_string(),
            vec![idx_discovery_tx(pools[0], pos, owner_hash, 100)],
        );
        transport.positions.insert(
            pos.to_raw_string(),
            idx_position_stack(
                &pools[0],
                owner_hash,
                250_000_000,
                1_000_000_000_000,
                900_000_000,
                5_000_000,
                1_000_000,
            ),
        );
        transport.pq_stacks.insert(
            pos.to_raw_string(),
            idx_pq_stack([0xaa; 32], [0xbb; 32], 12, [7, 0, 0, 0]),
        );
        transport
            .refunds
            .insert(pools[0].to_raw_string(), (1_500, 2_500));
        transport.caps.insert(0, (123_000, 456_000, true));
        let transport = Arc::new(transport);
        let fetcher = RpcTelemetryFetcher::new(transport.clone(), pools)
            .unwrap()
            .with_feed_provider(Arc::new(StaticFeedProvider::new(idx_feeds(now))));
        let daemon = IndexerDaemon::new(config, Some(Arc::new(fetcher)), None).unwrap();
        daemon.run_tick(now).await.unwrap();
        {
            let state = daemon.state_snapshot();
            assert_eq!(state.markets[0].max_supply_cap, "123000");
            assert_eq!(state.markets[0].max_col_cap, "456000");
            assert!(state.markets[0].sunset_mode);
            let account = &state.accounts[&owner_raw];
            assert_eq!(account.xmss_height, 12);
            assert_eq!(account.xmss_root_hex, "aa".repeat(32));
            assert_eq!(account.network_id, Some(-239));
            let p = &account.positions[0];
            assert_eq!(p.pq_initialized, Some(true));
            assert_eq!(p.refund_l, "1500");
            assert_eq!(p.refund_c, "2500");
        }

        // Transient getPqState / getRefundBalances / getCapState failures.
        transport.fail_pq_once.lock().unwrap().insert(pos.to_raw_string());
        transport
            .fail_refunds_once
            .lock()
            .unwrap()
            .insert(pools[0].to_raw_string());
        transport
            .fail_caps_once
            .lock()
            .unwrap()
            .insert(pools[0].to_raw_string());
        daemon.run_tick(now + 1).await.unwrap();
        let after = daemon.state_snapshot();
        assert_eq!(after.markets[0].max_supply_cap, "123000");
        assert_eq!(after.markets[0].max_col_cap, "456000");
        assert!(after.markets[0].sunset_mode);
        let account = &after.accounts[&owner_raw];
        assert_eq!(account.xmss_height, 12);
        assert_eq!(account.xmss_root_hex, "aa".repeat(32));
        assert_eq!(account.network_id, Some(-239));
        let p = &account.positions[0];
        assert_eq!(p.pq_initialized, Some(true));
        assert_eq!(p.refund_l, "1500");
        assert_eq!(p.refund_c, "2500");
    }

    #[test]
    fn f7_pq_state_to_metadata_rejects_all_zero_root() {
        use aegis_core::ton::stack::{PqState, SlotStateView};
        let valid = PqState {
            xmss_root: U256::from_be_bytes([0xaa; 32]),
            pk_seed: U256::ZERO,
            xmss_height: 12,
            network_id: -239,
            tep911_backup_hash: U256::ZERO,
            slots: [SlotStateView {
                next_leaf: 0,
                bitmap: 0,
            }; 4],
        };
        assert!(pq_state_to_metadata(&valid).is_some());
        let zero_root = PqState {
            xmss_root: U256::ZERO,
            ..valid
        };
        assert!(pq_state_to_metadata(&zero_root).is_none());
    }

    #[test]
    fn l13_bound_accounts_map_respects_cap_and_prefers_active_accounts() {
        let mut state = create_default_indexer_state(1_700_000_000);
        state.accounts.clear();
        let add_account = |state: &mut IndexerState, byte: u8| -> String {
            let addr = TonAddress::new(0, [byte; 32]);
            let raw = addr.to_raw_string();
            state.accounts.insert(
                raw.clone(),
                UserAccountRecord {
                    address: addr.to_friendly(false, false),
                    xmss_height: 0,
                    xmss_root_hex: String::new(),
                    network_id: None,
                    tep911_backup_hash: None,
                    slots: Vec::new(),
                    positions: Vec::new(),
                },
            );
            raw
        };
        let active_old = add_account(&mut state, 0x01);
        let active_new = add_account(&mut state, 0x02);
        let _inactive_a = add_account(&mut state, 0x03);
        let _inactive_b = add_account(&mut state, 0x04);
        let _inactive_c = add_account(&mut state, 0x05);
        assert_eq!(state.accounts.len(), 5);
        state.discovery.positions = vec![
            DiscoveredPosition {
                market_id: 0,
                position_address: TonAddress::new(0, [0x21; 32]).to_raw_string(),
                pool_address: TonAddress::new(0, [0x11; 32]).to_raw_string(),
                owner: Some(active_old.clone()),
                last_seen_lt: 10,
                first_seen_ts: 10,
                last_seen_ts: 100,
            },
            DiscoveredPosition {
                market_id: 0,
                position_address: TonAddress::new(0, [0x22; 32]).to_raw_string(),
                pool_address: TonAddress::new(0, [0x11; 32]).to_raw_string(),
                owner: Some(active_new.clone()),
                last_seen_lt: 20,
                first_seen_ts: 20,
                last_seen_ts: 300,
            },
        ];
        bound_accounts_map(&mut state, 3);
        assert_eq!(state.accounts.len(), 3);
        assert!(state.accounts.contains_key(&active_old));
        assert!(state.accounts.contains_key(&active_new));
    }

    #[tokio::test]
    async fn fetcher_polls_multi_wallet_gas_reserves_and_emits_low_gas_alerts() {
        let now = 1_700_000_000u64;
        let pools = [
            TonAddress::new(0, [0x11u8; 32]),
            TonAddress::new(0, [0x12u8; 32]),
            TonAddress::new(0, [0x13u8; 32]),
        ];
        let oracle = TonAddress::new(0, [0x71u8; 32]);
        let guardian = TonAddress::new(0, [0x72u8; 32]);
        let liquidator = TonAddress::new(0, [0x73u8; 32]);
        let mut transport = LiveMockTransport::new(pools);
        transport.balances.insert(pools[0].to_raw_string(), 100_000_000); // low
        transport.balances.insert(pools[1].to_raw_string(), 1_000_000_000); // healthy
        transport.balances.insert(pools[2].to_raw_string(), 0); // critical
        transport.balances.insert(oracle.to_raw_string(), 50_000_000); // low
        transport.balances.insert(guardian.to_raw_string(), 600_000_000); // healthy
        transport.balances.insert(liquidator.to_raw_string(), 10_000_000); // low
        let transport = Arc::new(transport);
        let fetcher = RpcTelemetryFetcher::new(transport, pools)
            .unwrap()
            .with_min_gas_reserve_nano(500_000_000)
            .with_extra_gas_accounts(vec![
                ("oracle".to_string(), oracle),
                ("guardian".to_string(), guardian),
                ("liquidator".to_string(), liquidator),
            ])
            .unwrap();
        let batch = fetcher.fetch(now).await.unwrap();
        assert_eq!(batch.updates.len(), 3);
        assert_eq!(batch.gas.len(), 6);
        let by_account: HashMap<&str, u128> = batch
            .gas
            .iter()
            .map(|g| (g.account.as_str(), g.gas_reserve_nano))
            .collect();
        assert_eq!(by_account["pool-0"], 100_000_000);
        assert_eq!(by_account["pool-1"], 1_000_000_000);
        assert_eq!(by_account["pool-2"], 0);
        assert_eq!(by_account["oracle"], 50_000_000);
        assert_eq!(by_account["guardian"], 600_000_000);
        assert_eq!(by_account["liquidator"], 10_000_000);
        let state = create_default_indexer_state(now);
        let alerts = derive_indexer_alerts(&state, now, 120, &batch.gas).unwrap();
        let gas_alerts: Vec<_> = alerts
            .iter()
            .filter(|a| a.kind == aegis_core::alerts::AlertKind::LowTonGasReserve)
            .collect();
        let keys: Vec<&str> = gas_alerts.iter().map(|a| a.key.as_str()).collect();
        assert!(keys.contains(&"gas:pool-0"));
        assert!(keys.contains(&"gas:pool-2"));
        assert!(keys.contains(&"gas:oracle"));
        assert!(keys.contains(&"gas:liquidator"));
        assert!(!keys.contains(&"gas:pool-1"));
        assert!(!keys.contains(&"gas:guardian"));
        assert_eq!(gas_alerts.len(), 4);
        // Empty TON reserve alerts are critical.
        let critical = gas_alerts
            .iter()
            .find(|a| a.key == "gas:pool-2")
            .unwrap();
        assert_eq!(critical.severity, aegis_core::alerts::AlertSeverity::Critical);
    }

    #[test]
    fn indexer_config_parses_gas_watch_accounts_bundle_discovery_and_t08() {
        let mut env = EnvMap::new();
        env.insert(
            "RPC_ENDPOINT".to_string(),
            "https://toncenter.example.com/api/v3".to_string(),
        );
        for i in 0..3 {
            env.insert(
                format!("POOL_ADDRESS_MARKET_{i}"),
                format!("0:{}", format!("{:02x}", i + 1).repeat(32)),
            );
        }
        env.insert(
            "ORACLE_EPOCH_ADDRESS".to_string(),
            format!("0:{}", "71".repeat(32)),
        );
        env.insert(
            "GUARDIAN_TIMELOCK_ADDRESS".to_string(),
            format!("0:{}", "72".repeat(32)),
        );
        env.insert(
            "LIQUIDATOR_ADDRESS".to_string(),
            format!("0:{}", "73".repeat(32)),
        );
        env.insert(
            "ORACLE_BUNDLE_PATH".to_string(),
            "/tmp/oracle-bundle.json".to_string(),
        );
        env.insert("DISCOVERY_PAGE_SIZE".to_string(), "50".to_string());
        env.insert("MAX_TRACKED_POSITIONS".to_string(), "123".to_string());
        env.insert("DISCOVERY_MAX_PAGES_PER_POLL".to_string(), "2".to_string());
        let cfg = load_indexer_config(&env).unwrap();
        assert!(cfg.oracle_epoch_address.is_some());
        assert!(cfg.guardian_timelock_address.is_some());
        assert!(cfg.liquidator_address.is_some());
        assert_eq!(
            cfg.oracle_bundle_path.as_deref(),
            Some(std::path::Path::new("/tmp/oracle-bundle.json"))
        );
        assert_eq!(cfg.discovery_config.page_size, 50);
        assert_eq!(cfg.discovery_config.max_tracked_positions, 123);
        assert_eq!(cfg.discovery_config.max_pages_per_poll, 2);
        // Masterchain optional watch account rejected (T-08).
        let mut mc = env.clone();
        mc.insert(
            "ORACLE_EPOCH_ADDRESS".to_string(),
            format!("-1:{}", "00".repeat(32)),
        );
        assert!(load_indexer_config(&mc).is_err());
    }

    struct IndexerRegistryMock {
        registry: TonAddress,
        active: [TonAddress; 3],
        sunset: TonAddress,
    }

    impl IndexerRegistryMock {
        fn slice_boc(a: &TonAddress) -> Vec<u8> {
            aegis_core::CellBuilder::new()
                .store_address(a)
                .unwrap()
                .build()
                .unwrap()
                .to_boc()
        }
        fn none_boc() -> Vec<u8> {
            aegis_core::CellBuilder::new()
                .store_uint_u64(0, 2)
                .unwrap()
                .build()
                .unwrap()
                .to_boc()
        }
        fn registry_info() -> Vec<StackValue> {
            vec![
                StackValue::int(2),
                StackValue::int(1),
                StackValue::Slice(Self::slice_boc(&TonAddress::new(0, [0x90; 32]))),
                StackValue::Slice(Self::slice_boc(&TonAddress::new(0, [0x91; 32]))),
                StackValue::Slice(Self::slice_boc(&TonAddress::new(0, [0x92; 32]))),
                StackValue::int(6),
            ]
        }
        fn version_stack(pool: &TonAddress, status: u8, code: u64, successor: Option<&TonAddress>) -> Vec<StackValue> {
            vec![
                StackValue::bool(true),
                StackValue::Slice(Self::slice_boc(pool)),
                StackValue::int(status as u128),
                match successor {
                    Some(s) => StackValue::Slice(Self::slice_boc(s)),
                    None => StackValue::Slice(Self::none_boc()),
                },
                StackValue::int(code as u128),
                StackValue::int(1_700_000_000),
                StackValue::int(1_800_000_000),
            ]
        }
        fn latest_stack(active: &TonAddress, sunset: Option<&TonAddress>) -> Vec<StackValue> {
            vec![
                StackValue::bool(true),
                StackValue::int(2),
                StackValue::Slice(Self::slice_boc(active)),
                StackValue::int(if sunset.is_some() { 1 } else { 0 }),
                match sunset {
                    Some(p) => StackValue::Slice(Self::slice_boc(p)),
                    None => StackValue::Slice(Self::none_boc()),
                },
                StackValue::int(if sunset.is_some() { 1_800_000_000u128 } else { 0 }),
            ]
        }
    }

    #[async_trait]
    impl TonRpcTransport for IndexerRegistryMock {
        async fn run_get_method(
            &self,
            address: &TonAddress,
            method: &str,
            stack: Vec<StackValue>,
        ) -> CoreResult<GetMethodResult> {
            let key = *address;
            let ok = |stack: Vec<StackValue>| {
                Ok(GetMethodResult {
                    exit_code: 0,
                    stack,
                    gas_used: None,
                })
            };
            if key == self.registry {
                match method {
                    "getRegistryInfo" => return ok(Self::registry_info()),
                    "getLatestMarketVersion" => {
                        let market_id = match &stack[0] {
                            StackValue::Int(i) => i.to_u16().unwrap(),
                            _ => return Err(CoreError::Protocol("bad market id".to_string())),
                        };
                        return ok(match market_id {
                            0 => Self::latest_stack(&self.active[0], Some(&self.sunset)),
                            1 => Self::latest_stack(&self.active[1], None),
                            2 => Self::latest_stack(&self.active[2], None),
                            _ => vec![
                                StackValue::bool(false),
                                StackValue::int(0),
                                StackValue::Slice(Self::slice_boc(&TonAddress::zero())),
                                StackValue::int(0),
                                StackValue::Slice(Self::none_boc()),
                                StackValue::int(0),
                            ],
                        });
                    }
                    "getMarketVersion" => {
                        let market_id = match &stack[0] {
                            StackValue::Int(i) => i.to_u16().unwrap(),
                            _ => return Err(CoreError::Protocol("bad market id".to_string())),
                        };
                        let version = match &stack[1] {
                            StackValue::Int(i) => i.to_u16().unwrap(),
                            _ => return Err(CoreError::Protocol("bad version".to_string())),
                        };
                        return ok(match (market_id, version) {
                            (0, 2) => Self::version_stack(&self.active[0], 0, 0xaa, None),
                            (0, 1) => Self::version_stack(&self.sunset, 1, 0xbb, Some(&self.active[0])),
                            (1, 2) => Self::version_stack(&self.active[1], 0, 0xcc, None),
                            (2, 2) => Self::version_stack(&self.active[2], 0, 0xdd, None),
                            _ => vec![
                                StackValue::bool(false),
                                StackValue::Slice(Self::slice_boc(&TonAddress::zero())),
                                StackValue::int(0),
                                StackValue::Slice(Self::none_boc()),
                                StackValue::int(0),
                                StackValue::int(0),
                                StackValue::int(0),
                            ],
                        });
                    }
                    other => return Err(CoreError::Protocol(format!("unexpected registry getter {other}"))),
                }
            }
            let market_for_pool = if key == self.active[0] {
                0u16
            } else if key == self.active[1] {
                1
            } else if key == self.active[2] {
                2
            } else {
                return Err(CoreError::NotFound(format!("pool {key}")));
            };
            match method {
                "getPoolState" => ok(idx_pool_stack(market_for_pool)),
                "getOracleState" => ok(vec![
                    StackValue::int_u64(1042),
                    StackValue::int(1_700_000_000u128),
                    StackValue::int(7),
                ]),
                "getEscrowCounts" => ok(vec![
                    StackValue::int(0),
                    StackValue::int(0),
                    StackValue::int(0),
                    StackValue::int(0),
                    StackValue::int(0),
                ]),
                "getCircuitBreakerState" => ok(vec![
                    StackValue::int(0),
                    StackValue::int(1_000_000_000_000_000_000u128),
                    StackValue::int(0),
                    StackValue::int(150_000_000_000_000_000u128),
                    StackValue::int(3600),
                    StackValue::int(500_000_000_000_000_000u128),
                ]),
                "getCapState" => ok(vec![
                    StackValue::int(122_000u128),
                    StackValue::int(455_000u128),
                    StackValue::bool(false),
                ]),
                "getSecurityGuards" => match market_for_pool {
                    0 => ok(vec![
                        StackValue::int(1500),
                        StackValue::int(1_000_000_000_000_000_000u128),
                        StackValue::int(2_500_000_000_000_000_000u128),
                        StackValue::int(100_000u128),
                        StackValue::int(200_000u128),
                        StackValue::int(500),
                    ]),
                    1 => Ok(GetMethodResult {
                        exit_code: 11,
                        stack: vec![],
                        gas_used: None,
                    }),
                    _ => ok(vec![
                        StackValue::int(0),
                        StackValue::int(0),
                        StackValue::int(0),
                        StackValue::int(0),
                        StackValue::int(0),
                        StackValue::int(0),
                    ]),
                },
                other => Err(CoreError::Protocol(format!("unexpected getter {other}"))),
            }
        }
        async fn send_boc(&self, _boc: &[u8]) -> CoreResult<SendBocResult> {
            Ok(SendBocResult {
                accepted: true,
                hash: None,
            })
        }
        async fn get_transactions(
            &self,
            _address: &TonAddress,
            _limit: usize,
            _after_lt: Option<u64>,
            _after_hash: Option<&str>,
        ) -> CoreResult<Vec<TonTransaction>> {
            Ok(Vec::new())
        }
    }

    struct IndexerOptionalMarketErrorTransport {
        inner: Arc<IndexerRegistryMock>,
        fail_market: u16,
        requested_markets: std::sync::Mutex<Vec<u16>>,
    }

    #[async_trait]
    impl TonRpcTransport for IndexerOptionalMarketErrorTransport {
        async fn run_get_method(
            &self,
            address: &TonAddress,
            method: &str,
            stack: Vec<StackValue>,
        ) -> CoreResult<GetMethodResult> {
            if *address == self.inner.registry && method == "getLatestMarketVersion" {
                if let Some(StackValue::Int(i)) = stack.first() {
                    if let Ok(mid) = i.to_u16() {
                        self.requested_markets.lock().unwrap().push(mid);
                        if mid == self.fail_market {
                            return Err(CoreError::RpcTransport(format!(
                                "optional market {mid} RPC error"
                            )));
                        }
                    }
                }
            }
            self.inner.run_get_method(address, method, stack).await
        }
        async fn send_boc(&self, boc: &[u8]) -> CoreResult<aegis_core::ton::stack::SendBocResult> {
            self.inner.send_boc(boc).await
        }
    }

    #[tokio::test]
    async fn registry_optional_market_rpc_error_is_degraded_and_canonical_marks_succeed() {
        let dir = tempdir().unwrap();
        let mut cfg = base_config(dir.path());
        let registry = TonAddress::new(0, [0x99; 32]);
        cfg.protocol_registry_address = Some(registry);
        cfg.rpc_endpoint = Some("https://toncenter.example.com/api/v2/jsonRPC".to_string());
        let active = [
            TonAddress::new(0, [0x11; 32]),
            TonAddress::new(0, [0x21; 32]),
            TonAddress::new(0, [0x31; 32]),
        ];
        let inner = Arc::new(IndexerRegistryMock {
            registry,
            active,
            sunset: TonAddress::new(0, [0x12; 32]),
        });
        let transport = Arc::new(IndexerOptionalMarketErrorTransport {
            inner,
            fail_market: 3,
            requested_markets: std::sync::Mutex::new(Vec::new()),
        });
        let now = 1_700_000_000u64;
        let fetcher = RpcTelemetryFetcher::new_with_registry(
            transport.clone(),
            registry,
            DiscoveryConfig::default(),
        )
        .unwrap()
        .with_optional_markets([3u16])
        .with_feed_provider(Arc::new(StaticFeedProvider::new(idx_feeds(now))));
        let daemon = IndexerDaemon::new(cfg.clone(), Some(Arc::new(fetcher)), None).unwrap();
        daemon.run_tick(now).await.unwrap();
        let state = daemon.state_snapshot();
        let reg = state.registry.as_ref().expect("registry telemetry");
        assert_eq!(reg.markets.len(), 3);
        assert_eq!(reg.markets[0].market_id, 0);
        assert_eq!(reg.markets[1].market_id, 1);
        assert_eq!(reg.markets[2].market_id, 2);
        let requested = transport.requested_markets.lock().unwrap().clone();
        assert!(requested.contains(&3), "optional market 3 must be probed");
        assert!(requested.iter().all(|id| *id <= 3), "must not poll unconfigured 4..31: {requested:?}");
        // Canonical markets 0..2 were still polled and updated even though
        // optional market 3 returned an RPC error.
        assert!(state.markets.iter().any(|m| m.market_id == 0));
        assert!(state.markets.iter().any(|m| m.market_id == 1));
        assert!(state.markets.iter().any(|m| m.market_id == 2));
    }

    #[tokio::test]
    async fn registry_auto_discovery_enriches_api_registry_and_markets_with_guards() {
        let dir = tempdir().unwrap();
        let mut cfg = base_config(dir.path());
        let registry = TonAddress::new(0, [0x99; 32]);
        cfg.protocol_registry_address = Some(registry);
        cfg.rpc_endpoint = Some("https://toncenter.example.com/api/v2/jsonRPC".to_string());
        let active = [
            TonAddress::new(0, [0x11; 32]),
            TonAddress::new(0, [0x21; 32]),
            TonAddress::new(0, [0x31; 32]),
        ];
        let sunset = TonAddress::new(0, [0x12; 32]);
        let transport: Arc<dyn TonRpcTransport> = Arc::new(IndexerRegistryMock {
            registry,
            active,
            sunset,
        });
        let now = 1_700_000_000u64;
        let fetcher = RpcTelemetryFetcher::new_with_registry(
            transport,
            registry,
            DiscoveryConfig::default(),
        )
        .unwrap()
        .with_min_gas_reserve_nano(500_000_000)
        .with_feed_provider(Arc::new(StaticFeedProvider::new(idx_feeds(now))));
        let daemon =
            IndexerDaemon::new(cfg.clone(), Some(Arc::new(fetcher)), None).unwrap();
        daemon.run_tick(now).await.unwrap();
        let state = daemon.state_snapshot();
        let reg = state.registry.as_ref().expect("registry telemetry");
        assert_eq!(reg.protocol_version, 2);
        assert_eq!(reg.min_client_version, 1);
        assert_eq!(reg.entry_count, 6);
        assert_eq!(reg.guardian_addr, TonAddress::new(0, [0x90; 32]).to_raw_string());
        assert_eq!(reg.markets.len(), 3);
        let rm0 = &reg.markets[0];
        assert_eq!(rm0.market_id, 0);
        assert_eq!(rm0.status, "ACTIVE");
        assert_eq!(rm0.active_version, 2);
        assert_eq!(rm0.active_pool_addr, active[0].to_raw_string());
        assert!(rm0.active_code_hash.ends_with("aa"));
        assert_eq!(rm0.sunset_version, 1);
        assert_eq!(rm0.sunset_pool_addr.as_deref(), Some(sunset.to_raw_string().as_str()));
        assert_eq!(rm0.sunset_status.as_deref(), Some("SUNSET"));
        assert!(rm0.sunset_code_hash.as_deref().unwrap().ends_with("bb"));
        assert_eq!(rm0.migration_deadline, 1_800_000_000);

        // /api/v1/markets is enriched with registry status + optional guards.
        assert_eq!(state.markets[0].registry_status.as_deref(), Some("ACTIVE"));
        assert_eq!(state.markets[0].registry_version, Some(2));
        assert!(state.markets[0].code_hash.as_deref().unwrap().ends_with("aa"));
        assert_eq!(state.markets[0].migration_deadline, Some(1_800_000_000));
        assert_eq!(state.markets[0].max_price_jump_bps, Some(1500));
        assert_eq!(
            state.markets[0].anchor_col_price_wad.as_deref(),
            Some("1000000000000000000")
        );
        assert_eq!(
            state.markets[0].anchor_loan_price_wad.as_deref(),
            Some("2500000000000000000")
        );
        assert_eq!(state.markets[0].max_single_borrow.as_deref(), Some("100000"));
        assert_eq!(state.markets[0].max_single_withdraw.as_deref(), Some("200000"));
        assert_eq!(state.markets[0].bad_debt_auto_pause_bps, Some(500));
        // Market 1 predates getSecurityGuards -> optional fields omitted.
        assert_eq!(state.markets[1].max_price_jump_bps, None);
        assert_eq!(state.markets[1].anchor_col_price_wad, None);
        assert_eq!(state.markets[2].max_price_jump_bps, Some(0));

        let router = build_router(daemon.server_state());
        // GET /api/v1/registry + security headers.
        let resp = router
            .clone()
            .oneshot(
                axum::http::Request::builder()
                    .uri("/api/v1/registry")
                    .body(axum::body::Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), axum::http::StatusCode::OK);
        let headers = resp.headers().clone();
        assert!(headers.contains_key("content-security-policy"));
        assert_eq!(headers.get("x-content-type-options").unwrap(), "nosniff");
        assert_eq!(headers.get("x-frame-options").unwrap(), "DENY");
        assert_eq!(headers.get("referrer-policy").unwrap(), "no-referrer");
        assert_eq!(headers.get("cache-control").unwrap(), "no-store");
        assert!(headers.contains_key("strict-transport-security"));
        assert!(headers.contains_key("permissions-policy"));
        let bytes = axum::body::to_bytes(resp.into_body(), 1024 * 1024)
            .await
            .unwrap();
        let body: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(body["protocolVersion"], 2);
        assert_eq!(body["minClientVersion"], 1);
        assert_eq!(
            body["guardianAddr"],
            serde_json::json!(TonAddress::new(0, [0x90; 32]).to_raw_string())
        );
        assert_eq!(
            body["oracleAddr"],
            serde_json::json!(TonAddress::new(0, [0x91; 32]).to_raw_string())
        );
        assert_eq!(
            body["wtonMasterAddr"],
            serde_json::json!(TonAddress::new(0, [0x92; 32]).to_raw_string())
        );
        assert_eq!(body["entryCount"], 6);
        assert_eq!(body["markets"].as_array().unwrap().len(), 3);
        let m0 = &body["markets"][0];
        assert_eq!(m0["activeVersion"], 2);
        assert_eq!(m0["activePoolAddr"], active[0].to_raw_string());
        assert_eq!(m0["sunsetVersion"], 1);
        assert_eq!(m0["sunsetPoolAddr"], sunset.to_raw_string());
        assert_eq!(m0["migrationDeadline"], 1_800_000_000u64);
        assert!(m0["codeHash"].as_str().unwrap().ends_with("aa"));
        assert!(m0["sunsetCodeHash"].as_str().unwrap().ends_with("bb"));

        // Enriched /api/v1/markets.
        let resp = router
            .clone()
            .oneshot(
                axum::http::Request::builder()
                    .uri("/api/v1/markets")
                    .body(axum::body::Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), axum::http::StatusCode::OK);
        let bytes = axum::body::to_bytes(resp.into_body(), 1024 * 1024)
            .await
            .unwrap();
        let body: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        let jm0 = &body["markets"][0];
        assert_eq!(jm0["registryStatus"], "ACTIVE");
        assert_eq!(jm0["registryVersion"], 2);
        assert!(jm0["codeHash"].as_str().unwrap().ends_with("aa"));
        assert_eq!(jm0["migrationDeadline"], 1_800_000_000u64);
        assert_eq!(jm0["maxPriceJumpBps"], 1500);
        assert_eq!(jm0["anchorColPriceWad"], "1000000000000000000");
        assert_eq!(jm0["anchorLoanPriceWad"], "2500000000000000000");
        assert_eq!(jm0["maxSingleBorrow"], "100000");
        assert_eq!(jm0["maxSingleWithdraw"], "200000");
        assert_eq!(jm0["badDebtAutoPauseBps"], 500);
        let jm1 = &body["markets"][1];
        assert_eq!(jm1["registryStatus"], "ACTIVE");
        assert!(jm1.get("maxPriceJumpBps").is_none());
        // Checkpoint persisted registry snapshot.
        let saved = CheckpointStore::<IndexerState>::new(&cfg.checkpoint_path)
            .load()
            .unwrap()
            .unwrap();
        assert!(saved.registry.is_some());
    }

    #[tokio::test]
    async fn r_h4_idle_tick_skips_checkpoint_write_and_uses_compact_json() {
        let dir = tempdir().unwrap();
        let config = base_config(dir.path());
        let daemon =
            IndexerDaemon::new(config.clone(), Some(Arc::new(StaticFetcher)), None).unwrap();
        daemon.run_tick(1_700_000_010).await.unwrap();
        let saved_raw = std::fs::read_to_string(&config.checkpoint_path).unwrap();
        // R-H4: compact single-line checkpoint JSON (no pretty indentation).
        assert_eq!(saved_raw.trim_end().lines().count(), 1);
        // First tick persisted state; remove the file and run an idle tick with
        // identical telemetry: it must not fsync/recreate the checkpoint.
        std::fs::remove_file(&config.checkpoint_path).unwrap();
        daemon.run_tick(1_700_000_025).await.unwrap();
        assert!(
            !config.checkpoint_path.exists(),
            "idle tick must not rewrite checkpoint"
        );
        assert_eq!(daemon.state_snapshot().epoch_id, "2000");
    }

    #[test]
    fn registry_env_config_allows_rpc_registry_without_static_pools_and_enforces_t08() {
        let mut env = EnvMap::new();
        env.insert(
            "RPC_ENDPOINT".to_string(),
            "https://toncenter.example.com/api/v3".to_string(),
        );
        env.insert(
            "PROTOCOL_REGISTRY_ADDRESS".to_string(),
            format!("0:{}", "99".repeat(32)),
        );
        let cfg = load_indexer_config(&env).unwrap();
        assert!(cfg.protocol_registry_address.is_some());
        assert!(cfg.pool_addresses.is_none());
        // Registry without RPC rejected.
        let mut no_rpc = env.clone();
        no_rpc.remove("RPC_ENDPOINT");
        assert!(load_indexer_config(&no_rpc).is_err());
        // Masterchain registry address rejected (T-08).
        let mut mc = env.clone();
        mc.insert(
            "PROTOCOL_REGISTRY_ADDRESS".to_string(),
            format!("-1:{}", "00".repeat(32)),
        );
        assert!(load_indexer_config(&mc).is_err());
    }

    #[tokio::test]
    async fn live_tick_records_real_market_history_and_persists_checkpoint() {
        let dir = tempdir().unwrap();
        let feeds_path = dir.path().join("oracle-bundle.json");
        std::fs::write(
            &feeds_path,
            serde_json::json!({
                "epochId": 3,
                "leaves": [
                    {"feed_id": 0, "price_wad": "751669265523169800", "sigma_wad": "5000000000000000", "sample_ts": 1_700_000_000u64},
                    {"feed_id": 1, "price_wad": "999560193514853500", "sigma_wad": "500000000000000", "sample_ts": 1_700_000_000u64},
                    {"feed_id": 2, "price_wad": "897572534024988500", "sigma_wad": "8000000000000000", "sample_ts": 1_700_000_000u64}
                ]
            })
            .to_string(),
        )
        .unwrap();
        let mut config = base_config(dir.path());
        config.oracle_bundle_path = Some(feeds_path);
        let fetcher = Arc::new(MockFetcher {
            calls: AtomicUsize::new(0),
        });
        let daemon = IndexerDaemon::new(config.clone(), Some(fetcher), None).unwrap();
        let now = 1_700_000_000u64;
        daemon.run_tick(now).await.unwrap();
        let state = daemon.state_snapshot();
        let p0 = &state.market_history[&0][0];
        assert_eq!(p0.timestamp_sec, now);
        // 1000 units (6 decimals = 0.001 USDT) * real feed1 USD price.
        assert!(
            (p0.tvl_usd - 0.0009995601935148535).abs() < 1e-12,
            "{}",
            p0.tvl_usd
        );
        assert_eq!(p0.utilization_pct, 90.0);
        assert_eq!(state.market_history[&1][0].tvl_usd, 0.0);
        assert!(state.market_history.contains_key(&2));
        // Persisted checkpoint includes history and restart preserves it.
        let saved = CheckpointStore::<IndexerState>::new(&config.checkpoint_path)
            .load()
            .unwrap()
            .unwrap();
        assert_eq!(saved.market_history.len(), state.market_history.len());
        for market_id in 0u16..3 {
            let persisted = &saved.market_history[&market_id];
            let live = &state.market_history[&market_id];
            assert_eq!(persisted.len(), live.len());
            assert_eq!(persisted[0].timestamp_sec, live[0].timestamp_sec);
            assert_eq!(persisted[0].utilization_pct, live[0].utilization_pct);
            assert!((persisted[0].tvl_usd - live[0].tvl_usd).abs() < 1e-12);
        }
        let restarted = IndexerDaemon::new(config, None, None).unwrap();
        let restarted_state = restarted.state_snapshot();
        assert_eq!(restarted_state.market_history.len(), 3);
        assert_eq!(restarted_state.market_history[&0][0].timestamp_sec, now);
        assert!(
            (restarted_state.market_history[&0][0].tvl_usd
                - state.market_history[&0][0].tvl_usd)
                .abs()
                < 1e-12
        );

        // No oracle feed prices => skip cleanly (zero fabricated snapshots).
        let dir2 = tempdir().unwrap();
        let cfg2 = base_config(dir2.path());
        let d2 = IndexerDaemon::new(
            cfg2,
            Some(Arc::new(MockFetcher {
                calls: AtomicUsize::new(0),
            })),
            None,
        )
        .unwrap();
        d2.run_tick(now).await.unwrap();
        assert!(d2.state_snapshot().market_history.is_empty());
    }

    fn registry_with_sunset(
        active: [TonAddress; 3],
        sunset_market0: Option<TonAddress>,
    ) -> RegistryTelemetry {
        use crate::state::RegistryMarketTelemetry;
        let mk = |market_id: u16, active_addr: TonAddress, sunset_addr: Option<TonAddress>| {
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
            guardian_addr: TonAddress::zero().to_raw_string(),
            oracle_addr: TonAddress::zero().to_raw_string(),
            wton_master_addr: TonAddress::zero().to_raw_string(),
            entry_count: 3,
            updated_at: 100,
            markets: vec![
                mk(0, active[0], sunset_market0),
                mk(1, active[1], None),
                mk(2, active[2], None),
            ],
        }
    }

    fn position_telemetry_for_test(
        owner: &str,
        market_id: u16,
        pos: TonAddress,
        pool: TonAddress,
        is_sunset: bool,
        pq: Option<PqAccountMetadata>,
    ) -> PositionTelemetry {
        PositionTelemetry {
            market_id,
            owner: owner.to_string(),
            position_address: pos.to_raw_string(),
            pool_address: pool.to_raw_string(),
            is_sunset,
            col_amount: "100".to_string(),
            sup_amount: "0".to_string(),
            debt_amount: "0".to_string(),
            health_factor: 1.0,
            health_factor_wad: "1000000000000000000".to_string(),
            effective_col_shares: "100".to_string(),
            pending_wd_col: "0".to_string(),
            pending_wd_sup: "0".to_string(),
            col_shares: "100".to_string(),
            supply_shares: "0".to_string(),
            debt_shares: "0".to_string(),
            is_liquidatable: false,
            refund_l: "0".to_string(),
            refund_c: "0".to_string(),
            pq,
            refunds_known: None,
            pq_state_known: None,
        }
    }

    #[test]
    fn pool_redeploy_prunes_old_positions_and_computes_registry_sunset_flag() {
        let active = [
            TonAddress::new(0, [0x11u8; 32]),
            TonAddress::new(0, [0x12u8; 32]),
            TonAddress::new(0, [0x13u8; 32]),
        ];
        let sunset_pool = TonAddress::new(0, [0x14u8; 32]);
        let ghost_pool = TonAddress::new(0, [0x15u8; 32]);
        let owner_addr = TonAddress::new(0, [0x31u8; 32]);
        let owner = owner_addr.to_raw_string();
        let mut state = create_empty_live_indexer_state(1_700_000_000);
        state.registry = Some(registry_with_sunset(active, Some(sunset_pool)));
        let pos_active = TonAddress::new(0, [0x21u8; 32]);
        let pos_sunset = TonAddress::new(0, [0x22u8; 32]);
        let pos_ghost = TonAddress::new(0, [0x23u8; 32]);
        let pos_disc_sunset = TonAddress::new(0, [0x24u8; 32]);
        let pos_disc_ghost = TonAddress::new(0, [0x25u8; 32]);

        // Registry classification overrides the telemetry is_sunset bit.
        assert!(upsert_live_position(
            &mut state,
            position_telemetry_for_test(&owner, 0, pos_active, active[0], true, None)
        ));
        assert!(upsert_live_position(
            &mut state,
            position_telemetry_for_test(&owner, 0, pos_sunset, sunset_pool, false, None)
        ));
        {
            let account = state.accounts.get(&owner).unwrap();
            assert_eq!(account.positions.len(), 2);
            let active_rec = account
                .positions
                .iter()
                .find(|p| p.pool_address == active[0].to_raw_string())
                .unwrap();
            let sunset_rec = account
                .positions
                .iter()
                .find(|p| p.pool_address == sunset_pool.to_raw_string())
                .unwrap();
            assert!(!active_rec.is_sunset);
            assert!(sunset_rec.is_sunset);
        }

        // Simulate persisted ghost account position + stale discovery entries.
        {
            let account = state.accounts.get_mut(&owner).unwrap();
            let mut ghost = account.positions[0].clone();
            ghost.market_id = 0;
            ghost.position_address = pos_ghost.to_raw_string();
            ghost.pool_address = ghost_pool.to_raw_string();
            ghost.is_sunset = false;
            account.positions.push(ghost);
        }
        state.discovery.positions = vec![
            DiscoveredPosition {
                market_id: 0,
                position_address: pos_disc_ghost.to_raw_string(),
                pool_address: ghost_pool.to_raw_string(),
                owner: Some(owner.clone()),
                last_seen_lt: 1,
                first_seen_ts: 1,
                last_seen_ts: 1,
            },
            DiscoveredPosition {
                market_id: 0,
                position_address: pos_disc_sunset.to_raw_string(),
                pool_address: sunset_pool.to_raw_string(),
                owner: Some(owner.clone()),
                last_seen_lt: 2,
                first_seen_ts: 2,
                last_seen_ts: 2,
            },
            DiscoveredPosition {
                market_id: 0,
                position_address: TonAddress::new(0, [0x26u8; 32]).to_raw_string(),
                pool_address: String::new(),
                owner: None,
                last_seen_lt: 3,
                first_seen_ts: 3,
                last_seen_ts: 3,
            },
        ];
        let (pruned, pruned_owners) = prune_stale_pool_positions(&mut state);
        assert!(pruned);
        assert!(pruned_owners.contains(&owner));
        {
            let account = state.accounts.get(&owner).unwrap();
            assert_eq!(account.positions.len(), 2);
            assert!(account
                .positions
                .iter()
                .all(|p| p.position_address != pos_ghost.to_raw_string()));
            assert!(account
                .positions
                .iter()
                .any(|p| p.pool_address == sunset_pool.to_raw_string() && p.is_sunset));
            assert!(account
                .positions
                .iter()
                .any(|p| p.pool_address == active[0].to_raw_string() && !p.is_sunset));
        }
        assert_eq!(state.discovery.positions.len(), 2);
        assert!(state
            .discovery
            .positions
            .iter()
            .all(|p| p.position_address != pos_disc_ghost.to_raw_string()));
        assert!(state
            .discovery
            .positions
            .iter()
            .any(|p| p.position_address == pos_disc_sunset.to_raw_string()));

        // merge_discovered_minimal_positions skips ghost pools and marks sunset.
        let owner2 = TonAddress::new(0, [0x32u8; 32]).to_raw_string();
        assert!(merge_discovered_minimal_positions(
            &mut state,
            &[
                DiscoveredPosition {
                    market_id: 0,
                    position_address: pos_disc_sunset.to_raw_string(),
                    pool_address: sunset_pool.to_raw_string(),
                    owner: Some(owner2.clone()),
                    last_seen_lt: 4,
                    first_seen_ts: 4,
                    last_seen_ts: 4,
                },
                DiscoveredPosition {
                    market_id: 0,
                    position_address: pos_disc_ghost.to_raw_string(),
                    pool_address: ghost_pool.to_raw_string(),
                    owner: Some(owner2.clone()),
                    last_seen_lt: 5,
                    first_seen_ts: 5,
                    last_seen_ts: 5,
                },
            ]
        ));
        {
            let account = state.accounts.get(&owner2).unwrap();
            assert_eq!(account.positions.len(), 1);
            assert_eq!(
                account.positions[0].position_address,
                pos_disc_sunset.to_raw_string()
            );
            assert!(account.positions[0].is_sunset);
            assert!(account
                .positions
                .iter()
                .all(|p| p.pool_address != ghost_pool.to_raw_string()));
        }

        // upsert_live_position on a stale pool removes any persisted ghost and
        // never re-inserts ghost telemetry.
        {
            let account = state.accounts.get_mut(&owner).unwrap();
            let mut ghost = account.positions[0].clone();
            ghost.position_address = pos_ghost.to_raw_string();
            ghost.pool_address = ghost_pool.to_raw_string();
            account.positions.push(ghost);
        }
        assert!(upsert_live_position(
            &mut state,
            position_telemetry_for_test(&owner, 0, pos_ghost, ghost_pool, false, None)
        ));
        assert!(state
            .accounts
            .get(&owner)
            .unwrap()
            .positions
            .iter()
            .all(|p| p.position_address != pos_ghost.to_raw_string()));
    }

    #[tokio::test]
    async fn stale_network_id_cleared_when_no_live_position_has_initialized_pq() {
        let active = [
            TonAddress::new(0, [0x11u8; 32]),
            TonAddress::new(0, [0x12u8; 32]),
            TonAddress::new(0, [0x13u8; 32]),
        ];
        let sunset_pool = TonAddress::new(0, [0x14u8; 32]);
        let ghost_pool = TonAddress::new(0, [0x15u8; 32]);
        let owner_addr = TonAddress::new(0, [0x31u8; 32]);
        let owner = owner_addr.to_raw_string();
        let active_pos = TonAddress::new(0, [0x21u8; 32]);
        let ghost_pos = TonAddress::new(0, [0x23u8; 32]);

        // (a) Checkpoint migration: ghost pruned and stale networkId -239 cleared.
        let mut state = create_empty_live_indexer_state(1_700_000_000);
        state.registry = Some(registry_with_sunset(active, Some(sunset_pool)));
        assert!(upsert_live_position(
            &mut state,
            position_telemetry_for_test(&owner, 0, active_pos, active[0], false, None)
        ));
        {
            let account = state.accounts.get_mut(&owner).unwrap();
            account.network_id = Some(-239);
            account.xmss_height = 0;
            account.xmss_root_hex.clear();
            account.tep911_backup_hash = Some("aa".repeat(32));
            account.slots = vec![DeviceSlotTelemetry {
                slot: 0,
                next_leaf: 0,
                capacity: 1024,
                remaining: 1024,
            }];
            let mut ghost = account.positions[0].clone();
            ghost.position_address = ghost_pos.to_raw_string();
            ghost.pool_address = ghost_pool.to_raw_string();
            account.positions.push(ghost);
        }
        state.discovery.positions = vec![DiscoveredPosition {
            market_id: 0,
            position_address: ghost_pos.to_raw_string(),
            pool_address: ghost_pool.to_raw_string(),
            owner: Some(owner.clone()),
            last_seen_lt: 1,
            first_seen_ts: 1,
            last_seen_ts: 1,
        }];
        let dir = tempdir().unwrap();
        let cfg = base_config(dir.path());
        CheckpointStore::<IndexerState>::new(&cfg.checkpoint_path)
            .save(&state)
            .unwrap();
        let daemon =
            IndexerDaemon::new(cfg.clone(), Some(Arc::new(StaticFetcher)), None).unwrap();
        daemon.run_tick(1_700_000_010).await.unwrap();
        let after = daemon.state_snapshot();
        let account = after.accounts.get(&owner).unwrap();
        assert_eq!(account.network_id, None);
        assert_eq!(account.xmss_height, 0);
        assert!(account.xmss_root_hex.is_empty());
        assert_eq!(account.tep911_backup_hash, None);
        assert!(account.slots.is_empty());
        assert_eq!(account.positions.len(), 1);
        assert_eq!(
            account.positions[0].position_address,
            active_pos.to_raw_string()
        );
        assert!(after.discovery.positions.is_empty());
        let value = serde_json::to_value(account).unwrap();
        assert!(value.get("networkId").is_none());
        validate_indexer_state(&after).unwrap();

        // (b) Initialized account PQ cleared when live telemetry has pq=None.
        let mut state = create_empty_live_indexer_state(1_700_000_000);
        state.registry = Some(registry_with_sunset(active, Some(sunset_pool)));
        assert!(upsert_live_position(
            &mut state,
            position_telemetry_for_test(&owner, 0, active_pos, active[0], false, None)
        ));
        let set_initialized = |state: &mut IndexerState| {
            let account = state.accounts.get_mut(&owner).unwrap();
            account.xmss_height = 12;
            account.xmss_root_hex = "ab".repeat(32);
            account.network_id = Some(-239);
            account.tep911_backup_hash = Some("cd".repeat(32));
            account.slots = vec![DeviceSlotTelemetry {
                slot: 0,
                next_leaf: 3,
                capacity: 1024,
                remaining: 1021,
            }];
        };
        set_initialized(&mut state);
        let mut live_owners = BTreeSet::new();
        live_owners.insert(owner.clone());
        let live_pq_owners = BTreeSet::new();
        let pruned_owners = BTreeSet::new();
        assert!(reconcile_account_pq_metadata(
            &mut state,
            &live_owners,
            &live_pq_owners,
            &pruned_owners
        ));
        let account = state.accounts.get(&owner).unwrap();
        assert_eq!(account.network_id, None);
        assert_eq!(account.xmss_height, 0);
        assert!(account.xmss_root_hex.is_empty());
        assert_eq!(account.tep911_backup_hash, None);
        assert!(account.slots.is_empty());

        // Untouched initialized account keeps persisted PQ metadata.
        set_initialized(&mut state);
        assert!(!reconcile_account_pq_metadata(
            &mut state,
            &BTreeSet::new(),
            &BTreeSet::new(),
            &BTreeSet::new()
        ));
        assert_eq!(state.accounts[&owner].network_id, Some(-239));
        assert_eq!(state.accounts[&owner].xmss_height, 12);

        // Live initialized PQ evidence keeps account metadata.
        let mut live_pq = BTreeSet::new();
        live_pq.insert(owner.clone());
        assert!(!reconcile_account_pq_metadata(
            &mut state,
            &live_owners,
            &live_pq,
            &pruned_owners
        ));
        assert_eq!(state.accounts[&owner].xmss_height, 12);
        assert_eq!(state.accounts[&owner].network_id, Some(-239));

        // (c) upsert with pq=None clears stale networkId on uninitialized account.
        let mut state = create_empty_live_indexer_state(1_700_000_000);
        assert!(upsert_live_position(
            &mut state,
            position_telemetry_for_test(&owner, 0, active_pos, active[0], false, None)
        ));
        {
            let account = state.accounts.get_mut(&owner).unwrap();
            account.network_id = Some(-239);
            account.xmss_height = 0;
            account.xmss_root_hex.clear();
        }
        assert!(upsert_live_position(
            &mut state,
            position_telemetry_for_test(
                &owner,
                0,
                TonAddress::new(0, [0x27u8; 32]),
                active[0],
                false,
                None
            )
        ));
        assert_eq!(state.accounts[&owner].network_id, None);

        // (d) Initialized PQ telemetry populates account fields incl. network_id.
        let pq = PqAccountMetadata {
            xmss_height: 12,
            xmss_root_hex: "ef".repeat(32),
            network_id: Some(-239),
            tep911_backup_hash: Some("12".repeat(32)),
            slots: vec![DeviceSlotTelemetry {
                slot: 0,
                next_leaf: 2,
                capacity: 1024,
                remaining: 1022,
            }],
        };
        assert!(upsert_live_position(
            &mut state,
            position_telemetry_for_test(
                &owner,
                0,
                TonAddress::new(0, [0x28u8; 32]),
                active[0],
                false,
                Some(pq)
            )
        ));
        assert_eq!(state.accounts[&owner].network_id, Some(-239));
        assert_eq!(state.accounts[&owner].xmss_height, 12);
        assert_eq!(state.accounts[&owner].xmss_root_hex, "ef".repeat(32));
    }

    #[tokio::test]
    async fn config_and_fetcher_support_dynamic_market_three() {
        let mut env = EnvMap::new();
        env.insert(
            "RPC_ENDPOINT".to_string(),
            "https://toncenter.example.com/api/v2/jsonRPC".to_string(),
        );
        for (i, byte) in [(0u16, "11"), (1, "22"), (2, "33"), (3, "44")] {
            env.insert(
                format!("POOL_ADDRESS_MARKET_{i}"),
                format!("0:{}", byte.repeat(32)),
            );
        }
        let cfg = load_indexer_config(&env).unwrap();
        let pools = cfg.pool_addresses.as_ref().unwrap();
        assert_eq!(pools.len(), 4);
        assert!(pools
            .iter()
            .any(|(id, a)| *id == 3 && *a == TonAddress::new(0, [0x44; 32])));

        // Optional extra market without 0..2 is rejected.
        let mut partial = EnvMap::new();
        partial.insert(
            "RPC_ENDPOINT".to_string(),
            "https://toncenter.example.com/api/v2/jsonRPC".to_string(),
        );
        partial.insert(
            "POOL_ADDRESS_MARKET_3".to_string(),
            format!("0:{}", "44".repeat(32)),
        );
        assert!(load_indexer_config(&partial).is_err());

        // Fetcher accepts market 3 and rejects out-of-range market 32.
        struct Market3Transport;
        #[async_trait]
        impl TonRpcTransport for Market3Transport {
            async fn run_get_method(
                &self,
                _address: &TonAddress,
                method: &str,
                _stack: Vec<aegis_core::ton::stack::StackValue>,
            ) -> CoreResult<aegis_core::ton::stack::GetMethodResult> {
                use aegis_core::ton::stack::StackValue;
                let stack = match method {
                    "getPoolState" => vec![
                        StackValue::int(3),
                        StackValue::bool(false),
                        StackValue::bool(false),
                        StackValue::int(1_000),
                        StackValue::int(2_000),
                        StackValue::int(500),
                        StackValue::int(600),
                        StackValue::int(10),
                        StackValue::int(0),
                        StackValue::int(100),
                        StackValue::int(200),
                        StackValue::int(0),
                        StackValue::int(0),
                    ],
                    "getOracleState" => vec![
                        StackValue::int_u64(1042),
                        StackValue::int(1_700_000_000),
                        StackValue::int(7),
                    ],
                    "getEscrowCounts" => vec![
                        StackValue::int(0),
                        StackValue::int(0),
                        StackValue::int(0),
                        StackValue::int(0),
                        StackValue::int(5),
                    ],
                    "getCircuitBreakerState" => vec![
                        StackValue::int(1),
                        StackValue::int(2),
                        StackValue::int(3),
                        StackValue::int(4),
                        StackValue::int(3600),
                        StackValue::int(5),
                    ],
                    _ => return Err(CoreError::Protocol(format!("unexpected {method}"))),
                };
                Ok(aegis_core::ton::stack::GetMethodResult {
                    exit_code: 0,
                    stack,
                    gas_used: None,
                })
            }
            async fn send_boc(
                &self,
                _boc: &[u8],
            ) -> CoreResult<aegis_core::ton::stack::SendBocResult> {
                Ok(aegis_core::ton::stack::SendBocResult {
                    accepted: true,
                    hash: None,
                })
            }
            async fn get_address_balance(
                &self,
                _address: &TonAddress,
            ) -> CoreResult<Option<u128>> {
                Ok(Some(100_000_000))
            }
        }
        let transport: Arc<dyn TonRpcTransport> = Arc::new(Market3Transport);
        let fetcher = RpcTelemetryFetcher::new_with_markets(
            transport.clone(),
            vec![
                (0, TonAddress::new(0, [0x11; 32])),
                (1, TonAddress::new(0, [0x22; 32])),
                (2, TonAddress::new(0, [0x33; 32])),
                (3, TonAddress::new(0, [0x44; 32])),
            ],
        )
        .unwrap();
        let batch = fetcher.fetch(1_700_000_010).await.unwrap();
        assert_eq!(batch.updates.len(), 4);
        let m3 = batch
            .updates
            .iter()
            .find(|(id, _)| *id == 3)
            .expect("market 3 update");
        assert_eq!(m3.1.s_total.as_deref(), Some("1000"));
        assert_eq!(m3.1.quarantined_count, Some(0));
        assert!(batch.gas.iter().any(|g| g.account == "pool-3"));
        assert!(RpcTelemetryFetcher::new_with_markets(
            transport,
            vec![(32, TonAddress::zero())]
        )
        .is_err());
    }

    #[test]
    fn pq_initialized_is_preserved_per_market_for_same_owner() {
        let mut state = create_empty_live_indexer_state(1_700_000_000);
        let owner = TonAddress::new(0, [0x31u8; 32]).to_raw_string();
        let pool0 = TonAddress::new(0, [0x11u8; 32]);
        let pool2 = TonAddress::new(0, [0x13u8; 32]);
        let pos0 = TonAddress::new(0, [0x21u8; 32]);
        let pos2 = TonAddress::new(0, [0x23u8; 32]);
        let pq = PqAccountMetadata {
            xmss_height: 12,
            xmss_root_hex: "ab".repeat(32),
            network_id: Some(-239),
            tep911_backup_hash: None,
            slots: Vec::new(),
        };
        // Market 0: resolved getPqState metadata -> pqInitialized = true.
        assert!(upsert_live_position(
            &mut state,
            position_telemetry_for_test(&owner, 0, pos0, pool0, false, Some(pq.clone()))
        ));
        // Market 2 for the same owner has no PQ metadata -> false, while
        // Market 0 must remain true independently.
        assert!(upsert_live_position(
            &mut state,
            position_telemetry_for_test(&owner, 2, pos2, pool2, false, None)
        ));
        {
            let account = state.accounts.get(&owner).unwrap();
            assert_eq!(account.positions.len(), 2);
            let m0 = account.positions.iter().find(|p| p.market_id == 0).unwrap();
            let m2 = account.positions.iter().find(|p| p.market_id == 2).unwrap();
            assert_eq!(m0.pq_initialized, Some(true));
            assert_eq!(m2.pq_initialized, Some(false));
        }
        // Re-polling Market 0 updates only that market's record and never
        // overwrites Market 2's independent pqInitialized flag.
        let mut repoll = position_telemetry_for_test(&owner, 0, pos0, pool0, false, Some(pq));
        repoll.col_amount = "101".to_string();
        assert!(upsert_live_position(&mut state, repoll));
        let account = state.accounts.get(&owner).unwrap();
        let m0 = account.positions.iter().find(|p| p.market_id == 0).unwrap();
        let m2 = account.positions.iter().find(|p| p.market_id == 2).unwrap();
        assert_eq!(m0.pq_initialized, Some(true));
        assert_eq!(m2.pq_initialized, Some(false));
        let json = serde_json::to_value(account).unwrap();
        let positions = json["positions"].as_array().unwrap();
        assert_eq!(positions.len(), 2);
        assert_eq!(
            positions.iter().find(|p| p["marketId"] == 0).unwrap()["pqInitialized"],
            true
        );
        assert_eq!(
            positions.iter().find(|p| p["marketId"] == 2).unwrap()["pqInitialized"],
            false
        );
    }

    #[tokio::test]
    async fn m1_optional_market_pool_rpc_error_is_isolated_while_canonical_fails_closed() {
        struct FailingPoolTransport {
            fail_pool: TonAddress,
        }
        #[async_trait]
        impl TonRpcTransport for FailingPoolTransport {
            async fn run_get_method(
                &self,
                address: &TonAddress,
                method: &str,
                _stack: Vec<aegis_core::ton::stack::StackValue>,
            ) -> CoreResult<aegis_core::ton::stack::GetMethodResult> {
                use aegis_core::ton::stack::StackValue;
                if *address == self.fail_pool && method == "getPoolState" {
                    return Err(CoreError::RpcTransport("simulated pool timeout".to_string()));
                }
                let stack = match method {
                    "getPoolState" => vec![
                        StackValue::int(0),
                        StackValue::bool(false),
                        StackValue::bool(false),
                        StackValue::int(1_000),
                        StackValue::int(2_000),
                        StackValue::int(500),
                        StackValue::int(600),
                        StackValue::int(10),
                        StackValue::int(0),
                        StackValue::int(100),
                        StackValue::int(200),
                        StackValue::int(0),
                        StackValue::int(0),
                    ],
                    "getOracleState" => vec![
                        StackValue::int_u64(1042),
                        StackValue::int(1_700_000_000),
                        StackValue::int(7),
                    ],
                    "getEscrowCounts" => vec![
                        StackValue::int(0),
                        StackValue::int(0),
                        StackValue::int(0),
                        StackValue::int(0),
                        StackValue::int(0),
                    ],
                    "getCircuitBreakerState" => vec![
                        StackValue::int(1),
                        StackValue::int(2),
                        StackValue::int(3),
                        StackValue::int(4),
                        StackValue::int(3600),
                        StackValue::int(5),
                    ],
                    _ => return Err(CoreError::Protocol(format!("unexpected {method}"))),
                };
                Ok(aegis_core::ton::stack::GetMethodResult {
                    exit_code: 0,
                    stack,
                    gas_used: None,
                })
            }
            async fn send_boc(&self, _boc: &[u8]) -> CoreResult<aegis_core::ton::stack::SendBocResult> {
                Ok(aegis_core::ton::stack::SendBocResult {
                    accepted: true,
                    hash: None,
                })
            }
            async fn get_address_balance(&self, _address: &TonAddress) -> CoreResult<Option<u128>> {
                Ok(Some(100_000_000))
            }
        }
        let p0 = TonAddress::new(0, [0x11; 32]);
        let p1 = TonAddress::new(0, [0x22; 32]);
        let p2 = TonAddress::new(0, [0x33; 32]);
        let p3 = TonAddress::new(0, [0x44; 32]);

        // Optional market 3 fails -> isolated, canonical [0,1,2] still succeed.
        let fetcher_opt = RpcTelemetryFetcher::new_with_markets(
            Arc::new(FailingPoolTransport { fail_pool: p3 }),
            vec![(0, p0), (1, p1), (2, p2), (3, p3)],
        )
        .unwrap();
        let batch = fetcher_opt.fetch(1_700_000_010).await.unwrap();
        let mut ids: Vec<u16> = batch.updates.iter().map(|(id, _)| *id).collect();
        ids.sort_unstable();
        assert_eq!(ids, vec![0, 1, 2]);
        assert!(!batch.gas.iter().any(|g| g.account == "pool-3"));

        // Canonical market 1 fails -> propagates error (fail closed).
        let fetcher_can = RpcTelemetryFetcher::new_with_markets(
            Arc::new(FailingPoolTransport { fail_pool: p1 }),
            vec![(0, p0), (1, p1), (2, p2)],
        )
        .unwrap();
        let err = fetcher_can.fetch(1_700_000_010).await.unwrap_err();
        assert!(err.to_string().contains("simulated pool timeout"), "{err}");
    }

    #[test]
    fn ton_rpc_source_adnl_allows_pools_and_registry_without_rpc_endpoint() {
        let mut pools_env = EnvMap::new();
        pools_env.insert("TON_RPC_SOURCE".to_string(), "  ADNL ".to_string());
        for i in 0..3 {
            pools_env.insert(
                format!("POOL_ADDRESS_MARKET_{i}"),
                format!("0:{}", format!("{:02x}", i + 1).repeat(32)),
            );
        }
        let cfg = load_indexer_config(&pools_env).unwrap();
        assert_eq!(cfg.ton_rpc_source, TonRpcSource::Adnl);
        assert!(cfg.rpc_endpoint.is_none());
        assert_eq!(cfg.pool_addresses.as_ref().map(Vec::len), Some(3));
        assert_eq!(cfg.ton_network, TonNetwork::Mainnet);

        let mut reg_env = EnvMap::new();
        reg_env.insert("TON_RPC_SOURCE".to_string(), "adnl".to_string());
        reg_env.insert("TON_NETWORK".to_string(), "testnet".to_string());
        reg_env.insert(
            "PROTOCOL_REGISTRY_ADDRESS".to_string(),
            format!("0:{}", "99".repeat(32)),
        );
        let reg_cfg = load_indexer_config(&reg_env).unwrap();
        assert_eq!(reg_cfg.ton_rpc_source, TonRpcSource::Adnl);
        assert_eq!(reg_cfg.ton_network, TonNetwork::Testnet);
        assert!(reg_cfg.rpc_endpoint.is_none());
        assert!(reg_cfg.protocol_registry_address.is_some());

        // ADNL with RPC_ENDPOINT set but no pools/registry still rejects verbatim.
        let mut rpc_only = EnvMap::new();
        rpc_only.insert("TON_RPC_SOURCE".to_string(), "adnl".to_string());
        rpc_only.insert(
            "RPC_ENDPOINT".to_string(),
            "https://toncenter.example.com/api/v3".to_string(),
        );
        let err = load_indexer_config(&rpc_only).unwrap_err();
        assert_eq!(
            err.to_string(),
            CoreError::Config(
                "RPC_ENDPOINT requires POOL_ADDRESS_MARKET_0..2 or PROTOCOL_REGISTRY_ADDRESS"
                    .to_string()
            )
            .to_string()
        );
    }

    #[test]
    fn blank_ton_rpc_source_preserves_legacy_rpc_endpoint_errors() {
        for source in ["", "   ", "adnl_with_http_fallback"] {
            let mut reg_env = EnvMap::new();
            if !source.is_empty() {
                reg_env.insert("TON_RPC_SOURCE".to_string(), source.to_string());
            }
            reg_env.insert(
                "PROTOCOL_REGISTRY_ADDRESS".to_string(),
                format!("0:{}", "99".repeat(32)),
            );
            let err = load_indexer_config(&reg_env).unwrap_err();
            assert_eq!(
                err.to_string(),
                CoreError::Config("PROTOCOL_REGISTRY_ADDRESS requires RPC_ENDPOINT".to_string())
                    .to_string(),
                "source={source:?}"
            );

            let mut pools_env = EnvMap::new();
            if !source.is_empty() {
                pools_env.insert("TON_RPC_SOURCE".to_string(), source.to_string());
            }
            for i in 0..3 {
                pools_env.insert(
                    format!("POOL_ADDRESS_MARKET_{i}"),
                    format!("0:{}", format!("{:02x}", i + 1).repeat(32)),
                );
            }
            let err = load_indexer_config(&pools_env).unwrap_err();
            assert_eq!(
                err.to_string(),
                CoreError::Config("POOL_ADDRESS_MARKET_0..2 require RPC_ENDPOINT".to_string())
                    .to_string(),
                "source={source:?}"
            );

            let mut rpc_only = EnvMap::new();
            if !source.is_empty() {
                rpc_only.insert("TON_RPC_SOURCE".to_string(), source.to_string());
            }
            rpc_only.insert(
                "RPC_ENDPOINT".to_string(),
                "https://toncenter.example.com/api/v3".to_string(),
            );
            let err = load_indexer_config(&rpc_only).unwrap_err();
            assert_eq!(
                err.to_string(),
                CoreError::Config(
                    "RPC_ENDPOINT requires POOL_ADDRESS_MARKET_0..2 or PROTOCOL_REGISTRY_ADDRESS"
                        .to_string()
                )
                .to_string(),
                "source={source:?}"
            );
        }
    }

    #[test]
    fn ton_rpc_source_http_rejects_missing_rpc_endpoint() {
        let mut env = EnvMap::new();
        env.insert("TON_RPC_SOURCE".to_string(), "http".to_string());
        let err = load_indexer_config(&env).unwrap_err();
        assert_eq!(
            err.to_string(),
            CoreError::Config("TON_RPC_SOURCE=http requires RPC_ENDPOINT".to_string()).to_string()
        );

        env.insert(
            "PROTOCOL_REGISTRY_ADDRESS".to_string(),
            format!("0:{}", "99".repeat(32)),
        );
        let err = load_indexer_config(&env).unwrap_err();
        assert_eq!(
            err.to_string(),
            CoreError::Config("TON_RPC_SOURCE=http requires RPC_ENDPOINT".to_string()).to_string()
        );
    }

    #[test]
    fn ton_network_and_adnl_env_vars_parsed_and_bounded() {
        let mut env = EnvMap::new();
        env.insert("TON_RPC_SOURCE".to_string(), "adnl".to_string());
        env.insert("TON_NETWORK".to_string(), "  TestNet ".to_string());
        env.insert(
            "TON_LITESERVER_CONFIG_PATH".to_string(),
            "  /etc/aegis/ton.global.config.json  ".to_string(),
        );
        env.insert("TON_ADNL_MAX_CONNECTIONS".to_string(), "20".to_string());
        env.insert("TON_ADNL_TIMEOUT_MS".to_string(), "60000".to_string());
        let cfg = load_indexer_config(&env).unwrap();
        assert_eq!(cfg.ton_rpc_source, TonRpcSource::Adnl);
        assert_eq!(cfg.ton_network, TonNetwork::Testnet);
        assert_eq!(
            cfg.ton_liteserver_config_path,
            Some(PathBuf::from("/etc/aegis/ton.global.config.json"))
        );
        assert_eq!(cfg.ton_adnl_max_connections, 20);
        assert_eq!(cfg.ton_adnl_timeout_ms, 60_000);
        let dbg = format!("{cfg:?}");
        for field in [
            "ton_rpc_source",
            "ton_network",
            "ton_liteserver_config_path",
            "ton_adnl_max_connections",
            "ton_adnl_timeout_ms",
        ] {
            assert!(dbg.contains(field), "missing {field} in {dbg}");
        }

        // Invalid bounds fail closed.
        for bad in ["0", "21", "abc"] {
            let mut bad_env = EnvMap::new();
            bad_env.insert("TON_ADNL_MAX_CONNECTIONS".to_string(), bad.to_string());
            assert!(load_indexer_config(&bad_env).is_err(), "{bad}");
        }
        for bad in ["999", "60001", "abc"] {
            let mut bad_env = EnvMap::new();
            bad_env.insert("TON_ADNL_TIMEOUT_MS".to_string(), bad.to_string());
            assert!(load_indexer_config(&bad_env).is_err(), "{bad}");
        }
        let mut bad_net = EnvMap::new();
        bad_net.insert("TON_NETWORK".to_string(), "devnet".to_string());
        assert!(load_indexer_config(&bad_net).is_err());

        let mut bad_source = EnvMap::new();
        bad_source.insert("TON_RPC_SOURCE".to_string(), "websocket".to_string());
        assert!(load_indexer_config(&bad_source).is_err());

        let mut bad_path = EnvMap::new();
        bad_path.insert(
            "TON_LITESERVER_CONFIG_PATH".to_string(),
            "/tmp/bad\nconfig.json".to_string(),
        );
        assert!(load_indexer_config(&bad_path).is_err());
    }

    #[test]
    fn shared_mainnet_ohlcv_pool_enforces_network_and_override_isolation() {
        let dir = tempdir().unwrap();
        let pool = Arc::new(
            LiteClientPool::new(
                aegis_core::ton::lite::GlobalConfig::default_mainnet(),
                aegis_core::ton::lite::LiteClientPoolConfig::default(),
            )
            .unwrap(),
        );

        let mut cfg = base_config(dir.path());
        cfg.ton_network = TonNetwork::Mainnet;
        cfg.ton_liteserver_config_path = None;
        cfg.ohlcv_liteserver_config_path = None;
        assert!(should_share_lite_pool_with_ohlcv(&cfg));
        let shared = shared_mainnet_ohlcv_pool(&cfg, Some(&pool)).unwrap();
        assert!(Arc::ptr_eq(&shared, &pool));
        assert!(shared_mainnet_ohlcv_pool(&cfg, None).is_none());

        let mut testnet = cfg.clone();
        testnet.ton_network = TonNetwork::Testnet;
        assert!(!should_share_lite_pool_with_ohlcv(&testnet));
        assert!(shared_mainnet_ohlcv_pool(&testnet, Some(&pool)).is_none());

        let mut ton_override = cfg.clone();
        ton_override.ton_liteserver_config_path = Some(dir.path().join("custom.json"));
        assert!(!should_share_lite_pool_with_ohlcv(&ton_override));
        assert!(shared_mainnet_ohlcv_pool(&ton_override, Some(&pool)).is_none());

        let mut ohlcv_override = cfg.clone();
        ohlcv_override.ohlcv_liteserver_config_path = Some(dir.path().join("ohlcv.json"));
        assert!(!should_share_lite_pool_with_ohlcv(&ohlcv_override));
        assert!(shared_mainnet_ohlcv_pool(&ohlcv_override, Some(&pool)).is_none());

        pool.close_all();
    }

    #[test]
    fn build_daemon_from_env_builds_adnl_stack_without_rpc_endpoint_and_attaches_telemetry() {
        let dir = tempdir().unwrap();
        let mut env = EnvMap::new();
        env.insert("TON_RPC_SOURCE".to_string(), "adnl".to_string());
        env.insert(
            "PROTOCOL_REGISTRY_ADDRESS".to_string(),
            format!("0:{}", "99".repeat(32)),
        );
        let cfg = load_indexer_config(&env).unwrap();
        let http: Arc<dyn HttpTransport> = Arc::new(UreqHttpTransport);
        let deps = build_daemon_from_env(&cfg, &env, http.clone()).unwrap();
        assert!(deps.fetcher.is_some());
        assert!(deps.ton_transport.is_some());
        let lite_pool = deps.ton_lite_pool.expect("ADNL lite pool built");
        let telemetry = deps.ton_telemetry.expect("telemetry built");
        assert_eq!(telemetry.source(), TonRpcSource::Adnl);
        assert_eq!(telemetry.network(), TonNetwork::Mainnet);

        let daemon = IndexerDaemon::new_inner(
            {
                let mut c = cfg;
                c.checkpoint_path = dir.path().join("state.json");
                c.ohlcv_enabled = true;
                c.ohlcv_data_dir = Some(dir.path().join("ohlcv"));
                c
            },
            deps.fetcher,
            deps.dispatcher,
            Some(lite_pool.clone()),
        )
        .unwrap()
        .with_ton_telemetry(telemetry.clone());
        assert!(daemon.ohlcv().unwrap().has_shared_mainnet_pool());
        assert!(daemon.server_state().ton_telemetry.is_some());
        lite_pool.close_all();

        // Manually constructed HTTP config without RPC_ENDPOINT fails closed.
        let mut bad_http = base_config(dir.path());
        bad_http.ton_rpc_source = TonRpcSource::Http;
        bad_http.rpc_endpoint = None;
        bad_http.protocol_registry_address = Some(TonAddress::new(0, [0x99; 32]));
        let err = match build_daemon_from_env(&bad_http, &EnvMap::new(), http) {
            Ok(_) => panic!("HTTP without RPC_ENDPOINT must fail closed"),
            Err(err) => err,
        };
        assert_eq!(
            err.to_string(),
            CoreError::Config("TON_RPC_SOURCE=http requires RPC_ENDPOINT".to_string()).to_string()
        );
    }

    #[test]
    fn jetton_wallet_code_boc_rejects_empty_payloads_and_canonicalizes_base64() {
        use base64::Engine;

        // "0x" decodes to empty hex bytes; "" / valid-base64-of-empty-bytes
        // decodes to an empty buffer; non-BOC bytes are rejected. All fail
        // closed instead of being accepted as wallet code metadata.
        for raw in ["0x", "", "0X", "AAAA", "not-base64!"] {
            let mut env = EnvMap::new();
            env.insert(
                "USDT_JETTON_WALLET_CODE_BOC".to_string(),
                raw.to_string(),
            );
            assert!(
                load_indexer_config(&env).is_err(),
                "expected rejection for raw={raw:?}"
            );
        }

        // Absent remains optional/None.
        let absent = load_indexer_config(&EnvMap::new()).unwrap();
        assert!(absent.jetton_metadata.usdt_wallet_code_boc.is_none());

        // Canonicalization: hex input returns standard base64 of the canonical
        // single-root BOC.
        let cell = aegis_core::CellBuilder::new()
            .store_uint_u64(0x1234_5678, 32)
            .unwrap()
            .build()
            .unwrap();
        let mut env = EnvMap::new();
        env.insert(
            "USDT_JETTON_WALLET_CODE_BOC".to_string(),
            format!("0x{}", hex::encode(cell.to_boc())),
        );
        let cfg = load_indexer_config(&env).unwrap();
        let expected = base64::engine::general_purpose::STANDARD.encode(cell.to_boc());
        assert_eq!(
            cfg.jetton_metadata.usdt_wallet_code_boc.as_deref(),
            Some(expected.as_str())
        );
    }

    #[test]
    fn jetton_metadata_rejects_duplicate_master_addresses_across_pairs() {
        let addr_a = format!("0:{}", "11".repeat(32));
        let addr_b = format!("0:{}", "22".repeat(32));
        let pairs = [
            ("USDT_JETTON_MASTER", "TSTON_JETTON_MASTER"),
            ("USDT_JETTON_MASTER", "WTON_MASTER_ADDRESS"),
            ("TSTON_JETTON_MASTER", "WTON_MASTER_ADDRESS"),
        ];
        for (name_a, name_b) in pairs {
            let mut env = EnvMap::new();
            env.insert(name_a.to_string(), addr_a.clone());
            env.insert(name_b.to_string(), addr_a.clone());
            let err = load_indexer_config(&env).unwrap_err();
            assert!(
                matches!(err, CoreError::Config(_)),
                "{name_a}/{name_b} duplicate must be CoreError::Config, got {err:?}"
            );
            assert!(
                err.to_string().contains(name_a) && err.to_string().contains(name_b),
                "error must name both env vars: {err}"
            );
        }

        // Distinct addresses across all three variables remain accepted.
        let mut env = EnvMap::new();
        env.insert("USDT_JETTON_MASTER".to_string(), addr_a.clone());
        env.insert("TSTON_JETTON_MASTER".to_string(), addr_b.clone());
        env.insert("WTON_MASTER_ADDRESS".to_string(), format!("0:{}", "33".repeat(32)));
        let cfg = load_indexer_config(&env).unwrap();
        assert!(cfg.jetton_metadata.usdt_master.is_some());
        assert!(cfg.jetton_metadata.tston_master.is_some());
        assert!(cfg.jetton_metadata.wton_master.is_some());

        // A single configured master (others absent) remains valid.
        let mut env = EnvMap::new();
        env.insert("WTON_MASTER_ADDRESS".to_string(), addr_a);
        let cfg = load_indexer_config(&env).unwrap();
        assert!(cfg.jetton_metadata.usdt_master.is_none());
        assert!(cfg.jetton_metadata.tston_master.is_none());
        assert!(cfg.jetton_metadata.wton_master.is_some());
    }

    #[tokio::test]
    async fn h1_fetch_positions_skips_failed_pool_without_oracle_rpc() {
        let now = 1_700_000_000u64;
        let pools = [
            TonAddress::new(0, [0x11u8; 32]),
            TonAddress::new(0, [0x12u8; 32]),
            TonAddress::new(0, [0x13u8; 32]),
        ];
        let owner_hash = [0x31u8; 32];
        let owner_raw = TonAddress::new(0, owner_hash).to_raw_string();
        let pos0 = TonAddress::new(0, [0x21u8; 32]);
        let pos1 = TonAddress::new(0, [0x22u8; 32]);
        let mut transport = LiveMockTransport::new(pools);
        transport.positions.insert(
            pos0.to_raw_string(),
            idx_position_stack(&pools[0], owner_hash, 0, 1_000, 0, 0, 0),
        );
        transport.positions.insert(
            pos1.to_raw_string(),
            idx_position_stack(&pools[1], owner_hash, 0, 2_000, 0, 0, 0),
        );
        let transport = Arc::new(transport);
        let fetcher = RpcTelemetryFetcher::new(transport.clone(), pools)
            .unwrap()
            .with_feed_provider(Arc::new(StaticFeedProvider::new(idx_feeds(now))));
        let positions = vec![
            DiscoveredPosition {
                market_id: 0,
                position_address: pos0.to_raw_string(),
                pool_address: pools[0].to_raw_string(),
                owner: Some(owner_raw.clone()),
                last_seen_lt: 1,
                first_seen_ts: 1,
                last_seen_ts: 1,
            },
            DiscoveredPosition {
                market_id: 1,
                position_address: pos1.to_raw_string(),
                pool_address: pools[1].to_raw_string(),
                owner: Some(owner_raw),
                last_seen_lt: 2,
                first_seen_ts: 2,
                last_seen_ts: 2,
            },
        ];
        transport
            .fail_pool_state_once
            .lock()
            .unwrap()
            .insert(pools[0].to_raw_string());
        let out = fetcher.fetch_positions(now, &positions).await.unwrap();
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].position_address, pos1.to_raw_string());
        assert_eq!(out[0].pool_address, pools[1].to_raw_string());
        assert_eq!(transport.oracle_state_calls.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn h2_transient_balance_rpc_error_is_best_effort() {
        let now = 1_700_000_000u64;
        let pools = [
            TonAddress::new(0, [0x11u8; 32]),
            TonAddress::new(0, [0x12u8; 32]),
            TonAddress::new(0, [0x13u8; 32]),
        ];
        let oracle = TonAddress::new(0, [0x71u8; 32]);
        let transport = LiveMockTransport::new(pools);
        transport
            .fail_balance_once
            .lock()
            .unwrap()
            .insert(pools[0].to_raw_string());
        transport
            .fail_balance_once
            .lock()
            .unwrap()
            .insert(oracle.to_raw_string());
        let transport = Arc::new(transport);
        let fetcher = RpcTelemetryFetcher::new(transport, pools)
            .unwrap()
            .with_min_gas_reserve_nano(500_000_000)
            .with_extra_gas_accounts(vec![("oracle".to_string(), oracle)])
            .unwrap();
        let batch = fetcher.fetch(now).await.unwrap();
        let ids: Vec<u16> = batch.updates.iter().map(|(id, _)| *id).collect();
        assert_eq!(ids, vec![0, 1, 2]);
        let accounts: Vec<&str> = batch.gas.iter().map(|g| g.account.as_str()).collect();
        assert_eq!(accounts, vec!["pool-1", "pool-2"]);
    }

    #[tokio::test]
    async fn h3_checkpoint_persists_before_failing_alert_dispatch() {
        let dir = tempdir().unwrap();
        let config = base_config(dir.path());
        let sender = Arc::new(FileObservingSender {
            checkpoint_path: config.checkpoint_path.clone(),
            seen: Mutex::new(Vec::new()),
        });
        let dispatcher = Arc::new(AlertDispatcher::new(sender.clone(), 300).unwrap());
        let daemon = IndexerDaemon::new(
            config.clone(),
            Some(Arc::new(MockFetcher {
                calls: AtomicUsize::new(0),
            })),
            Some(dispatcher),
        )
        .unwrap();
        let now = 1_700_000_000u64;
        daemon.run_tick(now).await.unwrap();
        assert_eq!(daemon.ticks_completed.load(Ordering::SeqCst), 1);
        {
            let seen = sender.seen.lock().unwrap();
            assert!(!seen.is_empty());
            for raw in seen.iter() {
                let value: serde_json::Value = serde_json::from_str(raw).unwrap();
                assert_eq!(value["epochId"], "2000");
            }
        }
        // A second tick with the same failing alert endpoint still succeeds.
        daemon.run_tick(now + 10).await.unwrap();
        assert_eq!(daemon.ticks_completed.load(Ordering::SeqCst), 2);
        let saved = CheckpointStore::<IndexerState>::new(&config.checkpoint_path)
            .load()
            .unwrap()
            .unwrap();
        assert_eq!(saved.epoch_id, "2000");
    }

    #[tokio::test]
    async fn shutdown_finalization_writes_final_checkpoint_to_disk() {
        let dir = tempdir().unwrap();
        let config = base_config(dir.path());
        let daemon = Arc::new(
            IndexerDaemon::new(
                config.clone(),
                Some(Arc::new(MockFetcher {
                    calls: AtomicUsize::new(0),
                })),
                None,
            )
            .unwrap(),
        );
        let now = 1_700_000_000u64;
        let tick_daemon = daemon.clone();
        let loop_result = run_daemon_loop_with_shutdown(
            "aegis-indexer",
            5,
            1,
            None,
            move || {
                let daemon = tick_daemon.clone();
                async move {
                    daemon.run_tick(now).await?;
                    // Mutate after the periodic checkpoint write so only the
                    // shutdown finalizer can persist this epoch.
                    {
                        let mut state =
                            daemon.state.write().unwrap_or_else(|e| e.into_inner());
                        state.epoch_id = "42000".to_string();
                    }
                    Ok(())
                }
            },
            async {},
        )
        .await;
        assert!(loop_result.is_ok());
        let periodic = CheckpointStore::<IndexerState>::new(&config.checkpoint_path)
            .load()
            .unwrap()
            .unwrap();
        assert_eq!(periodic.epoch_id, "2000");

        let result = finalize_indexer_shutdown(&daemon, loop_result).await;
        assert!(result.is_ok());
        let final_saved = CheckpointStore::<IndexerState>::new(&config.checkpoint_path)
            .load()
            .unwrap()
            .unwrap();
        assert_eq!(final_saved.epoch_id, "42000");
    }

    #[tokio::test]
    async fn final_checkpoint_error_does_not_override_ok_loop_result() {
        let dir = tempdir().unwrap();
        let config = base_config(dir.path());
        let daemon = IndexerDaemon::new(config.clone(), None, None).unwrap();
        // Occupy the checkpoint path with a directory so save_checkpoint fails.
        std::fs::create_dir(&config.checkpoint_path).unwrap();
        let loop_result = run_daemon_loop_with_shutdown(
            "aegis-indexer",
            5,
            1,
            None,
            || async { Ok(()) },
            async {},
        )
        .await;
        assert!(loop_result.is_ok());
        let result = finalize_indexer_shutdown(&daemon, loop_result).await;
        assert!(
            result.is_ok(),
            "final checkpoint failure must not override Ok loop result: {result:?}"
        );
        assert!(config.checkpoint_path.is_dir());
    }

    #[tokio::test]
    async fn failing_alert_dispatch_does_not_trip_daemon_loop_max_errors() {
        let dir = tempdir().unwrap();
        let mut config = base_config(dir.path());
        config.max_consecutive_errors = 1;
        let max_errors = config.max_consecutive_errors;
        let sender = Arc::new(FileObservingSender {
            checkpoint_path: config.checkpoint_path.clone(),
            seen: Mutex::new(Vec::new()),
        });
        let dispatcher = Arc::new(AlertDispatcher::new(sender.clone(), 300).unwrap());
        let daemon = Arc::new(
            IndexerDaemon::new(
                config,
                Some(Arc::new(MockFetcher {
                    calls: AtomicUsize::new(0),
                })),
                Some(dispatcher),
            )
            .unwrap(),
        );
        let now = 1_700_000_000u64;
        let notify = Arc::new(tokio::sync::Notify::new());
        let tick_notify = notify.clone();
        let ticks = Arc::new(AtomicUsize::new(0));
        let tick_counter = ticks.clone();
        let loop_daemon = daemon.clone();
        let loop_result = run_daemon_loop_with_shutdown(
            "aegis-indexer",
            1,
            max_errors,
            None,
            move || {
                let daemon = loop_daemon.clone();
                let notify = tick_notify.clone();
                let ticks = tick_counter.clone();
                async move {
                    let result = daemon.run_tick(now).await;
                    let tick = ticks.fetch_add(1, Ordering::SeqCst) + 1;
                    if tick >= 2 {
                        notify.notify_one();
                    }
                    result
                }
            },
            async move {
                notify.notified().await;
            },
        )
        .await;
        assert!(
            loop_result.is_ok(),
            "failing alert dispatch must not fail the tick: {loop_result:?}"
        );
        assert_eq!(ticks.load(Ordering::SeqCst), 2);
        assert_eq!(daemon.ticks_completed.load(Ordering::SeqCst), 2);
        let attempts = sender.seen.lock().unwrap().len();
        assert!(
            attempts >= 2,
            "failing alert sender must have been invoked on both ticks, got {attempts}"
        );
    }

    struct FileObservingSender {
        checkpoint_path: PathBuf,
        seen: Mutex<Vec<String>>,
    }

    #[async_trait]
    impl AlertSender for FileObservingSender {
        async fn send(&self, _alert: &AlertEvent) -> CoreResult<()> {
            let content = std::fs::read_to_string(&self.checkpoint_path).unwrap_or_default();
            self.seen.lock().unwrap().push(content);
            Err(CoreError::Http("simulated alert endpoint failure".to_string()))
        }
    }

    struct BulkPositionTransport {
        pool: TonAddress,
    }

    #[async_trait]
    impl TonRpcTransport for BulkPositionTransport {
        async fn run_get_method(
            &self,
            _address: &TonAddress,
            method: &str,
            _stack: Vec<StackValue>,
        ) -> CoreResult<GetMethodResult> {
            let stack = match method {
                "getPoolState" => idx_pool_stack(0),
                "getPositionState" => {
                    idx_position_stack(&self.pool, [0x44u8; 32], 0, 1_000, 0, 0, 0)
                }
                "getPqState" => idx_pq_stack([0xaa; 32], [0xbb; 32], 12, [1, 0, 0, 0]),
                "getRefundBalances" => vec![StackValue::int(0), StackValue::int(0)],
                other => {
                    return Err(CoreError::Protocol(format!(
                        "unexpected getter {other}"
                    )))
                }
            };
            Ok(GetMethodResult {
                exit_code: 0,
                stack,
                gas_used: None,
            })
        }

        async fn send_boc(&self, _boc: &[u8]) -> CoreResult<SendBocResult> {
            Ok(SendBocResult {
                accepted: true,
                hash: None,
            })
        }
    }

    #[tokio::test]
    async fn m6_position_poll_window_rotates_beyond_cap() {
        let now = 1_700_000_000u64;
        let pools = [
            TonAddress::new(0, [0x11u8; 32]),
            TonAddress::new(0, [0x12u8; 32]),
            TonAddress::new(0, [0x13u8; 32]),
        ];
        let transport: Arc<dyn TonRpcTransport> = Arc::new(BulkPositionTransport {
            pool: pools[0],
        });
        let fetcher = RpcTelemetryFetcher::new(transport, pools).unwrap();
        let owner = TonAddress::new(0, [0x44u8; 32]).to_raw_string();
        let total = MAX_POSITIONS_PER_POSITION_POLL + 5;
        let positions: Vec<DiscoveredPosition> = (0..total)
            .map(|i| DiscoveredPosition {
                market_id: 0,
                position_address: format!("0:{:064x}", i as u64 + 1),
                pool_address: String::new(),
                owner: Some(owner.clone()),
                last_seen_lt: i as u64 + 1,
                first_seen_ts: now,
                last_seen_ts: now,
            })
            .collect();
        let last_addr = format!("0:{:064x}", total as u64);
        let first = fetcher.fetch_positions(now, &positions).await.unwrap();
        assert_eq!(first.len(), MAX_POSITIONS_PER_POSITION_POLL);
        assert!(!first.iter().any(|p| p.position_address == last_addr));
        let second = fetcher.fetch_positions(now, &positions).await.unwrap();
        assert_eq!(second.len(), MAX_POSITIONS_PER_POSITION_POLL);
        assert!(second.iter().any(|p| p.position_address == last_addr));
        let mut union = BTreeSet::new();
        for p in first.iter().chain(second.iter()) {
            union.insert(p.position_address.clone());
        }
        assert_eq!(union.len(), total);

        // Shrinking the list while still above the cap must keep rotating
        // safely and cover every position without panics or duplicates.
        let shrunk_large = &positions[..2002];
        let shrunk_ids: BTreeSet<&str> = shrunk_large
            .iter()
            .map(|p| p.position_address.as_str())
            .collect();
        let third = fetcher.fetch_positions(now, shrunk_large).await.unwrap();
        assert_eq!(third.len(), MAX_POSITIONS_PER_POSITION_POLL);
        let mut third_seen = BTreeSet::new();
        for p in &third {
            assert!(shrunk_ids.contains(p.position_address.as_str()));
            assert!(
                third_seen.insert(p.position_address.as_str()),
                "duplicate position {} in rotated poll",
                p.position_address
            );
        }
        let fourth = fetcher.fetch_positions(now, shrunk_large).await.unwrap();
        assert_eq!(fourth.len(), MAX_POSITIONS_PER_POSITION_POLL);
        let mut shrunk_union = BTreeSet::new();
        for p in third.iter().chain(fourth.iter()) {
            shrunk_union.insert(p.position_address.as_str());
        }
        assert_eq!(shrunk_union.len(), shrunk_large.len());

        // A shrunk list below the cap bypasses rotation and returns every
        // position; an empty list short-circuits cleanly.
        let below_cap = &positions[..1500];
        let below = fetcher.fetch_positions(now, below_cap).await.unwrap();
        assert_eq!(below.len(), 1500);
        let below_seen: BTreeSet<&str> = below
            .iter()
            .map(|p| p.position_address.as_str())
            .collect();
        assert_eq!(below_seen.len(), 1500);
        assert!(below_cap
            .iter()
            .all(|d| below_seen.contains(d.position_address.as_str())));
        let empty = fetcher.fetch_positions(now, &[]).await.unwrap();
        assert!(empty.is_empty());
    }

    struct GatedDiscoveryTransport {
        entered: Arc<tokio::sync::Notify>,
        release: Arc<tokio::sync::Notify>,
    }

    #[async_trait]
    impl TonRpcTransport for GatedDiscoveryTransport {
        async fn run_get_method(
            &self,
            _address: &TonAddress,
            _method: &str,
            _stack: Vec<aegis_core::ton::stack::StackValue>,
        ) -> CoreResult<aegis_core::ton::stack::GetMethodResult> {
            Err(CoreError::Config("unused".to_string()))
        }

        async fn send_boc(
            &self,
            _boc: &[u8],
        ) -> CoreResult<aegis_core::ton::stack::SendBocResult> {
            Err(CoreError::Config("unused".to_string()))
        }

        async fn get_latest_transactions(
            &self,
            _address: &TonAddress,
            _limit: usize,
        ) -> CoreResult<Vec<aegis_core::ton::rpc::TonTransaction>> {
            self.entered.notify_one();
            self.release.notified().await;
            Ok(Vec::new())
        }
    }

    #[tokio::test]
    async fn discovery_poll_drops_shared_lock_across_network_await() {
        let pool = TonAddress::new(0, [0x11u8; 32]);
        let entered = Arc::new(tokio::sync::Notify::new());
        let release = Arc::new(tokio::sync::Notify::new());
        let transport = Arc::new(GatedDiscoveryTransport {
            entered: entered.clone(),
            release: release.clone(),
        });
        let fetcher = Arc::new(
            RpcTelemetryFetcher::new_with_markets(transport.clone(), vec![(0, pool)]).unwrap(),
        );
        let poll_fetcher = fetcher.clone();
        let poll = tokio::spawn(async move {
            poll_fetcher
                .poll_discovery(1_700_000_000, DiscoveryState::default())
                .await
        });
        entered.notified().await;
        assert!(
            fetcher.discovery.try_lock().is_ok(),
            "discovery mutex must be released while transport poll awaits"
        );
        release.notify_one();
        let (_, positions) = poll.await.unwrap().unwrap();
        assert!(positions.is_empty());

        let dir = tempdir().unwrap();
        let discovery = Arc::new(tokio::sync::Mutex::new(
            PositionDiscovery::new(
                transport,
                vec![PoolSubscription {
                    market_id: 0,
                    pool_address: pool,
                }],
                DiscoveryConfig::default(),
            )
            .unwrap(),
        ));
        let daemon = Arc::new(
            IndexerDaemon::new(base_config(dir.path()), None, None)
                .unwrap()
                .with_discovery(discovery.clone()),
        );
        let tick_daemon = daemon.clone();
        let tick = tokio::spawn(async move { tick_daemon.run_tick(1_700_000_010).await });
        entered.notified().await;
        assert!(
            discovery.try_lock().is_ok(),
            "daemon discovery mutex must be released while transport poll awaits"
        );
        release.notify_one();
        tick.await.unwrap().unwrap();
    }

    struct AbortableDiscoveryTransport {
        calls: AtomicUsize,
        entered: Arc<tokio::sync::Notify>,
        release: Arc<tokio::sync::Notify>,
    }

    impl AbortableDiscoveryTransport {
        async fn next_transactions(
            &self,
            address: &TonAddress,
        ) -> CoreResult<Vec<aegis_core::ton::rpc::TonTransaction>> {
            let call = self.calls.fetch_add(1, Ordering::SeqCst);
            if call == 0 {
                self.entered.notify_one();
                self.release.notified().await;
            }
            let lt = 100u64.saturating_mul(call as u64 + 1);
            Ok(vec![aegis_core::ton::rpc::TonTransaction {
                account: *address,
                lt,
                hash: format!("tx-{lt}"),
                now: 1_700_000_000,
                in_msg: None,
                out_msgs: Vec::new(),
                success: true,
                aborted: false,
            }])
        }
    }

    #[async_trait]
    impl TonRpcTransport for AbortableDiscoveryTransport {
        async fn run_get_method(
            &self,
            _address: &TonAddress,
            _method: &str,
            _stack: Vec<aegis_core::ton::stack::StackValue>,
        ) -> CoreResult<aegis_core::ton::stack::GetMethodResult> {
            Err(CoreError::RpcTransport("unused".to_string()))
        }

        async fn send_boc(
            &self,
            _boc: &[u8],
        ) -> CoreResult<aegis_core::ton::stack::SendBocResult> {
            Err(CoreError::RpcTransport("unused".to_string()))
        }

        async fn get_latest_transactions(
            &self,
            address: &TonAddress,
            _limit: usize,
        ) -> CoreResult<Vec<aegis_core::ton::rpc::TonTransaction>> {
            self.next_transactions(address).await
        }

        async fn get_transactions(
            &self,
            address: &TonAddress,
            _limit: usize,
            _after_lt: Option<u64>,
            _after_hash: Option<&str>,
        ) -> CoreResult<Vec<aegis_core::ton::rpc::TonTransaction>> {
            self.next_transactions(address).await
        }

        async fn get_transactions_before(
            &self,
            _address: &TonAddress,
            _limit: usize,
            _before_lt: u64,
            _before_hash: &str,
        ) -> CoreResult<Option<Vec<aegis_core::ton::rpc::TonTransaction>>> {
            Ok(None)
        }
    }

    #[tokio::test]
    async fn swapped_discovery_poll_survives_caller_abort_and_restores_real_transport() {
        let pool = TonAddress::new(0, [0x22u8; 32]);
        let entered = Arc::new(tokio::sync::Notify::new());
        let release = Arc::new(tokio::sync::Notify::new());
        let transport = Arc::new(AbortableDiscoveryTransport {
            calls: AtomicUsize::new(0),
            entered: entered.clone(),
            release: release.clone(),
        });
        let discovery = Arc::new(tokio::sync::Mutex::new(
            PositionDiscovery::new(
                transport.clone(),
                vec![PoolSubscription {
                    market_id: 0,
                    pool_address: pool,
                }],
                DiscoveryConfig::default(),
            )
            .unwrap(),
        ));
        let dir = tempdir().unwrap();
        let daemon = Arc::new(
            IndexerDaemon::new(base_config(dir.path()), None, None)
                .unwrap()
                .with_discovery(discovery),
        );

        let tick_daemon = daemon.clone();
        let tick = tokio::spawn(async move { tick_daemon.run_tick(1_700_000_000).await });
        entered.notified().await;
        assert_eq!(transport.calls.load(Ordering::SeqCst), 1);

        tick.abort();
        assert!(tick.await.unwrap_err().is_cancelled());

        // The caller future is gone; the owned poll task must still complete
        // and restore the real PositionDiscovery before releasing the gate.
        release.notify_one();

        daemon.run_tick(1_700_000_001).await.unwrap();
        assert_eq!(
            transport.calls.load(Ordering::SeqCst),
            2,
            "second poll must invoke the restored real transport, never the placeholder"
        );
        let snapshot = daemon.state_snapshot();
        let cursor = snapshot
            .discovery
            .cursors
            .get(&pool.to_raw_string())
            .expect("second poll should advance the real discovery cursor");
        assert_eq!(cursor.last_lt, 200);
    }

    struct SerializedDiscoveryTransport {
        calls: AtomicUsize,
        active: AtomicUsize,
        overlap: AtomicBool,
        entered: Arc<tokio::sync::Notify>,
        release: Vec<Arc<tokio::sync::Notify>>,
    }

    impl SerializedDiscoveryTransport {
        async fn next_transactions(
            &self,
            address: &TonAddress,
        ) -> CoreResult<Vec<aegis_core::ton::rpc::TonTransaction>> {
            let call = self.calls.fetch_add(1, Ordering::SeqCst);
            if self.active.fetch_add(1, Ordering::SeqCst) != 0 {
                self.overlap.store(true, Ordering::SeqCst);
            }
            self.entered.notify_one();
            if let Some(release) = self.release.get(call) {
                release.notified().await;
            }
            self.active.fetch_sub(1, Ordering::SeqCst);
            let lt = 100u64.saturating_mul(call as u64 + 1);
            Ok(vec![aegis_core::ton::rpc::TonTransaction {
                account: *address,
                lt,
                hash: format!("tx-{lt}"),
                now: 1_700_000_000,
                in_msg: None,
                out_msgs: Vec::new(),
                success: true,
                aborted: false,
            }])
        }
    }

    #[async_trait]
    impl TonRpcTransport for SerializedDiscoveryTransport {
        async fn run_get_method(
            &self,
            _address: &TonAddress,
            _method: &str,
            _stack: Vec<aegis_core::ton::stack::StackValue>,
        ) -> CoreResult<aegis_core::ton::stack::GetMethodResult> {
            Err(CoreError::RpcTransport("unused".to_string()))
        }

        async fn send_boc(
            &self,
            _boc: &[u8],
        ) -> CoreResult<aegis_core::ton::stack::SendBocResult> {
            Err(CoreError::RpcTransport("unused".to_string()))
        }

        async fn get_latest_transactions(
            &self,
            address: &TonAddress,
            _limit: usize,
        ) -> CoreResult<Vec<aegis_core::ton::rpc::TonTransaction>> {
            self.next_transactions(address).await
        }

        async fn get_transactions(
            &self,
            address: &TonAddress,
            _limit: usize,
            _after_lt: Option<u64>,
            _after_hash: Option<&str>,
        ) -> CoreResult<Vec<aegis_core::ton::rpc::TonTransaction>> {
            self.next_transactions(address).await
        }

        async fn get_transactions_before(
            &self,
            _address: &TonAddress,
            _limit: usize,
            _before_lt: u64,
            _before_hash: &str,
        ) -> CoreResult<Option<Vec<aegis_core::ton::rpc::TonTransaction>>> {
            Ok(None)
        }
    }

    #[tokio::test]
    async fn concurrent_swapped_discovery_polls_serialize_without_placeholder_use() {
        let pool = TonAddress::new(0, [0x33u8; 32]);
        let entered = Arc::new(tokio::sync::Notify::new());
        let release = vec![
            Arc::new(tokio::sync::Notify::new()),
            Arc::new(tokio::sync::Notify::new()),
        ];
        let transport = Arc::new(SerializedDiscoveryTransport {
            calls: AtomicUsize::new(0),
            active: AtomicUsize::new(0),
            overlap: AtomicBool::new(false),
            entered: entered.clone(),
            release: release.clone(),
        });
        let discovery = Arc::new(tokio::sync::Mutex::new(
            PositionDiscovery::new(
                transport.clone(),
                vec![PoolSubscription {
                    market_id: 0,
                    pool_address: pool,
                }],
                DiscoveryConfig::default(),
            )
            .unwrap(),
        ));
        let dir = tempdir().unwrap();
        let daemon = Arc::new(
            IndexerDaemon::new(base_config(dir.path()), None, None)
                .unwrap()
                .with_discovery(discovery),
        );

        let first_daemon = daemon.clone();
        let first = tokio::spawn(async move { first_daemon.run_tick(1_700_000_000).await });
        entered.notified().await;
        assert_eq!(transport.calls.load(Ordering::SeqCst), 1);

        let second_daemon = daemon.clone();
        let second = tokio::spawn(async move { second_daemon.run_tick(1_700_000_001).await });
        for _ in 0..16 {
            tokio::task::yield_now().await;
        }
        assert_eq!(
            transport.calls.load(Ordering::SeqCst),
            1,
            "second swapped poll must wait on the poll gate before touching discovery or transport"
        );

        release[0].notify_one();
        entered.notified().await;
        assert!(!transport.overlap.load(Ordering::SeqCst));

        release[1].notify_one();
        first.await.unwrap().unwrap();
        second.await.unwrap().unwrap();
        assert_eq!(transport.calls.load(Ordering::SeqCst), 2);
        assert!(!transport.overlap.load(Ordering::SeqCst));
    }

    #[tokio::test]
    async fn discovery_placeholder_transport_fails_closed_on_every_method() {
        let placeholder = DiscoveryPlaceholderTransport;
        let address = TonAddress::new(0, [0u8; 32]);
        assert!(matches!(
            placeholder.get_address_balance(&address).await,
            Err(CoreError::RpcTransport(_))
        ));
        assert!(matches!(
            placeholder.get_account_active(&address).await,
            Err(CoreError::RpcTransport(_))
        ));
        assert!(matches!(
            placeholder.get_transactions(&address, 1, None, None).await,
            Err(CoreError::RpcTransport(_))
        ));
        assert!(matches!(
            placeholder
                .get_transactions_before(&address, 1, 1, "hash")
                .await,
            Err(CoreError::RpcTransport(_))
        ));
        assert!(matches!(
            placeholder.get_latest_transactions(&address, 1).await,
            Err(CoreError::RpcTransport(_))
        ));
        assert!(matches!(
            placeholder
                .run_get_method(&address, "getX", Vec::new())
                .await,
            Err(CoreError::RpcTransport(_))
        ));
        assert!(matches!(
            placeholder.send_boc(&[]).await,
            Err(CoreError::RpcTransport(_))
        ));
    }
}
