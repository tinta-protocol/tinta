//! Aegis TON-PQ oracle relayer: multi-source aggregation, Oracle Merkle epoch
//! bundle construction, atomic commit-before-sign WOTS+C-256 signing when a
//! keystore is configured, unsigned bundle/payload-hash checkpointing otherwise,
//! injectable broadcasting and graceful shutdown.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fmt;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use aegis_core::address::{Hash32, TonAddress};
use aegis_core::alerts::{
    create_alert_dispatcher_from_env, AlertDispatcher, AlertEvent, AlertKind, AlertSeverity,
};
use aegis_core::checkpoint::{u128_serde, write_json_atomic, CheckpointStore};
use aegis_core::daemon::{log_error, log_info, log_warn, run_daemon_loop};
use aegis_core::env::{
    parse_boolean_env, parse_healthcheck_path_env, parse_integer_env,
    parse_non_negative_bigint_env, parse_ton_to_nano_env, parse_u64_env, parse_url_env,
    validate_path_env, EnvMap,
};
use aegis_core::error::{CoreError, CoreResult};
use aegis_core::http::{HttpTransport, UreqHttpTransport};
use aegis_core::signer_hook::{
    run_signer_hook, validate_signer_hook_file, DEFAULT_SIGNER_HOOK_TIMEOUT_MS,
    MAX_SIGNER_HOOK_STDERR_BYTES, MAX_SIGNER_HOOK_STDOUT_BYTES, MAX_SIGNER_HOOK_TIMEOUT_MS,
};
use aegis_core::ton::cell::Cell;
use aegis_core::keystore::{
    load_keystore, load_passphrase_file, sign_with_message_fields, signature_json_to_wots,
    validate_signer_slot, MessageFields, SecretVec, SignatureJson,
};
use aegis_core::math::WAD;
use aegis_core::oracle::aggregator::{
    aggregate_feed, verify_canonical_feed_coverage, verify_feed_coverage, AggregatedFeed,
    AggregatorOptions, PriceQuote, CANONICAL_FEED_IDS, FEED_ID_TON, FEED_ID_TSTON, FEED_ID_USDT,
};
use aegis_core::oracle::sources::{
    collapse_correlated_usdc_crosses, collect_quotes, is_inverted_usdt_symbol,
    is_usdc_quoted_inst_id, is_usdt_quoted_inst_id, is_usdt_quoted_symbol,
    normalize_coinbase_product_id, system_now_sec, AdapterOptions, BinanceAdapter,
    BinancePriceField, CoinbaseAdapter, DeDustAssetRef, DeDustSpotAdapter, DefiLlamaAdapter,
    KrakenAdapter, OkxAdapter, PriceSourceAdapter, ProductPriceAdapter, PythHermesAdapter,
    QuoteCurrency, StonFiSpotAdapter, TonstakersAdapter, DEFAULT_COINBASE_BASE_URL,
    DEFAULT_COINBASE_USDT_PRODUCT_ID, DEFAULT_DEFILLAMA_BASE_URL, DEFAULT_PYTH_TON_PRICE_ID,
    DEFAULT_PYTH_USDT_PRICE_ID,
};
use aegis_core::u256::mul_div_floor_u128;
use aegis_core::ton::payloads::{
    assert_oracle_epoch_timestamp_bounds, build_oracle_update_epoch,
    compute_oracle_epoch_payload_hash_with_inline_pools, min_oracle_update_gas,
    min_oracle_update_gas_with_pools, pack_address_list_cell, OracleEpochUpdateParams,
    QuorumSigEntry, ORACLE_POOL_PUSH_GAS,
};
use aegis_core::ton::registry::{resolve_registry_markets_selected, ProtocolRegistryClient};
use aegis_core::ton::wallet::validate_signed_wallet_external_boc_with_policy;
use aegis_core::ton::lite::{LiteClientPool, TonNetwork};
use aegis_core::ton::rpc::{
    build_ton_rpc_stack, parse_daemon_rpc_env, AegisTonRpc, BuiltTonRpcStack, TonRpcSource,
    TonRpcStackConfig, TonRpcTransport,
};
use aegis_core::ton::stack::StackValue;
use aegis_core::{
    fetch_wallet_seqno, hash_oracle_epoch_payload, hash_oracle_leaf, load_wallet_seed_file,
    parse_wallet_seed_text, OracleMerkleTree, OraclePriceLeaf, OracleProof, U256,
    WalletV4R2Signer, WALLET_V4R2_DEFAULT_SUBWALLET_ID,
};
use async_trait::async_trait;
use serde::{Deserialize, Serialize};

pub const DEFAULT_TON_ASSET: &str = "EQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAM9c";
pub const DEFAULT_USDT_ASSET: &str = "EQCxE6mUtQJKFnGfaROTKOt1lZbDiiX1kCixRv7Nw2Id_sDs";
pub const DEFAULT_TSTON_ASSET: &str = "EQC98_qAmNEptUtPc7W6xdHh_ZHrBUFpw5Ft_IzNU20QAJav";
/// Default TON value forwarded with `OP_ORACLE_UPDATE_EPOCH` (0.40 TON):
/// covers the on-chain floor for up to 3 WOTS signatures (3-of-5 quorum) plus
/// canonical registered/inline pool pushes (`25m` each) and a safety margin.
/// Unused value above reserve + fees is refunded on-chain via mode 128|2.
pub const DEFAULT_ORACLE_FORWARD_TON_AMOUNT_NANO: u128 = 400_000_000;
/// Additional gas/value margin added on top of the exact on-chain floor
/// `MIN_OP_GAS_ORACLE_BASE + sigCount * MIN_OP_GAS_WOTS_PER_SIG + poolPushCount * POOL_PUSH_GAS`.
pub const ORACLE_FORWARD_GAS_MARGIN_NANO: u128 = 30_000_000;
/// Canonical registered pool count on `OracleEpochVerifier` (Markets 0..2).
pub const DEFAULT_REGISTERED_POOL_COUNT: usize = 3;
/// Maximum on-chain oracle pool entries (`registeredCount + inlineCount <= 32`,
/// oracle_epoch.tolk:240).
pub const MAX_ORACLE_POOL_SLOTS: usize = 32;
/// Default registered-pool market-id scan bound (covers all 32 pool slots).
pub const DEFAULT_ORACLE_REGISTERED_POOL_SCAN_LIMIT: usize = 32;
/// Accepted bounds for `ORACLE_REGISTERED_POOL_SCAN_LIMIT`.
pub const MIN_ORACLE_REGISTERED_POOL_SCAN_LIMIT: usize = 3;
pub const MAX_ORACLE_REGISTERED_POOL_SCAN_LIMIT: usize = 256;

fn parse_registered_pool_scan_limit_env(env: &EnvMap) -> CoreResult<usize> {
    Ok(parse_u64_env(
        env,
        "ORACLE_REGISTERED_POOL_SCAN_LIMIT",
        DEFAULT_ORACLE_REGISTERED_POOL_SCAN_LIMIT as u64,
        MIN_ORACLE_REGISTERED_POOL_SCAN_LIMIT as u64,
        MAX_ORACLE_REGISTERED_POOL_SCAN_LIMIT as u64,
    )? as usize)
}

/// Safe upper bound for `ORACLE_VALID_UNTIL_SEC` / per-signer `validUntilSec`.
/// Rejects unbounded values at config load before they can overflow
/// `now + validUntilSec` (uint32) at signing time (W1A F-08), and is also
/// enforced on cosigner attestations against `now + MAX_ORACLE_VALID_UNTIL_SEC`
/// (F-09/F-13).
pub const MAX_ORACLE_VALID_UNTIL_SEC: u64 = 86_400;

/// `IsolatedPool` market `tMaxBw` (Markets 0..2) in seconds. Source freshness
/// defaults to half this window (30s) so signed epochs retain a safe margin
/// before the pool rejects them as stale (F-09).
pub const POOL_TMAX_BW_SEC: u64 = 60;
pub const DEFAULT_MAX_SOURCE_AGE_SEC: u64 = 30;
/// Source future-clock skew cap. Matches the `OracleEpochVerifier` `now + 5`
/// epoch timestamp bound so future-dated quotes can never be relayed past the
/// on-chain acceptance window (F-09/F-13).
pub const MAX_SOURCE_FUTURE_SKEW_SEC: u64 = 5;
pub const DEFAULT_MAX_FUTURE_SKEW_SEC: u64 = 5;

/// On-chain post-broadcast confirmation polling defaults (F-02).
pub const DEFAULT_ORACLE_CONFIRM_TIMEOUT_MS: u64 = 30_000;
pub const DEFAULT_ORACLE_CONFIRM_POLL_MS: u64 = 3_000;

/// Cross-cycle price-jump circuit breaker default (25% = 2500 bps, F-12).
/// `0` disables the breaker.
pub const DEFAULT_MAX_CYCLE_JUMP_BPS: u64 = 2_500;

/// Emit a leaf-budget warning when the active keystore slot has fewer than
/// this many leaves remaining (F-03).
pub const DEFAULT_LEAF_WARNING_THRESHOLD: u32 = 32;

/// DefiLlama canonical coin ids for the three Aegis price feeds (F-11).
pub const DEFILLAMA_TON_COIN_ID: &str = "coingecko:the-open-network";
pub const DEFILLAMA_USDT_COIN_ID: &str = "coingecko:tether";
pub const DEFILLAMA_TSTON_COIN_ID: &str = "coingecko:tonstakers";
pub const DEFAULT_KRAKEN_TON_PAIR: &str = "TONUSD";
pub const DEFAULT_COINBASE_TON_PRODUCT_ID: &str = "TON-USD";

/// Wallet v4r2 standard `send_mode` (PAY_GAS_SEPARATELY | IGNORE_ERRORS).
pub const WALLET_V4R2_ORACLE_SEND_MODE: u8 = 3;

/// Exact on-chain gas floor (0 extra pool pushes) plus safety margin required
/// for an oracle epoch update carrying `sig_count` WOTS signatures.
pub fn oracle_forward_required_nano(sig_count: usize) -> u128 {
    min_oracle_update_gas(sig_count).saturating_add(ORACLE_FORWARD_GAS_MARGIN_NANO)
}

/// Exact on-chain gas floor plus safety margin required for an oracle epoch
/// update carrying `sig_count` WOTS signatures and pushing to `pool_push_count`
/// (registered + inline) pools.
pub fn oracle_forward_required_nano_with_pools(sig_count: usize, pool_push_count: usize) -> u128 {
    min_oracle_update_gas_with_pools(sig_count, pool_push_count)
        .saturating_add(ORACLE_FORWARD_GAS_MARGIN_NANO)
}

/// Computes the contract push count: unique registered pool addresses plus
/// every inline pool entry (`registeredCount + inlineCount` in
/// `oracle_epoch.tolk`), with NO cross-list dedupe (F-08). When registered
/// pool addresses are unknown (`None`), falls back to
/// `registered_fallback_count`; `Some(&[])` means zero registered pools and
/// never falls back. Callers must remove registered addresses from inline
/// pools before packing/signing (see `resolve_effective_inline_pools`).
pub fn compute_pool_push_count(
    inline_pools: &[TonAddress],
    registered_pool_addresses: Option<&[TonAddress]>,
    registered_fallback_count: usize,
) -> usize {
    let registered_count = match registered_pool_addresses {
        Some(registered) => {
            let mut seen = BTreeSet::new();
            let mut count = 0usize;
            for pool in registered {
                if seen.insert(pool.to_raw_string()) {
                    count += 1;
                }
            }
            count
        }
        None => registered_fallback_count,
    };
    registered_count.saturating_add(inline_pools.len())
}

/// Rejects an oracle broadcast value below the on-chain gas floor + margin
/// (signature verification only; use `validate_oracle_forward_value_with_pools`
/// when pool pushes are active).
pub fn validate_oracle_forward_value(forward_ton_amount: u128, sig_count: usize) -> CoreResult<()> {
    validate_oracle_forward_value_with_pools(forward_ton_amount, sig_count, 0)
}

/// Rejects an oracle broadcast value below the full on-chain gas floor + margin
/// including `pool_push_count * POOL_PUSH_GAS` (`25m` nanoTON per pushed pool).
pub fn validate_oracle_forward_value_with_pools(
    forward_ton_amount: u128,
    sig_count: usize,
    pool_push_count: usize,
) -> CoreResult<()> {
    let required = oracle_forward_required_nano_with_pools(sig_count, pool_push_count);
    if forward_ton_amount < required {
        return Err(CoreError::Config(format!(
            "oracle broadcast value_nano {} is below gas floor {} nanoTON for {} signature(s) and {} pool push(es) (MIN_OP_GAS_ORACLE_BASE=60000000 + sigCount*60000000 + poolPushCount*{} + margin={})",
            forward_ton_amount,
            required,
            sig_count,
            pool_push_count,
            ORACLE_POOL_PUSH_GAS,
            ORACLE_FORWARD_GAS_MARGIN_NANO
        )));
    }
    Ok(())
}

// ============================================================================
// Configuration
// ============================================================================

#[derive(Clone)]
pub struct OracleRelayerConfig {
    pub checkpoint_path: PathBuf,
    pub poll_interval_ms: u64,
    pub max_consecutive_errors: u32,
    pub healthcheck_path: Option<PathBuf>,
    pub max_source_age_sec: u64,
    pub future_skew_sec: u64,
    pub source_timeout_ms: u64,
    pub min_sources: usize,
    /// Bounded `getRegisteredPool` scan limit parsed from
    /// `ORACLE_REGISTERED_POOL_SCAN_LIMIT` at config load (default 32).
    pub registered_pool_scan_limit: usize,
    /// Optional extra feed ids (>= 3). They are aggregated best-effort and
    /// never block canonical feeds 0..2 when degraded.
    pub extra_feed_ids: Vec<u16>,
    pub start_epoch_id: u64,
    pub pyth_base_url: String,
    pub pyth_api_key: Option<String>,
    pub pyth_ton_price_id: String,
    pub pyth_usdt_price_id: String,
    pub binance_base_url: String,
    pub binance_ton_symbol: String,
    pub binance_usdt_symbol: String,
    pub okx_base_url: String,
    pub okx_ton_inst_id: String,
    pub okx_usdt_inst_id: String,
    pub kraken_base_url: String,
    pub kraken_usdt_pair: String,
    pub kraken_ton_pair: String,
    pub coinbase_base_url: String,
    pub coinbase_usdt_product_id: String,
    pub coinbase_ton_product_id: String,
    pub defillama_base_url: String,
    pub stonfi_base_url: String,
    pub stonfi_ton_asset: String,
    pub stonfi_usdt_asset: String,
    pub stonfi_tston_asset: String,
    pub dedust_base_url: String,
    pub dedust_ton_usdt_pool: Option<String>,
    pub dedust_tston_ton_pool: Option<String>,
    pub tonstakers_base_url: String,
    pub keystore_path: Option<PathBuf>,
    pub keystore_slot: u8,
    pub passphrase_file: Option<PathBuf>,
    pub signer_id: u8,
    pub oracle_epoch_address: Option<TonAddress>,
    pub network_id: i32,
    pub valid_until_sec: u32,
    pub rpc_endpoint: Option<String>,
    pub rpc_api_key: Option<String>,
    pub ton_rpc_source: TonRpcSource,
    pub ton_network: TonNetwork,
    pub rpc_fallback_endpoints: Vec<String>,
    pub ton_liteserver_config_path: Option<PathBuf>,
    pub ton_adnl_max_connections: usize,
    pub ton_adnl_timeout_ms: u64,
    pub inline_pools: Vec<TonAddress>,
    pub protocol_registry_address: Option<TonAddress>,
    /// Operator-supplied wallet/KMS hook that wraps `OP_ORACLE_UPDATE_EPOCH`
    /// into a signed external-in message BOC (required for live broadcast
    /// unless a built-in wallet seed signer is configured).
    pub oracle_signer_hook_path: Option<PathBuf>,
    pub oracle_signer_hook_timeout_ms: u64,
    /// Built-in Wallet v4r2 signer seed file (`ORACLE_WALLET_SEED_FILE`,
    /// 0600-guarded hex/base64 32-byte seed). Mutually exclusive with
    /// `oracle_signer_hook_path` and `wallet_seed_env` (F-04).
    pub wallet_seed_file: Option<PathBuf>,
    /// Built-in Wallet v4r2 signer seed material resolved from
    /// `ORACLE_WALLET_SEED_ENV` (direct hex/base64 seed or env var name).
    /// Redacted from `Debug` output.
    pub wallet_seed_env: Option<String>,
    /// Wallet v4r2 subwallet id (`ORACLE_WALLET_SUBWALLET_ID`).
    pub wallet_subwallet_id: u32,
    /// TON value forwarded to the wallet/oracle-epoch internal message.
    pub forward_ton_amount: u128,
    /// Explicit dry-run opt-in (`ORACLE_DRY_RUN=true`). Without it,
    /// `ORACLE_EPOCH_ADDRESS` forces live broadcast and never silently falls
    /// back to `NoopBroadcaster` (F-05).
    pub dry_run: bool,
    /// Explicit opt-in to sign/burn WOTS+C leaves while broadcasting is
    /// disabled (`NoopBroadcaster`), `ORACLE_DRY_RUN_SIGN=true`; defaults to
    /// false so dry/unsigned runs never consume a leaf (W1A F-13).
    pub dry_run_sign: bool,
    /// On-chain post-broadcast confirmation timeout/poll (`ORACLE_CONFIRM_*`,
    /// F-02).
    pub confirm_timeout_ms: u64,
    pub confirm_poll_ms: u64,
    /// Cross-cycle price-jump circuit breaker in bps (`ORACLE_MAX_CYCLE_JUMP_BPS`,
    /// default 2500 = 25%; `0` disables, F-12).
    pub max_cycle_jump_bps: u64,
    /// Keystore leaf-budget warning threshold (`ORACLE_LEAF_WARNING_THRESHOLD`,
    /// F-03).
    pub leaf_warning_threshold: u32,
    /// Staging/testnet multi-signer quorum configured via
    /// `ORACLE_QUORUM_SIGNERS_JSON` (array of keystore/slot/id entries).
    pub quorum_signers: Vec<QuorumSignerConfig>,
    /// Directory of signed cosigner attestation JSON files for distributed
    /// 2-of-3 / 3-of-5 operators.
    pub cosigner_signatures_dir: Option<PathBuf>,
    /// Optional comma-separated 64-hex XMSS root allowlist for cosigner
    /// attestations (`ORACLE_COSIGNER_ALLOWED_ROOTS`).
    pub cosigner_allowed_roots: Vec<String>,
    /// Optional comma-separated 64-hex pkSeed allowlist for cosigner
    /// attestations (`ORACLE_COSIGNER_ALLOWED_PK_SEEDS`).
    pub cosigner_allowed_pk_seeds: Vec<String>,
    /// Minimum assembled signatures required before any live broadcast
    /// (default 2; fail-fast before broadcast).
    pub min_quorum_signatures: usize,
    /// Optional standalone OracleBundle JSON output path
    /// (`ORACLE_BUNDLE_OUT_PATH`) for indexers/liquidators that share storage.
    pub bundle_out_path: Option<PathBuf>,
}

impl OracleRelayerConfig {
    /// Single source of truth for live broadcast mode (F-05): any configured
    /// `ORACLE_EPOCH_ADDRESS` means live unless the operator explicitly opted
    /// into `ORACLE_DRY_RUN=true`. Default RPC source is ADNL, so live mode
    /// never depends on which transport spelling was selected, and config-time
    /// and runtime detection can never disagree.
    pub fn is_live_broadcast_enabled(&self) -> bool {
        self.oracle_epoch_address.is_some() && !self.dry_run
    }

    /// Bounded `getRegisteredPool` scan limit carried directly on this config.
    pub fn registered_pool_scan_limit(&self) -> usize {
        self.registered_pool_scan_limit
    }
}

#[derive(Clone, Debug)]
pub struct QuorumSignerConfig {
    pub keystore_path: PathBuf,
    pub keystore_slot: u8,
    pub signer_id: u8,
    pub passphrase_file: Option<PathBuf>,
    pub passphrase_env: Option<String>,
    pub network_id: Option<i32>,
    pub valid_until_sec: Option<u32>,
}

impl fmt::Debug for OracleRelayerConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OracleRelayerConfig")
            .field("checkpoint_path", &self.checkpoint_path)
            .field("poll_interval_ms", &self.poll_interval_ms)
            .field("min_sources", &self.min_sources)
            .field("start_epoch_id", &self.start_epoch_id)
            .field("keystore_path", &self.keystore_path)
            .field("oracle_epoch_address", &self.oracle_epoch_address)
            .field("protocol_registry_address", &self.protocol_registry_address)
            .field("ton_rpc_source", &self.ton_rpc_source)
            .field("ton_network", &self.ton_network)
            .field("rpc_fallback_endpoints", &self.rpc_fallback_endpoints)
            .field(
                "ton_liteserver_config_path",
                &self.ton_liteserver_config_path,
            )
            .field("ton_adnl_max_connections", &self.ton_adnl_max_connections)
            .field("ton_adnl_timeout_ms", &self.ton_adnl_timeout_ms)
            .field(
                "pyth_api_key",
                &self.pyth_api_key.as_ref().map(|_| "<redacted>"),
            )
            .field(
                "rpc_api_key",
                &self.rpc_api_key.as_ref().map(|_| "<redacted>"),
            )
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

fn validate_price_id(raw: &str, name: &str) -> CoreResult<String> {
    let trimmed = raw.trim().to_ascii_lowercase();
    let hexpart = trimmed.strip_prefix("0x").unwrap_or(&trimmed);
    if hexpart.len() != 64 || !hexpart.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(CoreError::Config(format!(
            "Environment variable {name} must be a 32-byte hex Pyth price id"
        )));
    }
    Ok(format!("0x{hexpart}"))
}

fn validate_ton_address_env(raw: &str, name: &str) -> CoreResult<String> {
    let addr = TonAddress::parse_basechain(raw.trim())
        .map_err(|e| CoreError::Config(format!("Environment variable {name}: {e}")))?;
    Ok(addr.to_friendly(true, false))
}

fn parse_hash32_allowlist_env(env: &EnvMap, name: &str) -> CoreResult<Vec<String>> {
    let raw = env
        .get(name)
        .map(|s| s.trim().to_string())
        .unwrap_or_default();
    if raw.is_empty() {
        return Ok(Vec::new());
    }
    let mut out: Vec<String> = Vec::new();
    for part in raw.split(',') {
        let trimmed = part.trim();
        if trimmed.is_empty() {
            continue;
        }
        let bytes = decode_hash32_hex(trimmed, name).map_err(|_| {
            CoreError::Config(format!("Environment variable {name} entries must be 64 hex characters"))
        })?;
        let normalized = hex::encode(bytes);
        if !out.contains(&normalized) {
            out.push(normalized);
        }
        if out.len() > 64 {
            return Err(CoreError::Config(format!(
                "Environment variable {name} exceeds 64 allowlist entries"
            )));
        }
    }
    Ok(out)
}

fn parse_extra_feed_ids_env(env: &EnvMap) -> CoreResult<Vec<u16>> {
    let raw = env
        .get("ORACLE_EXTRA_FEED_IDS")
        .map(|s| s.trim().to_string())
        .unwrap_or_default();
    if raw.is_empty() {
        return Ok(Vec::new());
    }
    let mut out = Vec::new();
    let mut seen = std::collections::BTreeSet::new();
    for part in raw.split(',') {
        let t = part.trim();
        if t.is_empty() {
            continue;
        }
        if !t.chars().all(|c| c.is_ascii_digit()) {
            return Err(CoreError::Config(
                "ORACLE_EXTRA_FEED_IDS must be comma-separated feed ids >= 3".to_string(),
            ));
        }
        let id: u32 = t.parse().map_err(|_| {
            CoreError::Config(
                "ORACLE_EXTRA_FEED_IDS contains an out-of-range feed id".to_string(),
            )
        })?;
        if !(3..=0xfffe).contains(&id) {
            return Err(CoreError::Config(
                "ORACLE_EXTRA_FEED_IDS entries must be in [3, 65534]".to_string(),
            ));
        }
        let id = id as u16;
        if !seen.insert(id) {
            return Err(CoreError::Config(format!(
                "ORACLE_EXTRA_FEED_IDS contains duplicate feed id {id}"
            )));
        }
        if out.len() >= 32 {
            return Err(CoreError::Config(
                "ORACLE_EXTRA_FEED_IDS exceeds max 32 entries".to_string(),
            ));
        }
        out.push(id);
    }
    Ok(out)
}

fn canonical_keystore_path(path: &std::path::Path) -> PathBuf {
    // Canonicalize existing paths to catch `./a`, symlink, and absolute alias
    // duplicates; fall back to the configured path when the file is absent so
    // exact duplicates are still rejected early during config validation.
    std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf())
}

fn parse_quorum_signers_env(env: &EnvMap) -> CoreResult<Vec<QuorumSignerConfig>> {
    let raw = env
        .get("ORACLE_QUORUM_SIGNERS_JSON")
        .map(|s| s.trim().to_string())
        .unwrap_or_default();
    if raw.is_empty() {
        return Ok(Vec::new());
    }
    if raw.len() > 32_768 {
        return Err(CoreError::Config(
            "ORACLE_QUORUM_SIGNERS_JSON exceeds max length 32768".to_string(),
        ));
    }
    let value: serde_json::Value = serde_json::from_str(&raw).map_err(|_| {
        CoreError::Config("ORACLE_QUORUM_SIGNERS_JSON must be valid JSON".to_string())
    })?;
    let arr = if let Some(a) = value.as_array() {
        a.clone()
    } else if let Some(a) = value.get("signers").and_then(|v| v.as_array()) {
        a.clone()
    } else {
        return Err(CoreError::Config(
            "ORACLE_QUORUM_SIGNERS_JSON must be a JSON array (or {signers:[...]})".to_string(),
        ));
    };
    if arr.is_empty() {
        return Err(CoreError::Config(
            "ORACLE_QUORUM_SIGNERS_JSON must contain at least one signer".to_string(),
        ));
    }
    if arr.len() > 32 {
        return Err(CoreError::Config(
            "ORACLE_QUORUM_SIGNERS_JSON exceeds max 32 signers".to_string(),
        ));
    }
    let get_str = |obj: &serde_json::Map<String, serde_json::Value>, keys: &[&str]| {
        keys.iter()
            .find_map(|k| obj.get(*k).and_then(|v| v.as_str()).map(|s| s.trim().to_string()))
            .filter(|s| !s.is_empty())
    };
    let get_u64 = |obj: &serde_json::Map<String, serde_json::Value>,
                   keys: &[&str],
                   label: &str,
                   min: u64,
                   max: u64|
     -> CoreResult<Option<u64>> {
        let Some(v) = keys.iter().find_map(|k| obj.get(*k)) else {
            return Ok(None);
        };
        let n = if let Some(n) = v.as_u64() {
            n
        } else if let Some(s) = v.as_str() {
            s.trim().parse::<u64>().map_err(|_| {
                CoreError::Config(format!(
                    "ORACLE_QUORUM_SIGNERS_JSON {label} must be an integer"
                ))
            })?
        } else {
            return Err(CoreError::Config(format!(
                "ORACLE_QUORUM_SIGNERS_JSON {label} must be an integer"
            )));
        };
        if n < min || n > max {
            return Err(CoreError::Config(format!(
                "ORACLE_QUORUM_SIGNERS_JSON {label} must be in [{min}, {max}]"
            )));
        }
        Ok(Some(n))
    };
    let mut out = Vec::with_capacity(arr.len());
    let mut seen_ids = std::collections::BTreeSet::new();
    let mut seen_keystore_slots: std::collections::BTreeSet<(PathBuf, u8)> =
        std::collections::BTreeSet::new();
    for (i, item) in arr.iter().enumerate() {
        let obj = item.as_object().ok_or_else(|| {
            CoreError::Config(format!(
                "ORACLE_QUORUM_SIGNERS_JSON[{i}] must be an object"
            ))
        })?;
        let ks_raw = get_str(obj, &["keystorePath", "keystore_path", "keystore"]).ok_or_else(
            || {
                CoreError::Config(format!(
                    "ORACLE_QUORUM_SIGNERS_JSON[{i}].keystorePath is required"
                ))
            },
        )?;
        let keystore_path = PathBuf::from(validate_path_env(
            &ks_raw,
            &format!("ORACLE_QUORUM_SIGNERS_JSON[{i}].keystorePath"),
        )?);
        let keystore_slot = get_u64(
            obj,
            &["slot", "keystoreSlot", "keystore_slot"],
            &format!("[{i}].slot"),
            0,
            3,
        )?
        .unwrap_or(0) as u8;
        let signer_id = get_u64(
            obj,
            &["signerId", "signer_id", "id"],
            &format!("[{i}].signerId"),
            0,
            255,
        )?
        .unwrap_or((i as u64) + 1) as u8;
        if !seen_ids.insert(signer_id) {
            return Err(CoreError::Config(format!(
                "ORACLE_QUORUM_SIGNERS_JSON duplicate signerId {signer_id}"
            )));
        }
        // W3A-D5: reject duplicate canonical (keystorePath, slot) entries so
        // two logical signers can never target the same WOTS leaf capacity.
        let keystore_slot_key = (canonical_keystore_path(&keystore_path), keystore_slot);
        if !seen_keystore_slots.insert(keystore_slot_key) {
            return Err(CoreError::Config(format!(
                "ORACLE_QUORUM_SIGNERS_JSON duplicate keystorePath+slot entry at index {i} (slot {keystore_slot})"
            )));
        }
        if obj.get("passphrase").is_some() || obj.get("aegisPassphrase").is_some() {
            return Err(CoreError::Config(
                "ORACLE_QUORUM_SIGNERS_JSON must not embed passphrases; use passphraseFile or passphraseEnv"
                    .to_string(),
            ));
        }
        let passphrase_file = match get_str(obj, &["passphraseFile", "passphrase_file"]) {
            Some(raw) => Some(PathBuf::from(validate_path_env(
                &raw,
                &format!("ORACLE_QUORUM_SIGNERS_JSON[{i}].passphraseFile"),
            )?)),
            None => None,
        };
        let passphrase_env = match get_str(obj, &["passphraseEnv", "passphrase_env"]) {
            Some(raw) => {
                if raw.len() > 128
                    || !raw
                        .chars()
                        .all(|c| c.is_ascii_alphanumeric() || c == '_')
                {
                    return Err(CoreError::Config(format!(
                        "ORACLE_QUORUM_SIGNERS_JSON[{i}].passphraseEnv is invalid"
                    )));
                }
                Some(raw)
            }
            None => None,
        };
        let network_id = if let Some(v) = ["networkId", "network_id"]
            .iter()
            .find_map(|k| obj.get(*k))
        {
            let signed = if let Some(n) = v.as_i64() {
                n
            } else if let Some(s) = v.as_str() {
                s.trim().parse::<i64>().map_err(|_| {
                    CoreError::Config(format!(
                        "ORACLE_QUORUM_SIGNERS_JSON[{i}].networkId must be int32"
                    ))
                })?
            } else {
                return Err(CoreError::Config(format!(
                    "ORACLE_QUORUM_SIGNERS_JSON[{i}].networkId must be int32"
                )));
            };
            if signed < i32::MIN as i64 || signed > i32::MAX as i64 {
                return Err(CoreError::Config(format!(
                    "ORACLE_QUORUM_SIGNERS_JSON[{i}].networkId must be int32"
                )));
            }
            Some(signed as i32)
        } else {
            None
        };
        let valid_until_sec = get_u64(
            obj,
            &["validUntilSec", "valid_until_sec"],
            &format!("[{i}].validUntilSec"),
            1,
            MAX_ORACLE_VALID_UNTIL_SEC,
        )?
        .map(|n| n as u32);
        out.push(QuorumSignerConfig {
            keystore_path,
            keystore_slot,
            signer_id,
            passphrase_file,
            passphrase_env,
            network_id,
            valid_until_sec,
        });
    }
    Ok(out)
}

fn optional_basechain_env(env: &EnvMap, name: &str) -> CoreResult<Option<String>> {
    let raw = env
        .get(name)
        .map(|s| s.trim().to_string())
        .unwrap_or_default();
    if raw.is_empty() {
        return Ok(None);
    }
    validate_ton_address_env(&raw, name).map(Some)
}

/// Resolves `ORACLE_WALLET_SEED_ENV`: accepts a direct 32-byte hex/base64
/// seed value, or (for secret-manager indirection) the name of another set
/// environment variable containing the seed.
fn resolve_wallet_seed_env(env: &EnvMap, name: &str) -> CoreResult<Option<String>> {
    let raw = match env.get(name) {
        Some(v) => v.trim(),
        None => return Ok(None),
    };
    if raw.is_empty() {
        return Ok(None);
    }
    if raw.len() > 4096 {
        return Err(CoreError::Config(format!(
            "Environment variable {name} exceeds max length"
        )));
    }
    if parse_wallet_seed_text(raw).is_ok() {
        return Ok(Some(raw.to_string()));
    }
    if let Some(inner) = env.get(raw) {
        let inner_trimmed = inner.trim();
        if !inner_trimmed.is_empty()
            && inner_trimmed.len() <= 4096
            && parse_wallet_seed_text(inner_trimmed).is_ok()
        {
            return Ok(Some(inner_trimmed.to_string()));
        }
    }
    Err(CoreError::Config(format!(
        "Environment variable {name} must contain a 32-byte wallet seed (64 hex chars or base64) or the name of a set environment variable containing one"
    )))
}

pub fn load_oracle_relayer_config(env: &EnvMap) -> CoreResult<OracleRelayerConfig> {
    let checkpoint_raw = env
        .get("CHECKPOINT_PATH")
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .or_else(|| {
            env.get("ORACLE_CHECKPOINT_PATH")
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
        })
        .unwrap_or_else(|| "./data/oracle-state.json".to_string());
    let checkpoint_path = PathBuf::from(validate_path_env(
        &checkpoint_raw,
        "CHECKPOINT_PATH",
    )?);
    let healthcheck_path = parse_healthcheck_path_env(env)?.map(PathBuf::from);
    let poll_interval_ms =
        parse_poll_interval(env, "ORACLE_POLL_INTERVAL_MS", "POLL_INTERVAL_MS", 30_000)?;
    let max_consecutive_errors = parse_u64_env(env, "MAX_CONSECUTIVE_ERRORS", 10, 1, 1_000)? as u32;
    let max_source_age_sec = parse_u64_env(
        env,
        "MAX_SOURCE_AGE_SEC",
        DEFAULT_MAX_SOURCE_AGE_SEC,
        1,
        POOL_TMAX_BW_SEC,
    )?;
    let future_skew_sec = parse_u64_env(
        env,
        "SOURCE_FUTURE_SKEW_SEC",
        DEFAULT_MAX_FUTURE_SKEW_SEC,
        0,
        MAX_SOURCE_FUTURE_SKEW_SEC,
    )?;
    let source_timeout_ms = parse_u64_env(env, "SOURCE_TIMEOUT_MS", 5_000, 100, 120_000)?;
    // H-8 hardened default: 3 sources. Explicit 2 is allowed (strict
    // pair-divergence rejection); single-source MIN_SOURCES=1 is forbidden
    // for signing/broadcasting (AUD2-L2).
    let min_sources = parse_u64_env(env, "MIN_SOURCES", 3, 2, 32)? as usize;
    let extra_feed_ids = parse_extra_feed_ids_env(env)?;
    if !extra_feed_ids.is_empty() {
        return Err(CoreError::Config(
            "ORACLE_EXTRA_FEED_IDS is not supported by aegis-oracle-relayer: extra feeds beyond canonical 0..2 are disabled (remove ORACLE_EXTRA_FEED_IDS)"
                .to_string(),
        ));
    }
    let start_epoch_raw = parse_non_negative_bigint_env(env, "ORACLE_START_EPOCH_ID", 1)?;
    if start_epoch_raw == 0 || start_epoch_raw > u64::MAX as u128 {
        return Err(CoreError::Config(
            "ORACLE_START_EPOCH_ID must be in 1..=u64::MAX".to_string(),
        ));
    }
    let start_epoch_id = start_epoch_raw as u64;

    let pyth_api_key = env
        .get("PYTH_HERMES_API_KEY")
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    if let Some(k) = &pyth_api_key {
        if k.len() > 512 || k.chars().any(|c| c == '\r' || c == '\n' || c == '\0') {
            return Err(CoreError::Config(
                "PYTH_HERMES_API_KEY is invalid".to_string(),
            ));
        }
    }
    let pyth_ton_price_id = validate_price_id(
        env.get("PYTH_TON_PRICE_ID")
            .map(|s| s.as_str())
            .filter(|s| !s.trim().is_empty())
            .unwrap_or(DEFAULT_PYTH_TON_PRICE_ID),
        "PYTH_TON_PRICE_ID",
    )?;
    let pyth_usdt_price_id = validate_price_id(
        env.get("PYTH_USDT_PRICE_ID")
            .map(|s| s.as_str())
            .filter(|s| !s.trim().is_empty())
            .unwrap_or(DEFAULT_PYTH_USDT_PRICE_ID),
        "PYTH_USDT_PRICE_ID",
    )?;

    let stonfi_ton_asset = validate_ton_address_env(
        env.get("STONFI_TON_ASSET")
            .map(|s| s.as_str())
            .filter(|s| !s.trim().is_empty())
            .unwrap_or(DEFAULT_TON_ASSET),
        "STONFI_TON_ASSET",
    )?;
    let stonfi_usdt_asset = validate_ton_address_env(
        env.get("STONFI_USDT_ASSET")
            .map(|s| s.as_str())
            .filter(|s| !s.trim().is_empty())
            .unwrap_or(DEFAULT_USDT_ASSET),
        "STONFI_USDT_ASSET",
    )?;
    let stonfi_tston_asset = validate_ton_address_env(
        env.get("STONFI_TSTON_ASSET")
            .map(|s| s.as_str())
            .filter(|s| !s.trim().is_empty())
            .unwrap_or(DEFAULT_TSTON_ASSET),
        "STONFI_TSTON_ASSET",
    )?;
    let dedust_ton_usdt_pool = optional_basechain_env(env, "DEDUST_TON_USDT_POOL")?;
    let dedust_tston_ton_pool = optional_basechain_env(env, "DEDUST_TSTON_TON_POOL")?;

    // Optional stateful signer configuration.
    let keystore_path = match env
        .get("ORACLE_KEYSTORE_PATH")
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
    {
        Some(raw) => Some(PathBuf::from(validate_path_env(
            &raw,
            "ORACLE_KEYSTORE_PATH",
        )?)),
        None => None,
    };
    let keystore_slot = parse_u64_env(env, "ORACLE_KEYSTORE_SLOT", 0, 0, 3)? as u8;
    let passphrase_file = match env
        .get("ORACLE_KEYSTORE_PASSPHRASE_FILE")
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
    {
        Some(raw) => Some(PathBuf::from(validate_path_env(
            &raw,
            "ORACLE_KEYSTORE_PASSPHRASE_FILE",
        )?)),
        None => None,
    };
    let signer_id = parse_u64_env(env, "ORACLE_SIGNER_ID", 1, 0, 255)? as u8;
    let quorum_signers = parse_quorum_signers_env(env)?;
    let min_quorum_signatures =
        parse_u64_env(env, "ORACLE_MIN_QUORUM_SIGNATURES", 2, 1, 32)? as usize;
    let registered_pool_scan_limit = parse_registered_pool_scan_limit_env(env)?;
    let cosigner_signatures_dir = match env
        .get("ORACLE_COSIGNER_SIGNATURES_DIR")
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
    {
        Some(raw) => Some(PathBuf::from(validate_path_env(
            &raw,
            "ORACLE_COSIGNER_SIGNATURES_DIR",
        )?)),
        None => None,
    };
    let cosigner_allowed_roots =
        parse_hash32_allowlist_env(env, "ORACLE_COSIGNER_ALLOWED_ROOTS")?;
    let cosigner_allowed_pk_seeds =
        parse_hash32_allowlist_env(env, "ORACLE_COSIGNER_ALLOWED_PK_SEEDS")?;
    let bundle_out_path = match env
        .get("ORACLE_BUNDLE_OUT_PATH")
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
    {
        Some(raw) => Some(PathBuf::from(validate_path_env(
            &raw,
            "ORACLE_BUNDLE_OUT_PATH",
        )?)),
        None => None,
    };
    let oracle_epoch_address = match optional_basechain_env(env, "ORACLE_EPOCH_ADDRESS")? {
        Some(s) => Some(TonAddress::parse_basechain(&s)?),
        None => None,
    };
    let dry_run = parse_boolean_env(env, "ORACLE_DRY_RUN", false)?;
    let confirm_timeout_ms = parse_u64_env(
        env,
        "ORACLE_CONFIRM_TIMEOUT_MS",
        DEFAULT_ORACLE_CONFIRM_TIMEOUT_MS,
        1,
        3_600_000,
    )?;
    let confirm_poll_ms = parse_u64_env(
        env,
        "ORACLE_CONFIRM_POLL_MS",
        DEFAULT_ORACLE_CONFIRM_POLL_MS,
        1,
        3_600_000,
    )?;
    let max_cycle_jump_bps = parse_u64_env(
        env,
        "ORACLE_MAX_CYCLE_JUMP_BPS",
        DEFAULT_MAX_CYCLE_JUMP_BPS,
        0,
        1_000_000,
    )?;
    let leaf_warning_threshold = parse_u64_env(
        env,
        "ORACLE_LEAF_WARNING_THRESHOLD",
        DEFAULT_LEAF_WARNING_THRESHOLD as u64,
        1,
        1_000_000,
    )? as u32;
    // Fail closed before any network/disk activity when no operating mode is
    // configured: live epoch target, explicit dry-run, or bundle output (F-05).
    if oracle_epoch_address.is_none() && !dry_run && bundle_out_path.is_none() {
        return Err(CoreError::Config(
            "no oracle relayer operating mode configured: set ORACLE_EPOCH_ADDRESS for live broadcast (requires RPC + signer), ORACLE_DRY_RUN=true for dry-run, or ORACLE_BUNDLE_OUT_PATH for unsigned bundle output"
                .to_string(),
        ));
    }
    let protocol_registry_address =
        match optional_basechain_env(env, "PROTOCOL_REGISTRY_ADDRESS")? {
            Some(s) => Some(TonAddress::parse_basechain(&s)?),
            None => None,
        };
    let oracle_network_id_raw = env
        .get("ORACLE_NETWORK_ID")
        .map(|s| s.trim())
        .unwrap_or("");
    let ton_network_raw = env.get("TON_NETWORK").map(|s| s.trim()).unwrap_or("");
    let network_id = if !oracle_network_id_raw.is_empty() {
        parse_integer_env(
            env,
            "ORACLE_NETWORK_ID",
            -239,
            i32::MIN as i64,
            i32::MAX as i64,
        )? as i32
    } else if !ton_network_raw.is_empty() {
        TonNetwork::parse(ton_network_raw)?.network_id()
    } else {
        -239
    };
    let valid_until_sec = parse_u64_env(
        env,
        "ORACLE_VALID_UNTIL_SEC",
        300,
        1,
        MAX_ORACLE_VALID_UNTIL_SEC,
    )? as u32;

    if keystore_path.is_some() {
        if oracle_epoch_address.is_none() {
            return Err(CoreError::Config(
                "ORACLE_EPOCH_ADDRESS is required when ORACLE_KEYSTORE_PATH is configured"
                    .to_string(),
            ));
        }
        let env_pass = env
            .get("AEGIS_PASSPHRASE")
            .map(|s| !s.is_empty())
            .unwrap_or(false);
        if passphrase_file.is_none() && !env_pass {
            return Err(CoreError::Config(
                "keystore configured but no passphrase source (ORACLE_KEYSTORE_PASSPHRASE_FILE or AEGIS_PASSPHRASE)"
                    .to_string(),
            ));
        }
    }
    if !quorum_signers.is_empty() {
        if oracle_epoch_address.is_none() {
            return Err(CoreError::Config(
                "ORACLE_EPOCH_ADDRESS is required when ORACLE_QUORUM_SIGNERS_JSON is configured"
                    .to_string(),
            ));
        }
        for signer in &quorum_signers {
            if let Some(signer_network_id) = signer.network_id {
                if signer_network_id != network_id {
                    return Err(CoreError::Config(format!(
                        "ORACLE_QUORUM_SIGNERS_JSON signer {} networkId {} conflicts with effective oracle network_id {}",
                        signer.signer_id, signer_network_id, network_id
                    )));
                }
            }
        }
        let global_env_pass = env
            .get("AEGIS_PASSPHRASE")
            .map(|s| !s.is_empty())
            .unwrap_or(false);
        for signer in &quorum_signers {
            let per_env = signer
                .passphrase_env
                .as_ref()
                .map(|name| {
                    env.get(name)
                        .map(|v| !v.is_empty())
                        .unwrap_or(false)
                })
                .unwrap_or(false);
            if signer.passphrase_file.is_none()
                && !per_env
                && passphrase_file.is_none()
                && !global_env_pass
            {
                return Err(CoreError::Config(format!(
                    "ORACLE_QUORUM_SIGNERS_JSON signer {} has no passphrase source (passphraseFile/passphraseEnv or ORACLE_KEYSTORE_PASSPHRASE_FILE/AEGIS_PASSPHRASE)",
                    signer.signer_id
                )));
            }
        }
    }

    let rpc_endpoint_raw = env
        .get("RPC_ENDPOINT")
        .map(|s| s.trim())
        .unwrap_or("");
    let explicit_adnl_env = env
        .get("TON_RPC_SOURCE")
        .map(|s| s.trim().eq_ignore_ascii_case("adnl"))
        .unwrap_or(false);
    if !explicit_adnl_env
        && protocol_registry_address.is_some()
        && rpc_endpoint_raw.is_empty()
    {
        return Err(CoreError::Config(
            "PROTOCOL_REGISTRY_ADDRESS requires RPC_ENDPOINT".to_string(),
        ));
    }
    let parsed_rpc_env = parse_daemon_rpc_env(env, Some(network_id))?;
    let rpc_endpoint = parsed_rpc_env.rpc_endpoint.clone();
    let rpc_api_key = parsed_rpc_env.rpc_api_key.clone();
    let rpc_fallback_endpoints = parsed_rpc_env.rpc_fallback_endpoints.clone();
    let rpc_stack_cfg = parsed_rpc_env.stack_config;

    let oracle_signer_hook_path = match env
        .get("ORACLE_SIGNER_HOOK_PATH")
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
    {
        Some(raw) => Some(PathBuf::from(validate_path_env(
            &raw,
            "ORACLE_SIGNER_HOOK_PATH",
        )?)),
        None => None,
    };
    let oracle_signer_hook_timeout_ms = parse_u64_env(
        env,
        "ORACLE_SIGNER_HOOK_TIMEOUT_MS",
        DEFAULT_SIGNER_HOOK_TIMEOUT_MS,
        100,
        MAX_SIGNER_HOOK_TIMEOUT_MS,
    )?;
    let wallet_seed_file = match env
        .get("ORACLE_WALLET_SEED_FILE")
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
    {
        Some(raw) => Some(PathBuf::from(validate_path_env(
            &raw,
            "ORACLE_WALLET_SEED_FILE",
        )?)),
        None => None,
    };
    let wallet_seed_env = resolve_wallet_seed_env(env, "ORACLE_WALLET_SEED_ENV")?;
    let wallet_subwallet_id = parse_u64_env(
        env,
        "ORACLE_WALLET_SUBWALLET_ID",
        WALLET_V4R2_DEFAULT_SUBWALLET_ID as u64,
        0,
        u32::MAX as u64,
    )? as u32;
    let built_in_wallet_configured = wallet_seed_file.is_some() || wallet_seed_env.is_some();
    if built_in_wallet_configured && oracle_signer_hook_path.is_some() {
        return Err(CoreError::Config(
            "ORACLE_SIGNER_HOOK_PATH conflicts with built-in wallet signer configuration (ORACLE_WALLET_SEED_FILE / ORACLE_WALLET_SEED_ENV); configure exactly one signer backend"
                .to_string(),
        ));
    }
    if wallet_seed_file.is_some() && wallet_seed_env.is_some() {
        return Err(CoreError::Config(
            "ORACLE_WALLET_SEED_FILE and ORACLE_WALLET_SEED_ENV are mutually exclusive; configure exactly one built-in wallet seed source"
                .to_string(),
        ));
    }
    let forward_ton_amount = parse_ton_to_nano_env(
        env,
        "ORACLE_FORWARD_TON_AMOUNT_TON",
        "0.40",
    )?;
    let dry_run_sign = parse_boolean_env(env, "ORACLE_DRY_RUN_SIGN", false)?;

    let mut inline_pools = Vec::new();
    if let Some(raw) = env.get("ORACLE_INLINE_POOLS") {
        let mut raw_entries = 0usize;
        for part in raw.split(',') {
            let p = part.trim();
            if p.is_empty() {
                continue;
            }
            raw_entries += 1;
            if raw_entries > 32 {
                return Err(CoreError::Config(
                    "ORACLE_INLINE_POOLS exceeds max 32 entries".to_string(),
                ));
            }
            let parsed = TonAddress::parse_basechain(p)?;
            if !inline_pools
                .iter()
                .any(|existing: &TonAddress| existing.to_raw_string() == parsed.to_raw_string())
            {
                inline_pools.push(parsed);
            }
        }
    }

    // Live broadcast (`ORACLE_EPOCH_ADDRESS` without explicit `ORACLE_DRY_RUN=true`)
    // MUST use a real external-in signer backend (built-in Wallet v4r2 seed or
    // operator hook); fail fast at startup otherwise (F-04/F-05).
    let live_broadcast_enabled = oracle_epoch_address.is_some() && !dry_run;
    if live_broadcast_enabled {
        if !built_in_wallet_configured && oracle_signer_hook_path.is_none() {
            return Err(CoreError::Config(
                "live oracle broadcasting (ORACLE_EPOCH_ADDRESS) requires ORACLE_SIGNER_HOOK_PATH or a built-in WalletV4R2 seed (ORACLE_WALLET_SEED_FILE / ORACLE_WALLET_SEED_ENV)"
                    .to_string(),
            ));
        }
        if let Some(hook) = &oracle_signer_hook_path {
            validate_signer_hook_file(hook, "ORACLE_SIGNER_HOOK_PATH")?;
        }
        if cosigner_signatures_dir.is_some() && cosigner_allowed_roots.is_empty() {
            return Err(CoreError::Config(
                "ORACLE_COSIGNER_SIGNATURES_DIR in live broadcast mode requires ORACLE_COSIGNER_ALLOWED_ROOTS (XMMS root allowlist; ORACLE_COSIGNER_ALLOWED_PK_SEEDS alone is rejected because pkSeed is public and can be reused with an attacker-controlled master seed to spoof a different root)"
                    .to_string(),
            ));
        }
    } else if let Some(hook) = &oracle_signer_hook_path {
        validate_signer_hook_file(hook, "ORACLE_SIGNER_HOOK_PATH")?;
    }
    validate_oracle_forward_value_with_pools(
        forward_ton_amount,
        min_quorum_signatures,
        compute_pool_push_count(&inline_pools, None, DEFAULT_REGISTERED_POOL_COUNT),
    )?;

    aegis_core::alerts::validate_alert_env(env)?;

    Ok(OracleRelayerConfig {
        checkpoint_path,
        poll_interval_ms,
        max_consecutive_errors,
        healthcheck_path,
        max_source_age_sec,
        future_skew_sec,
        source_timeout_ms,
        min_sources,
        registered_pool_scan_limit,
        extra_feed_ids,
        start_epoch_id,
        pyth_base_url: parse_url_env(
            env,
            "PYTH_HERMES_URL",
            Some("https://hermes.pyth.network"),
            true,
        )?,
        pyth_api_key,
        pyth_ton_price_id,
        pyth_usdt_price_id,
        binance_base_url: parse_url_env(
            env,
            "BINANCE_BASE_URL",
            Some("https://api.binance.com"),
            true,
        )?,
        binance_ton_symbol: env
            .get("BINANCE_TON_SYMBOL")
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "GRAMUSDT".to_string()),
        binance_usdt_symbol: env
            .get("BINANCE_USDT_SYMBOL")
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "USDCUSDT".to_string()),
        okx_base_url: parse_url_env(env, "OKX_BASE_URL", Some("https://www.okx.com"), true)?,
        okx_ton_inst_id: env
            .get("OKX_TON_INST_ID")
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "GRAM-USDT".to_string()),
        okx_usdt_inst_id: env
            .get("OKX_USDT_INST_ID")
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "USDT-USDC".to_string()),
        kraken_base_url: parse_url_env(
            env,
            "KRAKEN_BASE_URL",
            Some("https://api.kraken.com"),
            true,
        )?,
        kraken_usdt_pair: env
            .get("KRAKEN_USDT_PAIR")
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "USDTUSD".to_string()),
        kraken_ton_pair: env
            .get("KRAKEN_TON_PAIR")
            .map(|s| s.trim().to_ascii_uppercase())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| DEFAULT_KRAKEN_TON_PAIR.to_string()),
        coinbase_base_url: parse_url_env(
            env,
            "COINBASE_BASE_URL",
            Some(DEFAULT_COINBASE_BASE_URL),
            true,
        )?,
        coinbase_usdt_product_id: normalize_coinbase_product_id(
            env.get("COINBASE_USDT_PRODUCT_ID")
                .map(|s| s.as_str())
                .filter(|s| !s.trim().is_empty())
                .unwrap_or(DEFAULT_COINBASE_USDT_PRODUCT_ID),
        )
        .map_err(|e| CoreError::Config(format!("COINBASE_USDT_PRODUCT_ID: {e}")))?,
        coinbase_ton_product_id: normalize_coinbase_product_id(
            env.get("COINBASE_TON_PRODUCT_ID")
                .map(|s| s.as_str())
                .filter(|s| !s.trim().is_empty())
                .unwrap_or(DEFAULT_COINBASE_TON_PRODUCT_ID),
        )
        .map_err(|e| CoreError::Config(format!("COINBASE_TON_PRODUCT_ID: {e}")))?,
        defillama_base_url: parse_url_env(
            env,
            "DEFILLAMA_BASE_URL",
            Some(DEFAULT_DEFILLAMA_BASE_URL),
            true,
        )?,
        stonfi_base_url: parse_url_env(env, "STONFI_BASE_URL", Some("https://api.ston.fi"), true)?,
        stonfi_ton_asset,
        stonfi_usdt_asset,
        stonfi_tston_asset,
        dedust_base_url: parse_url_env(
            env,
            "DEDUST_BASE_URL",
            Some("https://api.dedust.io"),
            true,
        )?,
        dedust_ton_usdt_pool,
        dedust_tston_ton_pool,
        tonstakers_base_url: parse_url_env(
            env,
            "TONSTAKERS_BASE_URL",
            Some("https://api.tonstakers.com"),
            true,
        )?,
        keystore_path,
        keystore_slot,
        passphrase_file,
        signer_id,
        oracle_epoch_address,
        network_id,
        valid_until_sec,
        rpc_endpoint,
        rpc_api_key,
        ton_rpc_source: rpc_stack_cfg.source,
        ton_network: rpc_stack_cfg.network,
        rpc_fallback_endpoints,
        ton_liteserver_config_path: rpc_stack_cfg.liteserver_config_path,
        ton_adnl_max_connections: rpc_stack_cfg.adnl_max_connections,
        ton_adnl_timeout_ms: rpc_stack_cfg.adnl_timeout_ms,
        inline_pools,
        protocol_registry_address,
        oracle_signer_hook_path,
        oracle_signer_hook_timeout_ms,
        wallet_seed_file,
        wallet_seed_env,
        wallet_subwallet_id,
        forward_ton_amount,
        dry_run,
        dry_run_sign,
        confirm_timeout_ms,
        confirm_poll_ms,
        max_cycle_jump_bps,
        leaf_warning_threshold,
        quorum_signers,
        cosigner_signatures_dir,
        cosigner_allowed_roots,
        cosigner_allowed_pk_seeds,
        min_quorum_signatures,
        bundle_out_path,
    })
}

// ============================================================================
// Adapter factory
// ============================================================================

fn common_opts(
    source_id: &str,
    config: &OracleRelayerConfig,
    now_ts: Option<u64>,
) -> AdapterOptions {
    let mut opts = AdapterOptions::new(source_id)
        .with_timeout_ms(config.source_timeout_ms)
        .with_max_age_sec(config.max_source_age_sec)
        .with_future_skew_sec(config.future_skew_sec);
    if let Some(ts) = now_ts {
        opts = opts.with_now_ts(ts);
    }
    opts
}

/// Builds the production 3-feed adapter map (live 2026 feed set, F-11):
/// feed 0 TON/USD: Pyth, Binance, OKX, STON.fi, Kraken TONUSD,
///   Coinbase TON-USD, DefiLlama coingecko:the-open-network (+ optional DeDust)
/// feed 1 USDT/USD: Pyth, Binance USDC/USDT, OKX USDT/USDC, Kraken USDT/USD,
///   Coinbase USDT-USD, DefiLlama coingecko:tether (4 independent true-USD
///   anchors + 2 USDC crosses)
/// feed 2 tsTON/USD: Tonstakers × Pyth/Binance/OKX/Kraken/Coinbase TON,
///   STON.fi tsTON/USDT, DefiLlama coingecko:tonstakers (+ optional DeDust)
pub fn create_oracle_feed_adapters(
    config: &OracleRelayerConfig,
    http: Arc<dyn HttpTransport>,
    now_ts: Option<u64>,
) -> CoreResult<HashMap<u16, Vec<Arc<dyn PriceSourceAdapter>>>> {
    let pyth_ton: Arc<dyn PriceSourceAdapter> = Arc::new(PythHermesAdapter::new(
        http.clone(),
        common_opts("pyth-ton-usd", config, now_ts),
        &config.pyth_ton_price_id,
        Some(&config.pyth_base_url),
        config.pyth_api_key.clone(),
    )?);
    let binance_ton: Arc<dyn PriceSourceAdapter> = Arc::new(
        BinanceAdapter::new(
            http.clone(),
            common_opts("binance-ton-usd", config, now_ts),
            &config.binance_ton_symbol,
            Some(&config.binance_base_url),
            BinancePriceField::LastPrice,
        )?
        .with_quote_currency(if is_usdt_quoted_symbol(&config.binance_ton_symbol) {
            QuoteCurrency::Usdt
        } else {
            QuoteCurrency::Usd
        }),
    );
    let okx_ton: Arc<dyn PriceSourceAdapter> = Arc::new(
        OkxAdapter::new(
            http.clone(),
            common_opts("okx-ton-usd", config, now_ts),
            &config.okx_ton_inst_id,
            Some(&config.okx_base_url),
        )?
        .with_quote_currency(if is_usdt_quoted_inst_id(&config.okx_ton_inst_id) {
            QuoteCurrency::Usdt
        } else {
            QuoteCurrency::Usd
        }),
    );
    let stonfi_ton: Arc<dyn PriceSourceAdapter> = Arc::new(
        StonFiSpotAdapter::new(
            http.clone(),
            common_opts("stonfi-ton-usd", config, now_ts),
            &config.stonfi_ton_asset,
            &config.stonfi_usdt_asset,
            9,
            6,
            None,
            Some(&config.stonfi_base_url),
        )?
        .with_quote_currency(QuoteCurrency::Usdt),
    );
    let kraken_ton: Arc<dyn PriceSourceAdapter> = Arc::new(KrakenAdapter::new(
        http.clone(),
        common_opts("kraken-ton-usd", config, now_ts),
        &config.kraken_ton_pair,
        Some(&config.kraken_base_url),
    )?);
    let coinbase_ton: Arc<dyn PriceSourceAdapter> = Arc::new(CoinbaseAdapter::new(
        http.clone(),
        common_opts("coinbase-ton-usd", config, now_ts),
        &config.coinbase_ton_product_id,
        Some(&config.coinbase_base_url),
    )?);
    let defillama_ton: Arc<dyn PriceSourceAdapter> = Arc::new(DefiLlamaAdapter::new(
        http.clone(),
        common_opts("defillama-ton-usd", config, now_ts),
        DEFILLAMA_TON_COIN_ID,
        Some(&config.defillama_base_url),
    )?);

    let mut ton_adapters: Vec<Arc<dyn PriceSourceAdapter>> = vec![
        pyth_ton.clone(),
        binance_ton.clone(),
        okx_ton.clone(),
        stonfi_ton,
        kraken_ton.clone(),
        coinbase_ton.clone(),
        defillama_ton,
    ];
    if let Some(pool) = &config.dedust_ton_usdt_pool {
        ton_adapters.push(Arc::new(
            DeDustSpotAdapter::new(
                http.clone(),
                common_opts("dedust-ton-usd", config, now_ts),
                DeDustAssetRef::Native,
                DeDustAssetRef::Jetton {
                    address: config.stonfi_usdt_asset.clone(),
                },
                9,
                6,
                Some(pool),
                Some(&config.dedust_base_url),
            )?
            .with_quote_currency(QuoteCurrency::Usdt),
        ));
    }

    let binance_usdt_inverted = is_inverted_usdt_symbol(&config.binance_usdt_symbol);
    let usdt_adapters: Vec<Arc<dyn PriceSourceAdapter>> = vec![
        Arc::new(PythHermesAdapter::new(
            http.clone(),
            common_opts("pyth-usdt-usd", config, now_ts),
            &config.pyth_usdt_price_id,
            Some(&config.pyth_base_url),
            config.pyth_api_key.clone(),
        )?),
        Arc::new(
            BinanceAdapter::new(
                http.clone(),
                common_opts("binance-usdt-usd", config, now_ts),
                &config.binance_usdt_symbol,
                Some(&config.binance_base_url),
                BinancePriceField::LastPrice,
            )?
            .with_invert(binance_usdt_inverted)
            .with_quote_currency(
                if config
                    .binance_usdt_symbol
                    .trim()
                    .eq_ignore_ascii_case("USDCUSDT")
                {
                    QuoteCurrency::Usdc
                } else {
                    QuoteCurrency::Usd
                },
            ),
        ),
        Arc::new(
            OkxAdapter::new(
                http.clone(),
                common_opts("okx-usdt-usd", config, now_ts),
                &config.okx_usdt_inst_id,
                Some(&config.okx_base_url),
            )?
            .with_quote_currency(if is_usdc_quoted_inst_id(&config.okx_usdt_inst_id) {
                QuoteCurrency::Usdc
            } else {
                QuoteCurrency::Usd
            }),
        ),
        Arc::new(KrakenAdapter::new(
            http.clone(),
            common_opts("kraken-usdt-usd", config, now_ts),
            &config.kraken_usdt_pair,
            Some(&config.kraken_base_url),
        )?),
        Arc::new(CoinbaseAdapter::new(
            http.clone(),
            common_opts("coinbase-usdt-usd", config, now_ts),
            &config.coinbase_usdt_product_id,
            Some(&config.coinbase_base_url),
        )?),
        Arc::new(DefiLlamaAdapter::new(
            http.clone(),
            common_opts("defillama-usdt-usd", config, now_ts),
            DEFILLAMA_USDT_COIN_ID,
            Some(&config.defillama_base_url),
        )?),
    ];

    let tonstakers: Arc<dyn PriceSourceAdapter> = Arc::new(TonstakersAdapter::new(
        http.clone(),
        common_opts("tonstakers-tston-ton", config, now_ts),
        Some(&config.tonstakers_base_url),
    )?);
    let mut tston_adapters: Vec<Arc<dyn PriceSourceAdapter>> = vec![
        Arc::new(ProductPriceAdapter::new(
            "tonstakers-x-pyth-ton",
            tonstakers.clone(),
            pyth_ton.clone(),
            common_opts("tonstakers-x-pyth-ton", config, now_ts),
        )?),
        Arc::new(ProductPriceAdapter::new(
            "tonstakers-x-binance-ton",
            tonstakers.clone(),
            binance_ton,
            common_opts("tonstakers-x-binance-ton", config, now_ts),
        )?),
        Arc::new(
            StonFiSpotAdapter::new(
                http.clone(),
                common_opts("stonfi-tston-usd", config, now_ts),
                &config.stonfi_tston_asset,
                &config.stonfi_usdt_asset,
                9,
                6,
                None,
                Some(&config.stonfi_base_url),
            )?
            .with_quote_currency(QuoteCurrency::Usdt),
        ),
        Arc::new(ProductPriceAdapter::new(
            "tonstakers-x-okx-ton",
            tonstakers.clone(),
            okx_ton,
            common_opts("tonstakers-x-okx-ton", config, now_ts),
        )?),
        Arc::new(ProductPriceAdapter::new(
            "tonstakers-x-kraken-ton",
            tonstakers.clone(),
            kraken_ton,
            common_opts("tonstakers-x-kraken-ton", config, now_ts),
        )?),
        Arc::new(ProductPriceAdapter::new(
            "tonstakers-x-coinbase-ton",
            tonstakers.clone(),
            coinbase_ton,
            common_opts("tonstakers-x-coinbase-ton", config, now_ts),
        )?),
        Arc::new(DefiLlamaAdapter::new(
            http.clone(),
            common_opts("defillama-tston-usd", config, now_ts),
            DEFILLAMA_TSTON_COIN_ID,
            Some(&config.defillama_base_url),
        )?),
    ];
    if let Some(pool) = &config.dedust_tston_ton_pool {
        let dedust_tston_ton: Arc<dyn PriceSourceAdapter> = Arc::new(DeDustSpotAdapter::new(
            http.clone(),
            common_opts("dedust-tston-ton", config, now_ts),
            DeDustAssetRef::Jetton {
                address: config.stonfi_tston_asset.clone(),
            },
            DeDustAssetRef::Native,
            9,
            9,
            Some(pool),
            Some(&config.dedust_base_url),
        )?);
        tston_adapters.push(Arc::new(ProductPriceAdapter::new(
            "dedust-tston-x-pyth-ton",
            dedust_tston_ton,
            pyth_ton,
            common_opts("dedust-tston-x-pyth-ton", config, now_ts),
        )?));
    }

    let mut map: HashMap<u16, Vec<Arc<dyn PriceSourceAdapter>>> = HashMap::new();
    map.insert(FEED_ID_TON, ton_adapters);
    map.insert(FEED_ID_USDT, usdt_adapters);
    map.insert(FEED_ID_TSTON, tston_adapters);
    Ok(map)
}

/// Alias matching the task/architecture naming for the default live 2026
/// multi-source price provider wiring.
pub fn build_default_price_providers(
    config: &OracleRelayerConfig,
    http: Arc<dyn HttpTransport>,
    now_ts: Option<u64>,
) -> CoreResult<HashMap<u16, Vec<Arc<dyn PriceSourceAdapter>>>> {
    create_oracle_feed_adapters(config, http, now_ts)
}

fn adapter_currency_map(
    adapters: &[Arc<dyn PriceSourceAdapter>],
) -> HashMap<String, QuoteCurrency> {
    adapters
        .iter()
        .map(|a| (a.source_id().to_string(), a.quote_currency()))
        .collect()
}

fn normalize_usdt_quoted_quotes(
    feed_id: u16,
    adapters: &[Arc<dyn PriceSourceAdapter>],
    quotes: Vec<PriceQuote>,
    usdt_agg: &AggregatedFeed,
) -> Vec<PriceQuote> {
    let currencies = adapter_currency_map(adapters);
    let mut out = Vec::with_capacity(quotes.len());
    for q in quotes {
        let currency = currencies
            .get(&q.source_id)
            .copied()
            .unwrap_or(QuoteCurrency::Usd);
        if currency != QuoteCurrency::Usdt {
            out.push(q);
            continue;
        }
        let price_wad = match mul_div_floor_u128(q.price_wad, usdt_agg.median_price_wad, WAD) {
            Ok(v) if v > 0 => v,
            Ok(_) => {
                log_warn(
                    "aegis-oracle",
                    &format!(
                        "feed {feed_id} source {} dropped: USDT-normalized price is zero",
                        q.source_id
                    ),
                );
                continue;
            }
            Err(err) => {
                log_warn(
                    "aegis-oracle",
                    &format!(
                        "feed {feed_id} source {} dropped: USDT price normalization failed: {err}",
                        q.source_id
                    ),
                );
                continue;
            }
        };
        // R2-L6: propagate both quote uncertainty scaled by the USDT/USD
        // reference and the reference's own sigma contribution (product rule,
        // matching ProductPriceAdapter).
        let sigma_price = match mul_div_floor_u128(q.sigma_wad, usdt_agg.median_price_wad, WAD) {
            Ok(v) => v,
            Err(err) => {
                log_warn(
                    "aegis-oracle",
                    &format!(
                        "feed {feed_id} source {} dropped: USDT sigma normalization failed: {err}",
                        q.source_id
                    ),
                );
                continue;
            }
        };
        let sigma_ref = match mul_div_floor_u128(q.price_wad, usdt_agg.sigma0_wad, WAD) {
            Ok(v) => v,
            Err(err) => {
                log_warn(
                    "aegis-oracle",
                    &format!(
                        "feed {feed_id} source {} dropped: USDT reference sigma normalization failed: {err}",
                        q.source_id
                    ),
                );
                continue;
            }
        };
        let sigma_wad = sigma_price.saturating_add(sigma_ref);
        out.push(PriceQuote {
            source_id: q.source_id,
            price_wad,
            sigma_wad,
            sample_ts: q.sample_ts.min(usdt_agg.sample_ts),
        });
    }
    out
}

// ============================================================================
// Epoch bundle and checkpoint models
// ============================================================================

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FeedLeafJson {
    pub feed_id: u16,
    #[serde(with = "u128_serde")]
    pub price_wad: u128,
    #[serde(with = "u128_serde")]
    pub sigma_wad: u128,
    pub sample_ts: u32,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OracleProofStepJson {
    pub is_right: bool,
    pub sibling_hex: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OracleProofJson {
    pub feed_id: u16,
    #[serde(with = "u128_serde")]
    pub price_wad: u128,
    #[serde(with = "u128_serde")]
    pub sigma_wad: u128,
    pub sample_ts: u32,
    pub leaf_hash_hex: String,
    pub steps: Vec<OracleProofStepJson>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UnsignedEpochBundle {
    pub epoch_id: u64,
    pub epoch_ts: u32,
    pub root_hex: String,
    pub payload_hash_hex: String,
    pub leaves: Vec<FeedLeafJson>,
    pub proofs: Vec<OracleProofJson>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SignedEpochBundle {
    pub epoch_id: u64,
    pub epoch_ts: u32,
    pub root_hex: String,
    pub payload_hash_hex: String,
    pub signer_id: u8,
    pub signature: SignatureJson,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OracleFeedSummary {
    pub feed_id: u16,
    pub symbol: String,
    #[serde(with = "u128_serde")]
    pub median_price_wad: u128,
    #[serde(with = "u128_serde")]
    pub sigma0_wad: u128,
    pub sample_ts: u32,
    pub used_sources: usize,
    #[serde(default)]
    pub rejected_sources: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PendingOracleBroadcast {
    pub epoch_id: u64,
    pub payload_hash_hex: String,
    pub reserved_ts: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OracleCheckpointV1 {
    pub version: u32,
    pub cycle_count: u64,
    pub last_epoch_id: u64,
    pub last_epoch_ts: u32,
    pub last_root_hex: String,
    pub last_payload_hash_hex: String,
    pub last_updated_ts: u64,
    #[serde(default)]
    pub feeds: Vec<OracleFeedSummary>,
    #[serde(default)]
    pub last_unsigned_bundle: Option<UnsignedEpochBundle>,
    #[serde(default)]
    pub last_signed_bundle: Option<SignedEpochBundle>,
    /// Set before broadcast submission and cleared once broadcast succeeds, so
    /// a crash/failure after leaf commit can never reuse the reserved epoch id
    /// (AUD2-L7).
    #[serde(default)]
    pub pending_broadcast: Option<PendingOracleBroadcast>,
}

impl Default for OracleCheckpointV1 {
    fn default() -> Self {
        Self {
            version: 1,
            cycle_count: 0,
            last_epoch_id: 0,
            last_epoch_ts: 0,
            last_root_hex: String::new(),
            last_payload_hash_hex: String::new(),
            last_updated_ts: 0,
            feeds: Vec::new(),
            last_unsigned_bundle: None,
            last_signed_bundle: None,
            pending_broadcast: None,
        }
    }
}

pub struct EpochBundle {
    pub epoch_id: u64,
    pub epoch_ts: u32,
    pub root: Hash32,
    pub root_hex: String,
    pub payload_hash: Hash32,
    pub payload_hash_hex: String,
    pub leaves: Vec<OraclePriceLeaf>,
    pub proofs: BTreeMap<u16, OracleProof>,
}

pub fn build_epoch_bundle(
    epoch_id: u64,
    epoch_ts: u32,
    feeds: &[AggregatedFeed],
) -> CoreResult<EpochBundle> {
    verify_canonical_feed_coverage(feeds)?;
    build_epoch_bundle_inner(epoch_id, epoch_ts, feeds)
}

/// Builds an epoch bundle containing canonical feeds 0..2 plus optional extra
/// feeds restricted to `extra_feed_ids` (all >= 3). A missing optional feed is
/// allowed; canonical coverage stays strictly mandatory.
pub fn build_epoch_bundle_with_extra_feeds(
    epoch_id: u64,
    epoch_ts: u32,
    feeds: &[AggregatedFeed],
    extra_feed_ids: &[u16],
) -> CoreResult<EpochBundle> {
    verify_feed_coverage(feeds, extra_feed_ids)?;
    build_epoch_bundle_inner(epoch_id, epoch_ts, feeds)
}

fn build_epoch_bundle_inner(
    epoch_id: u64,
    epoch_ts: u32,
    feeds: &[AggregatedFeed],
) -> CoreResult<EpochBundle> {
    let mut sorted = feeds.to_vec();
    sorted.sort_by_key(|f| f.feed_id);
    let leaves: Vec<OraclePriceLeaf> = sorted
        .iter()
        .map(|f| OraclePriceLeaf {
            feed_id: f.feed_id,
            price_wad: f.median_price_wad,
            sigma_wad: f.sigma0_wad,
            sample_ts: f.sample_ts,
        })
        .collect();
    let tree = OracleMerkleTree::new(&leaves)?;
    let root = tree.root();
    let payload_hash = hash_oracle_epoch_payload(epoch_id, epoch_ts, &root);
    let mut proofs = BTreeMap::new();
    for leaf in &leaves {
        proofs.insert(leaf.feed_id, tree.proof_for_feed(leaf.feed_id)?);
    }
    Ok(EpochBundle {
        epoch_id,
        epoch_ts,
        root,
        root_hex: hex::encode(root),
        payload_hash,
        payload_hash_hex: hex::encode(payload_hash),
        leaves,
        proofs,
    })
}

impl EpochBundle {
    pub fn to_unsigned_bundle_json(&self) -> UnsignedEpochBundle {
        let leaves: Vec<FeedLeafJson> = self
            .leaves
            .iter()
            .map(|l| FeedLeafJson {
                feed_id: l.feed_id,
                price_wad: l.price_wad,
                sigma_wad: l.sigma_wad,
                sample_ts: l.sample_ts,
            })
            .collect();
        let mut proofs = Vec::new();
        for leaf in &self.leaves {
            if let Some(proof) = self.proofs.get(&leaf.feed_id) {
                let leaf_hash = hash_oracle_leaf(leaf);
                proofs.push(OracleProofJson {
                    feed_id: proof.feed_id,
                    price_wad: proof.price_wad,
                    sigma_wad: proof.sigma_wad,
                    sample_ts: proof.sample_ts,
                    leaf_hash_hex: hex::encode(leaf_hash),
                    steps: proof
                        .steps
                        .iter()
                        .map(|s| OracleProofStepJson {
                            is_right: s.is_right,
                            sibling_hex: hex::encode(s.sibling),
                        })
                        .collect(),
                });
            }
        }
        UnsignedEpochBundle {
            epoch_id: self.epoch_id,
            epoch_ts: self.epoch_ts,
            root_hex: self.root_hex.clone(),
            payload_hash_hex: self.payload_hash_hex.clone(),
            leaves,
            proofs,
        }
    }
}

// ============================================================================
// Signer and broadcaster
// ============================================================================

pub struct OracleSigner {
    pub keystore_path: PathBuf,
    pub slot: u8,
    passphrase: SecretVec,
    pub signer_id: u8,
    pub contract_addr: Hash32,
    pub network_id: i32,
    pub valid_until_sec: u32,
    /// Normalized 32-byte XMSS root hex from the keystore header; used for
    /// cryptographic quorum deduplication (W1A F-09).
    pub root_hex: String,
}

impl fmt::Debug for OracleSigner {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OracleSigner")
            .field("keystore_path", &self.keystore_path)
            .field("slot", &self.slot)
            .field("passphrase", &"<redacted>")
            .field("signer_id", &self.signer_id)
            .field("network_id", &self.network_id)
            .field("valid_until_sec", &self.valid_until_sec)
            .finish()
    }
}

impl OracleSigner {
    pub fn new(
        keystore_path: PathBuf,
        slot: u8,
        passphrase: SecretVec,
        signer_id: u8,
        contract_addr: Hash32,
        network_id: i32,
        valid_until_sec: u32,
    ) -> CoreResult<Self> {
        if slot > 3 {
            return Err(CoreError::invalid("keystore slot must be in 0..=3"));
        }
        if passphrase.is_empty() {
            return Err(CoreError::invalid("keystore passphrase must not be empty"));
        }
        // Validate public metadata/header without decrypting at startup.
        let ks = load_keystore(&keystore_path)?;
        let root_bytes = decode_hash32_hex(&ks.public.root_hex, "keystore public.root_hex")?;
        Ok(Self {
            keystore_path,
            slot,
            passphrase,
            signer_id,
            contract_addr,
            network_id,
            valid_until_sec,
            root_hex: hex::encode(root_bytes),
        })
    }
}

pub struct EpochSubmission {
    pub epoch_id: u64,
    pub epoch_ts: u32,
    pub epoch_price_root: Hash32,
    pub payload_hash: Hash32,
    pub sigs: Vec<QuorumSigEntry>,
    pub inline_pools: Vec<TonAddress>,
    pub unsigned_bundle: UnsignedEpochBundle,
}

#[async_trait]
pub trait EpochBroadcaster: Send + Sync {
    async fn broadcast(&self, submission: &EpochSubmission) -> CoreResult<()>;

    /// True for the no-op broadcaster used when live broadcasting is disabled.
    fn is_noop(&self) -> bool {
        false
    }

    /// True when `broadcast` has already performed bounded on-chain
    /// confirmation (F-02) before returning `Ok`, so the daemon can skip its
    /// redundant second confirmation poll.
    fn confirms_onchain(&self) -> bool {
        false
    }
}

pub struct NoopBroadcaster;

#[async_trait]
impl EpochBroadcaster for NoopBroadcaster {
    fn is_noop(&self) -> bool {
        true
    }

    async fn broadcast(&self, submission: &EpochSubmission) -> CoreResult<()> {
        log_info(
            "aegis-oracle",
            &format!(
                "no broadcaster configured; checkpointed epoch={} payloadHash={} sigs={}",
                submission.epoch_id,
                hex::encode(submission.payload_hash),
                submission.sigs.len()
            ),
        );
        Ok(())
    }
}

/// Complete unsigned `OP_ORACLE_UPDATE_EPOCH` transfer handed to the external
/// wallet/KMS signer hook. The hook must wrap `body` (addressed to
/// `destination`, the `OracleEpoch` contract) inside a signed TON external-in
/// message BOC (wallet transaction with seqno/signature) ready for `sendBoc`.
#[derive(Clone, Debug)]
pub struct OracleEpochTxRequest {
    pub epoch_id: u64,
    pub epoch_ts: u32,
    pub destination: TonAddress,
    pub payload_hash: Hash32,
    pub value_nano: u128,
    pub body: Cell,
}

#[async_trait]
pub trait OracleBocSigner: Send + Sync {
    async fn sign_epoch(&self, request: &OracleEpochTxRequest) -> CoreResult<Vec<u8>>;

    /// Wallet address expected to be the external-in destination when known
    /// (built-in Wallet v4r2 signer). External hooks return `None`.
    fn wallet_address(&self) -> Option<TonAddress> {
        None
    }

    /// Expected wallet subwallet id when the signer owns a built-in Wallet
    /// v4r2 key; `None` for external hooks.
    fn expected_subwallet_id(&self) -> Option<u32> {
        None
    }
}

/// Production signer hook backed by an operator-supplied executable (KMS/HSM
/// wallet wrapper). Receives the JSON request on stdin and prints
/// `{"boc":"<base64 external-in message BOC>"}` (or bare base64/hex BOC).
pub struct CommandOracleBocSigner {
    program: PathBuf,
    timeout_ms: u64,
}

impl std::fmt::Debug for CommandOracleBocSigner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CommandOracleBocSigner")
            .field("program", &self.program)
            .field("timeout_ms", &self.timeout_ms)
            .finish()
    }
}

impl CommandOracleBocSigner {
    pub fn new(program: PathBuf) -> CoreResult<Self> {
        validate_signer_hook_file(&program, "ORACLE_SIGNER_HOOK_PATH")?;
        Ok(Self {
            program,
            timeout_ms: DEFAULT_SIGNER_HOOK_TIMEOUT_MS,
        })
    }

    pub fn with_timeout_ms(mut self, timeout_ms: u64) -> CoreResult<Self> {
        if !(100..=MAX_SIGNER_HOOK_TIMEOUT_MS).contains(&timeout_ms) {
            return Err(CoreError::Config(format!(
                "ORACLE_SIGNER_HOOK_TIMEOUT_MS must be in [100, {MAX_SIGNER_HOOK_TIMEOUT_MS}]"
            )));
        }
        self.timeout_ms = timeout_ms;
        Ok(self)
    }
}

fn decode_oracle_boc_output(raw: &str) -> CoreResult<Vec<u8>> {
    use base64::Engine;
    let text = raw.trim();
    if text.is_empty() {
        return Err(CoreError::Protocol(
            "oracle signer hook produced empty output".to_string(),
        ));
    }
    let token = if text.starts_with('{') {
        let value: serde_json::Value = serde_json::from_str(text).map_err(|_| {
            CoreError::Protocol("oracle signer hook returned malformed JSON".to_string())
        })?;
        value
            .get("boc")
            .or_else(|| value.get("boc_base64"))
            .or_else(|| value.get("signed_boc"))
            .and_then(|v| v.as_str())
            .ok_or_else(|| {
                CoreError::Protocol("oracle signer hook JSON missing boc".to_string())
            })?
            .to_string()
    } else {
        text.to_string()
    };
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(token.as_bytes())
        .or_else(|_| base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(token.as_bytes()))
        .or_else(|_| {
            let hexpart = token
                .strip_prefix("0x")
                .or_else(|| token.strip_prefix("0X"))
                .unwrap_or(&token);
            hex::decode(hexpart)
        })
        .map_err(|_| {
            CoreError::Protocol("oracle signer hook output is not base64/hex".to_string())
        })?;
    if bytes.len() < 4 || bytes[..4] != [0xb5, 0xee, 0x9c, 0x72] {
        return Err(CoreError::Protocol(
            "oracle signer hook output is not a valid BOC".to_string(),
        ));
    }
    if bytes.len() > 4_000_000 {
        return Err(CoreError::Protocol(
            "oracle signer hook output BOC exceeds max 4 MiB".to_string(),
        ));
    }
    Ok(bytes)
}

#[async_trait]
impl OracleBocSigner for CommandOracleBocSigner {
    async fn sign_epoch(&self, request: &OracleEpochTxRequest) -> CoreResult<Vec<u8>> {
        use base64::Engine;
        let body_boc = request.body.to_boc();
        let payload = serde_json::json!({
            "epochId": request.epoch_id,
            "epochTs": request.epoch_ts,
            "payloadHash": hex::encode(request.payload_hash),
            "destination": request.destination.to_raw_string(),
            "oracleEpochAddress": request.destination.to_raw_string(),
            "valueNano": request.value_nano.to_string(),
            "bodyBoc": base64::engine::general_purpose::STANDARD.encode(&body_boc),
            "bodyHash": hex::encode(request.body.hash()),
        });
        let input = serde_json::to_vec(&payload)?;
        let program = self.program.clone();
        let timeout_ms = self.timeout_ms;
        let output = tokio::task::spawn_blocking(move || {
            run_signer_hook(
                &program,
                &input,
                timeout_ms,
                MAX_SIGNER_HOOK_STDOUT_BYTES,
                MAX_SIGNER_HOOK_STDERR_BYTES,
            )
        })
        .await
        .map_err(|e| CoreError::Io(format!("oracle signer hook join error: {e}")))??;
        if output.timed_out {
            return Err(CoreError::Protocol(format!(
                "oracle signer hook timed out after {} ms",
                timeout_ms
            )));
        }
        if !output.status_success {
            return Err(CoreError::Protocol(format!(
                "oracle signer hook exited with status {:?} (stderr capped at {} bytes)",
                output.status_code,
                output.stderr.len()
            )));
        }
        if output.stdout_truncated || output.stdout.len() > MAX_SIGNER_HOOK_STDOUT_BYTES {
            return Err(CoreError::Protocol(
                "oracle signer hook stdout exceeds max 4 MiB".to_string(),
            ));
        }
        let text = String::from_utf8_lossy(&output.stdout);
        decode_oracle_boc_output(&text)
    }
}

/// Built-in TON Wallet v4r2 external-in signer (F-04). Fetches the current
/// wallet `seqno` from chain on every epoch and signs an
/// `OP_ORACLE_UPDATE_EPOCH` internal transfer to `ORACLE_EPOCH_ADDRESS`.
pub struct WalletV4R2OracleBocSigner {
    signer: Arc<WalletV4R2Signer>,
    transport: Arc<dyn TonRpcTransport>,
    valid_until_sec: u32,
    send_mode: u8,
}

impl std::fmt::Debug for WalletV4R2OracleBocSigner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WalletV4R2OracleBocSigner")
            .field("signer", &self.signer)
            .field("valid_until_sec", &self.valid_until_sec)
            .field("send_mode", &self.send_mode)
            .finish_non_exhaustive()
    }
}

impl WalletV4R2OracleBocSigner {
    pub fn new(
        signer: Arc<WalletV4R2Signer>,
        transport: Arc<dyn TonRpcTransport>,
        valid_until_sec: u32,
    ) -> CoreResult<Self> {
        if u64::from(valid_until_sec) > MAX_ORACLE_VALID_UNTIL_SEC {
            return Err(CoreError::Config(format!(
                "wallet signer valid_until_sec must be <= {MAX_ORACLE_VALID_UNTIL_SEC}"
            )));
        }
        if valid_until_sec == 0 {
            return Err(CoreError::Config(
                "wallet signer valid_until_sec must be >= 1".to_string(),
            ));
        }
        Ok(Self {
            signer,
            transport,
            valid_until_sec,
            send_mode: WALLET_V4R2_ORACLE_SEND_MODE,
        })
    }
}

#[async_trait]
impl OracleBocSigner for WalletV4R2OracleBocSigner {
    fn wallet_address(&self) -> Option<TonAddress> {
        Some(self.signer.address())
    }

    fn expected_subwallet_id(&self) -> Option<u32> {
        Some(self.signer.subwallet_id())
    }

    async fn sign_epoch(&self, request: &OracleEpochTxRequest) -> CoreResult<Vec<u8>> {
        if !request.destination.is_basechain() {
            return Err(CoreError::Address(
                "oracle epoch destination must be Basechain (wc=0)".to_string(),
            ));
        }
        let wallet_addr = self.signer.address();
        let seqno = fetch_wallet_seqno(self.transport.as_ref(), &wallet_addr).await?;
        let valid_until_u64 = u64::from(request.epoch_ts)
            .checked_add(u64::from(self.valid_until_sec))
            .ok_or_else(|| CoreError::overflow("wallet valid_until overflow"))?;
        if valid_until_u64 > u64::from(u32::MAX) {
            return Err(CoreError::overflow("valid_until exceeds uint32"));
        }
        self.signer.build_signed_v4r2_transfer_boc(
            &request.destination,
            request.value_nano,
            request.body.clone(),
            seqno,
            valid_until_u64 as u32,
            self.send_mode,
            false,
        )
    }
}

fn build_builtin_wallet_signer_from_config(
    config: &OracleRelayerConfig,
) -> CoreResult<Option<Arc<WalletV4R2Signer>>> {
    if config.wallet_seed_file.is_some() && config.wallet_seed_env.is_some() {
        return Err(CoreError::Config(
            "ORACLE_WALLET_SEED_FILE and ORACLE_WALLET_SEED_ENV are mutually exclusive"
                .to_string(),
        ));
    }
    if let Some(path) = &config.wallet_seed_file {
        let seed = load_wallet_seed_file(path).map_err(|err| {
            CoreError::Config(format!(
                "ORACLE_WALLET_SEED_FILE {}: {err}",
                path.display()
            ))
        })?;
        let signer = WalletV4R2Signer::from_seed_with_subwallet_id(
            seed,
            config.wallet_subwallet_id,
        )
        .map_err(|err| CoreError::Config(format!("ORACLE_WALLET_SEED_FILE: {err}")))?;
        return Ok(Some(Arc::new(signer)));
    }
    if let Some(raw) = &config.wallet_seed_env {
        let seed = parse_wallet_seed_text(raw)
            .map_err(|err| CoreError::Config(format!("ORACLE_WALLET_SEED_ENV: {err}")))?;
        let signer = WalletV4R2Signer::from_seed_with_subwallet_id(
            seed,
            config.wallet_subwallet_id,
        )
        .map_err(|err| CoreError::Config(format!("ORACLE_WALLET_SEED_ENV: {err}")))?;
        return Ok(Some(Arc::new(signer)));
    }
    Ok(None)
}

struct MsgBitCursor<'a> {
    cell: &'a Cell,
    pos: usize,
}

impl<'a> MsgBitCursor<'a> {
    fn new(cell: &'a Cell) -> Self {
        Self { cell, pos: 0 }
    }

    fn remaining(&self) -> usize {
        self.cell.bit_len().saturating_sub(self.pos)
    }

    fn ensure(&self, bits: usize) -> CoreResult<()> {
        if self
            .pos
            .checked_add(bits)
            .map(|end| end > self.cell.bit_len())
            .unwrap_or(true)
        {
            return Err(CoreError::Protocol(
                "truncated TON message cell".to_string(),
            ));
        }
        Ok(())
    }

    fn read_u64(&mut self, bits: usize) -> CoreResult<u64> {
        if bits == 0 || bits > 64 {
            return Err(CoreError::Protocol(
                "invalid TON message bit width".to_string(),
            ));
        }
        self.ensure(bits)?;
        let value = self.cell.read_uint_bits(self.pos, bits)?.low_u64();
        self.pos += bits;
        Ok(value)
    }

    fn read_bit(&mut self) -> CoreResult<bool> {
        Ok(self.read_u64(1)? != 0)
    }

    fn read_hash(&mut self) -> CoreResult<[u8; 32]> {
        self.ensure(256)?;
        let bytes = self.cell.read_uint_bits(self.pos, 256)?.to_be_bytes();
        self.pos += 256;
        Ok(bytes)
    }

    fn skip(&mut self, bits: usize) -> CoreResult<()> {
        self.ensure(bits)?;
        self.pos += bits;
        Ok(())
    }

    fn read_coins(&mut self) -> CoreResult<()> {
        let len = self.read_u64(4)? as usize;
        if len > 15 {
            return Err(CoreError::Protocol(
                "Coins varuint length exceeds 15 bytes".to_string(),
            ));
        }
        self.skip(len * 8)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct ParsedStdAddress {
    workchain: i8,
    hash: [u8; 32],
}

fn read_std_address(
    cursor: &mut MsgBitCursor<'_>,
    allow_none: bool,
) -> CoreResult<Option<ParsedStdAddress>> {
    let tag = cursor.read_u64(2)?;
    match tag {
        0 if allow_none => Ok(None),
        2 => {
            let anycast = cursor.read_bit()?;
            if anycast {
                return Err(CoreError::Protocol(
                    "anycast addresses are not supported".to_string(),
                ));
            }
            let wc_raw = cursor.read_u64(8)? as u8;
            let hash = cursor.read_hash()?;
            Ok(Some(ParsedStdAddress {
                workchain: wc_raw as i8,
                hash,
            }))
        }
        _ => Err(CoreError::Protocol(format!(
            "unsupported MsgAddressInt tag {tag}"
        ))),
    }
}

fn parse_external_in_destination(cell: &Cell) -> CoreResult<ParsedStdAddress> {
    let mut cursor = MsgBitCursor::new(cell);
    let tag = cursor.read_u64(2)?;
    if tag != 0b10 {
        return Err(CoreError::Protocol(
            "BOC root is not an external-in message (ext_in_msg_info$10)".to_string(),
        ));
    }
    let src_tag = cursor.read_u64(2)?;
    match src_tag {
        0b00 => {}
        0b01 => {
            let len = cursor.read_u64(9)? as usize;
            cursor.skip(len)?;
        }
        other => {
            return Err(CoreError::Protocol(format!(
                "external-in source has invalid MsgAddressExt tag {other}"
            )))
        }
    }
    let dest = read_std_address(&mut cursor, false)?
        .ok_or_else(|| CoreError::Protocol("external-in destination missing".to_string()))?;
    cursor.read_coins()?; // import_fee
    if cursor.remaining() < 2 {
        return Err(CoreError::Protocol(
            "external-in message header truncated".to_string(),
        ));
    }
    Ok(dest)
}

/// Strictly verifies a signer-returned BOC before `send_boc`, using the core
/// structural Wallet-based validator for ALL signers (built-in Wallet v4r2 and
/// external hooks), eliminating the old permissive recursive cell scan (F-14):
/// - valid BOC with exactly one external-in root;
/// - external-in destination is a Basechain wallet, never `OracleEpoch`;
/// - wallet body has exactly one DIRECT child ref and matches the exact
///   single-send layout (v4r2 624-bit with op=0, or v3r2 616-bit); that sole
///   child parses as an internal message to `expected_destination` with value
///   at least `min_ton_nano` and exact body hash `expected_body` (no nested
///   or sibling decoys).
pub fn validate_external_in_epoch_boc_with_wallet(
    boc: &[u8],
    expected_wallet: Option<&TonAddress>,
    expected_destination: &TonAddress,
    min_ton_nano: u128,
    expected_body: &Cell,
) -> CoreResult<()> {
    validate_external_in_epoch_boc_with_wallet_inner(
        boc,
        expected_wallet,
        expected_destination,
        min_ton_nano,
        expected_body,
        None,
    )
}

fn validate_external_in_epoch_boc_with_wallet_inner(
    boc: &[u8],
    expected_wallet: Option<&TonAddress>,
    expected_destination: &TonAddress,
    min_ton_nano: u128,
    expected_body: &Cell,
    expected_subwallet_id: Option<u32>,
) -> CoreResult<()> {
    if !expected_destination.is_basechain() {
        return Err(CoreError::Address(
            "expected oracle epoch destination must be Basechain (wc=0)".to_string(),
        ));
    }
    if boc.len() < 4 || boc[..4] != [0xb5, 0xee, 0x9c, 0x72] {
        return Err(CoreError::Protocol(
            "signed oracle BOC is missing valid BOC magic".to_string(),
        ));
    }
    if boc.len() > 4_000_000 {
        return Err(CoreError::Protocol(
            "signed oracle BOC exceeds max 4 MiB".to_string(),
        ));
    }
    let roots = Cell::from_boc(boc)
        .map_err(|e| CoreError::Protocol(format!("signed oracle BOC is invalid: {e}")))?;
    if roots.len() != 1 {
        return Err(CoreError::Protocol(
            "signed oracle BOC must contain exactly one root message".to_string(),
        ));
    }
    let root = &roots[0];
    let ext_dest = parse_external_in_destination(root)?;
    if ext_dest.workchain != 0 {
        return Err(CoreError::Address(
            "external-in message destination must be Basechain (wc=0)".to_string(),
        ));
    }
    if ext_dest
        == (ParsedStdAddress {
            workchain: expected_destination.workchain,
            hash: expected_destination.hash,
        })
    {
        return Err(CoreError::Protocol(
            "external-in message must target a wallet, not OracleEpoch.onExternalMessage (forbidden)"
                .to_string(),
        ));
    }
    let root_wallet = TonAddress::new(ext_dest.workchain, ext_dest.hash);
    if let Some(expected_wallet) = expected_wallet {
        if root_wallet != *expected_wallet {
            return Err(CoreError::Address(
                "signed wallet external message destination does not match expected wallet"
                    .to_string(),
            ));
        }
    }
    let expected_hash = expected_body.hash();
    validate_signed_wallet_external_boc_with_policy(
        boc,
        Some(&root_wallet),
        expected_destination,
        min_ton_nano,
        &expected_hash,
        expected_subwallet_id,
        None,
        0,
    )
}

/// Backwards-compatible three-argument strict validator (no expected wallet
/// pinning, zero minimum value); live broadcasting uses
/// [`validate_external_in_epoch_boc_with_wallet`] with the configured forward
/// value and known wallet address.
pub fn validate_external_in_epoch_boc(
    boc: &[u8],
    expected_destination: &TonAddress,
    expected_body: &Cell,
) -> CoreResult<()> {
    validate_external_in_epoch_boc_with_wallet(boc, None, expected_destination, 0, expected_body)
}

fn oracle_alert_event(
    kind: AlertKind,
    severity: AlertSeverity,
    key: String,
    message: String,
    timestamp: u64,
    details: Option<BTreeMap<String, serde_json::Value>>,
) -> AlertEvent {
    AlertEvent {
        key,
        kind,
        severity,
        message,
        timestamp,
        market_id: None,
        details,
    }
}

async fn dispatch_oracle_alert(
    dispatcher: &Option<Arc<AlertDispatcher>>,
    alert: &AlertEvent,
) {
    let Some(dispatcher) = dispatcher else {
        return;
    };
    match dispatcher.dispatch(alert, Some(alert.timestamp)).await {
        Ok(result) => {
            if let Some(err) = result.error {
                log_warn(
                    "aegis-oracle",
                    &format!("oracle alert dispatch failed key={}: {err}", alert.key),
                );
            }
        }
        Err(err) => {
            log_warn(
                "aegis-oracle",
                &format!("oracle alert dispatch error key={}: {err}", alert.key),
            );
        }
    }
}

/// Bounded post-broadcast on-chain confirmation (F-02): polls
/// `getEpochState` until `epoch_id >= expected_epoch_id` AND
/// `price_root == expected_price_root`, or returns a loud error on timeout or
/// mismatch.
pub async fn confirm_oracle_epoch_onchain(
    transport: Arc<dyn TonRpcTransport>,
    oracle_epoch_address: TonAddress,
    expected_epoch_id: u64,
    expected_price_root: Hash32,
    timeout_ms: u64,
    poll_ms: u64,
) -> CoreResult<()> {
    let rpc = AegisTonRpc::new(
        transport,
        oracle_epoch_address,
        Some(oracle_epoch_address),
        None,
    )?;
    let expected_root = U256::from_be_bytes(expected_price_root);
    let expected_root_hex = hex::encode(expected_price_root);
    let timeout_ms = timeout_ms.max(1);
    let poll_ms = poll_ms.max(1);
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_millis(timeout_ms);
    let last_observation = loop {
        let observation = match rpc.get_epoch_state().await {
            Ok(state) => {
                if state.epoch_id >= expected_epoch_id
                    && state.epoch_price_root == expected_root
                {
                    return Ok(());
                }
                if state.epoch_id < expected_epoch_id {
                    format!(
                        "on-chain epoch_id={} < broadcasted epoch_id={} (price_root=0x{})",
                        state.epoch_id,
                        expected_epoch_id,
                        state.epoch_price_root.to_hex_string()
                    )
                } else {
                    format!(
                        "on-chain epoch_id={} price_root mismatch: got 0x{} expected 0x{}",
                        state.epoch_id,
                        state.epoch_price_root.to_hex_string(),
                        expected_root_hex
                    )
                }
            }
            Err(err) => format!("getEpochState failed: {err}"),
        };
        let now = tokio::time::Instant::now();
        if now >= deadline {
            break observation;
        }
        let wait = (deadline - now).min(std::time::Duration::from_millis(poll_ms));
        tokio::time::sleep(wait).await;
    };
    Err(CoreError::Protocol(format!(
        "on-chain oracle epoch confirmation timed out after {timeout_ms}ms for epoch_id={expected_epoch_id} price_root=0x{expected_root_hex}; last observation: {last_observation}"
    )))
}

/// Fail-closed scan of registered pool addresses from `OracleEpochVerifier`
/// (`getRegisteredPool(0..scan_limit)`, default `0..32` covering all
/// `MAX_ORACLE_POOL_SLOTS`) so gas preflight can deduplicate inline vs
/// registered pools by address (F-08). Any RPC/exit-code/parse failure returns
/// `Err`; live callers must fail closed before signing any WOTS leaf.
async fn fetch_registered_pool_addresses(
    transport: &Arc<dyn TonRpcTransport>,
    oracle_epoch_address: &TonAddress,
    scan_limit: usize,
) -> CoreResult<Vec<TonAddress>> {
    if !oracle_epoch_address.is_basechain() {
        return Err(CoreError::Address(
            "oracle epoch address must be Basechain (wc=0) for getRegisteredPool scan".to_string(),
        ));
    }
    let mut out: Vec<TonAddress> = Vec::new();
    let mut seen = BTreeSet::new();
    for market_id in 0..scan_limit {
        let res = transport
            .run_get_method(
                oracle_epoch_address,
                "getRegisteredPool",
                vec![StackValue::int(market_id as u128)],
            )
            .await
            .map_err(|err| {
                CoreError::Protocol(format!(
                    "getRegisteredPool({market_id}) RPC failed during preflight: {err}"
                ))
            })?;
        if res.exit_code != 0 {
            return Err(CoreError::Protocol(format!(
                "getRegisteredPool({market_id}) returned non-zero exit code {}",
                res.exit_code
            )));
        }
        let value = res.stack.first().ok_or_else(|| {
            CoreError::Protocol(format!(
                "getRegisteredPool({market_id}) returned empty stack"
            ))
        })?;
        match value {
            StackValue::Null => {}
            StackValue::Int(v) if v.is_zero() => {}
            StackValue::Int(_) => {
                return Err(CoreError::Protocol(format!(
                    "getRegisteredPool({market_id}) returned unexpected integer value"
                )))
            }
            StackValue::Slice(boc) | StackValue::Cell(boc) => {
                let roots = Cell::from_boc(boc).map_err(|err| {
                    CoreError::Protocol(format!(
                        "getRegisteredPool({market_id}) returned invalid BOC: {err}"
                    ))
                })?;
                if roots.len() != 1 {
                    return Err(CoreError::Protocol(format!(
                        "getRegisteredPool({market_id}) BOC must contain exactly 1 root, got {}",
                        roots.len()
                    )));
                }
                let root = roots.first().ok_or_else(|| {
                    CoreError::Protocol(format!(
                        "getRegisteredPool({market_id}) BOC is empty"
                    ))
                })?;
                let parsed = root
                    .parse_optional_basechain_address_at(0)
                    .ok()
                    .flatten()
                    .or_else(|| root.parse_basechain_address_at(0).ok());
                let addr = parsed.ok_or_else(|| {
                    CoreError::Protocol(format!(
                        "getRegisteredPool({market_id}) returned malformed address cell"
                    ))
                })?;
                if !addr.is_basechain() {
                    return Err(CoreError::Protocol(format!(
                        "getRegisteredPool({market_id}) returned non-Basechain address {}",
                        addr.to_raw_string()
                    )));
                }
                if seen.insert(addr.to_raw_string()) {
                    out.push(addr);
                }
            }
            _ => {
                return Err(CoreError::Protocol(format!(
                    "getRegisteredPool({market_id}) returned unexpected stack value"
                )))
            }
        }
    }
    Ok(out)
}

pub struct ToncenterEpochBroadcaster {
    transport: Arc<dyn TonRpcTransport>,
    oracle_epoch_address: TonAddress,
    signer: Arc<dyn OracleBocSigner>,
    forward_ton_amount: u128,
    min_quorum: usize,
    confirm_timeout_ms: u64,
    confirm_poll_ms: u64,
    alert_dispatcher: Option<Arc<AlertDispatcher>>,
    registered_pool_scan_limit: usize,
    onchain_epoch_id: Mutex<Option<u64>>,
}

impl ToncenterEpochBroadcaster {
    pub fn new(
        transport: Arc<dyn TonRpcTransport>,
        oracle_epoch_address: TonAddress,
        signer: Arc<dyn OracleBocSigner>,
        forward_ton_amount: u128,
    ) -> CoreResult<Self> {
        if !oracle_epoch_address.is_basechain() {
            return Err(CoreError::Address(
                "oracle epoch address must be Basechain (wc=0)".to_string(),
            ));
        }
        validate_oracle_forward_value_with_pools(
            forward_ton_amount,
            1,
            compute_pool_push_count(&[], None, DEFAULT_REGISTERED_POOL_COUNT),
        )?;
        Ok(Self {
            transport,
            oracle_epoch_address,
            signer,
            forward_ton_amount,
            min_quorum: 1,
            confirm_timeout_ms: DEFAULT_ORACLE_CONFIRM_TIMEOUT_MS,
            confirm_poll_ms: DEFAULT_ORACLE_CONFIRM_POLL_MS,
            alert_dispatcher: None,
            registered_pool_scan_limit: DEFAULT_ORACLE_REGISTERED_POOL_SCAN_LIMIT,
            onchain_epoch_id: Mutex::new(None),
        })
    }

    pub fn with_registered_pool_scan_limit(mut self, scan_limit: usize) -> CoreResult<Self> {
        if !(MIN_ORACLE_REGISTERED_POOL_SCAN_LIMIT..=MAX_ORACLE_REGISTERED_POOL_SCAN_LIMIT)
            .contains(&scan_limit)
        {
            return Err(CoreError::Config(format!(
                "ORACLE_REGISTERED_POOL_SCAN_LIMIT must be in [{}, {}], got {}",
                MIN_ORACLE_REGISTERED_POOL_SCAN_LIMIT,
                MAX_ORACLE_REGISTERED_POOL_SCAN_LIMIT,
                scan_limit
            )));
        }
        self.registered_pool_scan_limit = scan_limit;
        Ok(self)
    }

    pub fn registered_pool_scan_limit(&self) -> usize {
        self.registered_pool_scan_limit
    }

    pub fn onchain_epoch_id(&self) -> Option<u64> {
        *self.onchain_epoch_id.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn set_onchain_epoch_id(&self, epoch_id: Option<u64>) {
        *self.onchain_epoch_id.lock().unwrap_or_else(|e| e.into_inner()) = epoch_id;
    }

    async fn refresh_onchain_epoch_id_after_failure(&self, rpc: &AegisTonRpc) {
        if let Ok(state) = rpc.get_epoch_state().await {
            self.set_onchain_epoch_id(Some(state.epoch_id));
        }
    }

    pub fn with_min_quorum(mut self, min_quorum: usize) -> CoreResult<Self> {
        if min_quorum == 0 || min_quorum > 32 {
            return Err(CoreError::Config(
                "ORACLE_MIN_QUORUM_SIGNATURES must be in [1, 32]".to_string(),
            ));
        }
        validate_oracle_forward_value_with_pools(
            self.forward_ton_amount,
            min_quorum,
            compute_pool_push_count(&[], None, DEFAULT_REGISTERED_POOL_COUNT),
        )?;
        self.min_quorum = min_quorum;
        Ok(self)
    }

    pub fn with_confirmation(mut self, timeout_ms: u64, poll_ms: u64) -> CoreResult<Self> {
        if timeout_ms == 0 || timeout_ms > 3_600_000 {
            return Err(CoreError::Config(
                "ORACLE_CONFIRM_TIMEOUT_MS must be in [1, 3600000]".to_string(),
            ));
        }
        if poll_ms == 0 || poll_ms > 3_600_000 {
            return Err(CoreError::Config(
                "ORACLE_CONFIRM_POLL_MS must be in [1, 3600000]".to_string(),
            ));
        }
        self.confirm_timeout_ms = timeout_ms;
        self.confirm_poll_ms = poll_ms;
        Ok(self)
    }

    pub fn with_alert_dispatcher(
        mut self,
        dispatcher: Option<Arc<AlertDispatcher>>,
    ) -> Self {
        self.alert_dispatcher = dispatcher;
        self
    }
}

#[async_trait]
impl EpochBroadcaster for ToncenterEpochBroadcaster {
    fn confirms_onchain(&self) -> bool {
        true
    }

    async fn broadcast(&self, submission: &EpochSubmission) -> CoreResult<()> {
        if submission.sigs.is_empty() {
            return Err(CoreError::Protocol(
                "cannot broadcast an unsigned oracle epoch".to_string(),
            ));
        }
        let mut seen_signer_ids = BTreeSet::new();
        for sig in &submission.sigs {
            if !seen_signer_ids.insert(sig.signer_id) {
                return Err(CoreError::Protocol(format!(
                    "oracle submission contains duplicate signer_id {} before broadcast (ERR_PQ_QUORUM_INSUFFICIENT=106)",
                    sig.signer_id
                )));
            }
        }
        let unique_signer_count = seen_signer_ids.len();
        if submission.sigs.len() < self.min_quorum || unique_signer_count < self.min_quorum {
            return Err(CoreError::Protocol(format!(
                "oracle quorum insufficient before broadcast: {} signature(s) ({} unique signer(s)) < min quorum {} (ERR_PQ_QUORUM_INSUFFICIENT=106)",
                submission.sigs.len(),
                unique_signer_count,
                self.min_quorum
            )));
        }
        let rpc = AegisTonRpc::new(
            self.transport.clone(),
            self.oracle_epoch_address,
            Some(self.oracle_epoch_address),
            None,
        )?;
        // Live on-chain re-check before signing/sendBoc: fail closed on RPC
        // error and enforce threshold, epoch advance, and epoch_ts monotonicity
        // matching oracle_epoch.tolk.
        let onchain = rpc.get_epoch_state().await.map_err(|err| {
            CoreError::Protocol(format!(
                "on-chain oracle epoch re-check getEpochState failed before sendBoc for {}: {err}",
                self.oracle_epoch_address.to_raw_string()
            ))
        })?;
        self.set_onchain_epoch_id(Some(onchain.epoch_id));
        if onchain.threshold == 0 {
            return Err(CoreError::Protocol(format!(
                "on-chain oracle threshold is invalid (0) at {}; refusing to broadcast",
                self.oracle_epoch_address.to_raw_string()
            )));
        }
        let required_quorum = self.min_quorum.max(usize::from(onchain.threshold));
        if unique_signer_count < required_quorum || submission.sigs.len() < required_quorum {
            return Err(CoreError::Protocol(format!(
                "oracle quorum insufficient before broadcast: {} signature(s) ({} unique signer(s)) < required quorum {} (min_quorum={}, on-chain threshold={}; ERR_PQ_QUORUM_INSUFFICIENT=106)",
                submission.sigs.len(),
                unique_signer_count,
                required_quorum,
                self.min_quorum,
                onchain.threshold
            )));
        }
        if submission.epoch_id <= onchain.epoch_id {
            return Err(CoreError::Protocol(format!(
                "oracle epoch {} does not advance on-chain epoch_id {} (ERR_ORACLE_EPOCH_OLD)",
                submission.epoch_id, onchain.epoch_id
            )));
        }
        if submission.epoch_ts < onchain.epoch_ts {
            return Err(CoreError::Protocol(format!(
                "oracle epoch_ts {} is older than on-chain epoch_ts {} (ERR_ORACLE_EPOCH_OLD)",
                submission.epoch_ts, onchain.epoch_ts
            )));
        }
        let registered_pool_addresses = fetch_registered_pool_addresses(
            &self.transport,
            &self.oracle_epoch_address,
            self.registered_pool_scan_limit,
        )
        .await
        .map_err(|err| {
            CoreError::Protocol(format!(
                "registered pool preflight failed before sendBoc: {err}"
            ))
        })?;
        validate_oracle_forward_value_with_pools(
            self.forward_ton_amount,
            submission.sigs.len(),
            compute_pool_push_count(
                &submission.inline_pools,
                Some(registered_pool_addresses.as_slice()),
                DEFAULT_REGISTERED_POOL_COUNT,
            ),
        )
        .map_err(|err| {
            CoreError::Protocol(format!(
                "oracle broadcast rejected before sendBoc: {err}"
            ))
        })?;
        let params = OracleEpochUpdateParams {
            op_id: submission.epoch_id,
            new_epoch: submission.epoch_id,
            epoch_ts: submission.epoch_ts,
            epoch_price_root: submission.epoch_price_root,
            sigs: submission.sigs.clone(),
            inline_pools: submission.inline_pools.clone(),
        };
        let built = build_oracle_update_epoch(&params)?;
        if built.payload_hash != submission.payload_hash {
            return Err(CoreError::Protocol(
                "built OP_ORACLE_UPDATE_EPOCH payload hash does not match signed payload hash"
                    .to_string(),
            ));
        }
        let request = OracleEpochTxRequest {
            epoch_id: submission.epoch_id,
            epoch_ts: submission.epoch_ts,
            destination: self.oracle_epoch_address,
            payload_hash: built.payload_hash,
            value_nano: self.forward_ton_amount,
            body: built.body.clone(),
        };
        let signed_boc = self.signer.sign_epoch(&request).await?;
        // Strict wallet-structure validation for ALL signers BEFORE sendBoc
        // (F-14/AUD2-H1): no recursive decoy scan, exact body hash, direct
        // internal message child, pinned wallet when known, min value, and
        // built-in signer subwallet pinning.
        let expected_wallet = self.signer.wallet_address();
        validate_external_in_epoch_boc_with_wallet_inner(
            &signed_boc,
            expected_wallet.as_ref(),
            &self.oracle_epoch_address,
            self.forward_ton_amount,
            &built.body,
            self.signer.expected_subwallet_id(),
        )?;
        match rpc.send_boc(&signed_boc).await {
            Ok(res) if res.accepted => {}
            Ok(_) => {
                self.refresh_onchain_epoch_id_after_failure(&rpc).await;
                return Err(CoreError::RpcTransport(
                    "oracle epoch BOC was not accepted".to_string(),
                ));
            }
            Err(err) => {
                self.refresh_onchain_epoch_id_after_failure(&rpc).await;
                return Err(err);
            }
        }
        // Post-broadcast on-chain confirmation (F-02): never report success
        // before the contract state reflects the broadcasted epoch+root.
        if let Err(err) = confirm_oracle_epoch_onchain(
            self.transport.clone(),
            self.oracle_epoch_address,
            submission.epoch_id,
            submission.epoch_price_root,
            self.confirm_timeout_ms,
            self.confirm_poll_ms,
        )
        .await
        {
            self.refresh_onchain_epoch_id_after_failure(&rpc).await;
            let message = format!(
                "oracle epoch {} broadcast sent but on-chain confirmation FAILED: {err}",
                submission.epoch_id
            );
            log_error("aegis-oracle", &message);
            let alert = oracle_alert_event(
                AlertKind::MonitoringDegraded,
                AlertSeverity::Critical,
                format!("oracle-confirm-failed:epoch-{}", submission.epoch_id),
                message.clone(),
                system_now_sec(),
                None,
            );
            dispatch_oracle_alert(&self.alert_dispatcher, &alert).await;
            return Err(CoreError::Protocol(message));
        }
        self.set_onchain_epoch_id(Some(submission.epoch_id));
        Ok(())
    }
}

// ============================================================================
// Oracle relayer daemon
// ============================================================================

/// Default overall wall-clock budget for optional extra feeds (`>= 3`) so
/// slow or hanging optional feeds never stall canonical `[0, 1, 2]` signing.
pub const DEFAULT_OPTIONAL_FEED_DEADLINE_MS: u64 = 5_000;

pub struct OracleDaemon {
    config: OracleRelayerConfig,
    adapters: HashMap<u16, Vec<Arc<dyn PriceSourceAdapter>>>,
    store: CheckpointStore<OracleCheckpointV1>,
    signers: Vec<Arc<OracleSigner>>,
    broadcaster: Arc<dyn EpochBroadcaster>,
    registry_client: Option<ProtocolRegistryClient>,
    /// RPC transport used for on-chain epoch preflight/confirmation (F-01/F-02).
    rpc_transport: Option<Arc<dyn TonRpcTransport>>,
    /// Optional operational alert dispatcher (F-02/F-03/F-12).
    alert_dispatcher: Option<Arc<AlertDispatcher>>,
    onchain_epoch_id: Option<u64>,
    registered_pool_addresses: Option<Vec<TonAddress>>,
    registered_pool_scan_limit: usize,
    /// Explicitly configured optional markets (3..=31) resolved through the
    /// ProtocolRegistry alongside canonical 0..=2 (M1).
    optional_market_ids: BTreeSet<u16>,
    /// Overall wall-clock deadline for collecting optional extra feeds (`>= 3`).
    optional_feed_deadline: std::time::Duration,
    state: Option<OracleCheckpointV1>,
}

impl OracleDaemon {
    pub fn new(
        config: OracleRelayerConfig,
        adapters: HashMap<u16, Vec<Arc<dyn PriceSourceAdapter>>>,
        signer: Option<Arc<OracleSigner>>,
        broadcaster: Arc<dyn EpochBroadcaster>,
    ) -> Self {
        let store = CheckpointStore::new(config.checkpoint_path.clone());
        let registered_pool_scan_limit = config.registered_pool_scan_limit();
        Self {
            config,
            adapters,
            store,
            signers: signer.into_iter().collect(),
            broadcaster,
            registry_client: None,
            rpc_transport: None,
            alert_dispatcher: None,
            onchain_epoch_id: None,
            registered_pool_addresses: None,
            registered_pool_scan_limit,
            optional_market_ids: BTreeSet::new(),
            optional_feed_deadline: std::time::Duration::from_millis(
                DEFAULT_OPTIONAL_FEED_DEADLINE_MS,
            ),
            state: None,
        }
    }

    /// Overrides the bounded overall deadline for optional extra feeds (`>= 3`).
    pub fn with_optional_feed_deadline(mut self, deadline: std::time::Duration) -> Self {
        self.optional_feed_deadline = deadline;
        self
    }

    /// Attaches the RPC transport used for on-chain epoch preflight and
    /// post-broadcast confirmation (F-01/F-02).
    pub fn with_rpc_transport(mut self, transport: Arc<dyn TonRpcTransport>) -> Self {
        self.rpc_transport = Some(transport);
        self
    }

    /// Overrides the registered-pool `getRegisteredPool` scan bound
    /// (`ORACLE_REGISTERED_POOL_SCAN_LIMIT`, default 32, range 3..=256).
    pub fn with_registered_pool_scan_limit(mut self, scan_limit: usize) -> CoreResult<Self> {
        if !(MIN_ORACLE_REGISTERED_POOL_SCAN_LIMIT..=MAX_ORACLE_REGISTERED_POOL_SCAN_LIMIT)
            .contains(&scan_limit)
        {
            return Err(CoreError::Config(format!(
                "ORACLE_REGISTERED_POOL_SCAN_LIMIT must be in [{}, {}], got {}",
                MIN_ORACLE_REGISTERED_POOL_SCAN_LIMIT,
                MAX_ORACLE_REGISTERED_POOL_SCAN_LIMIT,
                scan_limit
            )));
        }
        self.registered_pool_scan_limit = scan_limit;
        Ok(self)
    }

    /// Attaches an operational alert dispatcher (F-02/F-03/F-12).
    pub fn with_alert_dispatcher(
        mut self,
        dispatcher: Option<Arc<AlertDispatcher>>,
    ) -> Self {
        self.alert_dispatcher = dispatcher;
        self
    }

    /// Explicitly opts optional market ids (3..=31) into ProtocolRegistry
    /// resolution in addition to canonical 0..=2 (M1).
    pub fn with_optional_markets<I>(mut self, market_ids: I) -> Self
    where
        I: IntoIterator<Item = u16>,
    {
        for market_id in market_ids {
            if (3..32).contains(&market_id) {
                self.optional_market_ids.insert(market_id);
            }
        }
        self
    }

    /// Installs a multi-signer quorum (ORACLE_QUORUM_SIGNERS_JSON).
    pub fn with_signers(mut self, signers: Vec<Arc<OracleSigner>>) -> Self {
        self.signers = signers;
        self
    }

    /// Enables ProtocolRegistry auto-discovery for inline pool fan-out using
    /// the supplied RPC transport (active V2 pools always + sunset V1 pools
    /// while `B_total > 0`).
    pub fn with_registry_transport(
        mut self,
        transport: Arc<dyn TonRpcTransport>,
    ) -> CoreResult<Self> {
        if self.rpc_transport.is_none() {
            self.rpc_transport = Some(transport.clone());
        }
        if let Some(addr) = self.config.protocol_registry_address {
            self.registry_client = Some(ProtocolRegistryClient::new(transport, addr)?);
        }
        Ok(self)
    }

    pub fn with_registry_client(mut self, client: ProtocolRegistryClient) -> Self {
        if self.rpc_transport.is_none() {
            self.rpc_transport = Some(client.transport());
        }
        self.registry_client = Some(client);
        self
    }

    async fn resolve_effective_inline_pools(&self) -> CoreResult<Vec<TonAddress>> {
        let mut pools: Vec<TonAddress> = Vec::new();
        let mut seen = std::collections::BTreeSet::new();
        for addr in &self.config.inline_pools {
            if seen.insert(addr.to_raw_string()) {
                pools.push(*addr);
            }
        }
        if let Some(client) = &self.registry_client {
            let mut optional_market_ids = self.optional_market_ids.clone();
            // Extra feed ids in the market-id range act as explicit optional
            // market hints (never poll unconfigured 3..31 ids — M1).
            for feed_id in &self.config.extra_feed_ids {
                if (3..32).contains(feed_id) {
                    optional_market_ids.insert(*feed_id);
                }
            }
            let snapshot = resolve_registry_markets_selected(
                client,
                optional_market_ids.iter().copied(),
                "aegis-oracle",
            )
            .await?;
            let transport = client.transport();
            for pool in snapshot.active_pools() {
                if seen.insert(pool.pool_addr.to_raw_string()) {
                    pools.push(pool.pool_addr);
                }
            }
            for pool in snapshot.sunset_pools() {
                if seen.contains(&pool.pool_addr.to_raw_string()) {
                    continue;
                }
                let rpc = AegisTonRpc::new(transport.clone(), pool.pool_addr, None, None)?;
                let has_debt = match rpc.get_pool_state().await {
                    Ok(ps) => ps.b_total > 0,
                    Err(_) => true, // fail-safe: keep servicing on RPC error
                };
                if has_debt {
                    seen.insert(pool.pool_addr.to_raw_string());
                    pools.push(pool.pool_addr);
                }
            }
        }
        // F-08: registered pools are already pushed via `st.pools` on-chain;
        // exclude them from inline_pools so they are not packed/hashed or
        // pushed twice and the contract's registeredCount + inlineCount matches
        // our gas preflight.
        let registered_count = match self.registered_pool_addresses.as_deref() {
            Some(registered) => {
                let mut registered_seen = BTreeSet::new();
                for addr in registered {
                    registered_seen.insert(addr.to_raw_string());
                }
                pools.retain(|addr| !registered_seen.contains(&addr.to_raw_string()));
                registered_seen.len()
            }
            None => DEFAULT_REGISTERED_POOL_COUNT,
        };
        if registered_count.saturating_add(pools.len()) > MAX_ORACLE_POOL_SLOTS {
            return Err(CoreError::Protocol(format!(
                "ORACLE_INLINE_POOLS + ProtocolRegistry fan-out plus {} registered pool(s) ({} inline) exceeds max {} entries",
                registered_count,
                pools.len(),
                MAX_ORACLE_POOL_SLOTS
            )));
        }
        Ok(pools)
    }

    fn ensure_state(&mut self) -> CoreResult<&OracleCheckpointV1> {
        if self.state.is_none() {
            let loaded = self.store.load()?;
            let cp = match loaded {
                Some(cp) => {
                    if cp.version != 1 {
                        return Err(CoreError::invalid(format!(
                            "unsupported oracle checkpoint version {}",
                            cp.version
                        )));
                    }
                    cp
                }
                None => OracleCheckpointV1::default(),
            };
            self.state = Some(cp);
        }
        self.state
            .as_ref()
            .ok_or_else(|| CoreError::invalid("oracle relayer state not initialized"))
    }

    pub fn state(&self) -> Option<&OracleCheckpointV1> {
        self.state.as_ref()
    }

    pub fn config(&self) -> &OracleRelayerConfig {
        &self.config
    }

    pub fn registered_pool_scan_limit(&self) -> usize {
        self.registered_pool_scan_limit
    }

    async fn enforce_cycle_price_jump_breaker(
        &self,
        feeds: &[AggregatedFeed],
        prev: &OracleCheckpointV1,
        now: u64,
    ) -> CoreResult<()> {
        let max_bps = self.config.max_cycle_jump_bps;
        if max_bps == 0 {
            return Ok(());
        }
        for feed in feeds {
            let Some(prev_feed) = prev
                .feeds
                .iter()
                .find(|f| f.feed_id == feed.feed_id)
            else {
                continue;
            };
            if prev_feed.median_price_wad == 0 {
                continue;
            }
            let diff = feed
                .median_price_wad
                .abs_diff(prev_feed.median_price_wad);
            let jump_bps = diff.saturating_mul(10_000) / prev_feed.median_price_wad;
            if jump_bps > u128::from(max_bps) {
                let message = format!(
                    "oracle cycle price-jump circuit breaker tripped: feed {} ({}) moved from {} to {} ({} bps > max {} bps)",
                    feed.feed_id,
                    feed.symbol,
                    prev_feed.median_price_wad,
                    feed.median_price_wad,
                    jump_bps,
                    max_bps
                );
                log_error("aegis-oracle", &message);
                let mut details = BTreeMap::new();
                details.insert(
                    "feedId".to_string(),
                    serde_json::Value::from(feed.feed_id as u64),
                );
                details.insert(
                    "symbol".to_string(),
                    serde_json::Value::from(feed.symbol.clone()),
                );
                details.insert(
                    "previousPriceWad".to_string(),
                    serde_json::Value::from(prev_feed.median_price_wad.to_string()),
                );
                details.insert(
                    "currentPriceWad".to_string(),
                    serde_json::Value::from(feed.median_price_wad.to_string()),
                );
                details.insert(
                    "jumpBps".to_string(),
                    serde_json::Value::from(jump_bps.to_string()),
                );
                details.insert(
                    "maxJumpBps".to_string(),
                    serde_json::Value::from(max_bps),
                );
                let alert = oracle_alert_event(
                    AlertKind::PriceJump,
                    AlertSeverity::Critical,
                    format!("oracle-cycle-jump:feed-{}", feed.feed_id),
                    message.clone(),
                    now,
                    Some(details),
                );
                let dispatcher = self.alert_dispatcher.clone();
                dispatch_oracle_alert(&dispatcher, &alert).await;
                return Err(CoreError::Protocol(message));
            }
        }
        Ok(())
    }

    async fn emit_leaf_budget_warnings(&self, now: u64) {
        for signer in &self.signers {
            let Ok(keystore) = load_keystore(&signer.keystore_path) else {
                continue;
            };
            let Some(slot_info) = keystore.public.slots.get(signer.slot as usize) else {
                continue;
            };
            let remaining = slot_info.capacity.saturating_sub(slot_info.next_leaf);
            if remaining >= self.config.leaf_warning_threshold {
                continue;
            }
            let estimated_hours = f64::from(remaining) * self.config.poll_interval_ms as f64
                / 3_600_000.0;
            let message = format!(
                "oracle keystore leaf budget LOW: signer_id={} slot={} remaining={}/{} leaves, estimated {:.2} hours to exhaustion at ORACLE_POLL_INTERVAL_MS={}ms",
                signer.signer_id,
                signer.slot,
                remaining,
                slot_info.capacity,
                estimated_hours,
                self.config.poll_interval_ms
            );
            log_warn("aegis-oracle", &message);
            let severity = if remaining == 0 {
                AlertSeverity::Critical
            } else {
                AlertSeverity::Warning
            };
            let mut details = BTreeMap::new();
            details.insert(
                "signerId".to_string(),
                serde_json::Value::from(u64::from(signer.signer_id)),
            );
            details.insert(
                "slot".to_string(),
                serde_json::Value::from(u64::from(signer.slot)),
            );
            details.insert(
                "remainingLeaves".to_string(),
                serde_json::Value::from(remaining),
            );
            details.insert(
                "capacity".to_string(),
                serde_json::Value::from(slot_info.capacity),
            );
            details.insert(
                "pollIntervalMs".to_string(),
                serde_json::Value::from(self.config.poll_interval_ms),
            );
            details.insert(
                "estimatedHoursToExhaustion".to_string(),
                serde_json::Value::from(format!("{estimated_hours:.2}")),
            );
            let alert = oracle_alert_event(
                AlertKind::MonitoringDegraded,
                severity,
                format!("oracle-leaf-budget:slot-{}-signer-{}", signer.slot, signer.signer_id),
                message,
                now,
                Some(details),
            );
            let dispatcher = self.alert_dispatcher.clone();
            dispatch_oracle_alert(&dispatcher, &alert).await;
        }
    }

    pub async fn run_cycle(&mut self, now_ts: Option<u64>) -> CoreResult<OracleCheckpointV1> {
        if !self.signers.is_empty() && self.config.min_sources < 2 {
            return Err(CoreError::Config(
                "MIN_SOURCES must be >= 2 when oracle signing is enabled (single-source quorum forbidden)"
                    .to_string(),
            ));
        }
        let now = now_ts.unwrap_or_else(system_now_sec);
        if now > u32::MAX as u64 {
            return Err(CoreError::invalid(
                "observation timestamp exceeds uint32 epochTs range",
            ));
        }
        let prev = self.ensure_state()?.clone();
        assert_oracle_epoch_timestamp_bounds(
            now as u32,
            now,
            prev.last_epoch_ts,
            self.config.future_skew_sec,
        )?;

        let live_broadcast_enabled = self.config.is_live_broadcast_enabled();
        if live_broadcast_enabled && self.broadcaster.is_noop() {
            let message = "live oracle broadcast mode is enabled (ORACLE_EPOCH_ADDRESS configured without ORACLE_DRY_RUN=true) but NoopBroadcaster is configured; refusing silent no-op".to_string();
            log_error("aegis-oracle", &message);
            let alert = oracle_alert_event(
                AlertKind::MonitoringDegraded,
                AlertSeverity::Critical,
                "oracle-noop-broadcaster".to_string(),
                message.clone(),
                now,
                None,
            );
            let dispatcher = self.alert_dispatcher.clone();
            dispatch_oracle_alert(&dispatcher, &alert).await;
            return Err(CoreError::Config(message));
        }
        let mut epoch_base_id = prev.last_epoch_id;
        let mut live_onchain_epoch: Option<(u64, u32, u8)> = None;
        if live_broadcast_enabled {
            let epoch_addr = self.config.oracle_epoch_address.ok_or_else(|| {
                CoreError::Config("live oracle broadcast requires ORACLE_EPOCH_ADDRESS".to_string())
            })?;
            let transport = self.rpc_transport.clone().ok_or_else(|| {
                CoreError::Config(
                    "live oracle broadcast requires an RPC transport for on-chain epoch preflight (getEpochState)"
                        .to_string(),
                )
            })?;
            // Live per-cycle on-chain preflight (no one-shot latch): fetch a
            // fresh getEpochState on EVERY live cycle before signing any leaf.
            let rpc = AegisTonRpc::new(
                transport,
                epoch_addr,
                Some(epoch_addr),
                None,
            )?;
            let onchain = rpc.get_epoch_state().await.map_err(|err| {
                CoreError::Protocol(format!(
                    "on-chain oracle epoch preflight getEpochState failed for {}: {err}",
                    epoch_addr.to_raw_string()
                ))
            })?;
            if onchain.threshold == 0 {
                return Err(CoreError::Protocol(format!(
                    "on-chain oracle epoch preflight rejected invalid threshold=0 for {}",
                    epoch_addr.to_raw_string()
                )));
            }
            self.onchain_epoch_id = Some(onchain.epoch_id);
            live_onchain_epoch = Some((onchain.epoch_id, onchain.epoch_ts, onchain.threshold));
            epoch_base_id = epoch_base_id.max(onchain.epoch_id);
        }

        // W1A F-01: never lower min_inlier_sources below min_sources; the
        // aggregator defaults to min_sources and rejects below-quorum overrides.
        let mut aggregated: Vec<AggregatedFeed> = Vec::with_capacity(CANONICAL_FEED_IDS.len());
        let mut usdt_agg: Option<AggregatedFeed> = None;
        // Aggregate USDT/USD first so TON/USD and tsTON/USD quotes sourced in
        // USDT can be normalized to USD before aggregation (F-09).
        for feed_id in [FEED_ID_USDT, FEED_ID_TON, FEED_ID_TSTON] {
            let adapters = self.adapters.get(&feed_id).cloned().unwrap_or_default();
            if adapters.is_empty() {
                return Err(CoreError::config(format!(
                    "OracleDaemon: no adapters configured for feed {feed_id}"
                )));
            }
            let collection = collect_quotes(&adapters).await;
            for failure in &collection.failures {
                log_warn(
                    "aegis-oracle",
                    &format!(
                        "feed {feed_id} source {} rejected: {}",
                        failure.source_id, failure.error
                    ),
                );
            }
            let opts = AggregatorOptions {
                now_ts: now,
                max_age_sec: self.config.max_source_age_sec,
                future_skew_sec: self.config.future_skew_sec,
                min_sources: self.config.min_sources,
                ..AggregatorOptions::default()
            };
            let normalized_quotes = if feed_id == FEED_ID_USDT {
                collapse_correlated_usdc_crosses(
                    collection.quotes,
                    &adapters,
                    opts.sigma_floor_wad,
                    opts.outlier_k,
                )
            } else {
                let usdt = usdt_agg.as_ref().ok_or_else(|| {
                    CoreError::invalid("USDT/USD reference aggregate unavailable")
                })?;
                normalize_usdt_quoted_quotes(feed_id, &adapters, collection.quotes, usdt)
            };
            let agg = aggregate_feed(feed_id, &normalized_quotes, &opts)?;
            if feed_id == FEED_ID_USDT {
                usdt_agg = Some(agg.clone());
            }
            aggregated.push(agg);
        }
        aggregated.sort_by_key(|f| f.feed_id);

        // Optional extra feeds (>= 3) are best-effort: degraded optional
        // feeds are skipped so canonical markets 0..2 keep fail-closed quorum.
        // Discover extra ids from config and any injected adapter map keys.
        let mut extra_feed_ids: Vec<u16> = self
            .config
            .extra_feed_ids
            .iter()
            .copied()
            .filter(|id| *id >= 3 && *id != 0xffff)
            .collect();
        for &id in self.adapters.keys() {
            if id >= 3 && id != 0xffff && !extra_feed_ids.contains(&id) {
                extra_feed_ids.push(id);
            }
        }
        extra_feed_ids.sort_unstable();
        extra_feed_ids.dedup();
        let mut join_set = tokio::task::JoinSet::new();
        for feed_id in extra_feed_ids.iter().copied() {
            let adapters = self.adapters.get(&feed_id).cloned().unwrap_or_default();
            if adapters.is_empty() {
                continue;
            }
            let opts = AggregatorOptions {
                now_ts: now,
                max_age_sec: self.config.max_source_age_sec,
                future_skew_sec: self.config.future_skew_sec,
                min_sources: self.config.min_sources,
                ..AggregatorOptions::default()
            };
            join_set.spawn(async move {
                let collection = collect_quotes(&adapters).await;
                let agg = aggregate_feed(feed_id, &collection.quotes, &opts);
                (feed_id, collection.failures, agg)
            });
        }
        let mut completed_optional: std::collections::BTreeMap<u16, AggregatedFeed> =
            std::collections::BTreeMap::new();
        if !join_set.is_empty() {
            let deadline = tokio::time::Instant::now() + self.optional_feed_deadline;
            loop {
                match tokio::time::timeout_at(deadline, join_set.join_next()).await {
                    Ok(Some(Ok((feed_id, failures, agg_res)))) => {
                        for failure in &failures {
                            log_warn(
                                "aegis-oracle",
                                &format!(
                                    "optional feed {feed_id} source {} rejected: {}",
                                    failure.source_id, failure.error
                                ),
                            );
                        }
                        match agg_res {
                            Ok(agg) => {
                                completed_optional.insert(feed_id, agg);
                            }
                            Err(err) => log_warn(
                                "aegis-oracle",
                                &format!("optional feed {feed_id} degraded: {err}"),
                            ),
                        }
                    }
                    Ok(Some(Err(join_err))) => {
                        log_warn(
                            "aegis-oracle",
                            &format!("optional feed task failed: {join_err}"),
                        );
                    }
                    Ok(None) => break,
                    Err(_) => {
                        log_warn(
                            "aegis-oracle",
                            &format!(
                                "optional feeds exceeded {}ms deadline — aborting remaining tasks and continuing with canonical + completed feeds",
                                self.optional_feed_deadline.as_millis()
                            ),
                        );
                        join_set.abort_all();
                        break;
                    }
                }
            }
        }
        for (_, agg) in completed_optional {
            aggregated.push(agg);
        }

        if self.config.max_cycle_jump_bps > 0 {
            self.enforce_cycle_price_jump_breaker(&aggregated, &prev, now)
                .await?;
        }

        let next_epoch_id = {
            let next = epoch_base_id
                .checked_add(1)
                .ok_or_else(|| CoreError::overflow("epoch id overflow"))?;
            if next >= self.config.start_epoch_id {
                next
            } else {
                self.config.start_epoch_id
            }
        };
        let bundle = build_epoch_bundle_with_extra_feeds(
            next_epoch_id,
            now as u32,
            &aggregated,
            &extra_feed_ids,
        )?;
        // Refresh registered-pool addresses on EVERY live cycle immediately
        // before resolving inline pools and running the gas preflight. RPC or
        // parse failure is fail-closed BEFORE any WOTS leaf is signed.
        if live_broadcast_enabled {
            let epoch_addr = self.config.oracle_epoch_address.ok_or_else(|| {
                CoreError::Config("live oracle broadcast requires ORACLE_EPOCH_ADDRESS".to_string())
            })?;
            let transport = self.rpc_transport.clone().ok_or_else(|| {
                CoreError::Config(
                    "live oracle broadcast requires an RPC transport for getRegisteredPool preflight"
                        .to_string(),
                )
            })?;
            let registered_pools = fetch_registered_pool_addresses(
                &transport,
                &epoch_addr,
                self.registered_pool_scan_limit,
            )
            .await
            .map_err(|err| {
                CoreError::Protocol(format!(
                    "registered pool preflight failed before signing any WOTS leaf: {err}"
                ))
            })?;
            self.registered_pool_addresses = Some(registered_pools);
        }
        // Inline pool fan-out (static + ProtocolRegistry active/sunset-with-debt)
        // is bound into the signed payload hash (H2/H3 fix).
        let effective_inline_pools = self.resolve_effective_inline_pools().await?;
        let payload_hash = if effective_inline_pools.is_empty() {
            bundle.payload_hash
        } else {
            let inline_cell = pack_address_list_cell(&effective_inline_pools)?;
            compute_oracle_epoch_payload_hash_with_inline_pools(
                bundle.epoch_id,
                bundle.epoch_ts,
                &bundle.root,
                &inline_cell,
            )
        };
        let mut unsigned_bundle = bundle.to_unsigned_bundle_json();
        unsigned_bundle.payload_hash_hex = hex::encode(payload_hash);

        let contract_addr = self
            .signers
            .first()
            .map(|s| s.contract_addr)
            .or_else(|| self.config.oracle_epoch_address.map(|a| a.hash))
            .unwrap_or([0u8; 32]);
        // M2: validate the complete local signer ID set BEFORE any WOTS leaf
        // is burned. Duplicate IDs are rejected here, never after signing.
        let mut local_ids: std::collections::BTreeSet<u8> = std::collections::BTreeSet::new();
        for signer in &self.signers {
            if !local_ids.insert(signer.signer_id) {
                return Err(CoreError::Config(format!(
                    "duplicate oracle signer_id {} in quorum configuration",
                    signer.signer_id
                )));
            }
        }
        // W3A-D5: reject duplicate local (keystore_path, slot) capacity and
        // duplicate local XMSS roots before counting quorum or signing any
        // leaf (two entries sharing a slot would burn leaf 0 then fail; two
        // entries sharing a root would inflate local_ids.len()).
        let mut local_keystore_slots: std::collections::BTreeSet<(PathBuf, u8)> =
            std::collections::BTreeSet::new();
        for signer in &self.signers {
            let slot_key = (
                canonical_keystore_path(&signer.keystore_path),
                signer.slot,
            );
            if !local_keystore_slots.insert(slot_key) {
                return Err(CoreError::Config(format!(
                    "duplicate local oracle signer keystorePath/slot entry in quorum configuration (signer_id {}, slot {})",
                    signer.signer_id, signer.slot
                )));
            }
        }
        let mut local_roots: std::collections::BTreeSet<String> =
            std::collections::BTreeSet::new();
        for signer in &self.signers {
            let normalized_root = signer.root_hex.to_ascii_lowercase();
            if !local_roots.insert(normalized_root) {
                return Err(CoreError::Config(format!(
                    "duplicate local oracle signer root_hex in quorum configuration (signer_id {})",
                    signer.signer_id
                )));
            }
        }
        if live_broadcast_enabled
            && self.config.cosigner_signatures_dir.is_some()
            && self.config.cosigner_allowed_roots.is_empty()
        {
            return Err(CoreError::Config(
                "ORACLE_COSIGNER_SIGNATURES_DIR in live broadcast mode requires ORACLE_COSIGNER_ALLOWED_ROOTS (XMMS root allowlist; pkSeed-only allowlists are not sufficient)"
                    .to_string(),
            ));
        }
        // W1A F-13 / W3A-D4: never sign/burn WOTS+C leaves for a
        // NoopBroadcaster unless ORACLE_DRY_RUN_SIGN=true was explicitly
        // enabled, even when the daemon config is live-broadcast capable.
        let signing_enabled = self.config.dry_run_sign || !self.broadcaster.is_noop();
        let cosigner_entries = if signing_enabled {
            match &self.config.cosigner_signatures_dir {
                Some(dir) => collect_cosigner_attestations_inner(
                    dir,
                    bundle.epoch_id,
                    bundle.epoch_ts,
                    &bundle.root_hex,
                    &payload_hash,
                    &contract_addr,
                    self.config.network_id,
                    now,
                    &local_ids,
                    &local_roots,
                    &self.config.cosigner_allowed_roots,
                    &self.config.cosigner_allowed_pk_seeds,
                )?,
                None => Vec::new(),
            }
        } else {
            Vec::new()
        };
        let unique_signer_count = if signing_enabled {
            // W3A-D5: count deduplicated local roots, never raw signer entries.
            local_roots.len() + cosigner_entries.len()
        } else {
            0
        };
        if unique_signer_count > aegis_core::ton::payloads::MAX_QUORUM_SIGS {
            return Err(CoreError::Protocol(format!(
                "oracle quorum assembled {} unique signature(s) exceeds max {}",
                unique_signer_count,
                aegis_core::ton::payloads::MAX_QUORUM_SIGS
            )));
        }
        if live_broadcast_enabled {
            let (onchain_epoch_id, onchain_epoch_ts, onchain_threshold) = live_onchain_epoch
                .ok_or_else(|| {
                    CoreError::Protocol(
                        "missing live on-chain oracle epoch preflight state before signing"
                            .to_string(),
                    )
                })?;
            if onchain_threshold == 0 {
                return Err(CoreError::Protocol(
                    "on-chain oracle threshold is invalid (0); refusing to sign".to_string(),
                ));
            }
            let required_quorum = self
                .config
                .min_quorum_signatures
                .max(usize::from(onchain_threshold));
            if unique_signer_count < required_quorum {
                return Err(CoreError::Protocol(format!(
                    "oracle quorum insufficient before broadcast: assembled {} unique signature source(s) < required quorum {} (min_quorum_signatures={}, on-chain threshold={}; ERR_PQ_QUORUM_INSUFFICIENT=106; configure ORACLE_QUORUM_SIGNERS_JSON or ORACLE_COSIGNER_SIGNATURES_DIR)",
                    unique_signer_count,
                    required_quorum,
                    self.config.min_quorum_signatures,
                    onchain_threshold
                )));
            }
            if bundle.epoch_id <= onchain_epoch_id {
                return Err(CoreError::Protocol(format!(
                    "oracle bundle epoch_id {} does not advance on-chain epoch_id {} (ERR_ORACLE_EPOCH_OLD)",
                    bundle.epoch_id, onchain_epoch_id
                )));
            }
            if u64::from(bundle.epoch_ts) < u64::from(onchain_epoch_ts) {
                return Err(CoreError::Protocol(format!(
                    "oracle bundle epoch_ts {} is older than on-chain epoch_ts {} (ERR_ORACLE_EPOCH_OLD)",
                    bundle.epoch_ts, onchain_epoch_ts
                )));
            }
        }
        // W1A F-02/F-08: validate final effective pool count (including
        // ProtocolRegistry-resolved inline pools, deduplicated by address
        // against registered pools when available), signer IDs, validUntil and
        // every signer keystore/slot capacity BEFORE burning any WOTS leaf.
        if signing_enabled {
            validate_oracle_forward_value_with_pools(
                self.config.forward_ton_amount,
                unique_signer_count,
                compute_pool_push_count(
                    &effective_inline_pools,
                    self.registered_pool_addresses.as_deref(),
                    DEFAULT_REGISTERED_POOL_COUNT,
                ),
            )?;
        }

        let mut signer_valid_until: Vec<u32> = Vec::with_capacity(self.signers.len());
        if signing_enabled {
            for signer in &self.signers {
                if signer.network_id != self.config.network_id {
                    return Err(CoreError::Config(format!(
                        "oracle signer {} network_id {} conflicts with effective oracle network_id {}",
                        signer.signer_id, signer.network_id, self.config.network_id
                    )));
                }
                let valid_until = now
                    .checked_add(signer.valid_until_sec as u64)
                    .filter(|v| *v <= u32::MAX as u64)
                    .ok_or_else(|| CoreError::overflow("valid_until exceeds uint32"))?
                    as u32;
                if u64::from(signer.valid_until_sec) > MAX_ORACLE_VALID_UNTIL_SEC {
                    return Err(CoreError::Config(format!(
                        "oracle signer {} valid_until_sec {} exceeds MAX_ORACLE_VALID_UNTIL_SEC {}",
                        signer.signer_id, signer.valid_until_sec, MAX_ORACLE_VALID_UNTIL_SEC
                    )));
                }
                validate_signer_slot(
                    &signer.keystore_path,
                    signer.slot,
                    signer.passphrase.as_bytes(),
                )
                .map_err(|err| {
                    CoreError::Config(format!(
                        "oracle signer {} preflight failed before signing: {err}",
                        signer.signer_id
                    ))
                })?;
                signer_valid_until.push(valid_until);
            }
        }

        let mut signed_bundle: Option<SignedEpochBundle> = None;
        let mut sigs: Vec<QuorumSigEntry> = Vec::with_capacity(unique_signer_count);
        let mut seen_signer_ids: std::collections::BTreeSet<u8> = std::collections::BTreeSet::new();
        if signing_enabled {
            for (signer, valid_until) in self
                .signers
                .iter()
                .zip(signer_valid_until.iter().copied())
            {
                debug_assert!(seen_signer_ids.insert(signer.signer_id));
                let fields = MessageFields {
                    workchain: 0,
                    contract_addr: signer.contract_addr,
                    network_id: signer.network_id,
                    valid_until,
                    payload_hash,
                };
                let signed = sign_with_message_fields(
                    &signer.keystore_path,
                    Some(signer.slot),
                    None,
                    signer.passphrase.as_bytes(),
                    &fields,
                )?;
                let wots = signature_json_to_wots(&signed.signature)?;
                sigs.push(QuorumSigEntry {
                    signer_id: signer.signer_id,
                    signature: wots,
                });
                if signed_bundle.is_none() {
                    signed_bundle = Some(SignedEpochBundle {
                        epoch_id: bundle.epoch_id,
                        epoch_ts: bundle.epoch_ts,
                        root_hex: bundle.root_hex.clone(),
                        payload_hash_hex: hex::encode(payload_hash),
                        signer_id: signer.signer_id,
                        signature: signed.signature,
                    });
                }
            }
        }
        for (entry, bundle_json) in cosigner_entries {
            if !seen_signer_ids.insert(entry.signer_id) {
                continue;
            }
            sigs.push(entry);
            if signed_bundle.is_none() {
                signed_bundle = Some(bundle_json);
            }
        }
        sigs.sort_by_key(|s| s.signer_id);
        debug_assert_eq!(sigs.len(), unique_signer_count);

        let next = OracleCheckpointV1 {
            version: 1,
            cycle_count: prev.cycle_count.saturating_add(1),
            last_epoch_id: bundle.epoch_id,
            last_epoch_ts: bundle.epoch_ts,
            last_root_hex: bundle.root_hex.clone(),
            last_payload_hash_hex: hex::encode(payload_hash),
            last_updated_ts: now,
            feeds: aggregated
                .iter()
                .map(|f| OracleFeedSummary {
                    feed_id: f.feed_id,
                    symbol: f.symbol.clone(),
                    median_price_wad: f.median_price_wad,
                    sigma0_wad: f.sigma0_wad,
                    sample_ts: f.sample_ts,
                    used_sources: f.used_sources,
                    rejected_sources: f.rejected_sources.clone(),
                })
                .collect(),
            last_unsigned_bundle: Some(unsigned_bundle.clone()),
            last_signed_bundle: signed_bundle.clone(),
            pending_broadcast: None,
        };

        if let Some(_signed) = &signed_bundle {
            // Persist reserved-epoch intent BEFORE broadcast so a crash or
            // broadcast failure after leaf commit cannot reuse this epoch id
            // or leaf on retry (AUD2-L7).
            let mut reserved = next.clone();
            reserved.pending_broadcast = Some(PendingOracleBroadcast {
                epoch_id: bundle.epoch_id,
                payload_hash_hex: hex::encode(payload_hash),
                reserved_ts: now,
            });
            self.store.save(&reserved)?;
            self.state = Some(reserved);

            let submission = EpochSubmission {
                epoch_id: bundle.epoch_id,
                epoch_ts: bundle.epoch_ts,
                epoch_price_root: bundle.root,
                payload_hash,
                sigs,
                inline_pools: effective_inline_pools.clone(),
                unsigned_bundle: unsigned_bundle.clone(),
            };
            let dispatcher = self.alert_dispatcher.clone();
            if let Err(err) = self.broadcaster.broadcast(&submission).await {
                let message = format!(
                    "oracle epoch {} broadcast failed: {err}",
                    bundle.epoch_id
                );
                log_error("aegis-oracle", &message);
                let alert = oracle_alert_event(
                    AlertKind::MonitoringDegraded,
                    AlertSeverity::Critical,
                    format!("oracle-broadcast-failed:epoch-{}", bundle.epoch_id),
                    message,
                    now,
                    None,
                );
                dispatch_oracle_alert(&dispatcher, &alert).await;
                return Err(err);
            }
            // F-02: never clear pending_broadcast until on-chain state reflects
            // the broadcasted epoch id and exact expected price root.
            if live_broadcast_enabled {
                if self.broadcaster.confirms_onchain() {
                    // The broadcaster already polled getEpochState and
                    // confirmed epoch+root before returning Ok.
                    self.onchain_epoch_id = Some(bundle.epoch_id);
                } else {
                    let transport = self.rpc_transport.clone().ok_or_else(|| {
                        CoreError::Config(
                            "live oracle broadcast requires an RPC transport for post-broadcast confirmation"
                                .to_string(),
                        )
                    })?;
                    let epoch_addr = self.config.oracle_epoch_address.ok_or_else(|| {
                        CoreError::Config(
                            "live oracle broadcast requires ORACLE_EPOCH_ADDRESS".to_string(),
                        )
                    })?;
                    if let Err(err) = confirm_oracle_epoch_onchain(
                        transport,
                        epoch_addr,
                        bundle.epoch_id,
                        bundle.root,
                        self.config.confirm_timeout_ms,
                        self.config.confirm_poll_ms,
                    )
                    .await
                    {
                        let message = format!(
                            "oracle epoch {} broadcast confirmation FAILED (pending_broadcast retained, epoch not cleared): {err}",
                            bundle.epoch_id
                        );
                        log_error("aegis-oracle", &message);
                        let alert = oracle_alert_event(
                            AlertKind::MonitoringDegraded,
                            AlertSeverity::Critical,
                            format!("oracle-confirm-failed:epoch-{}", bundle.epoch_id),
                            message.clone(),
                            now,
                            None,
                        );
                        dispatch_oracle_alert(&dispatcher, &alert).await;
                        return Err(CoreError::Protocol(message));
                    }
                    self.onchain_epoch_id = Some(bundle.epoch_id);
                }
            }
        }

        if self.config.bundle_out_path.is_some() {
            // Standalone unsigned bundle artifact (indexer/liquidator can point
            // ORACLE_BUNDLE_PATH / ORACLE_CHECKPOINT_PATH at this file).
            if let Some(path) = &self.config.bundle_out_path {
                write_json_atomic(path, &unsigned_bundle)?;
            }
        }
        self.store.save(&next)?;
        self.state = Some(next.clone());
        self.emit_leaf_budget_warnings(now).await;
        Ok(next)
    }
}

fn decode_hash32_hex(raw: &str, label: &str) -> CoreResult<[u8; 32]> {
    let s = raw.trim();
    let bytes = hex::decode(s)
        .map_err(|_| CoreError::Protocol(format!("{label} must be 64 hex characters")))?;
    if bytes.len() != 32 {
        return Err(CoreError::Protocol(format!(
            "{label} must be 32 bytes"
        )));
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes);
    Ok(out)
}

#[cfg(test)]
#[allow(clippy::too_many_arguments)]
fn collect_cosigner_attestations(
    dir: &std::path::Path,
    epoch_id: u64,
    epoch_ts: u32,
    root_hex: &str,
    payload_hash: &[u8; 32],
    contract_addr: &[u8; 32],
    network_id: i32,
    now: u64,
    exclude_ids: &std::collections::BTreeSet<u8>,
    allowed_roots: &[String],
    allowed_pk_seeds: &[String],
) -> CoreResult<Vec<(QuorumSigEntry, SignedEpochBundle)>> {
    collect_cosigner_attestations_inner(
        dir,
        epoch_id,
        epoch_ts,
        root_hex,
        payload_hash,
        contract_addr,
        network_id,
        now,
        exclude_ids,
        &std::collections::BTreeSet::new(),
        allowed_roots,
        allowed_pk_seeds,
    )
}

#[allow(clippy::too_many_arguments)]
fn collect_cosigner_attestations_inner(
    dir: &std::path::Path,
    epoch_id: u64,
    epoch_ts: u32,
    root_hex: &str,
    payload_hash: &[u8; 32],
    contract_addr: &[u8; 32],
    network_id: i32,
    now: u64,
    exclude_ids: &std::collections::BTreeSet<u8>,
    exclude_roots: &std::collections::BTreeSet<String>,
    allowed_roots: &[String],
    allowed_pk_seeds: &[String],
) -> CoreResult<Vec<(QuorumSigEntry, SignedEpochBundle)>> {
    let paths = match aegis_core::oracle::bundle::list_json_regular_files_no_follow(
        dir,
        "ORACLE_COSIGNER_SIGNATURES_DIR",
        256,
    ) {
        Ok(Some(paths)) => paths,
        Ok(None) => return Ok(Vec::new()),
        Err(err) => {
            return Err(CoreError::Config(format!(
                "ORACLE_COSIGNER_SIGNATURES_DIR {} rejected: {err}",
                dir.display()
            )))
        }
    };
    let expected_payload_hex = hex::encode(payload_hash);
    let expected_root = root_hex.to_ascii_lowercase();
    let mut out: Vec<(QuorumSigEntry, SignedEpochBundle)> = Vec::new();
    let mut seen_ids = exclude_ids.clone();
    // W1A F-09: deduplicate accepted cosigner quorum votes by cryptographic
    // XMSS root (not self-asserted signerId), including roots already owned by
    // local signers.
    let mut seen_roots = exclude_roots.clone();
    for path in paths {
        if out.len() + seen_ids.len() >= 64 {
            break;
        }
        let text = match aegis_core::oracle::bundle::read_bounded_regular_file_utf8(
            &path,
            1_048_576,
            "cosigner attestation",
        ) {
            Ok(text) => text,
            Err(err) => {
                if err.to_string().contains("exceeds max size") {
                    log_warn(
                        "aegis-oracle",
                        &format!(
                            "ignoring oversized cosigner attestation {}: {err}",
                            path.display()
                        ),
                    );
                }
                continue;
            }
        };
        let value: serde_json::Value = match serde_json::from_str(&text) {
            Ok(v) => v,
            Err(_) => {
                log_warn(
                    "aegis-oracle",
                    &format!("ignoring malformed cosigner JSON {}", path.display()),
                );
                continue;
            }
        };
        let obj = value
            .get("lastSignedBundle")
            .or_else(|| value.get("last_signed_bundle"))
            .unwrap_or(&value);
        let field_str = |names: &[&str]| -> Option<String> {
            let o = obj.as_object()?;
            names.iter().find_map(|n| {
                o.get(*n).and_then(|v| v.as_str().map(|s| s.to_string()))
            })
        };
        let field_u64 = |names: &[&str]| -> Option<u64> {
            let o = obj.as_object()?;
            names.iter().find_map(|n| {
                o.get(*n).and_then(|v| {
                    v.as_u64()
                        .or_else(|| v.as_str().and_then(|s| s.parse::<u64>().ok()))
                })
            })
        };
        let Some(att_epoch_id) = field_u64(&["epochId", "epoch_id"]) else {
            continue;
        };
        let Some(att_epoch_ts) = field_u64(&["epochTs", "epoch_ts"]) else {
            continue;
        };
        let Some(att_root) = field_str(&["rootHex", "root_hex"]) else {
            continue;
        };
        let Some(att_payload) = field_str(&["payloadHashHex", "payload_hash_hex"]) else {
            continue;
        };
        let Some(signer_id_u64) = field_u64(&["signerId", "signer_id"]) else {
            continue;
        };
        let Ok(signer_id) = u8::try_from(signer_id_u64) else {
            continue;
        };
        if att_epoch_id != epoch_id
            || att_epoch_ts != epoch_ts as u64
            || att_root.to_ascii_lowercase() != expected_root
            || att_payload.to_ascii_lowercase() != expected_payload_hex
            || seen_ids.contains(&signer_id)
        {
            continue;
        }
        let Some(sig_val) = obj.get("signature") else {
            continue;
        };
        let signature: SignatureJson = match serde_json::from_value(sig_val.clone()) {
            Ok(s) => s,
            Err(_) => {
                log_warn(
                    "aegis-oracle",
                    &format!("ignoring malformed cosigner signature {}", path.display()),
                );
                continue;
            }
        };
        let max_cosigner_valid_until = now
            .saturating_add(MAX_ORACLE_VALID_UNTIL_SEC)
            .min(u64::from(u32::MAX));
        if u64::from(signature.valid_until) < now
            || u64::from(signature.valid_until) > max_cosigner_valid_until
        {
            log_warn(
                "aegis-oracle",
                &format!(
                    "ignoring cosigner attestation with out-of-range validUntil {} (now={}, max={}) {}",
                    signature.valid_until,
                    now,
                    max_cosigner_valid_until,
                    path.display()
                ),
            );
            continue;
        }
        let wots = match signature_json_to_wots(&signature) {
            Ok(w) => w,
            Err(_) => continue,
        };
        let msg_hash = aegis_core::compute_msg_hash(
            0,
            contract_addr,
            network_id,
            wots.leaf_idx,
            wots.valid_until,
            payload_hash,
        );
        if signature.msg_hash.to_ascii_lowercase() != hex::encode(msg_hash) {
            continue;
        }
        let (Some(root_raw), Some(pk_raw), Some(height)) = (
            signature.root_hex.as_deref(),
            signature.pk_seed_hex.as_deref(),
            signature.height,
        ) else {
            log_warn(
                "aegis-oracle",
                &format!(
                    "ignoring cosigner attestation without root/pkSeed/height {}",
                    path.display()
                ),
            );
            continue;
        };
        let (Ok(root), Ok(pk)) = (
            decode_hash32_hex(root_raw, "signature.rootHex"),
            decode_hash32_hex(pk_raw, "signature.pkSeedHex"),
        ) else {
            continue;
        };
        let root_norm = hex::encode(root);
        let pk_norm = hex::encode(pk);
        if !allowed_roots.is_empty()
            && !allowed_roots
                .iter()
                .any(|allowed| allowed.eq_ignore_ascii_case(&root_norm))
        {
            log_warn(
                "aegis-oracle",
                &format!(
                    "ignoring cosigner attestation with unauthorized root {} {}",
                    root_norm,
                    path.display()
                ),
            );
            continue;
        }
        if !allowed_pk_seeds.is_empty()
            && !allowed_pk_seeds
                .iter()
                .any(|allowed| allowed.eq_ignore_ascii_case(&pk_norm))
        {
            log_warn(
                "aegis-oracle",
                &format!(
                    "ignoring cosigner attestation with unauthorized pkSeed {} {}",
                    pk_norm,
                    path.display()
                ),
            );
            continue;
        }
        if !aegis_core::verify_with_height(&wots, &msg_hash, &pk, &root, height) {
            log_warn(
                "aegis-oracle",
                &format!(
                    "ignoring cosigner attestation with invalid WOTS signature {}",
                    path.display()
                ),
            );
            continue;
        }
        // Only record the root after cryptographic verification so a bogus
        // early file can never shadow a later valid attestation with the same
        // root, while a copied valid attestation under another signerId cannot
        // inflate the quorum. Matching roots also cannot bypass ORACLE
        // COSIGNER_ALLOWED_ROOTS with a pkSeed-only match.
        if !seen_roots.insert(root_norm.clone()) {
            log_warn(
                "aegis-oracle",
                &format!(
                    "ignoring duplicate-root cosigner attestation root={} signerId={} {}",
                    root_norm,
                    signer_id,
                    path.display()
                ),
            );
            continue;
        }
        seen_ids.insert(signer_id);
        out.push((
            QuorumSigEntry {
                signer_id,
                signature: wots,
            },
            SignedEpochBundle {
                epoch_id,
                epoch_ts,
                root_hex: att_root,
                payload_hash_hex: expected_payload_hex.clone(),
                signer_id,
                signature,
            },
        ));
    }
    out.sort_by_key(|(entry, _)| entry.signer_id);
    Ok(out)
}

pub struct OracleDaemonDeps {
    pub adapters: HashMap<u16, Vec<Arc<dyn PriceSourceAdapter>>>,
    pub signer: Option<Arc<OracleSigner>>,
    pub broadcaster: Arc<dyn EpochBroadcaster>,
}

pub async fn run_oracle_daemon(
    config: OracleRelayerConfig,
    deps: OracleDaemonDeps,
) -> CoreResult<()> {
    let signers: Vec<Arc<OracleSigner>> = deps.signer.into_iter().collect();
    run_oracle_daemon_with_signers(config, deps.adapters, signers, deps.broadcaster).await
}

fn ton_rpc_stack_config(config: &OracleRelayerConfig) -> TonRpcStackConfig {
    TonRpcStackConfig {
        source: config.ton_rpc_source,
        network: config.ton_network,
        rpc_endpoint: config.rpc_endpoint.clone(),
        rpc_api_key: config.rpc_api_key.clone(),
        rpc_fallback_endpoints: config.rpc_fallback_endpoints.clone(),
        liteserver_config_path: config.ton_liteserver_config_path.clone(),
        adnl_max_connections: config.ton_adnl_max_connections,
        adnl_timeout_ms: config.ton_adnl_timeout_ms,
    }
}

fn build_ton_rpc_stack_from_config(
    config: &OracleRelayerConfig,
    http: Arc<dyn HttpTransport>,
) -> CoreResult<BuiltTonRpcStack> {
    build_ton_rpc_stack(&ton_rpc_stack_config(config), http)
}

async fn run_oracle_daemon_with_signers(
    config: OracleRelayerConfig,
    adapters: HashMap<u16, Vec<Arc<dyn PriceSourceAdapter>>>,
    signers: Vec<Arc<OracleSigner>>,
    broadcaster: Arc<dyn EpochBroadcaster>,
) -> CoreResult<()> {
    run_oracle_daemon_with_transport(
        config,
        adapters,
        signers,
        broadcaster,
        None,
        None,
        None,
    )
    .await
}

async fn run_oracle_daemon_with_transport(
    config: OracleRelayerConfig,
    adapters: HashMap<u16, Vec<Arc<dyn PriceSourceAdapter>>>,
    signers: Vec<Arc<OracleSigner>>,
    broadcaster: Arc<dyn EpochBroadcaster>,
    shared_transport: Option<Arc<dyn TonRpcTransport>>,
    lite_pool: Option<Arc<LiteClientPool>>,
    alert_dispatcher: Option<Arc<AlertDispatcher>>,
) -> CoreResult<()> {
    let poll_interval_ms = config.poll_interval_ms;
    let max_errors = config.max_consecutive_errors;
    let healthcheck = config.healthcheck_path.clone();
    let mut owned_lite_pool = lite_pool;
    let mut daemon_transport = shared_transport;
    if daemon_transport.is_none()
        && (config.is_live_broadcast_enabled() || config.protocol_registry_address.is_some())
    {
        if config.protocol_registry_address.is_some()
            && config.rpc_endpoint.is_none()
            && config.ton_rpc_source != TonRpcSource::Adnl
        {
            return Err(CoreError::Config(
                "PROTOCOL_REGISTRY_ADDRESS requires RPC_ENDPOINT".to_string(),
            ));
        }
        let http: Arc<dyn HttpTransport> = Arc::new(UreqHttpTransport);
        let stack = build_ton_rpc_stack_from_config(&config, http)?;
        owned_lite_pool = stack.lite_pool;
        daemon_transport = Some(stack.transport);
    }
    let mut daemon_inner = OracleDaemon::new(config.clone(), adapters, None, broadcaster)
        .with_signers(signers)
        .with_alert_dispatcher(alert_dispatcher);
    if let Some(transport) = daemon_transport.clone() {
        daemon_inner = daemon_inner.with_rpc_transport(transport);
    }
    if config.protocol_registry_address.is_some() {
        let transport = daemon_transport.ok_or_else(|| {
            CoreError::Config(
                "PROTOCOL_REGISTRY_ADDRESS requires an RPC transport".to_string(),
            )
        })?;
        daemon_inner = daemon_inner.with_registry_transport(transport)?;
    }
    let daemon = Arc::new(tokio::sync::Mutex::new(daemon_inner));
    let result = run_daemon_loop(
        "aegis-oracle",
        poll_interval_ms,
        max_errors,
        healthcheck,
        move || {
            let daemon = daemon.clone();
            async move {
                let cp = daemon.lock().await.run_cycle(None).await?;
                let root_prefix: String = cp.last_root_hex.chars().take(12).collect();
                log_info(
                    "aegis-oracle",
                    &format!(
                        "epoch={} ts={} root=0x{}…",
                        cp.last_epoch_id, cp.last_epoch_ts, root_prefix
                    ),
                );
                Ok(())
            }
        },
    )
    .await;
    if let Some(pool) = owned_lite_pool {
        pool.close_all();
    }
    result
}

fn resolve_signer_passphrase(
    config: &OracleRelayerConfig,
    signer: &QuorumSignerConfig,
    env: &EnvMap,
) -> CoreResult<SecretVec> {
    if let Some(path) = &signer.passphrase_file {
        return load_passphrase_file(path);
    }
    if let Some(var) = &signer.passphrase_env {
        let raw = env.get(var).ok_or_else(|| {
            CoreError::Config(format!(
                "quorum signer {} passphrase env {var} is not set",
                signer.signer_id
            ))
        })?;
        if raw.is_empty() {
            return Err(CoreError::Config(format!(
                "quorum signer {} passphrase env {var} is empty",
                signer.signer_id
            )));
        }
        if raw.len() > 4096 {
            return Err(CoreError::Config(
                "AEGIS passphrase exceeds max length 4096".to_string(),
            ));
        }
        return Ok(SecretVec::new(raw.as_bytes().to_vec()));
    }
    if let Some(path) = &config.passphrase_file {
        return load_passphrase_file(path);
    }
    let raw = env
        .get("AEGIS_PASSPHRASE")
        .ok_or_else(|| CoreError::Config("AEGIS_PASSPHRASE is not set".to_string()))?;
    if raw.is_empty() {
        return Err(CoreError::Config(
            "AEGIS_PASSPHRASE must not be empty".to_string(),
        ));
    }
    if raw.len() > 4096 {
        return Err(CoreError::Config(
            "AEGIS_PASSPHRASE exceeds max length 4096".to_string(),
        ));
    }
    Ok(SecretVec::new(raw.as_bytes().to_vec()))
}

/// Builds the active Oracle signer quorum: prefers `ORACLE_QUORUM_SIGNERS_JSON`
/// multi-signer entries, otherwise falls back to the single legacy keystore.
pub fn build_signers_from_env(
    config: &OracleRelayerConfig,
    env: &EnvMap,
) -> CoreResult<Vec<Arc<OracleSigner>>> {
    if config.quorum_signers.is_empty() {
        return Ok(build_signer_from_env(config, env)?.into_iter().collect());
    }
    let contract = config
        .oracle_epoch_address
        .ok_or_else(|| CoreError::Config("ORACLE_EPOCH_ADDRESS is required".to_string()))?;
    let mut out = Vec::with_capacity(config.quorum_signers.len());
    for signer_cfg in &config.quorum_signers {
        if let Some(signer_network_id) = signer_cfg.network_id {
            if signer_network_id != config.network_id {
                return Err(CoreError::Config(format!(
                    "ORACLE_QUORUM_SIGNERS_JSON signer {} networkId {} conflicts with effective oracle network_id {}",
                    signer_cfg.signer_id, signer_network_id, config.network_id
                )));
            }
        }
        if let Some(valid_until_sec) = signer_cfg.valid_until_sec {
            if u64::from(valid_until_sec) > MAX_ORACLE_VALID_UNTIL_SEC {
                return Err(CoreError::Config(format!(
                    "ORACLE_QUORUM_SIGNERS_JSON signer {} validUntilSec {} exceeds MAX_ORACLE_VALID_UNTIL_SEC {}",
                    signer_cfg.signer_id, valid_until_sec, MAX_ORACLE_VALID_UNTIL_SEC
                )));
            }
        }
        let passphrase = resolve_signer_passphrase(config, signer_cfg, env)?;
        let signer = OracleSigner::new(
            signer_cfg.keystore_path.clone(),
            signer_cfg.keystore_slot,
            passphrase,
            signer_cfg.signer_id,
            contract.hash,
            config.network_id,
            signer_cfg.valid_until_sec.unwrap_or(config.valid_until_sec),
        )?;
        out.push(Arc::new(signer));
    }
    Ok(out)
}

pub fn build_signer_from_env(
    config: &OracleRelayerConfig,
    env: &EnvMap,
) -> CoreResult<Option<Arc<OracleSigner>>> {
    let Some(keystore_path) = &config.keystore_path else {
        return Ok(None);
    };
    let contract = config
        .oracle_epoch_address
        .ok_or_else(|| CoreError::Config("ORACLE_EPOCH_ADDRESS is required".to_string()))?;
    let passphrase = if let Some(path) = &config.passphrase_file {
        load_passphrase_file(path)?
    } else {
        let raw = env
            .get("AEGIS_PASSPHRASE")
            .ok_or_else(|| CoreError::Config("AEGIS_PASSPHRASE is not set".to_string()))?;
        if raw.is_empty() {
            return Err(CoreError::Config(
                "AEGIS_PASSPHRASE must not be empty".to_string(),
            ));
        }
        if raw.len() > 4096 {
            return Err(CoreError::Config(
                "AEGIS_PASSPHRASE exceeds max length 4096".to_string(),
            ));
        }
        SecretVec::new(raw.as_bytes().to_vec())
    };
    let signer = OracleSigner::new(
        keystore_path.clone(),
        config.keystore_slot,
        passphrase,
        config.signer_id,
        contract.hash,
        config.network_id,
        config.valid_until_sec,
    )?;
    Ok(Some(Arc::new(signer)))
}

fn build_toncenter_broadcaster_with_transport(
    config: &OracleRelayerConfig,
    transport: Arc<dyn TonRpcTransport>,
    alert_dispatcher: Option<Arc<AlertDispatcher>>,
) -> CoreResult<ToncenterEpochBroadcaster> {
    let addr = config.oracle_epoch_address.ok_or_else(|| {
        CoreError::Config(
            "live oracle broadcast requires ORACLE_EPOCH_ADDRESS".to_string(),
        )
    })?;
    let builtin_wallet_signer = build_builtin_wallet_signer_from_config(config)?;
    if config.oracle_signer_hook_path.is_some() && builtin_wallet_signer.is_some() {
        return Err(CoreError::Config(
            "ORACLE_SIGNER_HOOK_PATH conflicts with built-in wallet signer configuration (ORACLE_WALLET_SEED_FILE / ORACLE_WALLET_SEED_ENV); configure exactly one signer backend"
                .to_string(),
        ));
    }
    let signer: Arc<dyn OracleBocSigner> = if let Some(hook_path) =
        config.oracle_signer_hook_path.clone()
    {
        validate_signer_hook_file(&hook_path, "ORACLE_SIGNER_HOOK_PATH")?;
        Arc::new(
            CommandOracleBocSigner::new(hook_path)?
                .with_timeout_ms(config.oracle_signer_hook_timeout_ms)?,
        )
    } else if let Some(wallet_signer) = builtin_wallet_signer {
        Arc::new(WalletV4R2OracleBocSigner::new(
            wallet_signer,
            transport.clone(),
            config.valid_until_sec,
        )?)
    } else {
        return Err(CoreError::Config(
            "live oracle broadcast requires ORACLE_SIGNER_HOOK_PATH (external wallet/KMS signer hook) or a built-in WalletV4R2 seed (ORACLE_WALLET_SEED_FILE / ORACLE_WALLET_SEED_ENV)"
                .to_string(),
        ));
    };
    let broadcaster = ToncenterEpochBroadcaster::new(
        transport,
        addr,
        signer,
        config.forward_ton_amount,
    )?
    .with_registered_pool_scan_limit(config.registered_pool_scan_limit())?
    .with_min_quorum(config.min_quorum_signatures)?
    .with_confirmation(config.confirm_timeout_ms, config.confirm_poll_ms)?
    .with_alert_dispatcher(alert_dispatcher);
    Ok(broadcaster)
}

fn build_broadcaster_with_transport(
    config: &OracleRelayerConfig,
    transport: Arc<dyn TonRpcTransport>,
    alert_dispatcher: Option<Arc<AlertDispatcher>>,
) -> CoreResult<Arc<dyn EpochBroadcaster>> {
    if !config.is_live_broadcast_enabled() {
        return Ok(Arc::new(NoopBroadcaster));
    }
    let broadcaster =
        build_toncenter_broadcaster_with_transport(config, transport, alert_dispatcher)?;
    Ok(Arc::new(broadcaster))
}

pub fn build_broadcaster_from_env(
    config: &OracleRelayerConfig,
    http: Arc<dyn HttpTransport>,
) -> CoreResult<Arc<dyn EpochBroadcaster>> {
    build_broadcaster_from_env_with_alert_dispatcher(config, http, None)
}

pub fn build_broadcaster_from_env_with_alert_dispatcher(
    config: &OracleRelayerConfig,
    http: Arc<dyn HttpTransport>,
    alert_dispatcher: Option<Arc<AlertDispatcher>>,
) -> CoreResult<Arc<dyn EpochBroadcaster>> {
    if !config.is_live_broadcast_enabled() {
        return Ok(Arc::new(NoopBroadcaster));
    }
    let stack = build_ton_rpc_stack_from_config(config, http)?;
    build_broadcaster_with_transport(config, stack.transport, alert_dispatcher)
}

pub async fn run_from_env(env: &EnvMap) -> CoreResult<()> {
    let config = load_oracle_relayer_config(env)?;
    let http: Arc<dyn HttpTransport> = Arc::new(UreqHttpTransport);
    let alert_dispatcher = create_alert_dispatcher_from_env(env, http.clone())?;
    let adapters = create_oracle_feed_adapters(&config, http.clone(), None)?;
    let signers = build_signers_from_env(&config, env)?;
    let live_enabled = config.is_live_broadcast_enabled();
    let needs_transport = live_enabled || config.protocol_registry_address.is_some();
    let (broadcaster, shared_transport, lite_pool) = if needs_transport {
        let stack = build_ton_rpc_stack_from_config(&config, http)?;
        let broadcaster = build_broadcaster_with_transport(
            &config,
            stack.transport.clone(),
            alert_dispatcher.clone(),
        )?;
        (broadcaster, Some(stack.transport), stack.lite_pool)
    } else {
        (Arc::new(NoopBroadcaster) as Arc<dyn EpochBroadcaster>, None, None)
    };
    run_oracle_daemon_with_transport(
        config,
        adapters,
        signers,
        broadcaster,
        shared_transport,
        lite_pool,
        alert_dispatcher,
    )
    .await
}

#[cfg(test)]
mod tests {
    use super::*;
    use aegis_core::keystore::{create_keystore_from_seeds, load_keystore, write_keystore_atomic};
    use aegis_core::oracle::aggregator::PriceQuote;
    use aegis_core::ton::cell::CellBuilder;
    use aegis_core::ton::stack::TonInt;
    use aegis_core::verify_with_height;
    use aegis_core::{compute_msg_hash, hash_oracle_epoch_payload, OracleMerkleTree};
    use async_trait::async_trait;
    use std::sync::Mutex;
    use tempfile::tempdir;

    struct FixedAdapter {
        id: String,
        price: u128,
        sigma: u128,
        ts: u32,
    }

    #[async_trait]
    impl PriceSourceAdapter for FixedAdapter {
        fn source_id(&self) -> &str {
            &self.id
        }
        async fn fetch_quote(&self) -> CoreResult<PriceQuote> {
            Ok(PriceQuote {
                source_id: self.id.clone(),
                price_wad: self.price,
                sigma_wad: self.sigma,
                sample_ts: self.ts,
            })
        }
    }

    struct CurrencyFixedAdapter {
        id: String,
        price: u128,
        sigma: u128,
        ts: u32,
        currency: QuoteCurrency,
    }

    #[async_trait]
    impl PriceSourceAdapter for CurrencyFixedAdapter {
        fn source_id(&self) -> &str {
            &self.id
        }
        fn quote_currency(&self) -> QuoteCurrency {
            self.currency
        }
        async fn fetch_quote(&self) -> CoreResult<PriceQuote> {
            Ok(PriceQuote {
                source_id: self.id.clone(),
                price_wad: self.price,
                sigma_wad: self.sigma,
                sample_ts: self.ts,
            })
        }
    }

    #[tokio::test]
    async fn run_cycle_normalizes_usdt_quoted_quotes_with_usdt_aggregate() {
        use aegis_core::math::WAD;
        let dir = tempdir().unwrap();
        let config = base_config(dir.path());
        let usdt_ts = 1_700_000_000u32;
        let quote_ts = 1_700_000_005u32;
        let mk = |id: &str, price: u128, ts: u32, currency: QuoteCurrency| {
            Arc::new(CurrencyFixedAdapter {
                id: id.to_string(),
                price,
                sigma: 0,
                ts,
                currency,
            }) as Arc<dyn PriceSourceAdapter>
        };
        let mut adapters: HashMap<u16, Vec<Arc<dyn PriceSourceAdapter>>> = HashMap::new();
        let usdt_price = 900_000_000_000_000_000u128; // USDT/USD = 0.90
        adapters.insert(
            FEED_ID_USDT,
            vec![
                mk("u-a", usdt_price, usdt_ts, QuoteCurrency::Usd),
                mk("u-b", usdt_price, usdt_ts, QuoteCurrency::Usd),
                mk("u-c", usdt_price, usdt_ts, QuoteCurrency::Usd),
            ],
        );
        // 10 USDT * 0.90 = 9 USD, matching the USD-quoted source at 9.
        adapters.insert(
            FEED_ID_TON,
            vec![
                mk("ton-usd", 9 * WAD, quote_ts, QuoteCurrency::Usd),
                mk("ton-usdt-a", 10 * WAD, quote_ts, QuoteCurrency::Usdt),
                mk("ton-usdt-b", 10 * WAD, quote_ts, QuoteCurrency::Usdt),
            ],
        );
        // 30 USDT * 0.90 = 27 USD, matching the USD-quoted source at 27.
        adapters.insert(
            FEED_ID_TSTON,
            vec![
                mk("tston-usd", 27 * WAD, quote_ts, QuoteCurrency::Usd),
                mk("tston-usdt-a", 30 * WAD, quote_ts, QuoteCurrency::Usdt),
                mk("tston-usdt-b", 30 * WAD, quote_ts, QuoteCurrency::Usdt),
            ],
        );
        let mut daemon = OracleDaemon::new(config, adapters, None, Arc::new(NoopBroadcaster));
        let cp = daemon.run_cycle(Some(1_700_000_010)).await.unwrap();
        assert_eq!(cp.feeds.len(), 3);
        assert_eq!(
            cp.feeds.iter().map(|f| f.feed_id).collect::<Vec<_>>(),
            vec![0, 1, 2]
        );
        let feed = |id: u16| cp.feeds.iter().find(|f| f.feed_id == id).unwrap();
        assert_eq!(feed(FEED_ID_USDT).median_price_wad, usdt_price);
        let ton = feed(FEED_ID_TON);
        assert_eq!(ton.median_price_wad, 9 * WAD);
        assert_eq!(ton.sample_ts, usdt_ts);
        assert!(ton.sigma0_wad > 0);
        let tston = feed(FEED_ID_TSTON);
        assert_eq!(tston.median_price_wad, 27 * WAD);
        assert_eq!(tston.sample_ts, usdt_ts);
        assert!(tston.sigma0_wad > 0);
    }

    #[tokio::test]
    async fn normalize_usdt_quoted_quotes_propagates_reference_sigma_uncertainty() {
        use aegis_core::oracle::aggregator::{aggregate_feed, AggregatorOptions};
        use aegis_core::u256::mul_div_floor_u128;
        let adapters: Vec<Arc<dyn PriceSourceAdapter>> = vec![Arc::new(CurrencyFixedAdapter {
            id: "ton-usdt".to_string(),
            price: 0,
            sigma: 0,
            ts: 0,
            currency: QuoteCurrency::Usdt,
        })];
        let ts = 100u32;
        let usdt_quotes = vec![
            PriceQuote {
                source_id: "u-a".to_string(),
                price_wad: 900_000_000_000_000_000,
                sigma_wad: 1_000_000_000_000_000,
                sample_ts: ts,
            },
            PriceQuote {
                source_id: "u-b".to_string(),
                price_wad: 900_000_000_000_000_000,
                sigma_wad: 1_000_000_000_000_000,
                sample_ts: ts,
            },
            PriceQuote {
                source_id: "u-c".to_string(),
                price_wad: 900_000_000_000_000_000,
                sigma_wad: 1_000_000_000_000_000,
                sample_ts: ts,
            },
        ];
        let usdt_agg = aggregate_feed(
            FEED_ID_USDT,
            &usdt_quotes,
            &AggregatorOptions {
                now_ts: ts as u64,
                ..AggregatorOptions::default()
            },
        )
        .unwrap();
        assert!(usdt_agg.sigma0_wad > 0);
        let quotes = vec![PriceQuote {
            source_id: "ton-usdt".to_string(),
            price_wad: 10 * WAD,
            sigma_wad: 0,
            sample_ts: ts + 2,
        }];
        let normalized =
            normalize_usdt_quoted_quotes(FEED_ID_TON, &adapters, quotes, &usdt_agg);
        assert_eq!(normalized.len(), 1);
        assert_eq!(normalized[0].price_wad, 9 * WAD);
        let expected_sigma = mul_div_floor_u128(10 * WAD, usdt_agg.sigma0_wad, WAD).unwrap();
        assert!(expected_sigma > 0);
        assert_eq!(normalized[0].sigma_wad, expected_sigma);
        assert_eq!(normalized[0].sample_ts, ts);
    }

    #[tokio::test]
    async fn run_cycle_rejects_two_of_three_collusion_after_one_outlier_rejected() {
        use aegis_core::math::WAD;
        let dir = tempdir().unwrap();
        let mut config = base_config(dir.path());
        config.min_sources = 3;
        let mk = |id: &str, price: u128| {
            Arc::new(FixedAdapter {
                id: id.to_string(),
                price,
                sigma: 0,
                ts: 1_700_000_000,
            }) as Arc<dyn PriceSourceAdapter>
        };
        let mut adapters: HashMap<u16, Vec<Arc<dyn PriceSourceAdapter>>> = HashMap::new();
        // W1A F-01 PoC: two colluding sources at 2.00 plus one at 2.10.
        // MAD rejects 2.10 leaving only 2 inliers < min_sources=3 => fail closed.
        adapters.insert(
            FEED_ID_USDT,
            vec![mk("u-a", WAD), mk("u-b", WAD), mk("u-c", 50 * WAD)],
        );
        adapters.insert(
            FEED_ID_TON,
            vec![
                mk("t-a", 2 * WAD),
                mk("t-b", 2 * WAD),
                mk("t-c", 2_100_000_000_000_000_000u128),
            ],
        );
        adapters.insert(
            FEED_ID_TSTON,
            vec![mk("s-a", 3 * WAD), mk("s-b", 3 * WAD), mk("s-c", 150 * WAD)],
        );
        let mut daemon = OracleDaemon::new(config, adapters, None, Arc::new(NoopBroadcaster));
        let err = daemon.run_cycle(Some(1_700_000_010)).await.unwrap_err();
        assert!(
            err.to_string().contains("(2 < 3)"),
            "expected 2-of-3 collusion to fail closed: {err}"
        );

        // Valid 4-source config with one outlier still leaves 3 inliers and passes.
        let dir2 = tempdir().unwrap();
        let mut config2 = base_config(dir2.path());
        config2.min_sources = 3;
        let mut adapters2: HashMap<u16, Vec<Arc<dyn PriceSourceAdapter>>> = HashMap::new();
        adapters2.insert(
            FEED_ID_USDT,
            vec![mk("u-a", WAD), mk("u-b", WAD), mk("u-c", WAD), mk("u-d", 50 * WAD)],
        );
        adapters2.insert(
            FEED_ID_TON,
            vec![
                mk("t-a", 2 * WAD),
                mk("t-b", 2 * WAD),
                mk("t-c", 2 * WAD),
                mk("t-d", 100 * WAD),
            ],
        );
        adapters2.insert(
            FEED_ID_TSTON,
            vec![
                mk("s-a", 3 * WAD),
                mk("s-b", 3 * WAD),
                mk("s-c", 3 * WAD),
                mk("s-d", 150 * WAD),
            ],
        );
        let mut daemon2 = OracleDaemon::new(config2, adapters2, None, Arc::new(NoopBroadcaster));
        let cp = daemon2.run_cycle(Some(1_700_000_010)).await.unwrap();
        for f in &cp.feeds {
            assert_eq!(f.used_sources, 3);
            assert_eq!(f.rejected_sources.len(), 1);
        }
    }

    fn fixed_adapters(ts: u32) -> HashMap<u16, Vec<Arc<dyn PriceSourceAdapter>>> {
        let mut map: HashMap<u16, Vec<Arc<dyn PriceSourceAdapter>>> = HashMap::new();
        let mk = |prefix: &str, price: u128, sigma: u128| -> Vec<Arc<dyn PriceSourceAdapter>> {
            vec![
                Arc::new(FixedAdapter {
                    id: format!("{prefix}-a"),
                    price,
                    sigma,
                    ts,
                }),
                Arc::new(FixedAdapter {
                    id: format!("{prefix}-b"),
                    price: price + price / 1000,
                    sigma,
                    ts,
                }),
                Arc::new(FixedAdapter {
                    id: format!("{prefix}-c"),
                    price: price - price / 1000,
                    sigma,
                    ts,
                }),
            ]
        };
        map.insert(
            FEED_ID_TON,
            mk("ton", 2_500_000_000_000_000_000, 10_000_000_000_000_000),
        );
        map.insert(
            FEED_ID_USDT,
            mk("usdt", 1_000_000_000_000_000_000, 1_000_000_000_000_000),
        );
        map.insert(
            FEED_ID_TSTON,
            mk("tston", 2_600_000_000_000_000_000, 20_000_000_000_000_000),
        );
        map
    }

    fn base_config(dir: &std::path::Path) -> OracleRelayerConfig {
        OracleRelayerConfig {
            checkpoint_path: dir.join("oracle-state.json"),
            poll_interval_ms: 1000,
            max_consecutive_errors: 10,
            healthcheck_path: None,
            max_source_age_sec: 60,
            future_skew_sec: 5,
            source_timeout_ms: 5_000,
            min_sources: 3,
            registered_pool_scan_limit: DEFAULT_ORACLE_REGISTERED_POOL_SCAN_LIMIT,
            extra_feed_ids: Vec::new(),
            start_epoch_id: 1,
            pyth_base_url: "https://hermes.pyth.network".to_string(),
            pyth_api_key: None,
            pyth_ton_price_id: DEFAULT_PYTH_TON_PRICE_ID.to_string(),
            pyth_usdt_price_id: DEFAULT_PYTH_USDT_PRICE_ID.to_string(),
            binance_base_url: "https://api.binance.com".to_string(),
            binance_ton_symbol: "GRAMUSDT".to_string(),
            binance_usdt_symbol: "USDCUSDT".to_string(),
            okx_base_url: "https://www.okx.com".to_string(),
            okx_ton_inst_id: "GRAM-USDT".to_string(),
            okx_usdt_inst_id: "USDT-USDC".to_string(),
            kraken_base_url: "https://api.kraken.com".to_string(),
            kraken_usdt_pair: "USDTUSD".to_string(),
            kraken_ton_pair: "TONUSD".to_string(),
            coinbase_base_url: "https://api.exchange.coinbase.com".to_string(),
            coinbase_usdt_product_id: "USDT-USD".to_string(),
            coinbase_ton_product_id: "TON-USD".to_string(),
            defillama_base_url: "https://coins.llama.fi".to_string(),
            stonfi_base_url: "https://api.ston.fi".to_string(),
            stonfi_ton_asset: DEFAULT_TON_ASSET.to_string(),
            stonfi_usdt_asset: DEFAULT_USDT_ASSET.to_string(),
            stonfi_tston_asset: DEFAULT_TSTON_ASSET.to_string(),
            dedust_base_url: "https://api.dedust.io".to_string(),
            dedust_ton_usdt_pool: None,
            dedust_tston_ton_pool: None,
            tonstakers_base_url: "https://api.tonstakers.com".to_string(),
            keystore_path: None,
            keystore_slot: 0,
            passphrase_file: None,
            signer_id: 1,
            oracle_epoch_address: None,
            network_id: -239,
            valid_until_sec: 300,
            rpc_endpoint: None,
            rpc_api_key: None,
            ton_rpc_source: TonRpcSource::default(),
            ton_network: TonNetwork::Mainnet,
            rpc_fallback_endpoints: Vec::new(),
            ton_liteserver_config_path: None,
            ton_adnl_max_connections: aegis_core::DEFAULT_TON_ADNL_MAX_CONNECTIONS,
            ton_adnl_timeout_ms: aegis_core::DEFAULT_TON_ADNL_TIMEOUT_MS,
            inline_pools: Vec::new(),
            protocol_registry_address: None,
            oracle_signer_hook_path: None,
            oracle_signer_hook_timeout_ms: DEFAULT_SIGNER_HOOK_TIMEOUT_MS,
            wallet_seed_file: None,
            wallet_seed_env: None,
            wallet_subwallet_id: WALLET_V4R2_DEFAULT_SUBWALLET_ID,
            forward_ton_amount: DEFAULT_ORACLE_FORWARD_TON_AMOUNT_NANO,
            dry_run: false,
            dry_run_sign: false,
            confirm_timeout_ms: DEFAULT_ORACLE_CONFIRM_TIMEOUT_MS,
            confirm_poll_ms: DEFAULT_ORACLE_CONFIRM_POLL_MS,
            max_cycle_jump_bps: DEFAULT_MAX_CYCLE_JUMP_BPS,
            leaf_warning_threshold: DEFAULT_LEAF_WARNING_THRESHOLD,
            quorum_signers: Vec::new(),
            cosigner_signatures_dir: None,
            cosigner_allowed_roots: Vec::new(),
            cosigner_allowed_pk_seeds: Vec::new(),
            min_quorum_signatures: 2,
            bundle_out_path: None,
        }
    }

    struct RecordingBroadcaster {
        submissions: Mutex<Vec<EpochSubmission>>,
        fail: Mutex<bool>,
    }

    #[async_trait]
    impl EpochBroadcaster for RecordingBroadcaster {
        async fn broadcast(&self, submission: &EpochSubmission) -> CoreResult<()> {
            if *self.fail.lock().unwrap() {
                return Err(CoreError::Http("broadcast failed".to_string()));
            }
            self.submissions.lock().unwrap().push(EpochSubmission {
                epoch_id: submission.epoch_id,
                epoch_ts: submission.epoch_ts,
                epoch_price_root: submission.epoch_price_root,
                payload_hash: submission.payload_hash,
                sigs: submission.sigs.clone(),
                inline_pools: submission.inline_pools.clone(),
                unsigned_bundle: submission.unsigned_bundle.clone(),
            });
            Ok(())
        }
    }

    #[tokio::test]
    async fn unsigned_cycle_builds_bundle_and_checkpoints_payload_hash() {
        let dir = tempdir().unwrap();
        let config = base_config(dir.path());
        let broadcaster = Arc::new(RecordingBroadcaster {
            submissions: Mutex::new(Vec::new()),
            fail: Mutex::new(false),
        });
        let mut daemon = OracleDaemon::new(
            config.clone(),
            fixed_adapters(1_700_000_000),
            None,
            broadcaster.clone(),
        );
        let cp = daemon.run_cycle(Some(1_700_000_000)).await.unwrap();
        assert_eq!(cp.cycle_count, 1);
        assert_eq!(cp.last_epoch_id, 1);
        assert_eq!(cp.last_epoch_ts, 1_700_000_000);
        assert_eq!(cp.feeds.len(), 3);
        assert!(cp.last_signed_bundle.is_none());
        let unsigned = cp.last_unsigned_bundle.as_ref().unwrap();
        assert_eq!(unsigned.leaves.len(), 3);
        assert_eq!(unsigned.proofs.len(), 3);
        // Verify checkpointed root/payload hash against independently rebuilt tree.
        let leaves: Vec<OraclePriceLeaf> = unsigned
            .leaves
            .iter()
            .map(|l| OraclePriceLeaf {
                feed_id: l.feed_id,
                price_wad: l.price_wad,
                sigma_wad: l.sigma_wad,
                sample_ts: l.sample_ts,
            })
            .collect();
        let tree = OracleMerkleTree::new(&leaves).unwrap();
        assert_eq!(unsigned.root_hex, hex::encode(tree.root()));
        let expected_payload = hash_oracle_epoch_payload(1, 1_700_000_000, &tree.root());
        assert_eq!(unsigned.payload_hash_hex, hex::encode(expected_payload));
        assert_eq!(cp.last_root_hex, unsigned.root_hex);
        assert_eq!(cp.last_payload_hash_hex, unsigned.payload_hash_hex);
        // Unsigned mode does not broadcast.
        assert!(broadcaster.submissions.lock().unwrap().is_empty());
        // Proof verification: rebuild each proof and check inclusion.
        for proof_json in &unsigned.proofs {
            let proof = OracleProof {
                feed_id: proof_json.feed_id,
                price_wad: proof_json.price_wad,
                sigma_wad: proof_json.sigma_wad,
                sample_ts: proof_json.sample_ts,
                steps: proof_json
                    .steps
                    .iter()
                    .map(|s| aegis_core::OracleMerkleStep {
                        is_right: s.is_right,
                        sibling: aegis_core::keystore::parse_hash32(&s.sibling_hex, "sibling")
                            .unwrap(),
                    })
                    .collect(),
            };
            assert!(OracleMerkleTree::verify_proof(&proof, &tree.root()));
        }
        // Atomic checkpoint roundtrip.
        let store = CheckpointStore::<OracleCheckpointV1>::new(&config.checkpoint_path);
        let saved = store.load().unwrap().unwrap();
        assert_eq!(saved, cp);
        // Next cycle increments epoch id and timestamp.
        let cp2 = daemon.run_cycle(Some(1_700_000_030)).await.unwrap();
        assert_eq!(cp2.last_epoch_id, 2);
        assert_eq!(cp2.cycle_count, 2);
    }

    #[tokio::test]
    async fn optional_extra_feeds_are_included_when_healthy_and_skipped_when_degraded() {
        let dir = tempdir().unwrap();
        let mut config = base_config(dir.path());
        config.extra_feed_ids = vec![3];
        let mut adapters = fixed_adapters(1_700_000_000);
        adapters.insert(
            3,
            vec![
                Arc::new(FixedAdapter {
                    id: "extra-a".to_string(),
                    price: 1_000_000_000_000_000_000,
                    sigma: 10_000_000_000_000_000,
                    ts: 1_700_000_000,
                }),
                Arc::new(FixedAdapter {
                    id: "extra-b".to_string(),
                    price: 1_001_000_000_000_000_000,
                    sigma: 10_000_000_000_000_000,
                    ts: 1_700_000_000,
                }),
                Arc::new(FixedAdapter {
                    id: "extra-c".to_string(),
                    price: 999_000_000_000_000_000,
                    sigma: 10_000_000_000_000_000,
                    ts: 1_700_000_000,
                }),
            ],
        );
        let broadcaster = Arc::new(NoopBroadcaster);
        let mut daemon = OracleDaemon::new(config.clone(), adapters, None, broadcaster.clone());
        let cp = daemon.run_cycle(Some(1_700_000_000)).await.unwrap();
        assert_eq!(cp.feeds.len(), 4);
        let bundle = cp.last_unsigned_bundle.as_ref().unwrap();
        assert_eq!(bundle.leaves.len(), 4);
        assert!(bundle.leaves.iter().any(|l| l.feed_id == 3));
        assert!(bundle.proofs.iter().any(|p| p.feed_id == 3));

        // Degraded optional feed (1 source < min_sources=3) must not halt
        // canonical markets 0..2.
        let dir2 = tempdir().unwrap();
        let mut config2 = base_config(dir2.path());
        config2.extra_feed_ids = vec![3];
        let mut adapters2 = fixed_adapters(1_700_000_000);
        adapters2.insert(
            3,
            vec![Arc::new(FixedAdapter {
                id: "extra-only".to_string(),
                price: 1_000_000_000_000_000_000,
                sigma: 10_000_000_000_000_000,
                ts: 1_700_000_000,
            })],
        );
        let mut daemon2 = OracleDaemon::new(config2, adapters2, None, broadcaster);
        let cp2 = daemon2.run_cycle(Some(1_700_000_000)).await.unwrap();
        assert_eq!(cp2.feeds.len(), 3);
        assert_eq!(cp2.last_unsigned_bundle.as_ref().unwrap().leaves.len(), 3);
        assert!(cp2
            .last_unsigned_bundle
            .as_ref()
            .unwrap()
            .leaves
            .iter()
            .all(|l| l.feed_id < 3));
    }

    #[tokio::test]
    async fn signed_cycle_commits_leaf_before_broadcast_and_verifies() {
        let dir = tempdir().unwrap();
        let ks_path = dir.path().join("oracle-ks.json");
        let master = [0x11u8; 32];
        let pk = [0x22u8; 32];
        let passphrase = b"oracle-pass";
        let ks = create_keystore_from_seeds(&master, &pk, 4, passphrase).unwrap();
        write_keystore_atomic(&ks_path, &ks).unwrap();
        let mut config = base_config(dir.path());
        config.keystore_path = Some(ks_path.clone());
        config.oracle_epoch_address = Some(TonAddress::new(0, [0x33u8; 32]));
        config.dry_run = true;
        config.signer_id = 7;
        config.max_source_age_sec = 1000;
        let signer = Arc::new(
            OracleSigner::new(
                ks_path.clone(),
                0,
                SecretVec::new(passphrase.to_vec()),
                7,
                [0x33u8; 32],
                -239,
                300,
            )
            .unwrap(),
        );
        let broadcaster = Arc::new(RecordingBroadcaster {
            submissions: Mutex::new(Vec::new()),
            fail: Mutex::new(false),
        });
        let mut daemon = OracleDaemon::new(
            config.clone(),
            fixed_adapters(1_700_000_000),
            Some(signer.clone()),
            broadcaster.clone(),
        );
        let cp = daemon.run_cycle(Some(1_700_000_000)).await.unwrap();
        let signed = cp.last_signed_bundle.as_ref().unwrap();
        assert_eq!(signed.signer_id, 7);
        assert_eq!(signed.signature.leaf_idx, 0);
        assert_eq!(signed.signature.slot, Some(0));
        assert_eq!(signed.signature.slot_offset, Some(0));
        {
            let subs = broadcaster.submissions.lock().unwrap();
            assert_eq!(subs.len(), 1);
            assert_eq!(subs[0].sigs.len(), 1);
            assert_eq!(
                subs[0].payload_hash,
                aegis_core::keystore::parse_hash32(&signed.payload_hash_hex, "payload").unwrap()
            );
            let sig = &subs[0].sigs[0];
            assert_eq!(sig.signer_id, 7);
            let msg_hash = compute_msg_hash(
                0,
                &[0x33u8; 32],
                -239,
                sig.signature.leaf_idx,
                1_700_000_300,
                &subs[0].payload_hash,
            );
            assert_eq!(hex::encode(msg_hash), signed.signature.msg_hash);
            let xmss_root = aegis_core::keystore::parse_hash32(
                signed.signature.root_hex.as_ref().unwrap(),
                "xmss root",
            )
            .unwrap();
            assert!(verify_with_height(
                &sig.signature,
                &msg_hash,
                &pk,
                &xmss_root,
                4
            ));
        }
        // Keystore leaf committed: next cycle uses leaf 1.
        let cp2 = daemon.run_cycle(Some(1_700_000_030)).await.unwrap();
        assert_eq!(
            cp2.last_signed_bundle.as_ref().unwrap().signature.leaf_idx,
            1
        );
        let loaded = load_keystore(&ks_path).unwrap();
        assert_eq!(loaded.public.slots[0].next_leaf, 2);
        // Restart daemon: loads checkpoint epoch id 2 and continues at leaf 2.
        let mut daemon2 = OracleDaemon::new(
            config,
            fixed_adapters(1_700_000_060),
            Some(signer),
            broadcaster.clone(),
        );
        let cp3 = daemon2.run_cycle(Some(1_700_000_060)).await.unwrap();
        assert_eq!(cp3.last_epoch_id, 3);
        assert_eq!(
            cp3.last_signed_bundle.as_ref().unwrap().signature.leaf_idx,
            2
        );
        // Broadcast failure after signing still consumes the leaf (commit-before-sign).
        *broadcaster.fail.lock().unwrap() = true;
        let err = daemon2.run_cycle(Some(1_700_000_090)).await;
        assert!(err.is_err());
        let loaded = load_keystore(&ks_path).unwrap();
        assert_eq!(loaded.public.slots[0].next_leaf, 4);
        // Next successful cycle uses leaf 4 (slot 0 exhausted at height 4 capacity 4 => fails).
        *broadcaster.fail.lock().unwrap() = false;
        let err = daemon2.run_cycle(Some(1_700_000_120)).await;
        assert!(err.is_err()); // slot 0 exhausted; never reuses a leaf
    }

    #[test]
    fn config_env_alignment_and_hardening() {
        let mut env = EnvMap::new();
        env.insert("ORACLE_DRY_RUN".to_string(), "true".to_string());
        env.insert("MIN_SOURCES".to_string(), "2".to_string());
        env.insert("ORACLE_POLL_INTERVAL_MS".to_string(), "12000".to_string());
        env.insert("ORACLE_START_EPOCH_ID".to_string(), "5".to_string());
        env.insert(
            "PYTH_TON_PRICE_ID".to_string(),
            DEFAULT_PYTH_TON_PRICE_ID.to_string(),
        );
        env.insert(
            "ORACLE_INLINE_POOLS".to_string(),
            "EQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAM9c".to_string(),
        );
        env.insert(
            "RPC_API_KEY".to_string(),
            "super-secret-rpc-key".to_string(),
        );
        env.insert(
            "PYTH_HERMES_API_KEY".to_string(),
            "super-secret-pyth-key".to_string(),
        );
        let cfg = load_oracle_relayer_config(&env).unwrap();
        let dbg = format!("{cfg:?}");
        assert!(!dbg.contains("super-secret-rpc-key"));
        assert!(!dbg.contains("super-secret-pyth-key"));
        assert!(dbg.contains("redacted"));
        assert_eq!(cfg.min_sources, 2); // explicit override allowed
        assert_eq!(cfg.poll_interval_ms, 12000);
        assert_eq!(cfg.start_epoch_id, 5);
        assert_eq!(cfg.inline_pools.len(), 1);
        // Default min_sources is H-8 hardened 3 (explicit dry-run mode).
        let mut default_env = EnvMap::new();
        default_env.insert("ORACLE_DRY_RUN".to_string(), "true".to_string());
        let cfg_default = load_oracle_relayer_config(&default_env).unwrap();
        assert_eq!(cfg_default.min_sources, 3);
        assert_eq!(cfg_default.poll_interval_ms, 30_000);
        assert_eq!(cfg_default.start_epoch_id, 1);
        assert_eq!(cfg_default.binance_ton_symbol, "GRAMUSDT");
        assert_eq!(cfg_default.okx_ton_inst_id, "GRAM-USDT");
        assert_eq!(cfg_default.kraken_base_url, "https://api.kraken.com");
        assert_eq!(cfg_default.kraken_usdt_pair, "USDTUSD");
        assert_eq!(cfg_default.kraken_ton_pair, "TONUSD");
        assert_eq!(cfg_default.coinbase_ton_product_id, "TON-USD");
        assert_eq!(cfg_default.defillama_base_url, "https://coins.llama.fi");
        assert_eq!(cfg_default.confirm_timeout_ms, 30_000);
        assert_eq!(cfg_default.confirm_poll_ms, 3_000);
        assert_eq!(cfg_default.max_cycle_jump_bps, 2_500);
        assert!(cfg_default.dry_run);
        assert!(cfg_default.extra_feed_ids.is_empty());
        // F-07: ORACLE_EXTRA_FEED_IDS is rejected at config load (not silently ignored).
        let mut extra_env = EnvMap::new();
        extra_env.insert("ORACLE_EXTRA_FEED_IDS".to_string(), "3, 7".to_string());
        let err = load_oracle_relayer_config(&extra_env).unwrap_err();
        assert!(err.to_string().contains("ORACLE_EXTRA_FEED_IDS"), "{err}");
        assert!(err.to_string().contains("not supported"), "{err}");
        let mut bad_extra = EnvMap::new();
        bad_extra.insert("ORACLE_EXTRA_FEED_IDS".to_string(), "2".to_string());
        assert!(load_oracle_relayer_config(&bad_extra).is_err());
        bad_extra.insert("ORACLE_EXTRA_FEED_IDS".to_string(), "3,3".to_string());
        assert!(load_oracle_relayer_config(&bad_extra).is_err());
        // Masterchain inline pool rejected (T-08).
        let mut bad = EnvMap::new();
        bad.insert("ORACLE_DRY_RUN".to_string(), "true".to_string());
        bad.insert("ORACLE_INLINE_POOLS".to_string(), format!("-1:{:064x}", 1));
        assert!(load_oracle_relayer_config(&bad).is_err());
        // Keystore requires epoch address + passphrase source.
        let mut ks = EnvMap::new();
        ks.insert(
            "ORACLE_KEYSTORE_PATH".to_string(),
            "/tmp/ks.json".to_string(),
        );
        assert!(load_oracle_relayer_config(&ks).is_err());
        ks.insert(
            "ORACLE_EPOCH_ADDRESS".to_string(),
            "EQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAM9c".to_string(),
        );
        ks.insert("ORACLE_DRY_RUN".to_string(), "true".to_string());
        assert!(load_oracle_relayer_config(&ks).is_err()); // no passphrase source
        ks.insert("AEGIS_PASSPHRASE".to_string(), "test".to_string());
        assert!(load_oracle_relayer_config(&ks).is_ok());
        // Bad Pyth id rejected.
        let mut bad_id = EnvMap::new();
        bad_id.insert("PYTH_TON_PRICE_ID".to_string(), "0x1234".to_string());
        assert!(load_oracle_relayer_config(&bad_id).is_err());
        // Masterchain STON.fi asset rejected.
        let mut bad_asset = EnvMap::new();
        bad_asset.insert("STONFI_TON_ASSET".to_string(), format!("-1:{:064x}", 1));
        assert!(load_oracle_relayer_config(&bad_asset).is_err());
    }

    #[test]
    fn adapter_factory_builds_three_canonical_feeds_and_optional_dedust() {
        struct MockHttp;
        #[async_trait]
        impl HttpTransport for MockHttp {
            async fn send(
                &self,
                _request: aegis_core::http::HttpRequest,
            ) -> CoreResult<aegis_core::http::HttpResponse> {
                Err(CoreError::Http("offline test".to_string()))
            }
        }
        let dir = tempdir().unwrap();
        let mut cfg = base_config(dir.path());
        let http: Arc<dyn HttpTransport> = Arc::new(MockHttp);
        let map = create_oracle_feed_adapters(&cfg, http.clone(), Some(1_700_000_000)).unwrap();
        assert_eq!(map.len(), 3);
        let ids = |feed: u16| -> Vec<String> {
            map.get(&feed)
                .unwrap()
                .iter()
                .map(|a| a.source_id().to_string())
                .collect()
        };
        assert_eq!(
            ids(0),
            vec![
                "pyth-ton-usd",
                "binance-ton-usd",
                "okx-ton-usd",
                "stonfi-ton-usd",
                "kraken-ton-usd",
                "coinbase-ton-usd",
                "defillama-ton-usd"
            ]
        );
        assert_eq!(
            ids(1),
            vec![
                "pyth-usdt-usd",
                "binance-usdt-usd",
                "okx-usdt-usd",
                "kraken-usdt-usd",
                "coinbase-usdt-usd",
                "defillama-usdt-usd"
            ]
        );
        assert_eq!(
            ids(2),
            vec![
                "tonstakers-x-pyth-ton",
                "tonstakers-x-binance-ton",
                "stonfi-tston-usd",
                "tonstakers-x-okx-ton",
                "tonstakers-x-kraken-ton",
                "tonstakers-x-coinbase-ton",
                "defillama-tston-usd"
            ]
        );
        let currencies = |feed: u16| -> HashMap<String, QuoteCurrency> {
            map.get(&feed)
                .unwrap()
                .iter()
                .map(|a| (a.source_id().to_string(), a.quote_currency()))
                .collect()
        };
        assert_eq!(currencies(0)["pyth-ton-usd"], QuoteCurrency::Usd);
        assert_eq!(currencies(0)["binance-ton-usd"], QuoteCurrency::Usdt);
        assert_eq!(currencies(0)["okx-ton-usd"], QuoteCurrency::Usdt);
        assert_eq!(currencies(0)["stonfi-ton-usd"], QuoteCurrency::Usdt);
        assert_eq!(currencies(0)["kraken-ton-usd"], QuoteCurrency::Usd);
        assert_eq!(currencies(0)["coinbase-ton-usd"], QuoteCurrency::Usd);
        assert_eq!(currencies(0)["defillama-ton-usd"], QuoteCurrency::Usd);
        assert_eq!(currencies(1)["pyth-usdt-usd"], QuoteCurrency::Usd);
        assert_eq!(currencies(1)["kraken-usdt-usd"], QuoteCurrency::Usd);
        assert_eq!(currencies(1)["coinbase-usdt-usd"], QuoteCurrency::Usd);
        assert_eq!(currencies(1)["defillama-usdt-usd"], QuoteCurrency::Usd);
        assert_eq!(currencies(1)["binance-usdt-usd"], QuoteCurrency::Usdc);
        assert_eq!(currencies(1)["okx-usdt-usd"], QuoteCurrency::Usdc);
        assert_eq!(
            currencies(2)["tonstakers-x-pyth-ton"],
            QuoteCurrency::Usd
        );
        assert_eq!(
            currencies(2)["tonstakers-x-binance-ton"],
            QuoteCurrency::Usdt
        );
        assert_eq!(
            currencies(2)["tonstakers-x-okx-ton"],
            QuoteCurrency::Usdt
        );
        assert_eq!(
            currencies(2)["tonstakers-x-kraken-ton"],
            QuoteCurrency::Usd
        );
        assert_eq!(
            currencies(2)["tonstakers-x-coinbase-ton"],
            QuoteCurrency::Usd
        );
        assert_eq!(currencies(2)["defillama-tston-usd"], QuoteCurrency::Usd);
        assert_eq!(currencies(2)["stonfi-tston-usd"], QuoteCurrency::Usdt);
        cfg.dedust_ton_usdt_pool = Some(DEFAULT_TON_ASSET.to_string());
        cfg.dedust_tston_ton_pool = Some(DEFAULT_TON_ASSET.to_string());
        let map2 = create_oracle_feed_adapters(&cfg, http, None).unwrap();
        assert_eq!(map2.get(&0).unwrap().len(), 8);
        assert_eq!(map2.get(&1).unwrap().len(), 6);
        assert_eq!(map2.get(&2).unwrap().len(), 8);
    }

    #[test]
    fn submission_builder_payload_hash_matches_inline_pools() {
        let sig = QuorumSigEntry {
            signer_id: 7,
            signature: aegis_core::WotsSignature {
                leaf_idx: 5,
                valid_until: 1_766_260_000,
                counter: 49_191,
                chains: vec![[0x11u8; 32]; 136],
                auth_path: vec![[0x22u8; 32]; 4],
            },
        };
        let pools = vec![TonAddress::new(0, [0u8; 32])];
        let params = OracleEpochUpdateParams {
            op_id: 1,
            new_epoch: 1,
            epoch_ts: 1_700_000_000,
            epoch_price_root: [0x55u8; 32],
            sigs: vec![sig],
            inline_pools: pools,
        };
        let built = build_oracle_update_epoch(&params).unwrap();
        assert!(built.has_inline_pools);
        assert_eq!(
            built.payload_hash,
            aegis_core::compute_oracle_epoch_payload_hash_with_inline_pools(
                1,
                1_700_000_000,
                &[0x55u8; 32],
                built.inline_pool_cell.as_ref().unwrap()
            )
        );
    }
    #[test]
    fn config_paths_reject_control_chars_and_bad_passphrase_sources() {
        let mut env = EnvMap::new();
        env.insert(
            "ORACLE_KEYSTORE_PATH".to_string(),
            "/tmp/bad\npath".to_string(),
        );
        assert!(load_oracle_relayer_config(&env).is_err());
        let mut env2 = EnvMap::new();
        env2.insert(
            "ORACLE_KEYSTORE_PASSPHRASE_FILE".to_string(),
            "/tmp/bad\rpath".to_string(),
        );
        assert!(load_oracle_relayer_config(&env2).is_err());
        // A path > 512 chars is rejected before file access.
        let mut env3 = EnvMap::new();
        env3.insert(
            "ORACLE_KEYSTORE_PATH".to_string(),
            format!("/tmp/{}", "a".repeat(600)),
        );
        assert!(load_oracle_relayer_config(&env3).is_err());
        // Oversized env passphrase is rejected without echoing it.
        let mut env4 = EnvMap::new();
        env4.insert(
            "ORACLE_KEYSTORE_PATH".to_string(),
            "/tmp/ks.json".to_string(),
        );
        env4.insert(
            "ORACLE_EPOCH_ADDRESS".to_string(),
            "EQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAM9c".to_string(),
        );
        env4.insert("ORACLE_DRY_RUN".to_string(), "true".to_string());
        env4.insert("AEGIS_PASSPHRASE".to_string(), "x".repeat(4097));
        let cfg = load_oracle_relayer_config(&env4).unwrap();
        let err = build_signer_from_env(&cfg, &env4).err().unwrap();
        assert!(err.to_string().contains("max length"));
    }

    struct MockEpochTransport {
        epoch: Mutex<(u64, [u8; 32])>,
        epoch_ts: Mutex<u32>,
        threshold: Mutex<u8>,
        signer_count: Mutex<u8>,
        seqno: Mutex<u32>,
        calls: Mutex<Vec<String>>,
        sent_bocs: Mutex<Vec<Vec<u8>>>,
        registered_pools: Mutex<std::collections::BTreeMap<u16, TonAddress>>,
        fail_registered_pool: Mutex<bool>,
    }

    impl MockEpochTransport {
        fn new(epoch_id: u64, root: [u8; 32]) -> Self {
            Self {
                epoch: Mutex::new((epoch_id, root)),
                epoch_ts: Mutex::new(1_700_000_000),
                threshold: Mutex::new(1),
                signer_count: Mutex::new(1),
                seqno: Mutex::new(0),
                calls: Mutex::new(Vec::new()),
                sent_bocs: Mutex::new(Vec::new()),
                registered_pools: Mutex::new(std::collections::BTreeMap::new()),
                fail_registered_pool: Mutex::new(false),
            }
        }

        fn set_epoch(&self, epoch_id: u64, root: [u8; 32]) {
            *self.epoch.lock().unwrap() = (epoch_id, root);
        }

        fn set_epoch_ts(&self, epoch_ts: u32) {
            *self.epoch_ts.lock().unwrap() = epoch_ts;
        }

        fn set_threshold(&self, threshold: u8) {
            *self.threshold.lock().unwrap() = threshold;
        }

        fn set_registered_pool(&self, market_id: u16, pool: TonAddress) {
            self.registered_pools
                .lock()
                .unwrap()
                .insert(market_id, pool);
        }

        fn clear_registered_pools(&self) {
            self.registered_pools.lock().unwrap().clear();
        }

        fn set_registered_pool_error(&self, fail: bool) {
            *self.fail_registered_pool.lock().unwrap() = fail;
        }

        fn epoch_calls(&self) -> usize {
            self.calls
                .lock()
                .unwrap()
                .iter()
                .filter(|m| m.as_str() == "getEpochState")
                .count()
        }

        fn seqno_calls(&self) -> usize {
            self.calls
                .lock()
                .unwrap()
                .iter()
                .filter(|m| m.as_str() == "seqno")
                .count()
        }
    }

    #[async_trait]
    impl TonRpcTransport for MockEpochTransport {
        async fn run_get_method(
            &self,
            _address: &TonAddress,
            method: &str,
            stack: Vec<StackValue>,
        ) -> CoreResult<aegis_core::ton::stack::GetMethodResult> {
            self.calls.lock().unwrap().push(method.to_string());
            match method {
                "getEpochState" => {
                    let (epoch_id, root) = *self.epoch.lock().unwrap();
                    Ok(aegis_core::ton::stack::GetMethodResult {
                        exit_code: 0,
                        stack: vec![
                            StackValue::int_u64(epoch_id),
                            StackValue::int(u128::from(*self.epoch_ts.lock().unwrap())),
                            StackValue::Int(TonInt::from_u256(U256::from_be_bytes(root))),
                            StackValue::int(u128::from(*self.threshold.lock().unwrap())),
                            StackValue::int(u128::from(*self.signer_count.lock().unwrap())),
                        ],
                        gas_used: None,
                    })
                }
                "getRegisteredPool" => {
                    let market_id = match stack.first() {
                        Some(StackValue::Int(i)) => i.to_u16().unwrap_or(u16::MAX),
                        _ => return Err(CoreError::Protocol("bad market id".to_string())),
                    };
                    if *self.fail_registered_pool.lock().unwrap() {
                        return Err(CoreError::RpcTransport(format!(
                            "simulated getRegisteredPool({market_id}) RPC failure"
                        )));
                    }
                    let pools = self.registered_pools.lock().unwrap();
                    let value = match pools.get(&market_id) {
                        Some(addr) => {
                            let cell = CellBuilder::new()
                                .store_address(addr)
                                .unwrap()
                                .build()
                                .unwrap();
                            StackValue::Slice(cell.to_boc())
                        }
                        None => StackValue::Null,
                    };
                    Ok(aegis_core::ton::stack::GetMethodResult {
                        exit_code: 0,
                        stack: vec![value],
                        gas_used: None,
                    })
                }
                "seqno" => Ok(aegis_core::ton::stack::GetMethodResult {
                    exit_code: 0,
                    stack: vec![StackValue::int(u128::from(*self.seqno.lock().unwrap()))],
                    gas_used: None,
                }),
                "getPoolState" => Ok(aegis_core::ton::stack::GetMethodResult {
                    exit_code: 0,
                    stack: Vec::new(),
                    gas_used: None,
                }),
                other => Err(CoreError::Protocol(format!("unexpected getter {other}"))),
            }
        }

        async fn send_boc(
            &self,
            boc: &[u8],
        ) -> CoreResult<aegis_core::ton::stack::SendBocResult> {
            self.sent_bocs.lock().unwrap().push(boc.to_vec());
            self.epoch.lock().unwrap().0 += 1;
            Ok(aegis_core::ton::stack::SendBocResult {
                accepted: true,
                hash: Some("accepted".to_string()),
            })
        }
    }

    struct ChainUpdatingBroadcaster {
        transport: Arc<MockEpochTransport>,
        submissions: Mutex<Vec<EpochSubmission>>,
        fail: bool,
        wrong_root: Option<[u8; 32]>,
    }

    impl ChainUpdatingBroadcaster {
        fn new(transport: Arc<MockEpochTransport>, fail: bool) -> Self {
            Self {
                transport,
                submissions: Mutex::new(Vec::new()),
                fail,
                wrong_root: None,
            }
        }

        fn with_wrong_root(mut self, root: [u8; 32]) -> Self {
            self.wrong_root = Some(root);
            self
        }
    }

    #[async_trait]
    impl EpochBroadcaster for ChainUpdatingBroadcaster {
        async fn broadcast(&self, submission: &EpochSubmission) -> CoreResult<()> {
            if self.fail {
                return Err(CoreError::Http("simulated broadcast failure".to_string()));
            }
            let confirmed_root = self.wrong_root.unwrap_or(submission.epoch_price_root);
            self.transport.set_epoch(submission.epoch_id, confirmed_root);
            self.submissions.lock().unwrap().push(EpochSubmission {
                epoch_id: submission.epoch_id,
                epoch_ts: submission.epoch_ts,
                epoch_price_root: submission.epoch_price_root,
                payload_hash: submission.payload_hash,
                sigs: submission.sigs.clone(),
                inline_pools: submission.inline_pools.clone(),
                unsigned_bundle: submission.unsigned_bundle.clone(),
            });
            Ok(())
        }
    }

    #[derive(Default)]
    struct CollectingAlertSender {
        alerts: Mutex<Vec<AlertEvent>>,
    }

    #[async_trait]
    impl aegis_core::alerts::AlertSender for CollectingAlertSender {
        async fn send(&self, alert: &AlertEvent) -> CoreResult<()> {
            self.alerts.lock().unwrap().push(alert.clone());
            Ok(())
        }
    }

    fn collecting_dispatcher() -> (Arc<CollectingAlertSender>, Arc<AlertDispatcher>) {
        let sender = Arc::new(CollectingAlertSender::default());
        let dispatcher = Arc::new(
            AlertDispatcher::new(sender.clone(), 0).expect("dispatcher with zero cooldown"),
        );
        (sender, dispatcher)
    }

    struct RegistryOracleTransport {
        registry: TonAddress,
        active: [TonAddress; 3],
        sunset: TonAddress,
        sunset_b_total: Mutex<u128>,
        requested_markets: Mutex<Vec<u16>>,
        fail_markets: Mutex<Vec<u16>>,
    }

    impl RegistryOracleTransport {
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
        fn info() -> Vec<aegis_core::ton::stack::StackValue> {
            use aegis_core::ton::stack::StackValue;
            vec![
                StackValue::int(2),
                StackValue::int(1),
                StackValue::Slice(Self::slice_boc(&TonAddress::new(0, [0x90; 32]))),
                StackValue::Slice(Self::slice_boc(&TonAddress::new(0, [0x91; 32]))),
                StackValue::Slice(Self::slice_boc(&TonAddress::new(0, [0x92; 32]))),
                StackValue::int(6),
            ]
        }
        fn version(pool: &TonAddress, status: u8) -> Vec<aegis_core::ton::stack::StackValue> {
            use aegis_core::ton::stack::StackValue;
            vec![
                StackValue::bool(true),
                StackValue::Slice(Self::slice_boc(pool)),
                StackValue::int(status as u128),
                StackValue::Slice(Self::none_boc()),
                StackValue::int(1),
                StackValue::int(1_700_000_000),
                StackValue::int(1_800_000_000),
            ]
        }
        fn latest(active: &TonAddress, sunset: Option<&TonAddress>) -> Vec<aegis_core::ton::stack::StackValue> {
            use aegis_core::ton::stack::StackValue;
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
    impl TonRpcTransport for RegistryOracleTransport {
        async fn run_get_method(
            &self,
            address: &TonAddress,
            method: &str,
            stack: Vec<aegis_core::ton::stack::StackValue>,
        ) -> CoreResult<aegis_core::ton::stack::GetMethodResult> {
            use aegis_core::ton::stack::StackValue;
            let ok = |stack| {
                Ok(aegis_core::ton::stack::GetMethodResult {
                    exit_code: 0,
                    stack,
                    gas_used: None,
                })
            };
            if *address == self.registry {
                match method {
                    "getRegistryInfo" => return ok(Self::info()),
                    "getLatestMarketVersion" => {
                        let market_id = match &stack[0] {
                            StackValue::Int(i) => i.to_u16().unwrap(),
                            _ => return Err(CoreError::Protocol("bad market id".to_string())),
                        };
                        self.requested_markets.lock().unwrap().push(market_id);
                        if self.fail_markets.lock().unwrap().contains(&market_id) {
                            return Err(CoreError::RpcTransport(format!(
                                "optional market {market_id} RPC error"
                            )));
                        }
                        return ok(match market_id {
                            0 => Self::latest(&self.active[0], Some(&self.sunset)),
                            1 => Self::latest(&self.active[1], None),
                            2 => Self::latest(&self.active[2], None),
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
                            (0, 2) => Self::version(&self.active[0], 0),
                            (0, 1) => Self::version(&self.sunset, 1),
                            (1, 2) => Self::version(&self.active[1], 0),
                            (2, 2) => Self::version(&self.active[2], 0),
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
            match method {
                "getEpochState" => {
                    return ok(vec![
                        StackValue::int(0),
                        StackValue::int(0),
                        StackValue::int(0),
                        StackValue::int(1),
                        StackValue::int(1),
                    ]);
                }
                "getRegisteredPool" => {
                    return ok(vec![StackValue::Null]);
                }
                "getPoolState" => {
                    let market_id = if *address == self.active[1] {
                        1
                    } else if *address == self.active[2] {
                        2
                    } else {
                        0
                    };
                    let b_total = if *address == self.sunset {
                        *self.sunset_b_total.lock().unwrap()
                    } else {
                        1_000_000u128
                    };
                    return ok(vec![
                        StackValue::int(market_id as u128),
                        StackValue::bool(false),
                        StackValue::bool(false),
                        StackValue::int(1_000_000),
                        StackValue::int(1_000_000),
                        StackValue::int(b_total),
                        StackValue::int(b_total),
                        StackValue::int(0),
                        StackValue::int(0),
                        StackValue::int(1),
                        StackValue::int(1),
                        StackValue::int(0),
                        StackValue::int(0),
                    ]);
                }
                other => Err(CoreError::Protocol(format!("unexpected getter {other}"))),
            }
        }
        async fn send_boc(&self, _boc: &[u8]) -> CoreResult<aegis_core::ton::stack::SendBocResult> {
            Ok(aegis_core::ton::stack::SendBocResult {
                accepted: true,
                hash: Some("ok".to_string()),
            })
        }
    }

    #[tokio::test]
    async fn registry_auto_discovery_includes_sunset_pool_while_btotal_positive_then_drops() {
        let dir = tempdir().unwrap();
        let now = 1_700_000_000u64;
        let registry = TonAddress::new(0, [0x99; 32]);
        let active = [
            TonAddress::new(0, [0x11; 32]),
            TonAddress::new(0, [0x21; 32]),
            TonAddress::new(0, [0x31; 32]),
        ];
        let sunset = TonAddress::new(0, [0x12; 32]);
        let mut config = base_config(dir.path());
        config.protocol_registry_address = Some(registry);
        config.rpc_endpoint = Some("https://toncenter.example.com/api/v2/jsonRPC".to_string());
        config.inline_pools = Vec::new();
        let transport = Arc::new(RegistryOracleTransport {
            registry,
            active,
            sunset,
            sunset_b_total: Mutex::new(1_000_000),
            requested_markets: Mutex::new(Vec::new()),
            fail_markets: Mutex::new(Vec::new()),
        });
        let broadcaster = Arc::new(RecordingBroadcaster {
            submissions: Mutex::new(Vec::new()),
            fail: Mutex::new(false),
        });
        let mut daemon = OracleDaemon::new(
            config,
            fixed_adapters(now as u32),
            None,
            broadcaster.clone(),
        )
        .with_registry_transport(transport.clone())
        .unwrap();
        daemon.run_cycle(Some(now)).await.unwrap();
        let cp1 = daemon.state().unwrap().clone();
        assert_eq!(cp1.last_epoch_id, 1);
        let bundle1 = cp1.last_unsigned_bundle.as_ref().unwrap();
        let root1: [u8; 32] = hex::decode(&bundle1.root_hex)
            .unwrap()
            .try_into()
            .unwrap();
        let expected_pools = vec![active[0], active[1], active[2], sunset];
        let cell = pack_address_list_cell(&expected_pools).unwrap();
        let expected_hash = compute_oracle_epoch_payload_hash_with_inline_pools(
            bundle1.epoch_id,
            bundle1.epoch_ts,
            &root1,
            &cell,
        );
        assert_eq!(cp1.last_payload_hash_hex, hex::encode(expected_hash));
        assert_eq!(bundle1.payload_hash_hex, hex::encode(expected_hash));
        assert!(broadcaster.submissions.lock().unwrap().is_empty());

        // Once sunset B_total == 0 it is excluded from inline fan-out.
        *transport.sunset_b_total.lock().unwrap() = 0;
        daemon.run_cycle(Some(now + 30)).await.unwrap();
        let cp2 = daemon.state().unwrap().clone();
        assert_eq!(cp2.last_epoch_id, 2);
        let bundle2 = cp2.last_unsigned_bundle.as_ref().unwrap();
        let root2: [u8; 32] = hex::decode(&bundle2.root_hex)
            .unwrap()
            .try_into()
            .unwrap();
        let expected_pools_no_sunset = vec![active[0], active[1], active[2]];
        let cell_no_sunset = pack_address_list_cell(&expected_pools_no_sunset).unwrap();
        let expected_hash_no_sunset = compute_oracle_epoch_payload_hash_with_inline_pools(
            bundle2.epoch_id,
            bundle2.epoch_ts,
            &root2,
            &cell_no_sunset,
        );
        assert_eq!(cp2.last_payload_hash_hex, hex::encode(expected_hash_no_sunset));
        assert_eq!(bundle2.payload_hash_hex, hex::encode(expected_hash_no_sunset));
        assert_ne!(cp1.last_payload_hash_hex, cp2.last_payload_hash_hex);
    }

    #[tokio::test]
    async fn registry_optional_market_rpc_error_is_degraded_and_canonical_epoch_succeeds() {
        let dir = tempdir().unwrap();
        let now = 1_700_000_000u64;
        let registry = TonAddress::new(0, [0x99; 32]);
        let active = [
            TonAddress::new(0, [0x11; 32]),
            TonAddress::new(0, [0x21; 32]),
            TonAddress::new(0, [0x31; 32]),
        ];
        let sunset = TonAddress::new(0, [0x12; 32]);
        let mut config = base_config(dir.path());
        config.protocol_registry_address = Some(registry);
        config.rpc_endpoint = Some("https://toncenter.example.com/api/v2/jsonRPC".to_string());
        config.inline_pools = Vec::new();
        config.extra_feed_ids = vec![3];
        let transport = Arc::new(RegistryOracleTransport {
            registry,
            active,
            sunset,
            sunset_b_total: Mutex::new(1_000_000),
            requested_markets: Mutex::new(Vec::new()),
            fail_markets: Mutex::new(vec![3]),
        });
        let broadcaster = Arc::new(RecordingBroadcaster {
            submissions: Mutex::new(Vec::new()),
            fail: Mutex::new(false),
        });
        let mut daemon = OracleDaemon::new(
            config,
            fixed_adapters(now as u32),
            None,
            broadcaster,
        )
        .with_registry_transport(transport.clone())
        .unwrap();
        let cp = daemon.run_cycle(Some(now)).await.unwrap();
        assert_eq!(cp.last_epoch_id, 1);
        let requested = transport.requested_markets.lock().unwrap().clone();
        assert!(requested.contains(&3), "optional market 3 must be probed");
        assert!(
            requested.iter().all(|id| *id <= 3),
            "must not poll unconfigured 4..31: {requested:?}"
        );
        assert!(requested.contains(&0) && requested.contains(&1) && requested.contains(&2));
    }

    #[test]
    fn registry_env_requires_rpc_endpoint() {
        let mut env = EnvMap::new();
        env.insert(
            "PROTOCOL_REGISTRY_ADDRESS".to_string(),
            "EQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAM9c".to_string(),
        );
        assert!(load_oracle_relayer_config(&env).is_err());
        env.insert(
            "RPC_ENDPOINT".to_string(),
            "https://toncenter.example.com/api/v2/jsonRPC".to_string(),
        );
        env.insert("ORACLE_DRY_RUN".to_string(), "true".to_string());
        let cfg = load_oracle_relayer_config(&env).unwrap();
        assert!(cfg.protocol_registry_address.is_some());
    }

    // ---- AUD2-H1 / L2 / L7 regression tests ----

    struct RecordingSendTransport {
        sent: Mutex<Vec<Vec<u8>>>,
        epoch: Mutex<u64>,
    }

    #[async_trait]
    impl TonRpcTransport for RecordingSendTransport {
        async fn run_get_method(
            &self,
            _address: &TonAddress,
            method: &str,
            stack: Vec<aegis_core::ton::stack::StackValue>,
        ) -> CoreResult<aegis_core::ton::stack::GetMethodResult> {
            match method {
                "getEpochState" => Ok(aegis_core::ton::stack::GetMethodResult {
                    exit_code: 0,
                    stack: vec![
                        StackValue::int_u64(*self.epoch.lock().unwrap()),
                        StackValue::int(1_700_000_000),
                        StackValue::Int(TonInt::from_u256(U256::from_be_bytes([0x55; 32]))),
                        StackValue::int(1),
                        StackValue::int(1),
                    ],
                    gas_used: None,
                }),
                "getRegisteredPool" => {
                    let market_id = match stack.first() {
                        Some(StackValue::Int(i)) => i.to_u16().unwrap_or(u16::MAX),
                        _ => {
                            return Err(CoreError::RpcTransport(
                                "bad market id".to_string(),
                            ))
                        }
                    };
                    let value = if market_id < 3 {
                        let addr = TonAddress::new(0, [0xA0u8 + market_id as u8; 32]);
                        let cell = CellBuilder::new()
                            .store_address(&addr)
                            .unwrap()
                            .build()
                            .unwrap();
                        StackValue::Slice(cell.to_boc())
                    } else {
                        StackValue::Null
                    };
                    Ok(aegis_core::ton::stack::GetMethodResult {
                        exit_code: 0,
                        stack: vec![value],
                        gas_used: None,
                    })
                }
                _ => Err(CoreError::RpcTransport("not used".to_string())),
            }
        }
        async fn send_boc(&self, boc: &[u8]) -> CoreResult<aegis_core::ton::stack::SendBocResult> {
            self.sent.lock().unwrap().push(boc.to_vec());
            *self.epoch.lock().unwrap() += 1;
            Ok(aegis_core::ton::stack::SendBocResult {
                accepted: true,
                hash: Some("accepted".to_string()),
            })
        }
    }

    fn build_direct_internal_message_cell(
        src: &TonAddress,
        dest: &TonAddress,
        value: u128,
        body: &Cell,
    ) -> Cell {
        let mut ib = CellBuilder::new();
        ib.store_bit(false).unwrap(); // int_msg_info$0
        ib.store_bit(true).unwrap(); // ihr_disabled
        ib.store_bit(true).unwrap(); // bounce
        ib.store_bit(false).unwrap(); // bounced
        ib.store_address(src).unwrap(); // src
        ib.store_address(dest).unwrap(); // dest
        ib.store_coins(value).unwrap(); // value grams
        ib.store_bit(false).unwrap(); // no extra currencies
        ib.store_coins(0).unwrap(); // ihr_fee
        ib.store_coins(0).unwrap(); // fwd_fee
        ib.store_uint_u64(0, 64).unwrap(); // created_lt
        ib.store_uint_u64(0, 32).unwrap(); // created_at
        ib.store_bit(false).unwrap(); // init none
        ib.store_bit(true).unwrap(); // body ref
        ib.store_ref(body.clone()).unwrap();
        ib.build().unwrap()
    }

    fn build_v4r2_wallet_body_with_refs(refs: Vec<Cell>) -> Cell {
        let mut wb = CellBuilder::new();
        wb.store_bytes(&[0u8; 64]).unwrap(); // 512-bit signature
        wb.store_uint_u64(u64::from(WALLET_V4R2_DEFAULT_SUBWALLET_ID), 32)
            .unwrap();
        wb.store_uint_u64(1_700_000_060, 32).unwrap(); // valid_until
        wb.store_uint_u64(1, 32).unwrap(); // seqno
        wb.store_uint_u64(0, 8).unwrap(); // op = 0 (sendMsg)
        wb.store_uint_u64(u64::from(WALLET_V4R2_ORACLE_SEND_MODE), 8)
            .unwrap();
        for r in refs {
            wb.store_ref(r).unwrap();
        }
        wb.build().unwrap()
    }

    fn build_external_in_boc_with_wallet_body(wallet: &TonAddress, wallet_body: Cell) -> Vec<u8> {
        let mut eb = CellBuilder::new();
        eb.store_uint_u64(0b10, 2).unwrap(); // ext_in_msg_info$10
        eb.store_uint_u64(0b00, 2).unwrap(); // src addr_none
        eb.store_address(wallet).unwrap(); // dest wallet
        eb.store_coins(0).unwrap(); // import_fee
        eb.store_bit(false).unwrap(); // init none
        eb.store_bit(true).unwrap(); // body ref
        eb.store_ref(wallet_body).unwrap();
        eb.build().unwrap().to_boc()
    }

    fn build_external_in_wrapper_boc(
        wallet: &TonAddress,
        dest: &TonAddress,
        value: u128,
        body: &Cell,
    ) -> Vec<u8> {
        let internal = build_direct_internal_message_cell(wallet, dest, value, body);
        // Full single-send Wallet v4r2 body: 512-bit signature + subwallet_id
        // + valid_until + seqno + op=0 + send_mode + direct internal child ref.
        let wallet_body = build_v4r2_wallet_body_with_refs(vec![internal]);
        build_external_in_boc_with_wallet_body(wallet, wallet_body)
    }

    fn dummy_sig_entry(leaf_idx: u32) -> QuorumSigEntry {
        QuorumSigEntry {
            signer_id: 7,
            signature: aegis_core::WotsSignature {
                leaf_idx,
                valid_until: 1_766_260_000,
                counter: 1,
                chains: vec![[0x11u8; 32]; 136],
                auth_path: vec![[0x22u8; 32]; 4],
            },
        }
    }

    fn test_submission(epoch_id: u64) -> EpochSubmission {
        let params = OracleEpochUpdateParams {
            op_id: epoch_id,
            new_epoch: epoch_id,
            epoch_ts: 1_700_000_000,
            epoch_price_root: [0x55u8; 32],
            sigs: vec![dummy_sig_entry(1)],
            inline_pools: vec![TonAddress::new(0, [0x44; 32])],
        };
        let built = build_oracle_update_epoch(&params).unwrap();
        EpochSubmission {
            epoch_id,
            epoch_ts: 1_700_000_000,
            epoch_price_root: [0x55u8; 32],
            payload_hash: built.payload_hash,
            sigs: vec![dummy_sig_entry(1)],
            inline_pools: vec![TonAddress::new(0, [0x44; 32])],
            unsigned_bundle: UnsignedEpochBundle {
                epoch_id,
                epoch_ts: 1_700_000_000,
                root_hex: hex::encode([0x55u8; 32]),
                payload_hash_hex: hex::encode(built.payload_hash),
                leaves: Vec::new(),
                proofs: Vec::new(),
            },
        }
    }

    struct BareBodySigner;
    #[async_trait]
    impl OracleBocSigner for BareBodySigner {
        async fn sign_epoch(&self, request: &OracleEpochTxRequest) -> CoreResult<Vec<u8>> {
            Ok(request.body.to_boc())
        }
    }

    struct EnvelopeSigner {
        wallet: TonAddress,
        wrong_body: bool,
        wrong_dest: Option<TonAddress>,
    }
    #[async_trait]
    impl OracleBocSigner for EnvelopeSigner {
        async fn sign_epoch(&self, request: &OracleEpochTxRequest) -> CoreResult<Vec<u8>> {
            let dest = self.wrong_dest.unwrap_or(request.destination);
            let body = if self.wrong_body {
                CellBuilder::new()
                    .store_uint_u64(0xdead_beef, 32)
                    .unwrap()
                    .build()
                    .unwrap()
            } else {
                request.body.clone()
            };
            Ok(build_external_in_wrapper_boc(
                &self.wallet,
                &dest,
                request.value_nano,
                &body,
            ))
        }
    }

    struct ExternalToEpochSigner {
        wallet: TonAddress,
    }
    #[async_trait]
    impl OracleBocSigner for ExternalToEpochSigner {
        async fn sign_epoch(&self, request: &OracleEpochTxRequest) -> CoreResult<Vec<u8>> {
            // Root external-in directly targets OracleEpoch (forbidden).
            let mut body_builder = CellBuilder::new();
            body_builder.store_ref(request.body.clone()).unwrap();
            let body = body_builder.build().unwrap();
            Ok(build_external_in_wrapper_boc(
                &self.wallet,
                &request.destination,
                request.value_nano,
                &body,
            ))
        }
    }

    #[tokio::test]
    async fn h1_bare_internal_body_boc_is_rejected_before_send_boc() {
        let oracle = TonAddress::new(0, [0x33; 32]);
        let transport = Arc::new(RecordingSendTransport {
            sent: Mutex::new(Vec::new()),
            epoch: Mutex::new(0),
        });
        let broadcaster = ToncenterEpochBroadcaster::new(
            transport.clone(),
            oracle,
            Arc::new(BareBodySigner),
            DEFAULT_ORACLE_FORWARD_TON_AMOUNT_NANO,
        )
        .unwrap();
        let err = broadcaster
            .broadcast(&test_submission(1))
            .await
            .unwrap_err();
        assert!(
            err.to_string().contains("external-in") || err.to_string().contains("internal message"),
            "{err}"
        );
        assert!(transport.sent.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn h1_valid_external_in_message_boc_succeeds_with_destination_and_body_hash() {
        let oracle = TonAddress::new(0, [0x33; 32]);
        let wallet = TonAddress::new(0, [0x77; 32]);
        let transport = Arc::new(RecordingSendTransport {
            sent: Mutex::new(Vec::new()),
            epoch: Mutex::new(0),
        });
        let broadcaster = ToncenterEpochBroadcaster::new(
            transport.clone(),
            oracle,
            Arc::new(EnvelopeSigner {
                wallet,
                wrong_body: false,
                wrong_dest: None,
            }),
            DEFAULT_ORACLE_FORWARD_TON_AMOUNT_NANO,
        )
        .unwrap();
        let submission = test_submission(1);
        broadcaster.broadcast(&submission).await.unwrap();
        {
            let sent = transport.sent.lock().unwrap();
            assert_eq!(sent.len(), 1);
            assert_eq!(sent[0][..4], [0xb5, 0xee, 0x9c, 0x72]);
        }
        let params = OracleEpochUpdateParams {
            op_id: 1,
            new_epoch: 1,
            epoch_ts: 1_700_000_000,
            epoch_price_root: [0x55u8; 32],
            sigs: vec![dummy_sig_entry(1)],
            inline_pools: vec![TonAddress::new(0, [0x44; 32])],
        };
        let built = build_oracle_update_epoch(&params).unwrap();
        validate_external_in_epoch_boc(&transport.sent.lock().unwrap()[0], &oracle, &built.body)
            .unwrap();

        // Wrong body hash is rejected.
        let bad_body = ToncenterEpochBroadcaster::new(
            transport.clone(),
            oracle,
            Arc::new(EnvelopeSigner {
                wallet,
                wrong_body: true,
                wrong_dest: None,
            }),
            DEFAULT_ORACLE_FORWARD_TON_AMOUNT_NANO,
        )
        .unwrap();
        assert!(bad_body.broadcast(&submission).await.is_err());
        assert_eq!(transport.sent.lock().unwrap().len(), 1);

        // Wrong internal destination is rejected.
        let bad_dest = ToncenterEpochBroadcaster::new(
            transport.clone(),
            oracle,
            Arc::new(EnvelopeSigner {
                wallet,
                wrong_body: false,
                wrong_dest: Some(TonAddress::new(0, [0x99; 32])),
            }),
            DEFAULT_ORACLE_FORWARD_TON_AMOUNT_NANO,
        )
        .unwrap();
        assert!(bad_dest.broadcast(&submission).await.is_err());
        assert_eq!(transport.sent.lock().unwrap().len(), 1);

        // External-in message targeting OracleEpoch itself is rejected.
        let ext_to_epoch = ToncenterEpochBroadcaster::new(
            transport.clone(),
            oracle,
            Arc::new(ExternalToEpochSigner { wallet }),
            DEFAULT_ORACLE_FORWARD_TON_AMOUNT_NANO,
        )
        .unwrap();
        assert!(ext_to_epoch.broadcast(&submission).await.is_err());
        assert_eq!(transport.sent.lock().unwrap().len(), 1);
    }

    #[test]
    fn h1_live_broadcast_fails_fast_without_signer_hook_and_l2_rejects_min_sources_one() {
        let dir = tempdir().unwrap();
        let hook = dir.path().join("oracle-hook.sh");
        std::fs::write(&hook, "#!/bin/sh\necho bad").unwrap();
        let mut env = EnvMap::new();
        env.insert(
            "RPC_ENDPOINT".to_string(),
            "https://toncenter.example.com/api/v2/jsonRPC".to_string(),
        );
        env.insert(
            "ORACLE_EPOCH_ADDRESS".to_string(),
            "EQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAM9c".to_string(),
        );
        let err = load_oracle_relayer_config(&env).unwrap_err();
        assert!(err.to_string().contains("ORACLE_SIGNER_HOOK_PATH"), "{err}");
        env.insert(
            "ORACLE_SIGNER_HOOK_PATH".to_string(),
            hook.to_string_lossy().to_string(),
        );
        let cfg = load_oracle_relayer_config(&env).unwrap();
        assert!(cfg.oracle_signer_hook_path.is_some());

        let mut one = env.clone();
        one.insert("MIN_SOURCES".to_string(), "1".to_string());
        assert!(load_oracle_relayer_config(&one).is_err());
        // Default remains hardened at 3 (explicit dry-run mode).
        let mut default_env = EnvMap::new();
        default_env.insert("ORACLE_DRY_RUN".to_string(), "true".to_string());
        let default = load_oracle_relayer_config(&default_env).unwrap();
        assert_eq!(default.min_sources, 3);
    }

    #[tokio::test]
    async fn h1_command_oracle_signer_hook_timeout_and_envelope_roundtrip() {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let dir = tempdir().unwrap();
            let hook = dir.path().join("oracle-signer.sh");
            // Echo a bare-body BOC received on stdin so the broadcaster rejects
            // it: proves JSON bodyBoc passthrough + hook execution.
            std::fs::write(
                &hook,
                "#!/bin/sh\ncat >/dev/null\necho '{\"boc\":\"!!!\"}'\n",
            )
            .unwrap();
            std::fs::set_permissions(&hook, std::fs::Permissions::from_mode(0o755)).unwrap();
            let signer = CommandOracleBocSigner::new(hook).unwrap();
            let oracle = TonAddress::new(0, [0x33; 32]);
            let request = OracleEpochTxRequest {
                epoch_id: 1,
                epoch_ts: 1_700_000_000,
                destination: oracle,
                payload_hash: [0x55; 32],
                value_nano: DEFAULT_ORACLE_FORWARD_TON_AMOUNT_NANO,
                body: CellBuilder::new().build().unwrap(),
            };
            let err = signer.sign_epoch(&request).await.unwrap_err();
            assert!(err.to_string().contains("base64"), "{err}");

            let hang = dir.path().join("hang.sh");
            std::fs::write(&hang, "#!/bin/sh\nsleep 5\n").unwrap();
            std::fs::set_permissions(&hang, std::fs::Permissions::from_mode(0o755)).unwrap();
            let signer = CommandOracleBocSigner::new(hang)
                .unwrap()
                .with_timeout_ms(150)
                .unwrap();
            let started = std::time::Instant::now();
            let err = signer.sign_epoch(&request).await.unwrap_err();
            assert!(err.to_string().contains("timed out"), "{err}");
            assert!(started.elapsed() < std::time::Duration::from_secs(2));
        }
    }

    #[tokio::test]
    async fn l7_reserved_epoch_intent_is_persisted_before_broadcast() {
        let dir = tempdir().unwrap();
        let ks_path = dir.path().join("oracle-ks.json");
        let master = [0x11u8; 32];
        let pk = [0x22u8; 32];
        let passphrase = b"oracle-pass";
        let ks = create_keystore_from_seeds(&master, &pk, 4, passphrase).unwrap();
        write_keystore_atomic(&ks_path, &ks).unwrap();
        let mut config = base_config(dir.path());
        config.keystore_path = Some(ks_path.clone());
        config.oracle_epoch_address = Some(TonAddress::new(0, [0x33u8; 32]));
        config.dry_run = true;
        config.signer_id = 7;
        config.max_source_age_sec = 1000;
        let signer = Arc::new(
            OracleSigner::new(
                ks_path.clone(),
                0,
                SecretVec::new(passphrase.to_vec()),
                7,
                [0x33u8; 32],
                -239,
                300,
            )
            .unwrap(),
        );
        let broadcaster = Arc::new(RecordingBroadcaster {
            submissions: Mutex::new(Vec::new()),
            fail: Mutex::new(true),
        });
        let mut daemon = OracleDaemon::new(
            config.clone(),
            fixed_adapters(1_700_000_000),
            Some(signer.clone()),
            broadcaster.clone(),
        );
        let err = daemon.run_cycle(Some(1_700_000_000)).await;
        assert!(err.is_err());
        let saved = CheckpointStore::<OracleCheckpointV1>::new(&config.checkpoint_path)
            .load()
            .unwrap()
            .unwrap();
        assert_eq!(saved.last_epoch_id, 1);
        let pending = saved.pending_broadcast.as_ref().expect("reserved intent");
        assert_eq!(pending.epoch_id, 1);
        assert_eq!(pending.reserved_ts, 1_700_000_000);
        let loaded_ks = load_keystore(&ks_path).unwrap();
        assert_eq!(loaded_ks.public.slots[0].next_leaf, 1);

        // Recovery after restart uses epoch 2 / leaf 1, never the reserved epoch 1.
        *broadcaster.fail.lock().unwrap() = false;
        let mut daemon2 = OracleDaemon::new(
            config,
            fixed_adapters(1_700_000_030),
            Some(signer),
            broadcaster.clone(),
        );
        let cp2 = daemon2.run_cycle(Some(1_700_000_030)).await.unwrap();
        assert_eq!(cp2.last_epoch_id, 2);
        assert!(cp2.pending_broadcast.is_none());
        assert_eq!(
            cp2.last_signed_bundle.as_ref().unwrap().signature.leaf_idx,
            1
        );
    }

    fn make_test_keystores(
        dir: &std::path::Path,
        passphrase: &[u8],
        count: u8,
    ) -> Vec<PathBuf> {
        let mut out = Vec::new();
        for i in 0..count {
            let path = dir.join(format!("oracle-ks-{i}.json"));
            let mut master = [0u8; 32];
            let mut pk = [0u8; 32];
            master[0] = 0x10 + i;
            pk[0] = 0x20 + i;
            let ks = create_keystore_from_seeds(&master, &pk, 4, passphrase).unwrap();
            write_keystore_atomic(&path, &ks).unwrap();
            out.push(path);
        }
        out
    }

    #[tokio::test]
    async fn sim_h5_quorum_2_of_3_assembly_and_cosigner_dir_succeeds() {
        let dir = tempdir().unwrap();
        let passphrase = b"oracle-quorum-pass";
        let ks_paths = make_test_keystores(dir.path(), passphrase, 3);
        let signers_json = serde_json::json!([
            {"keystorePath": ks_paths[0].to_string_lossy(), "slot": 0, "signerId": 1},
            {"keystorePath": ks_paths[1].to_string_lossy(), "slot": 0, "signerId": 2},
            {"keystorePath": ks_paths[2].to_string_lossy(), "slot": 0, "signerId": 3}
        ])
        .to_string();
        let mut env = EnvMap::new();
        env.insert("ORACLE_QUORUM_SIGNERS_JSON".to_string(), signers_json);
        env.insert(
            "AEGIS_PASSPHRASE".to_string(),
            String::from_utf8(passphrase.to_vec()).unwrap(),
        );
        env.insert(
            "ORACLE_EPOCH_ADDRESS".to_string(),
            "EQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAM9c".to_string(),
        );
        env.insert("ORACLE_DRY_RUN".to_string(), "true".to_string());
        env.insert("MIN_SOURCES".to_string(), "2".to_string());
        env.insert(
            "CHECKPOINT_PATH".to_string(),
            dir.path().join("oracle-state.json").to_string_lossy().to_string(),
        );
        let mut config = load_oracle_relayer_config(&env).unwrap();
        assert_eq!(config.quorum_signers.len(), 3);
        assert_eq!(config.min_quorum_signatures, 2);
        let signers = build_signers_from_env(&config, &env).unwrap();
        assert_eq!(signers.len(), 3);
        config.rpc_endpoint = Some("https://toncenter.example.com/api/v2/jsonRPC".to_string());
        let broadcaster = Arc::new(RecordingBroadcaster {
            submissions: Mutex::new(Vec::new()),
            fail: Mutex::new(false),
        });
        let mut daemon = OracleDaemon::new(
            config.clone(),
            fixed_adapters(1_700_000_000),
            None,
            broadcaster.clone(),
        )
        .with_signers(signers.clone());
        let cp = daemon.run_cycle(Some(1_700_000_000)).await.unwrap();
        assert_eq!(cp.last_epoch_id, 1);
        {
            let subs = broadcaster.submissions.lock().unwrap();
            assert_eq!(subs.len(), 1);
            assert_eq!(subs[0].sigs.len(), 3);
            let ids: Vec<u8> = subs[0].sigs.iter().map(|s| s.signer_id).collect();
            assert_eq!(ids, vec![1, 2, 3]);
            for sig in &subs[0].sigs {
                assert_eq!(sig.signature.leaf_idx, 0);
            }
        }

        // Distributed collection: signer 2 writes its SignedEpochBundle JSON,
        // signer 1 (local) + cosigner 2 assemble a 2-of-3 quorum.
        let cosig_dir = dir.path().join("cosigs");
        std::fs::create_dir_all(&cosig_dir).unwrap();
        let mut cfg2 = base_config(dir.path());
        cfg2.oracle_epoch_address = config.oracle_epoch_address;
        cfg2.dry_run = true;
        cfg2.max_source_age_sec = 1000;
        let witness_dir = tempdir().unwrap();
        cfg2.checkpoint_path = witness_dir.path().join("witness-oracle-state.json");
        let mut witness_daemon = OracleDaemon::new(
            cfg2,
            fixed_adapters(1_700_000_000),
            Some(signers[1].clone()),
            Arc::new(RecordingBroadcaster {
                submissions: Mutex::new(Vec::new()),
                fail: Mutex::new(false),
            }),
        );
        let witness_cp = witness_daemon.run_cycle(Some(1_700_000_000)).await.unwrap();
        let witness_bundle = witness_cp.last_signed_bundle.clone().unwrap();
        std::fs::write(
            cosig_dir.join("signer-2.json"),
            serde_json::to_vec(&witness_bundle).unwrap(),
        )
        .unwrap();
        let mut cfg_main = base_config(&dir.path().join("main"));
        cfg_main.oracle_epoch_address = config.oracle_epoch_address;
        cfg_main.dry_run = true;
        cfg_main.max_source_age_sec = 1000;
        cfg_main.quorum_signers = config.quorum_signers[..2].to_vec();
        cfg_main.cosigner_signatures_dir = Some(cosig_dir.clone());
        cfg_main.cosigner_allowed_roots =
            vec![witness_bundle.signature.root_hex.clone().unwrap()];
        cfg_main.rpc_endpoint = Some("https://toncenter.example.com/api/v2/jsonRPC".to_string());
        cfg_main.min_quorum_signatures = 2;
        let mut signer1_cfg = cfg_main.quorum_signers[0].clone();
        signer1_cfg.signer_id = 1;
        signer1_cfg.passphrase_file = None;
        cfg_main.quorum_signers = vec![signer1_cfg];
        let main_signers = build_signers_from_env(&cfg_main, &env).unwrap();
        assert_eq!(main_signers.len(), 1);
        let broadcaster_main = Arc::new(RecordingBroadcaster {
            submissions: Mutex::new(Vec::new()),
            fail: Mutex::new(false),
        });
        let mut main_daemon = OracleDaemon::new(
            cfg_main,
            fixed_adapters(1_700_000_000),
            None,
            broadcaster_main.clone(),
        )
        .with_signers(main_signers);
        let cp_main = main_daemon.run_cycle(Some(1_700_000_000)).await.unwrap();
        assert_eq!(cp_main.last_epoch_id, 1);
        let subs_main = broadcaster_main.submissions.lock().unwrap();
        assert_eq!(subs_main.len(), 1);
        let ids_main: Vec<u8> = subs_main[0].sigs.iter().map(|s| s.signer_id).collect();
        assert_eq!(ids_main, vec![1, 2]);
    }

    #[tokio::test]
    async fn sim_h5_single_sig_live_broadcast_fails_fast_before_leaf_burn() {
        let dir = tempdir().unwrap();
        let passphrase = b"oracle-single-pass";
        let ks_paths = make_test_keystores(dir.path(), passphrase, 1);
        let signers_json = serde_json::json!([
            {"keystorePath": ks_paths[0].to_string_lossy(), "slot": 0, "signerId": 1}
        ])
        .to_string();
        let mut env = EnvMap::new();
        env.insert("ORACLE_QUORUM_SIGNERS_JSON".to_string(), signers_json);
        env.insert(
            "AEGIS_PASSPHRASE".to_string(),
            String::from_utf8(passphrase.to_vec()).unwrap(),
        );
        env.insert(
            "ORACLE_EPOCH_ADDRESS".to_string(),
            "EQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAM9c".to_string(),
        );
        env.insert(
            "ORACLE_WALLET_SEED_ENV".to_string(),
            "11".repeat(32),
        );
        env.insert("MIN_SOURCES".to_string(), "2".to_string());
        env.insert(
            "CHECKPOINT_PATH".to_string(),
            dir.path().join("single-state.json").to_string_lossy().to_string(),
        );
        let mut config = load_oracle_relayer_config(&env).unwrap();
        assert_eq!(config.min_quorum_signatures, 2);
        let signers = build_signers_from_env(&config, &env).unwrap();
        assert_eq!(signers.len(), 1);
        config.rpc_endpoint = Some("https://toncenter.example.com/api/v2/jsonRPC".to_string());
        let broadcaster = Arc::new(RecordingBroadcaster {
            submissions: Mutex::new(Vec::new()),
            fail: Mutex::new(false),
        });
        let transport = Arc::new(MockEpochTransport::new(0, [0u8; 32]));
        let mut daemon = OracleDaemon::new(
            config.clone(),
            fixed_adapters(1_700_000_000),
            None,
            broadcaster.clone(),
        )
        .with_signers(signers)
        .with_rpc_transport(transport);
        let err = daemon.run_cycle(Some(1_700_000_000)).await.unwrap_err();
        assert!(err.to_string().contains("quorum insufficient"), "{err}");
        assert!(broadcaster.submissions.lock().unwrap().is_empty());
        assert_eq!(load_keystore(&ks_paths[0]).unwrap().public.slots[0].next_leaf, 0);
        assert!(!config.checkpoint_path.exists());
    }

    #[tokio::test]
    async fn pure_adnl_live_broadcast_fails_preflight_before_leaf_burn() {
        let dir = tempdir().unwrap();
        let passphrase = b"oracle-adnl-pass";
        let ks_paths = make_test_keystores(dir.path(), passphrase, 1);
        let signers_json = serde_json::json!([
            {"keystorePath": ks_paths[0].to_string_lossy(), "slot": 0, "signerId": 1}
        ])
        .to_string();
        let mut env = EnvMap::new();
        env.insert("ORACLE_QUORUM_SIGNERS_JSON".to_string(), signers_json);
        env.insert(
            "AEGIS_PASSPHRASE".to_string(),
            String::from_utf8(passphrase.to_vec()).unwrap(),
        );
        env.insert(
            "ORACLE_EPOCH_ADDRESS".to_string(),
            "EQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAM9c".to_string(),
        );
        env.insert(
            "ORACLE_WALLET_SEED_ENV".to_string(),
            "11".repeat(32),
        );
        env.insert("MIN_SOURCES".to_string(), "2".to_string());
        env.insert(
            "CHECKPOINT_PATH".to_string(),
            dir.path().join("adnl-state.json").to_string_lossy().to_string(),
        );
        let mut config = load_oracle_relayer_config(&env).unwrap();
        assert_eq!(config.min_quorum_signatures, 2);
        config.rpc_endpoint = None;
        config.ton_rpc_source = TonRpcSource::Adnl;
        assert!(config.oracle_epoch_address.is_some());
        assert!(config.is_live_broadcast_enabled());
        let signers = build_signers_from_env(&config, &env).unwrap();
        assert_eq!(signers.len(), 1);
        let leaf_before = load_keystore(&ks_paths[0]).unwrap().public.slots[0].next_leaf;
        let broadcaster = Arc::new(RecordingBroadcaster {
            submissions: Mutex::new(Vec::new()),
            fail: Mutex::new(false),
        });
        let transport = Arc::new(MockEpochTransport::new(0, [0u8; 32]));
        let mut daemon = OracleDaemon::new(
            config.clone(),
            fixed_adapters(1_700_000_000),
            None,
            broadcaster.clone(),
        )
        .with_signers(signers)
        .with_rpc_transport(transport);
        let err = daemon.run_cycle(Some(1_700_000_000)).await.unwrap_err();
        assert!(err.to_string().contains("quorum insufficient"), "{err}");
        assert!(broadcaster.submissions.lock().unwrap().is_empty());
        let leaf_after = load_keystore(&ks_paths[0]).unwrap().public.slots[0].next_leaf;
        assert_eq!(leaf_after, leaf_before);
        assert_eq!(leaf_after, 0);
        assert!(!config.checkpoint_path.exists());
    }

    #[tokio::test]
    async fn sim_i1_checkpoint_alias_and_standalone_bundle_output() {
        let dir = tempdir().unwrap();
        let checkpoint_path = dir.path().join("oracle-cp.json");
        let bundle_out = dir.path().join("oracle-bundle.json");
        let mut env = EnvMap::new();
        env.insert(
            "ORACLE_CHECKPOINT_PATH".to_string(),
            checkpoint_path.to_string_lossy().to_string(),
        );
        env.insert(
            "ORACLE_BUNDLE_OUT_PATH".to_string(),
            bundle_out.to_string_lossy().to_string(),
        );
        env.insert("ORACLE_MIN_QUORUM_SIGNATURES".to_string(), "3".to_string());
        let config = load_oracle_relayer_config(&env).unwrap();
        assert_eq!(config.checkpoint_path, checkpoint_path);
        assert_eq!(config.bundle_out_path.as_deref(), Some(bundle_out.as_path()));
        assert_eq!(config.min_quorum_signatures, 3);
        let broadcaster = Arc::new(RecordingBroadcaster {
            submissions: Mutex::new(Vec::new()),
            fail: Mutex::new(false),
        });
        let mut daemon = OracleDaemon::new(
            config,
            fixed_adapters(1_700_000_000),
            None,
            broadcaster,
        );
        let cp = daemon.run_cycle(Some(1_700_000_000)).await.unwrap();
        let text = std::fs::read_to_string(&bundle_out).unwrap();
        let value: serde_json::Value = serde_json::from_str(&text).unwrap();
        assert_eq!(value["epochId"], 1);
        assert_eq!(value["leaves"].as_array().unwrap().len(), 3);
        assert_eq!(value["payloadHashHex"], cp.last_payload_hash_hex);
        let feeds = aegis_core::load_feed_snapshots_from_file(&bundle_out).unwrap();
        assert_eq!(feeds.len(), 3);
        // Missing-file hint for consumers points at the relayer checkpoint / bundle artifact.
        let err = aegis_core::load_feed_snapshots_from_file(&dir.path().join("missing.json"))
            .unwrap_err();
        assert!(err.to_string().contains("ORACLE_BUNDLE_PATH"), "{err}");
    }

    #[tokio::test]
    async fn h1_canonical_registry_not_found_fails_closed() {
        struct CanonicalMissingOracleTransport {
            inner: Arc<RegistryOracleTransport>,
            missing_market: u16,
        }
        #[async_trait]
        impl TonRpcTransport for CanonicalMissingOracleTransport {
            async fn run_get_method(
                &self,
                address: &TonAddress,
                method: &str,
                stack: Vec<aegis_core::ton::stack::StackValue>,
            ) -> CoreResult<aegis_core::ton::stack::GetMethodResult> {
                use aegis_core::ton::stack::{GetMethodResult, StackValue};
                if *address == self.inner.registry && method == "getLatestMarketVersion" {
                    if let Some(StackValue::Int(i)) = stack.first() {
                        if i.to_u16().ok() == Some(self.missing_market) {
                            return Ok(GetMethodResult {
                                exit_code: 0,
                                gas_used: None,
                                stack: vec![
                                    StackValue::bool(false),
                                    StackValue::int(0),
                                    StackValue::Slice(RegistryOracleTransport::slice_boc(
                                        &TonAddress::zero(),
                                    )),
                                    StackValue::int(0),
                                    StackValue::Slice(RegistryOracleTransport::none_boc()),
                                    StackValue::int(0),
                                ],
                            });
                        }
                    }
                }
                self.inner.run_get_method(address, method, stack).await
            }
            async fn send_boc(&self, boc: &[u8]) -> CoreResult<aegis_core::ton::stack::SendBocResult> {
                self.inner.send_boc(boc).await
            }
        }
        let dir = tempdir().unwrap();
        let now = 1_700_000_000u64;
        let registry = TonAddress::new(0, [0x99; 32]);
        let mut config = base_config(dir.path());
        config.protocol_registry_address = Some(registry);
        config.rpc_endpoint = Some("https://toncenter.example.com/api/v2/jsonRPC".to_string());
        config.inline_pools = Vec::new();
        let inner = Arc::new(RegistryOracleTransport {
            registry,
            active: [
                TonAddress::new(0, [0x11; 32]),
                TonAddress::new(0, [0x21; 32]),
                TonAddress::new(0, [0x31; 32]),
            ],
            sunset: TonAddress::new(0, [0x12; 32]),
            sunset_b_total: Mutex::new(0),
            requested_markets: Mutex::new(Vec::new()),
            fail_markets: Mutex::new(Vec::new()),
        });
        let transport = Arc::new(CanonicalMissingOracleTransport {
            inner,
            missing_market: 1,
        });
        let broadcaster = Arc::new(RecordingBroadcaster {
            submissions: Mutex::new(Vec::new()),
            fail: Mutex::new(false),
        });
        let mut daemon = OracleDaemon::new(
            config,
            fixed_adapters(now as u32),
            None,
            broadcaster,
        )
        .with_registry_transport(transport)
        .unwrap();
        let err = daemon.run_cycle(Some(now)).await.unwrap_err();
        assert!(matches!(err, CoreError::NotFound(_)), "expected NotFound, got {err:?}");
    }

    #[tokio::test]
    async fn m6_slow_optional_extra_feed_does_not_stall_canonical_bundle() {
        struct SlowAdapter {
            source_id: String,
            delay: std::time::Duration,
            price_wad: u128,
            sample_ts: u32,
        }
        #[async_trait]
        impl PriceSourceAdapter for SlowAdapter {
            fn source_id(&self) -> &str {
                &self.source_id
            }
            async fn fetch_quote(&self) -> CoreResult<aegis_core::oracle::aggregator::PriceQuote> {
                tokio::time::sleep(self.delay).await;
                Ok(aegis_core::oracle::aggregator::PriceQuote {
                    source_id: self.source_id.clone(),
                    price_wad: self.price_wad,
                    sigma_wad: 1_000_000_000_000_000,
                    sample_ts: self.sample_ts,
                })
            }
        }
        let dir = tempdir().unwrap();
        let now = 1_700_000_000u64;
        let mut config = base_config(dir.path());
        config.extra_feed_ids = vec![3, 4];
        config.min_sources = 2;
        let mut adapters = fixed_adapters(now as u32);
        // Feed 3 hangs for 10s; feed 4 completes immediately.
        adapters.insert(
            3,
            vec![
                Arc::new(SlowAdapter {
                    source_id: "hang-a".to_string(),
                    delay: std::time::Duration::from_secs(10),
                    price_wad: aegis_core::math::WAD,
                    sample_ts: now as u32,
                }),
                Arc::new(SlowAdapter {
                    source_id: "hang-b".to_string(),
                    delay: std::time::Duration::from_secs(10),
                    price_wad: aegis_core::math::WAD,
                    sample_ts: now as u32,
                }),
            ],
        );
        adapters.insert(
            4,
            vec![
                Arc::new(SlowAdapter {
                    source_id: "fast-a".to_string(),
                    delay: std::time::Duration::ZERO,
                    price_wad: aegis_core::math::WAD / 2,
                    sample_ts: now as u32,
                }),
                Arc::new(SlowAdapter {
                    source_id: "fast-b".to_string(),
                    delay: std::time::Duration::ZERO,
                    price_wad: aegis_core::math::WAD / 2,
                    sample_ts: now as u32,
                }),
            ],
        );
        let broadcaster = Arc::new(RecordingBroadcaster {
            submissions: Mutex::new(Vec::new()),
            fail: Mutex::new(false),
        });
        let mut daemon = OracleDaemon::new(config, adapters, None, broadcaster)
            .with_optional_feed_deadline(std::time::Duration::from_millis(120));
        let start = std::time::Instant::now();
        let cp = daemon.run_cycle(Some(now)).await.unwrap();
        let elapsed = start.elapsed();
        assert!(
            elapsed < std::time::Duration::from_secs(1),
            "slow optional feed stalled canonical cycle for {elapsed:?}"
        );
        assert_eq!(cp.last_epoch_id, 1);
        let mut feed_ids: Vec<u16> = cp.feeds.iter().map(|f| f.feed_id).collect();
        feed_ids.sort_unstable();
        assert_eq!(feed_ids, vec![0, 1, 2, 4]);
    }

    #[test]
    fn gas_floor_constants_match_tolk_and_scale_per_signature() {
        // Tolk: MIN_OP_GAS_ORACLE_BASE=60m + sigCount*60m + poolPushCount*25m (+30m margin).
        assert_eq!(oracle_forward_required_nano(1), 150_000_000);
        assert_eq!(oracle_forward_required_nano(2), 210_000_000);
        assert_eq!(oracle_forward_required_nano(3), 270_000_000);
        assert_eq!(oracle_forward_required_nano(4), 330_000_000);
        assert_eq!(oracle_forward_required_nano_with_pools(1, 3), 225_000_000);
        assert_eq!(oracle_forward_required_nano_with_pools(2, 3), 285_000_000);
        assert_eq!(oracle_forward_required_nano_with_pools(3, 3), 345_000_000);
        assert_eq!(oracle_forward_required_nano_with_pools(4, 3), 405_000_000);
        assert!(validate_oracle_forward_value(149_999_999, 1).is_err());
        assert!(validate_oracle_forward_value(150_000_000, 1).is_ok());
        assert!(validate_oracle_forward_value_with_pools(344_999_999, 3, 3).is_err());
        assert!(validate_oracle_forward_value_with_pools(345_000_000, 3, 3).is_ok());
        assert!(validate_oracle_forward_value_with_pools(400_000_000, 3, 3).is_ok());
        assert!(validate_oracle_forward_value_with_pools(400_000_000, 4, 3).is_err());

        // Config default is 0.40 TON (covers 3-of-5 + 3 canonical pools), and
        // under-scaled values fail config validation.
        let mut default_env = EnvMap::new();
        default_env.insert("ORACLE_DRY_RUN".to_string(), "true".to_string());
        let default = load_oracle_relayer_config(&default_env).unwrap();
        assert_eq!(default.forward_ton_amount, 400_000_000);
        let mut low = EnvMap::new();
        low.insert("ORACLE_DRY_RUN".to_string(), "true".to_string());
        low.insert("ORACLE_FORWARD_TON_AMOUNT_TON".to_string(), "0.05".to_string());
        let err = load_oracle_relayer_config(&low).unwrap_err();
        assert!(err.to_string().contains("gas floor"), "{err}");
        // Production 3-of-5 quorum + 3 canonical pools succeeds at default 0.40 TON
        // and rejects old 0.30 TON default (< 345m required).
        let mut three_of_five = EnvMap::new();
        three_of_five.insert("ORACLE_DRY_RUN".to_string(), "true".to_string());
        three_of_five.insert("ORACLE_MIN_QUORUM_SIGNATURES".to_string(), "3".to_string());
        assert!(load_oracle_relayer_config(&three_of_five).is_ok());
        three_of_five.insert("ORACLE_FORWARD_TON_AMOUNT_TON".to_string(), "0.30".to_string());
        assert!(load_oracle_relayer_config(&three_of_five).is_err());
        // 0.40 TON is rejected when min_quorum=4 + 3 canonical pools (needs 405m).
        let mut four = EnvMap::new();
        four.insert("ORACLE_DRY_RUN".to_string(), "true".to_string());
        four.insert("ORACLE_MIN_QUORUM_SIGNATURES".to_string(), "4".to_string());
        let err = load_oracle_relayer_config(&four).unwrap_err();
        assert!(err.to_string().contains("gas floor"), "{err}");
        four.insert("ORACLE_FORWARD_TON_AMOUNT_TON".to_string(), "0.41".to_string());
        assert!(load_oracle_relayer_config(&four).is_ok());
        // Adding 3 inline pools alongside 3 registered pools increases the floor to 420m for 3 sigs.
        let mut with_inline = EnvMap::new();
        with_inline.insert("ORACLE_DRY_RUN".to_string(), "true".to_string());
        with_inline.insert("ORACLE_MIN_QUORUM_SIGNATURES".to_string(), "3".to_string());
        with_inline.insert(
            "ORACLE_INLINE_POOLS".to_string(),
            format!(
                "{},{},{}",
                TonAddress::new(0, [0x41; 32]).to_raw_string(),
                TonAddress::new(0, [0x42; 32]).to_raw_string(),
                TonAddress::new(0, [0x43; 32]).to_raw_string(),
            ),
        );
        assert!(load_oracle_relayer_config(&with_inline).is_err());
        with_inline.insert("ORACLE_FORWARD_TON_AMOUNT_TON".to_string(), "0.42".to_string());
        assert!(load_oracle_relayer_config(&with_inline).is_ok());
    }

    #[tokio::test]
    async fn broadcaster_rejects_underfunded_gas_floor_and_scales_with_sig_count() {
        let oracle = TonAddress::new(0, [0x33; 32]);
        let wallet = TonAddress::new(0, [0x77; 32]);
        let transport = Arc::new(RecordingSendTransport {
            sent: Mutex::new(Vec::new()),
            epoch: Mutex::new(0),
        });
        // Constructor rejects below 1-signature + 3 canonical pools floor + margin (225m).
        let err = ToncenterEpochBroadcaster::new(
            transport.clone(),
            oracle,
            Arc::new(BareBodySigner),
            oracle_forward_required_nano_with_pools(1, DEFAULT_REGISTERED_POOL_COUNT) - 1,
        )
        .err()
        .expect("below gas floor must fail");
        assert!(err.to_string().contains("gas floor"), "{err}");
        // Someone configured for 1 sig cannot raise min_quorum to 2 without more gas.
        let broadcaster = ToncenterEpochBroadcaster::new(
            transport.clone(),
            oracle,
            Arc::new(EnvelopeSigner {
                wallet,
                wrong_body: false,
                wrong_dest: None,
            }),
            oracle_forward_required_nano_with_pools(1, DEFAULT_REGISTERED_POOL_COUNT),
        )
        .unwrap();
        assert!(broadcaster.with_min_quorum(2).is_err());

        // 400m supports 3 signatures + 3 registered + 1 inline pool (370m) at broadcast time
        // but rejects 4 signatures (430m) before sendBoc.
        let broadcaster = ToncenterEpochBroadcaster::new(
            transport.clone(),
            oracle,
            Arc::new(EnvelopeSigner {
                wallet,
                wrong_body: false,
                wrong_dest: None,
            }),
            DEFAULT_ORACLE_FORWARD_TON_AMOUNT_NANO,
        )
        .unwrap();
        let sigs_for = |n: usize| -> Vec<QuorumSigEntry> {
            (0..n)
                .map(|i| {
                    let mut s = dummy_sig_entry(i as u32 + 1);
                    s.signer_id = i as u8 + 1;
                    s
                })
                .collect()
        };
        let submission_for = |n: usize| -> EpochSubmission {
            let sigs = sigs_for(n);
            let params = OracleEpochUpdateParams {
                op_id: 1,
                new_epoch: 1,
                epoch_ts: 1_700_000_000,
                epoch_price_root: [0x55u8; 32],
                sigs: sigs.clone(),
                inline_pools: vec![TonAddress::new(0, [0x44; 32])],
            };
            let built = build_oracle_update_epoch(&params).unwrap();
            EpochSubmission {
                epoch_id: 1,
                epoch_ts: 1_700_000_000,
                epoch_price_root: [0x55u8; 32],
                payload_hash: built.payload_hash,
                sigs,
                inline_pools: vec![TonAddress::new(0, [0x44; 32])],
                unsigned_bundle: UnsignedEpochBundle {
                    epoch_id: 1,
                    epoch_ts: 1_700_000_000,
                    root_hex: hex::encode([0x55u8; 32]),
                    payload_hash_hex: hex::encode(built.payload_hash),
                    leaves: Vec::new(),
                    proofs: Vec::new(),
                },
            }
        };
        // 4 signatures require 60m + 4*60m + 30m = 330m > 300m.
        let err = broadcaster
            .broadcast(&submission_for(4))
            .await
            .unwrap_err();
        assert!(err.to_string().contains("gas floor"), "{err}");
        assert!(transport.sent.lock().unwrap().is_empty());
        // 3 signatures require 270m <= 300m and succeed.
        broadcaster.broadcast(&submission_for(3)).await.unwrap();
        assert_eq!(transport.sent.lock().unwrap().len(), 1);
    }

    struct BroadcasterGuardTransport {
        epoch_id: u64,
        epoch_ts: u32,
        threshold: u8,
        fail_epoch_state: bool,
        sent: Mutex<Vec<Vec<u8>>>,
    }

    #[async_trait]
    impl TonRpcTransport for BroadcasterGuardTransport {
        async fn run_get_method(
            &self,
            _address: &TonAddress,
            method: &str,
            _stack: Vec<StackValue>,
        ) -> CoreResult<aegis_core::ton::stack::GetMethodResult> {
            match method {
                "getEpochState" => {
                    if self.fail_epoch_state {
                        return Err(CoreError::RpcTransport(
                            "simulated getEpochState outage".to_string(),
                        ));
                    }
                    Ok(aegis_core::ton::stack::GetMethodResult {
                        exit_code: 0,
                        stack: vec![
                            StackValue::int_u64(self.epoch_id),
                            StackValue::int(u128::from(self.epoch_ts)),
                            StackValue::Int(TonInt::from_u256(U256::from_be_bytes([0x55; 32]))),
                            StackValue::int(u128::from(self.threshold)),
                            StackValue::int(1),
                        ],
                        gas_used: None,
                    })
                }
                "getRegisteredPool" => Ok(aegis_core::ton::stack::GetMethodResult {
                    exit_code: 0,
                    stack: vec![StackValue::Null],
                    gas_used: None,
                }),
                "seqno" => Ok(aegis_core::ton::stack::GetMethodResult {
                    exit_code: 0,
                    stack: vec![StackValue::int(0)],
                    gas_used: None,
                }),
                other => Err(CoreError::Protocol(format!("unexpected getter {other}"))),
            }
        }

        async fn send_boc(
            &self,
            boc: &[u8],
        ) -> CoreResult<aegis_core::ton::stack::SendBocResult> {
            self.sent.lock().unwrap().push(boc.to_vec());
            Ok(aegis_core::ton::stack::SendBocResult {
                accepted: true,
                hash: Some("guard".to_string()),
            })
        }
    }

    #[tokio::test]
    async fn wave5a_broadcaster_rechecks_threshold_epoch_and_epoch_ts_fail_closed() {
        let oracle = TonAddress::new(0, [0x33; 32]);
        let wallet = TonAddress::new(0, [0x77; 32]);
        let make_broadcaster = |transport: Arc<BroadcasterGuardTransport>| {
            ToncenterEpochBroadcaster::new(
                transport,
                oracle,
                Arc::new(EnvelopeSigner {
                    wallet,
                    wrong_body: false,
                    wrong_dest: None,
                }),
                DEFAULT_ORACLE_FORWARD_TON_AMOUNT_NANO,
            )
            .unwrap()
        };

        // On-chain threshold raised to 3 with a 1-signature submission fails
        // before signing/sendBoc.
        let t_threshold = Arc::new(BroadcasterGuardTransport {
            epoch_id: 0,
            epoch_ts: 1_700_000_000,
            threshold: 3,
            fail_epoch_state: false,
            sent: Mutex::new(Vec::new()),
        });
        let err = make_broadcaster(t_threshold.clone())
            .broadcast(&test_submission(1))
            .await
            .unwrap_err();
        assert!(err.to_string().contains("quorum insufficient"), "{err}");
        assert!(t_threshold.sent.lock().unwrap().is_empty());

        // Another relayer already advanced on-chain epoch_id to 1: stale
        // submission epoch 1 is rejected before signing/sendBoc.
        let t_epoch = Arc::new(BroadcasterGuardTransport {
            epoch_id: 1,
            epoch_ts: 1_700_000_000,
            threshold: 1,
            fail_epoch_state: false,
            sent: Mutex::new(Vec::new()),
        });
        let err = make_broadcaster(t_epoch.clone())
            .broadcast(&test_submission(1))
            .await
            .unwrap_err();
        assert!(err.to_string().contains("does not advance"), "{err}");
        assert!(t_epoch.sent.lock().unwrap().is_empty());

        // On-chain epoch_ts newer than submission.epoch_ts is rejected.
        let t_ts = Arc::new(BroadcasterGuardTransport {
            epoch_id: 0,
            epoch_ts: 1_700_000_010,
            threshold: 1,
            fail_epoch_state: false,
            sent: Mutex::new(Vec::new()),
        });
        let err = make_broadcaster(t_ts.clone())
            .broadcast(&test_submission(1))
            .await
            .unwrap_err();
        assert!(err.to_string().contains("older than on-chain epoch_ts"), "{err}");
        assert!(t_ts.sent.lock().unwrap().is_empty());

        // Live getEpochState RPC failure fails closed before signing/sendBoc.
        let t_fail = Arc::new(BroadcasterGuardTransport {
            epoch_id: 0,
            epoch_ts: 1_700_000_000,
            threshold: 1,
            fail_epoch_state: true,
            sent: Mutex::new(Vec::new()),
        });
        let err = make_broadcaster(t_fail.clone())
            .broadcast(&test_submission(1))
            .await
            .unwrap_err();
        assert!(err.to_string().contains("getEpochState failed"), "{err}");
        assert!(t_fail.sent.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn wave5b_broadcaster_backstop_rejects_duplicate_signers_before_sendboc() {
        let oracle = TonAddress::new(0, [0x33; 32]);
        let wallet = TonAddress::new(0, [0x77; 32]);
        let transport = Arc::new(BroadcasterGuardTransport {
            epoch_id: 0,
            epoch_ts: 1_700_000_000,
            threshold: 1,
            fail_epoch_state: false,
            sent: Mutex::new(Vec::new()),
        });
        let broadcaster = ToncenterEpochBroadcaster::new(
            transport.clone(),
            oracle,
            Arc::new(EnvelopeSigner {
                wallet,
                wrong_body: false,
                wrong_dest: None,
            }),
            DEFAULT_ORACLE_FORWARD_TON_AMOUNT_NANO,
        )
        .unwrap()
        .with_min_quorum(1)
        .unwrap();

        // Duplicate signer_id in a direct library submission is rejected before
        // any RPC/sign/sendBoc call.
        let mut duplicate = test_submission(1);
        duplicate.sigs.push(dummy_sig_entry(2)); // same signer_id 7
        let err = broadcaster.broadcast(&duplicate).await.unwrap_err();
        assert!(err.to_string().contains("duplicate signer_id 7"), "{err}");
        assert!(transport.sent.lock().unwrap().is_empty());

        // Unique signer count must meet the live on-chain threshold.
        let high_threshold = Arc::new(BroadcasterGuardTransport {
            epoch_id: 0,
            epoch_ts: 1_700_000_000,
            threshold: 3,
            fail_epoch_state: false,
            sent: Mutex::new(Vec::new()),
        });
        let broadcaster = ToncenterEpochBroadcaster::new(
            high_threshold.clone(),
            oracle,
            Arc::new(EnvelopeSigner {
                wallet,
                wrong_body: false,
                wrong_dest: None,
            }),
            DEFAULT_ORACLE_FORWARD_TON_AMOUNT_NANO,
        )
        .unwrap()
        .with_min_quorum(1)
        .unwrap();
        let mut two_unique = test_submission(1);
        let mut second = dummy_sig_entry(2);
        second.signer_id = 8;
        two_unique.sigs.push(second);
        let err = broadcaster.broadcast(&two_unique).await.unwrap_err();
        assert!(
            err.to_string()
                .contains("2 unique signer(s)) < required quorum 3"),
            "{err}"
        );
        assert!(high_threshold.sent.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn duplicate_or_overflow_signer_ids_rejected_before_any_leaf_burn() {
        let dir = tempdir().unwrap();
        let passphrase = b"oracle-m2-pass";
        let ks_paths = make_test_keystores(dir.path(), passphrase, 2);
        let contract = [0x33u8; 32];
        let now = 1_700_000_000u64;

        // Duplicate local signer_id: reject before signing any leaf.
        let mut dup_cfg = base_config(dir.path());
        dup_cfg.max_source_age_sec = 1000;
        let dup_signers = vec![
            Arc::new(
                OracleSigner::new(
                    ks_paths[0].clone(),
                    0,
                    SecretVec::new(passphrase.to_vec()),
                    7,
                    contract,
                    -239,
                    300,
                )
                .unwrap(),
            ),
            Arc::new(
                OracleSigner::new(
                    ks_paths[0].clone(),
                    1,
                    SecretVec::new(passphrase.to_vec()),
                    7,
                    contract,
                    -239,
                    300,
                )
                .unwrap(),
            ),
        ];
        let broadcaster = Arc::new(RecordingBroadcaster {
            submissions: Mutex::new(Vec::new()),
            fail: Mutex::new(false),
        });
        let mut daemon = OracleDaemon::new(
            dup_cfg,
            fixed_adapters(now as u32),
            None,
            broadcaster.clone(),
        )
        .with_signers(dup_signers);
        let err = daemon.run_cycle(Some(now)).await.unwrap_err();
        assert!(err.to_string().contains("duplicate oracle signer_id"), "{err}");
        assert!(broadcaster.submissions.lock().unwrap().is_empty());
        assert_eq!(
            load_keystore(&ks_paths[0]).unwrap().public.slots[0].next_leaf,
            0
        );

        // Overflow > MAX_QUORUM_SIGS (33 unique IDs, roots, and paths):
        // reject before any WOTS leaf is consumed or keystore is read.
        let mut over_cfg = base_config(dir.path());
        over_cfg.max_source_age_sec = 1000;
        over_cfg.checkpoint_path = dir.path().join("overflow-state.json");
        let over_signers: Vec<Arc<OracleSigner>> = (0..=32u8)
            .map(|id| {
                let mut root = [0u8; 32];
                root[0] = id.wrapping_add(1);
                Arc::new(OracleSigner {
                    keystore_path: dir.path().join(format!("overflow-ks-{id}.json")),
                    slot: 0,
                    passphrase: SecretVec::new(passphrase.to_vec()),
                    signer_id: id,
                    contract_addr: contract,
                    network_id: -239,
                    valid_until_sec: 300,
                    root_hex: hex::encode(root),
                })
            })
            .collect();
        let mut daemon = OracleDaemon::new(
            over_cfg,
            fixed_adapters(now as u32),
            None,
            broadcaster.clone(),
        )
        .with_signers(over_signers);
        let err = daemon.run_cycle(Some(now)).await.unwrap_err();
        assert!(err.to_string().contains("exceeds max"), "{err}");
        assert!(broadcaster.submissions.lock().unwrap().is_empty());
        assert_eq!(
            load_keystore(&ks_paths[0]).unwrap().public.slots[0].next_leaf,
            0
        );
    }

    #[tokio::test]
    async fn cosigner_dir_rejects_symlink_and_applies_root_pk_allowlist() {
        let dir = tempdir().unwrap();
        let passphrase = b"oracle-l3-pass";
        let ks_paths = make_test_keystores(dir.path(), passphrase, 1);
        let contract = [0x33u8; 32];
        let now = 1_700_000_000u64;
        let mut witness_cfg = base_config(dir.path());
        witness_cfg.oracle_epoch_address = Some(TonAddress::new(0, contract));
        witness_cfg.dry_run = true;
        witness_cfg.max_source_age_sec = 1000;
        witness_cfg.checkpoint_path = dir.path().join("witness-state.json");
        let signer = Arc::new(
            OracleSigner::new(
                ks_paths[0].clone(),
                0,
                SecretVec::new(passphrase.to_vec()),
                2,
                contract,
                -239,
                300,
            )
            .unwrap(),
        );
        let mut witness = OracleDaemon::new(
            witness_cfg,
            fixed_adapters(now as u32),
            Some(signer),
            Arc::new(RecordingBroadcaster {
                submissions: Mutex::new(Vec::new()),
                fail: Mutex::new(false),
            }),
        );
        let cp = witness.run_cycle(Some(now)).await.unwrap();
        let bundle = cp.last_signed_bundle.clone().unwrap();
        let cosig_dir = dir.path().join("cosigs");
        std::fs::create_dir_all(&cosig_dir).unwrap();
        std::fs::write(
            cosig_dir.join("signer-2.json"),
            serde_json::to_vec(&bundle).unwrap(),
        )
        .unwrap();
        let payload_hash = decode_hash32_hex(&bundle.payload_hash_hex, "payload").unwrap();
        let local_ids = std::collections::BTreeSet::from([1u8]);
        // Authorized root+pkSeed allowlist accepts the witness attestation.
        let allowed = collect_cosigner_attestations(
            &cosig_dir,
            bundle.epoch_id,
            bundle.epoch_ts,
            &bundle.root_hex,
            &payload_hash,
            &contract,
            -239,
            now,
            &local_ids,
            &[bundle.signature.root_hex.clone().unwrap()],
            &[bundle.signature.pk_seed_hex.clone().unwrap()],
        )
        .unwrap();
        assert_eq!(allowed.len(), 1);
        // Wrong allowlist entries filter the attestation out (quorum fails closed).
        let wrong = "11".repeat(32);
        let filtered = collect_cosigner_attestations(
            &cosig_dir,
            bundle.epoch_id,
            bundle.epoch_ts,
            &bundle.root_hex,
            &payload_hash,
            &contract,
            -239,
            now,
            &local_ids,
            std::slice::from_ref(&wrong),
            &[],
        )
        .unwrap();
        assert!(filtered.is_empty());
        let filtered = collect_cosigner_attestations(
            &cosig_dir,
            bundle.epoch_id,
            bundle.epoch_ts,
            &bundle.root_hex,
            &payload_hash,
            &contract,
            -239,
            now,
            &local_ids,
            &[],
            &[wrong],
        )
        .unwrap();
        assert!(filtered.is_empty());
        // A matching pkSeed allowlist entry must never bypass a set root
        // allowlist (reject pkSeed-only spoofing).
        let filtered = collect_cosigner_attestations(
            &cosig_dir,
            bundle.epoch_id,
            bundle.epoch_ts,
            &bundle.root_hex,
            &payload_hash,
            &contract,
            -239,
            now,
            &local_ids,
            &["11".repeat(32)],
            &[bundle.signature.pk_seed_hex.clone().unwrap()],
        )
        .unwrap();
        assert!(filtered.is_empty());
        // Symlinked cosigner directory is rejected.
        #[cfg(unix)]
        {
            let link = dir.path().join("cosigs-link");
            std::os::unix::fs::symlink(&cosig_dir, &link).unwrap();
            let err = collect_cosigner_attestations(
                &link,
                bundle.epoch_id,
                bundle.epoch_ts,
                &bundle.root_hex,
                &payload_hash,
                &contract,
                -239,
                now,
                &local_ids,
                &[],
                &[],
            )
            .unwrap_err();
            assert!(err.to_string().contains("symlink"), "{err}");

            // Symlinked cosigner attestation entry is never followed/read.
            let entry_link_dir = dir.path().join("cosigs-link-entry");
            std::fs::create_dir_all(&entry_link_dir).unwrap();
            std::os::unix::fs::symlink(
                cosig_dir.join("signer-2.json"),
                entry_link_dir.join("evil.json"),
            )
            .unwrap();
            let entries = collect_cosigner_attestations(
                &entry_link_dir,
                bundle.epoch_id,
                bundle.epoch_ts,
                &bundle.root_hex,
                &payload_hash,
                &contract,
                -239,
                now,
                &local_ids,
                &[bundle.signature.root_hex.clone().unwrap()],
                &[bundle.signature.pk_seed_hex.clone().unwrap()],
            )
            .unwrap();
            assert!(
                entries.is_empty(),
                "symlinked cosigner entry must be rejected"
            );
        }
        // Env allowlists parse and validate hex.
        let mut env = EnvMap::new();
        env.insert("ORACLE_DRY_RUN".to_string(), "true".to_string());
        env.insert(
            "ORACLE_COSIGNER_ALLOWED_ROOTS".to_string(),
            bundle.signature.root_hex.clone().unwrap(),
        );
        env.insert(
            "ORACLE_COSIGNER_ALLOWED_PK_SEEDS".to_string(),
            bundle.signature.pk_seed_hex.clone().unwrap(),
        );
        let cfg = load_oracle_relayer_config(&env).unwrap();
        assert_eq!(cfg.cosigner_allowed_roots.len(), 1);
        assert_eq!(cfg.cosigner_allowed_pk_seeds.len(), 1);
        env.insert(
            "ORACLE_COSIGNER_ALLOWED_ROOTS".to_string(),
            "not-hex".to_string(),
        );
        assert!(load_oracle_relayer_config(&env).is_err());
        // Unsafe validUntilSec is rejected at config load (W1A F-08).
        let mut bad_valid = EnvMap::new();
        bad_valid.insert("ORACLE_DRY_RUN".to_string(), "true".to_string());
        bad_valid.insert(
            "ORACLE_VALID_UNTIL_SEC".to_string(),
            (u32::MAX).to_string(),
        );
        assert!(load_oracle_relayer_config(&bad_valid).is_err());
        // dry_run_sign defaults false and parses explicit opt-in.
        let mut default_env = EnvMap::new();
        default_env.insert("ORACLE_DRY_RUN".to_string(), "true".to_string());
        let default_cfg = load_oracle_relayer_config(&default_env).unwrap();
        assert!(!default_cfg.dry_run_sign);
        let mut dry = EnvMap::new();
        dry.insert("ORACLE_DRY_RUN".to_string(), "true".to_string());
        dry.insert("ORACLE_DRY_RUN_SIGN".to_string(), "true".to_string());
        assert!(load_oracle_relayer_config(&dry).unwrap().dry_run_sign);
    }

    #[tokio::test]
    async fn w1a_f02_registry_pools_gas_preflight_runs_before_leaf_burn() {
        let dir = tempdir().unwrap();
        let passphrase = b"f02-pass";
        let ks_paths = make_test_keystores(dir.path(), passphrase, 1);
        let contract = [0x33u8; 32];
        let now = 1_700_000_000u64;
        let registry = TonAddress::new(0, [0x99; 32]);
        let active = [
            TonAddress::new(0, [0x11; 32]),
            TonAddress::new(0, [0x21; 32]),
            TonAddress::new(0, [0x31; 32]),
        ];
        let sunset = TonAddress::new(0, [0x12; 32]);
        let transport = Arc::new(RegistryOracleTransport {
            registry,
            active,
            sunset,
            sunset_b_total: Mutex::new(1_000_000),
            requested_markets: Mutex::new(Vec::new()),
            fail_markets: Mutex::new(Vec::new()),
        });
        let mut config = base_config(dir.path());
        config.oracle_epoch_address = Some(TonAddress::new(0, contract));
        config.rpc_endpoint = Some("https://toncenter.example.com/api/v2/jsonRPC".to_string());
        config.protocol_registry_address = Some(registry);
        config.max_source_age_sec = 1000;
        config.min_quorum_signatures = 1;
        // Config-time floor only accounts for 3 registered pools (225m for 1 sig).
        config.forward_ton_amount =
            oracle_forward_required_nano_with_pools(1, DEFAULT_REGISTERED_POOL_COUNT);
        let signer = Arc::new(
            OracleSigner::new(
                ks_paths[0].clone(),
                0,
                SecretVec::new(passphrase.to_vec()),
                1,
                contract,
                -239,
                300,
            )
            .unwrap(),
        );
        let broadcaster = Arc::new(RecordingBroadcaster {
            submissions: Mutex::new(Vec::new()),
            fail: Mutex::new(false),
        });
        let mut daemon = OracleDaemon::new(
            config,
            fixed_adapters(now as u32),
            None,
            broadcaster.clone(),
        )
        .with_signers(vec![signer])
        .with_registry_transport(transport)
        .unwrap();
        let err = daemon.run_cycle(Some(now)).await.unwrap_err();
        assert!(err.to_string().contains("gas floor"), "{err}");
        assert!(broadcaster.submissions.lock().unwrap().is_empty());
        assert_eq!(
            load_keystore(&ks_paths[0]).unwrap().public.slots[0].next_leaf,
            0,
            "registry-resolved pools must fail gas preflight before burning a leaf"
        );
    }

    #[tokio::test]
    async fn w1a_f08_second_signer_preflight_failure_leaves_first_leaf_unchanged() {
        let dir = tempdir().unwrap();
        let passphrase = b"f08-pass";
        let ks_paths = make_test_keystores(dir.path(), passphrase, 2);
        let contract = [0x33u8; 32];
        let now = 1_700_000_000u64;
        let make_daemon = |checkpoint_name: &str, signer2: Arc<OracleSigner>| {
            let mut cfg = base_config(dir.path());
            cfg.max_source_age_sec = 1000;
            cfg.checkpoint_path = dir.path().join(checkpoint_name);
            let signer1 = Arc::new(
                OracleSigner::new(
                    ks_paths[0].clone(),
                    0,
                    SecretVec::new(passphrase.to_vec()),
                    1,
                    contract,
                    -239,
                    300,
                )
                .unwrap(),
            );
            OracleDaemon::new(
                cfg,
                fixed_adapters(now as u32),
                None,
                Arc::new(RecordingBroadcaster {
                    submissions: Mutex::new(Vec::new()),
                    fail: Mutex::new(false),
                }),
            )
            .with_signers(vec![signer1, signer2])
        };

        // Signer #2 has a wrong passphrase: prevalidation must reject before
        // signer #1 burns leaf 0.
        let bad_pass_signer = Arc::new(
            OracleSigner::new(
                ks_paths[1].clone(),
                0,
                SecretVec::new(b"wrong-passphrase".to_vec()),
                2,
                contract,
                -239,
                300,
            )
            .unwrap(),
        );
        let mut daemon = make_daemon("bad-pass-state.json", bad_pass_signer);
        let err = daemon.run_cycle(Some(now)).await.unwrap_err();
        assert!(err.to_string().contains("preflight failed"), "{err}");
        assert_eq!(
            load_keystore(&ks_paths[0]).unwrap().public.slots[0].next_leaf,
            0
        );

        // Signer #2 valid_until overflows uint32: prevalidation rejects before
        // signer #1 burns leaf 0.
        let overflow_signer = Arc::new(
            OracleSigner::new(
                ks_paths[1].clone(),
                0,
                SecretVec::new(passphrase.to_vec()),
                2,
                contract,
                -239,
                u32::MAX,
            )
            .unwrap(),
        );
        let mut daemon = make_daemon("overflow-state.json", overflow_signer);
        let err = daemon.run_cycle(Some(now)).await.unwrap_err();
        assert!(err.to_string().contains("valid_until exceeds uint32"), "{err}");
        assert_eq!(
            load_keystore(&ks_paths[0]).unwrap().public.slots[0].next_leaf,
            0
        );
    }

    #[tokio::test]
    async fn w1a_f09_duplicate_root_cosigner_files_cannot_inflate_quorum_or_burn_leaves() {
        let dir = tempdir().unwrap();
        let passphrase = b"f09-pass";
        let ks_paths = make_test_keystores(dir.path(), passphrase, 2);
        let contract = [0x33u8; 32];
        let now = 1_700_000_000u64;

        // Produce one valid cosigner attestation from keystore #2.
        let witness_signer = Arc::new(
            OracleSigner::new(
                ks_paths[1].clone(),
                0,
                SecretVec::new(passphrase.to_vec()),
                2,
                contract,
                -239,
                300,
            )
            .unwrap(),
        );
        let mut witness_cfg = base_config(dir.path());
        witness_cfg.oracle_epoch_address = Some(TonAddress::new(0, contract));
        witness_cfg.dry_run = true;
        witness_cfg.max_source_age_sec = 1000;
        witness_cfg.checkpoint_path = dir.path().join("witness-state.json");
        let mut witness = OracleDaemon::new(
            witness_cfg,
            fixed_adapters(now as u32),
            Some(witness_signer.clone()),
            Arc::new(RecordingBroadcaster {
                submissions: Mutex::new(Vec::new()),
                fail: Mutex::new(false),
            }),
        );
        let witness_bundle = witness
            .run_cycle(Some(now))
            .await
            .unwrap()
            .last_signed_bundle
            .clone()
            .unwrap();
        let cosig_dir = dir.path().join("f09-cosigs");
        std::fs::create_dir_all(&cosig_dir).unwrap();
        std::fs::write(
            cosig_dir.join("cosigner-a.json"),
            serde_json::to_vec(&witness_bundle).unwrap(),
        )
        .unwrap();
        // Copy the same valid attestation under a different self-asserted signerId.
        let mut copied = serde_json::to_value(&witness_bundle).unwrap();
        copied["signerId"] = serde_json::json!(3);
        std::fs::write(
            cosig_dir.join("cosigner-b.json"),
            serde_json::to_vec(&copied).unwrap(),
        )
        .unwrap();

        // Local signer #1 + duplicate-root cosigner files under ids 2 and 3:
        // deduped quorum is 2 < min_quorum 3 => fail closed before burning leaves.
        let local_signer = Arc::new(
            OracleSigner::new(
                ks_paths[0].clone(),
                0,
                SecretVec::new(passphrase.to_vec()),
                1,
                contract,
                -239,
                300,
            )
            .unwrap(),
        );
        let mut cfg = base_config(dir.path());
        cfg.oracle_epoch_address = Some(TonAddress::new(0, contract));
        cfg.rpc_endpoint = Some("https://toncenter.example.com/api/v2/jsonRPC".to_string());
        cfg.max_source_age_sec = 1000;
        cfg.min_quorum_signatures = 3;
        cfg.cosigner_signatures_dir = Some(cosig_dir);
        cfg.cosigner_allowed_roots = vec![witness_bundle.signature.root_hex.clone().unwrap()];
        cfg.checkpoint_path = dir.path().join("f09-admin-state.json");
        let broadcaster = Arc::new(RecordingBroadcaster {
            submissions: Mutex::new(Vec::new()),
            fail: Mutex::new(false),
        });
        let transport = Arc::new(MockEpochTransport::new(0, [0u8; 32]));
        let mut daemon = OracleDaemon::new(
            cfg,
            fixed_adapters(now as u32),
            None,
            broadcaster.clone(),
        )
        .with_signers(vec![local_signer])
        .with_rpc_transport(transport);
        let err = daemon.run_cycle(Some(now)).await.unwrap_err();
        assert!(err.to_string().contains("quorum insufficient"), "{err}");
        assert!(broadcaster.submissions.lock().unwrap().is_empty());
        assert_eq!(
            load_keystore(&ks_paths[0]).unwrap().public.slots[0].next_leaf,
            0
        );
        assert!(!dir.path().join("f09-admin-state.json").exists());
    }

    #[tokio::test]
    async fn w1a_f13_noop_broadcaster_preserves_leaf_unless_dry_run_sign_enabled() {
        let dir = tempdir().unwrap();
        let passphrase = b"f13-pass";
        let ks_paths = make_test_keystores(dir.path(), passphrase, 1);
        let contract = [0x33u8; 32];
        let now = 1_700_000_000u64;
        let signer = Arc::new(
            OracleSigner::new(
                ks_paths[0].clone(),
                0,
                SecretVec::new(passphrase.to_vec()),
                1,
                contract,
                -239,
                300,
            )
            .unwrap(),
        );
        let mut cfg = base_config(dir.path());
        cfg.max_source_age_sec = 1000;
        let mut daemon = OracleDaemon::new(
            cfg,
            fixed_adapters(now as u32),
            Some(signer.clone()),
            Arc::new(NoopBroadcaster),
        );
        let cp = daemon.run_cycle(Some(now)).await.unwrap();
        assert!(cp.last_signed_bundle.is_none(), "default Noop must stay unsigned");
        assert!(cp.last_unsigned_bundle.is_some());
        assert_eq!(
            load_keystore(&ks_paths[0]).unwrap().public.slots[0].next_leaf,
            0,
            "default NoopBroadcaster must not burn WOTS+C leaves"
        );

        // Explicit opt-in dry_run_sign burns exactly one leaf and signs.
        let mut dry_cfg = base_config(dir.path());
        dry_cfg.max_source_age_sec = 1000;
        dry_cfg.dry_run_sign = true;
        dry_cfg.checkpoint_path = dir.path().join("f13-dry-state.json");
        let mut dry_daemon = OracleDaemon::new(
            dry_cfg,
            fixed_adapters(now as u32),
            Some(signer),
            Arc::new(NoopBroadcaster),
        );
        let dry_cp = dry_daemon.run_cycle(Some(now)).await.unwrap();
        assert!(dry_cp.last_signed_bundle.is_some());
        assert_eq!(
            load_keystore(&ks_paths[0]).unwrap().public.slots[0].next_leaf,
            1
        );
    }

    #[tokio::test]
    async fn w3a_d4_live_config_with_noop_broadcaster_preserves_leaf() {
        let dir = tempdir().unwrap();
        let passphrase = b"d4-pass";
        let ks_paths = make_test_keystores(dir.path(), passphrase, 1);
        let contract = [0x33u8; 32];
        let now = 1_700_000_000u64;
        let signer = Arc::new(
            OracleSigner::new(
                ks_paths[0].clone(),
                0,
                SecretVec::new(passphrase.to_vec()),
                1,
                contract,
                -239,
                300,
            )
            .unwrap(),
        );
        let mut cfg = base_config(dir.path());
        cfg.max_source_age_sec = 1000;
        cfg.oracle_epoch_address = Some(TonAddress::new(0, contract));
        cfg.rpc_endpoint = Some("https://toncenter.example.com/api/v2/jsonRPC".to_string());
        cfg.dry_run_sign = false;
        // Quorum 1 would have allowed the pre-fix live+Noop path to sign/burn.
        cfg.min_quorum_signatures = 1;
        assert!(cfg.is_live_broadcast_enabled());
        let mut daemon = OracleDaemon::new(
            cfg,
            fixed_adapters(now as u32),
            Some(signer),
            Arc::new(NoopBroadcaster),
        );
        let err = daemon
            .run_cycle(Some(now))
            .await
            .unwrap_err();
        assert!(
            err.to_string().contains("NoopBroadcaster")
                || err.to_string().contains("silent no-op"),
            "live NoopBroadcaster must fail closed without signing: {err}"
        );
        assert_eq!(
            load_keystore(&ks_paths[0]).unwrap().public.slots[0].next_leaf,
            0,
            "live-configured NoopBroadcaster must not burn WOTS+C leaves"
        );
    }

    #[tokio::test]
    async fn w3a_d5a_duplicate_keystore_slot_rejected_before_burning_single_leaf() {
        let dir = tempdir().unwrap();
        let passphrase = b"d5a-pass";
        let ks_path = dir.path().join("single-leaf-ks.json");
        let ks = create_keystore_from_seeds(&[0x51u8; 32], &[0x61u8; 32], 2, passphrase)
            .unwrap();
        assert_eq!(ks.public.slot_capacity, 1);
        write_keystore_atomic(&ks_path, &ks).unwrap();
        let contract = [0x33u8; 32];
        let now = 1_700_000_000u64;
        let signers = vec![
            Arc::new(
                OracleSigner::new(
                    ks_path.clone(),
                    0,
                    SecretVec::new(passphrase.to_vec()),
                    1,
                    contract,
                    -239,
                    300,
                )
                .unwrap(),
            ),
            Arc::new(
                OracleSigner::new(
                    ks_path.clone(),
                    0,
                    SecretVec::new(passphrase.to_vec()),
                    2,
                    contract,
                    -239,
                    300,
                )
                .unwrap(),
            ),
        ];
        let mut cfg = base_config(dir.path());
        cfg.max_source_age_sec = 1000;
        let broadcaster = Arc::new(RecordingBroadcaster {
            submissions: Mutex::new(Vec::new()),
            fail: Mutex::new(false),
        });
        let mut daemon = OracleDaemon::new(
            cfg.clone(),
            fixed_adapters(now as u32),
            None,
            broadcaster.clone(),
        )
        .with_signers(signers);
        let err = daemon.run_cycle(Some(now)).await.unwrap_err();
        assert!(
            err.to_string().contains("duplicate local oracle signer keystorePath/slot"),
            "{err}"
        );
        assert!(broadcaster.submissions.lock().unwrap().is_empty());
        assert_eq!(
            load_keystore(&ks_path).unwrap().public.slots[0].next_leaf,
            0,
            "duplicate keystore+slot must be rejected before burning the single leaf"
        );
        assert!(!cfg.checkpoint_path.exists());

        // Config loading also rejects duplicate canonical (path, slot) entries.
        let mut env = EnvMap::new();
        env.insert(
            "ORACLE_QUORUM_SIGNERS_JSON".to_string(),
            serde_json::json!([
                {"keystorePath": ks_path.to_string_lossy(), "slot": 0, "signerId": 1},
                {"keystorePath": ks_path.to_string_lossy(), "slot": 0, "signerId": 2}
            ])
            .to_string(),
        );
        env.insert(
            "AEGIS_PASSPHRASE".to_string(),
            String::from_utf8(passphrase.to_vec()).unwrap(),
        );
        env.insert(
            "ORACLE_EPOCH_ADDRESS".to_string(),
            "EQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAM9c".to_string(),
        );
        let err = load_oracle_relayer_config(&env).unwrap_err();
        assert!(err.to_string().contains("duplicate keystorePath+slot"), "{err}");
    }

    #[tokio::test]
    async fn w3a_d5b_duplicate_local_root_cannot_inflate_quorum_or_burn_leaves() {
        let dir = tempdir().unwrap();
        let passphrase = b"d5b-pass";
        let ks = create_keystore_from_seeds(&[0x71u8; 32], &[0x81u8; 32], 4, passphrase)
            .unwrap();
        let ks_path_a = dir.path().join("dup-root-a.json");
        let ks_path_b = dir.path().join("dup-root-b.json");
        write_keystore_atomic(&ks_path_a, &ks).unwrap();
        write_keystore_atomic(&ks_path_b, &ks).unwrap();
        let contract = [0x33u8; 32];
        let now = 1_700_000_000u64;
        let signers = vec![
            Arc::new(
                OracleSigner::new(
                    ks_path_a.clone(),
                    0,
                    SecretVec::new(passphrase.to_vec()),
                    1,
                    contract,
                    -239,
                    300,
                )
                .unwrap(),
            ),
            Arc::new(
                OracleSigner::new(
                    ks_path_b.clone(),
                    0,
                    SecretVec::new(passphrase.to_vec()),
                    2,
                    contract,
                    -239,
                    300,
                )
                .unwrap(),
            ),
        ];
        assert_eq!(signers[0].root_hex, signers[1].root_hex);
        let mut cfg = base_config(dir.path());
        cfg.max_source_age_sec = 1000;
        let broadcaster = Arc::new(RecordingBroadcaster {
            submissions: Mutex::new(Vec::new()),
            fail: Mutex::new(false),
        });
        let mut daemon = OracleDaemon::new(
            cfg.clone(),
            fixed_adapters(now as u32),
            None,
            broadcaster.clone(),
        )
        .with_signers(signers);
        let err = daemon.run_cycle(Some(now)).await.unwrap_err();
        assert!(
            err.to_string().contains("duplicate local oracle signer root_hex"),
            "{err}"
        );
        assert!(broadcaster.submissions.lock().unwrap().is_empty());
        assert_eq!(
            load_keystore(&ks_path_a).unwrap().public.slots[0].next_leaf,
            0
        );
        assert_eq!(
            load_keystore(&ks_path_b).unwrap().public.slots[0].next_leaf,
            0
        );
        assert!(!cfg.checkpoint_path.exists());
    }

    #[test]
    fn live_cosigner_dir_requires_root_or_pk_seed_allowlist() {
        let dir = tempdir().unwrap();
        let hook = dir.path().join("oracle-hook.sh");
        std::fs::write(&hook, "#!/bin/sh\necho '{}'").unwrap();
        let cosig_dir = dir.path().join("cosigs");
        std::fs::create_dir_all(&cosig_dir).unwrap();
        let mut env = EnvMap::new();
        env.insert(
            "RPC_ENDPOINT".to_string(),
            "https://toncenter.example.com/api/v2/jsonRPC".to_string(),
        );
        env.insert(
            "ORACLE_EPOCH_ADDRESS".to_string(),
            "EQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAM9c".to_string(),
        );
        env.insert(
            "ORACLE_SIGNER_HOOK_PATH".to_string(),
            hook.to_string_lossy().to_string(),
        );
        env.insert(
            "ORACLE_COSIGNER_SIGNATURES_DIR".to_string(),
            cosig_dir.to_string_lossy().to_string(),
        );
        let err = load_oracle_relayer_config(&env).unwrap_err();
        assert!(
            err.to_string().contains("ORACLE_COSIGNER_ALLOWED_ROOTS"),
            "{err}"
        );
        // Root allowlist is sufficient in live broadcast mode.
        let mut with_roots = env.clone();
        with_roots.insert(
            "ORACLE_COSIGNER_ALLOWED_ROOTS".to_string(),
            "aa".repeat(32),
        );
        let cfg = load_oracle_relayer_config(&with_roots).unwrap();
        assert_eq!(cfg.cosigner_allowed_roots.len(), 1);
        // pkSeed-only allowlist is rejected in live broadcast mode: pkSeed is
        // public and does not bind a trusted XMSS root.
        let mut with_pk = env.clone();
        with_pk.insert(
            "ORACLE_COSIGNER_ALLOWED_PK_SEEDS".to_string(),
            "bb".repeat(32),
        );
        let err = load_oracle_relayer_config(&with_pk).unwrap_err();
        assert!(
            err.to_string().contains("ORACLE_COSIGNER_ALLOWED_ROOTS"),
            "{err}"
        );
        // Non-live (unsigned/dry) mode remains loadable without allowlists.
        let mut non_live = env;
        non_live.remove("RPC_ENDPOINT");
        non_live.insert("ORACLE_DRY_RUN".to_string(), "true".to_string());
        assert!(load_oracle_relayer_config(&non_live).is_ok());
    }

    #[derive(Clone, Copy)]
    struct RelayerOracleScenario {
        usdt_usd: &'static str,
        usdc_usdt: &'static str,
        pyth_usdt_price: &'static str,
        pyth_ton_price: &'static str,
        ton_usdt: &'static str,
        tston_ton: &'static str,
        ton_pool_usdt_reserve: &'static str,
        tston_pool_usdt_reserve: &'static str,
        expected_usdt_wad: u128,
        okx_usdt_usd: &'static str,
        offline_source: Option<&'static str>,
    }

    struct RelayerOracleMockHttp {
        now_ts: u64,
        scenario: RelayerOracleScenario,
        requests: Mutex<Vec<String>>,
    }

    #[async_trait]
    impl HttpTransport for RelayerOracleMockHttp {
        async fn send(
            &self,
            request: aegis_core::http::HttpRequest,
        ) -> CoreResult<aegis_core::http::HttpResponse> {
            self.requests.lock().unwrap().push(request.url.clone());
            let url = request.url.as_str();
            let s = &self.scenario;
            if s.offline_source == Some("kraken")
                && (url.contains("api.kraken.com") || url.contains("coins.llama.fi"))
            {
                return Err(CoreError::Http("kraken/defillama offline".to_string()));
            }
            let body = if url.contains("hermes.pyth.network") {
                let is_ton = url.contains(DEFAULT_PYTH_TON_PRICE_ID);
                let id = if is_ton {
                    DEFAULT_PYTH_TON_PRICE_ID
                } else {
                    DEFAULT_PYTH_USDT_PRICE_ID
                };
                serde_json::json!({
                    "parsed": [{
                        "id": id.trim_start_matches("0x"),
                        "price": {
                            "price": if is_ton { s.pyth_ton_price } else { s.pyth_usdt_price },
                            "conf": "100000",
                            "expo": -8,
                            "publish_time": self.now_ts - 1,
                        }
                    }]
                })
            } else if url.contains("api.binance.com") {
                let is_ton = url.contains("GRAMUSDT");
                serde_json::json!({
                    "symbol": if is_ton { "GRAMUSDT" } else { "USDCUSDT" },
                    "lastPrice": if is_ton { s.ton_usdt } else { s.usdc_usdt },
                    "closeTime": (self.now_ts - 2) * 1000,
                })
            } else if url.contains("www.okx.com") {
                let is_ton = url.contains("GRAM");
                serde_json::json!({
                    "code": "0",
                    "data": [{
                        "instId": if is_ton { "GRAM-USDT" } else { "USDT-USDC" },
                        "last": if is_ton { s.ton_usdt } else { s.okx_usdt_usd },
                        "ts": ((self.now_ts - 3) * 1000).to_string(),
                    }]
                })
            } else if url.contains("api.kraken.com") {
                if url.contains("pair=TONUSD") {
                    serde_json::json!({
                        "error": [],
                        "result": { "TONUSD": { "c": ["5.00", "5.00"] } }
                    })
                } else {
                    serde_json::json!({
                        "error": [],
                        "result": { "USDTZUSD": { "c": [s.usdt_usd, s.usdt_usd] } }
                    })
                }
            } else if url.contains("api.exchange.coinbase.com/products/USDT-USD/ticker") {
                serde_json::json!({
                    "price": s.usdt_usd,
                    "time": "2023-11-14T22:13:28Z",
                })
            } else if url.contains("api.exchange.coinbase.com/products/TON-USD/ticker") {
                serde_json::json!({
                    "price": "5.00",
                    "time": "2023-11-14T22:13:28Z",
                })
            } else if url.contains("coins.llama.fi") {
                let (coin_id, price) = if url.contains("the-open-network")
                    || url.contains("the%2Dopen%2Dnetwork")
                {
                    (DEFILLAMA_TON_COIN_ID, "5.00")
                } else if url.contains("tether") {
                    (DEFILLAMA_USDT_COIN_ID, s.usdt_usd)
                } else if url.contains("tonstakers") {
                    (DEFILLAMA_TSTON_COIN_ID, "5.40")
                } else {
                    return Err(CoreError::Http(format!("unexpected defillama URL {url}")));
                };
                let mut coins = serde_json::Map::new();
                coins.insert(
                    coin_id.to_string(),
                    serde_json::json!({
                        "price": price,
                        "timestamp": self.now_ts - 6,
                        "confidence": 0.99,
                    }),
                );
                serde_json::json!({ "coins": coins })
            } else if url.contains("api.tonstakers.com") {
                serde_json::json!({
                    "status": 0,
                    "data": {
                        "staking_data": { "tsTONPrice": s.tston_ton },
                        "fetched_at": { "staking_data": self.now_ts - 4 },
                    }
                })
            } else if url.contains("api.ston.fi") {
                let is_tston = url.contains("EQC98");
                serde_json::json!({
                    "pool_list": [{
                        "address": if is_tston { "tston-pool" } else { "ton-pool" },
                        "is_locked": false,
                        "deprecated": false,
                        "token0_address": DEFAULT_USDT_ASSET,
                        "token1_address": if is_tston { DEFAULT_TSTON_ASSET } else { DEFAULT_TON_ASSET },
                        "reserve0": if is_tston { s.tston_pool_usdt_reserve } else { s.ton_pool_usdt_reserve },
                        "reserve1": "1000000000000",
                        "timestamp": self.now_ts - 5,
                    }]
                })
            } else {
                return Err(CoreError::Http(format!("unexpected URL {url}")));
            };
            Ok(aegis_core::http::HttpResponse {
                status: 200,
                body: serde_json::to_vec(&body).unwrap(),
                headers: Vec::new(),
            })
        }
    }

    #[tokio::test]
    async fn run_cycle_inverts_usdc_usdt_at_0_2_and_10_percent_depegs_and_normalizes_usdt_quotes()
    {
        let scenarios = [
            RelayerOracleScenario {
                usdt_usd: "0.998",
                usdc_usdt: "1.002004",
                pyth_usdt_price: "99800000",
                pyth_ton_price: "500000000",
                ton_usdt: "5.010020",
                tston_ton: "1.08",
                ton_pool_usdt_reserve: "5010020000",
                tston_pool_usdt_reserve: "5410820000",
                expected_usdt_wad: 998_000_000_000_000_000u128,
                okx_usdt_usd: "0.998",
                offline_source: None,
            },
            RelayerOracleScenario {
                usdt_usd: "0.900",
                usdc_usdt: "1.111111",
                pyth_usdt_price: "90000000",
                pyth_ton_price: "500000000",
                ton_usdt: "5.5556",
                tston_ton: "1.08",
                ton_pool_usdt_reserve: "5555555556",
                tston_pool_usdt_reserve: "6000000000",
                expected_usdt_wad: 900_000_000_000_000_000u128,
                okx_usdt_usd: "0.900",
                offline_source: None,
            },
        ];
        for scenario in scenarios {
            let dir = tempdir().unwrap();
            let cfg = base_config(dir.path());
            let now_ts = 1_700_000_010u64;
            let http = Arc::new(RelayerOracleMockHttp {
                now_ts,
                scenario,
                requests: Mutex::new(Vec::new()),
            });
            let adapters =
                create_oracle_feed_adapters(&cfg, http.clone(), Some(now_ts)).unwrap();

            // F-08: production Binance USDCUSDT adapter inverts 1.002004 -> ~0.998
            // and 1.111111 -> ~0.900 without producing zero/stalling.
            let binance_usdt = adapters
                .get(&FEED_ID_USDT)
                .unwrap()
                .iter()
                .find(|a| a.source_id() == "binance-usdt-usd")
                .unwrap()
                .clone();
            let quote = binance_usdt.fetch_quote().await.unwrap();
            assert!(
                quote.price_wad.abs_diff(scenario.expected_usdt_wad)
                    <= 1_000_000_000_000_000u128,
                "binance-usdt-usd inversion mismatch: {} vs {}",
                quote.price_wad,
                scenario.expected_usdt_wad
            );

            // Full relayer cycle produces and persists an epoch (no stall) and
            // normalizes USDT-quoted TON/tsTON sources against the USDT/USD
            // aggregate (F-09).
            let mut daemon =
                OracleDaemon::new(cfg.clone(), adapters, None, Arc::new(NoopBroadcaster));
            let cp = daemon.run_cycle(Some(now_ts)).await.unwrap();
            assert_eq!(cp.cycle_count, 1);
            assert_eq!(cp.last_epoch_id, 1);
            assert_eq!(cp.feeds.len(), 3);
            let feed = |id: u16| cp.feeds.iter().find(|f| f.feed_id == id).unwrap();
            let usdt = feed(FEED_ID_USDT);
            assert_eq!(usdt.used_sources, 6);
            assert!(usdt.rejected_sources.is_empty());
            assert!(
                usdt.median_price_wad
                    .abs_diff(scenario.expected_usdt_wad)
                    <= 1_000_000_000_000_000u128,
                "USDT aggregate mismatch: {}",
                usdt.median_price_wad
            );

            if scenario.usdt_usd == "0.900" {
                // TON = $5.00 USD = 5.5556 USDT must aggregate at ~$5.00,
                // NOT ~$5.55.
                let ton = feed(FEED_ID_TON);
                assert_eq!(ton.used_sources, 7);
                assert!(ton.rejected_sources.is_empty());
                assert!(
                    ton.median_price_wad.abs_diff(5 * WAD) <= 100_000_000_000_000u128,
                    "TON/USD not normalized: {}",
                    ton.median_price_wad
                );
                assert!(ton.median_price_wad < 5_100_000_000_000_000_000u128);

                // tsTON = 1.08 TON = $5.40 USD = $6.00 USDT must aggregate at
                // ~$5.40, NOT ~$6.00.
                let tston = feed(FEED_ID_TSTON);
                assert_eq!(tston.used_sources, 7);
                assert!(tston.rejected_sources.is_empty());
                assert!(
                    tston
                        .median_price_wad
                        .abs_diff(5_400_000_000_000_000_000u128)
                        <= 100_000_000_000_000u128,
                    "tsTON/USD not normalized: {}",
                    tston.median_price_wad
                );
                assert!(tston.median_price_wad < 5_500_000_000_000_000_000u128);
            }

            let bundle = cp
                .last_unsigned_bundle
                .as_ref()
                .expect("epoch bundle published");
            assert_eq!(bundle.leaves.len(), 3);
            let saved = CheckpointStore::<OracleCheckpointV1>::new(&cfg.checkpoint_path)
                .load()
                .unwrap()
                .unwrap();
            assert_eq!(saved.cycle_count, 1);
            assert_eq!(saved.last_epoch_id, 1);
        }
    }

    #[tokio::test]
    async fn run_cycle_collapses_correlated_usdc_crosses_during_usdc_depeg() {
        let scenario = RelayerOracleScenario {
            usdt_usd: "1.000",
            usdc_usdt: "0.870",
            pyth_usdt_price: "100000000",
            pyth_ton_price: "500000000",
            ton_usdt: "5.00",
            tston_ton: "1.08",
            ton_pool_usdt_reserve: "5000000000",
            tston_pool_usdt_reserve: "5400000000",
            expected_usdt_wad: 1_000_000_000_000_000_000u128,
            okx_usdt_usd: "1.149425",
            offline_source: None,
        };
        for offline in [None, Some("kraken")] {
            let mut s = scenario;
            s.offline_source = offline;
            let dir = tempdir().unwrap();
            let cfg = base_config(dir.path());
            let now_ts = 1_700_000_010u64;
            let http = Arc::new(RelayerOracleMockHttp {
                now_ts,
                scenario: s,
                requests: Mutex::new(Vec::new()),
            });
            let adapters =
                create_oracle_feed_adapters(&cfg, http, Some(now_ts)).unwrap();
            let mut daemon =
                OracleDaemon::new(cfg, adapters, None, Arc::new(NoopBroadcaster));
            if offline.is_some() {
                // With Kraken offline, collapsing the correlated USDC crosses
                // leaves 3 effective votes; rejecting the depegged composite
                // leaves only 2 inliers < min_sources=3 => fail closed (F-01).
                let err = daemon.run_cycle(Some(now_ts)).await.unwrap_err();
                assert!(
                    err.to_string().contains("(2 < 3)"),
                    "offline={offline:?}: {err}"
                );
                continue;
            }
            let cp = daemon.run_cycle(Some(now_ts)).await.unwrap();
            let feed = |id: u16| cp.feeds.iter().find(|f| f.feed_id == id).unwrap();
            let usdt = feed(FEED_ID_USDT);
            assert_eq!(usdt.median_price_wad, WAD, "offline={offline:?}");
            assert_eq!(usdt.used_sources, 4);
            assert_eq!(
                usdt.rejected_sources,
                vec!["usdc-cross-composite".to_string()]
            );
            // TON = $5.00, tsTON = $5.40 with no USDC-cross skew / false depeg.
            let ton = feed(FEED_ID_TON);
            assert!(
                ton.median_price_wad.abs_diff(5 * WAD) <= 100_000_000_000_000u128,
                "offline={offline:?} TON/USD={}",
                ton.median_price_wad
            );
            let tston = feed(FEED_ID_TSTON);
            assert!(
                tston
                    .median_price_wad
                    .abs_diff(5_400_000_000_000_000_000u128)
                    <= 100_000_000_000_000u128,
                "offline={offline:?} tsTON/USD={}",
                tston.median_price_wad
            );
        }
    }

    #[test]
    fn ton_rpc_source_adnl_allows_missing_rpc_endpoint_and_keeps_live_guards() {
        let dir = tempdir().unwrap();
        let hook = dir.path().join("oracle-hook.sh");
        std::fs::write(&hook, "#!/bin/sh\necho '{}'").unwrap();
        let cosig_dir = dir.path().join("cosigs");
        std::fs::create_dir_all(&cosig_dir).unwrap();

        let mut registry_env = EnvMap::new();
        registry_env.insert("TON_RPC_SOURCE".to_string(), "adnl".to_string());
        registry_env.insert("ORACLE_DRY_RUN".to_string(), "true".to_string());
        registry_env.insert(
            "PROTOCOL_REGISTRY_ADDRESS".to_string(),
            "EQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAM9c".to_string(),
        );
        registry_env.insert("RPC_API_KEY".to_string(), "super-secret-oracle-key".to_string());
        registry_env.insert(
            "PYTH_HERMES_API_KEY".to_string(),
            "super-secret-pyth-key".to_string(),
        );
        let registry_cfg = load_oracle_relayer_config(&registry_env).unwrap();
        assert_eq!(registry_cfg.ton_rpc_source, TonRpcSource::Adnl);
        assert_eq!(registry_cfg.ton_network, TonNetwork::Mainnet);
        assert!(registry_cfg.rpc_endpoint.is_none());
        let dbg = format!("{registry_cfg:?}");
        assert!(!dbg.contains("super-secret-oracle-key"));
        assert!(!dbg.contains("super-secret-pyth-key"));
        assert!(dbg.contains("<redacted>"));

        // Pure ADNL live broadcast still enforces ORACLE_SIGNER_HOOK_PATH and cosigner allowlists.
        let mut live = EnvMap::new();
        live.insert("TON_RPC_SOURCE".to_string(), "adnl".to_string());
        live.insert(
            "ORACLE_EPOCH_ADDRESS".to_string(),
            "EQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAM9c".to_string(),
        );
        let err = load_oracle_relayer_config(&live).unwrap_err();
        assert!(err.to_string().contains("ORACLE_SIGNER_HOOK_PATH"), "{err}");

        live.insert(
            "ORACLE_SIGNER_HOOK_PATH".to_string(),
            hook.to_string_lossy().to_string(),
        );
        let mut no_allowlist = live.clone();
        no_allowlist.insert(
            "ORACLE_COSIGNER_SIGNATURES_DIR".to_string(),
            cosig_dir.to_string_lossy().to_string(),
        );
        let err = load_oracle_relayer_config(&no_allowlist).unwrap_err();
        assert!(
            err.to_string().contains("ORACLE_COSIGNER_ALLOWED_ROOTS"),
            "{err}"
        );

        let live_cfg = load_oracle_relayer_config(&live).unwrap();
        let http: Arc<dyn HttpTransport> = Arc::new(UreqHttpTransport);
        let stack = build_ton_rpc_stack_from_config(&live_cfg, http.clone()).unwrap();
        assert!(stack.lite_pool.is_some());
        if let Some(pool) = &stack.lite_pool {
            pool.close_all();
        }
        let _broadcaster = build_broadcaster_from_env(&live_cfg, http).unwrap();
    }

    #[test]
    fn blank_ton_rpc_source_preserves_rpc_endpoint_errors_verbatim() {
        let mut blank = EnvMap::new();
        blank.insert("TON_RPC_SOURCE".to_string(), "   ".to_string());
        blank.insert("ORACLE_DRY_RUN".to_string(), "true".to_string());
        blank.insert(
            "PROTOCOL_REGISTRY_ADDRESS".to_string(),
            "EQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAM9c".to_string(),
        );
        assert_eq!(
            load_oracle_relayer_config(&blank).unwrap_err().to_string(),
            "config error: PROTOCOL_REGISTRY_ADDRESS requires RPC_ENDPOINT"
        );

        let mut tandem_no_rpc = blank.clone();
        tandem_no_rpc.insert(
            "TON_RPC_SOURCE".to_string(),
            "adnl_with_http_fallback".to_string(),
        );
        assert_eq!(
            load_oracle_relayer_config(&tandem_no_rpc)
                .unwrap_err()
                .to_string(),
            "config error: PROTOCOL_REGISTRY_ADDRESS requires RPC_ENDPOINT"
        );

        let mut http_no_registry = EnvMap::new();
        http_no_registry.insert("ORACLE_DRY_RUN".to_string(), "true".to_string());
        http_no_registry.insert("TON_RPC_SOURCE".to_string(), "http".to_string());
        assert_eq!(
            load_oracle_relayer_config(&http_no_registry)
                .unwrap_err()
                .to_string(),
            "config error: TON_RPC_SOURCE=http requires RPC_ENDPOINT"
        );

        let mut http_with_registry = blank;
        http_with_registry.insert("TON_RPC_SOURCE".to_string(), "http".to_string());
        assert_eq!(
            load_oracle_relayer_config(&http_with_registry)
                .unwrap_err()
                .to_string(),
            "config error: PROTOCOL_REGISTRY_ADDRESS requires RPC_ENDPOINT"
        );
    }

    #[test]
    fn ton_rpc_source_adnl_with_http_fallback_network_conflict_and_key_isolation() {
        let dir = tempdir().unwrap();
        let hook = dir.path().join("oracle-hook.sh");
        std::fs::write(&hook, "#!/bin/sh\necho '{}'").unwrap();

        let mut env = EnvMap::new();
        env.insert(
            "TON_RPC_SOURCE".to_string(),
            "adnl_with_http_fallback".to_string(),
        );
        env.insert(
            "RPC_ENDPOINT".to_string(),
            "https://toncenter.example.com/api/v2/jsonRPC".to_string(),
        );
        env.insert("RPC_API_KEY".to_string(), "oracle-primary-key".to_string());
        env.insert(
            "RPC_FALLBACK_ENDPOINTS".to_string(),
            "https://toncenter.example.com/api/v3,https://other.example.org/api/v2/jsonRPC"
                .to_string(),
        );
        env.insert(
            "ORACLE_EPOCH_ADDRESS".to_string(),
            "EQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAM9c".to_string(),
        );
        env.insert(
            "ORACLE_SIGNER_HOOK_PATH".to_string(),
            hook.to_string_lossy().to_string(),
        );
        let cfg = load_oracle_relayer_config(&env).unwrap();
        assert_eq!(cfg.ton_rpc_source, TonRpcSource::AdnlWithHttpFallback);
        assert_eq!(cfg.ton_network, TonNetwork::Mainnet);
        assert_eq!(
            cfg.rpc_fallback_endpoints,
            vec![
                "https://toncenter.example.com/api/v3".to_string(),
                "https://other.example.org/api/v2/jsonRPC".to_string(),
            ]
        );
        assert_eq!(
            aegis_core::rpc_fallback_api_key(
                cfg.rpc_endpoint.as_deref().unwrap(),
                &cfg.rpc_fallback_endpoints[0],
                cfg.rpc_api_key.as_deref(),
            ),
            Some("oracle-primary-key".to_string())
        );
        assert_eq!(
            aegis_core::rpc_fallback_api_key(
                cfg.rpc_endpoint.as_deref().unwrap(),
                &cfg.rpc_fallback_endpoints[1],
                cfg.rpc_api_key.as_deref(),
            ),
            None
        );
        let http: Arc<dyn HttpTransport> = Arc::new(UreqHttpTransport);
        let stack = build_ton_rpc_stack_from_config(&cfg, http.clone()).unwrap();
        assert!(stack.lite_pool.is_some());
        if let Some(pool) = &stack.lite_pool {
            pool.close_all();
        }
        let _broadcaster = build_broadcaster_from_env(&cfg, http).unwrap();

        // Explicit ORACLE_NETWORK_ID conflicting with TON_NETWORK fails closed.
        let mut testnet_conflict = env.clone();
        testnet_conflict.insert("TON_NETWORK".to_string(), "testnet".to_string());
        testnet_conflict.insert("ORACLE_NETWORK_ID".to_string(), "-239".to_string());
        assert!(load_oracle_relayer_config(&testnet_conflict)
            .unwrap_err()
            .to_string()
            .contains("conflicts"));

        let mut mainnet_conflict = env.clone();
        mainnet_conflict.insert("TON_NETWORK".to_string(), "mainnet".to_string());
        mainnet_conflict.insert("ORACLE_NETWORK_ID".to_string(), "-3".to_string());
        assert!(load_oracle_relayer_config(&mainnet_conflict)
            .unwrap_err()
            .to_string()
            .contains("conflicts"));

        let mut testnet_ok = env;
        testnet_ok.insert("TON_NETWORK".to_string(), "testnet".to_string());
        testnet_ok.insert("ORACLE_NETWORK_ID".to_string(), "-3".to_string());
        let testnet_cfg = load_oracle_relayer_config(&testnet_ok).unwrap();
        assert_eq!(testnet_cfg.network_id, -3);
        assert_eq!(testnet_cfg.ton_network, TonNetwork::Testnet);
    }

    #[test]
    fn ton_network_testnet_auto_aligns_blank_oracle_network_id() {
        let env = |pairs: &[(&str, &str)]| -> EnvMap {
            let mut map: EnvMap = pairs
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect();
            map.insert("ORACLE_DRY_RUN".to_string(), "true".to_string());
            map
        };

        let default_cfg = load_oracle_relayer_config(&env(&[])).unwrap();
        assert_eq!(default_cfg.network_id, -239);
        assert_eq!(default_cfg.ton_network, TonNetwork::Mainnet);

        // TON_NETWORK=testnet with blank/unset ORACLE_NETWORK_ID derives -3.
        let auto_unset =
            load_oracle_relayer_config(&env(&[("TON_NETWORK", "testnet")])).unwrap();
        assert_eq!(auto_unset.network_id, -3);
        assert_eq!(auto_unset.ton_network, TonNetwork::Testnet);

        let auto_blank = load_oracle_relayer_config(&env(&[
            ("TON_NETWORK", "testnet"),
            ("ORACLE_NETWORK_ID", ""),
        ]))
        .unwrap();
        assert_eq!(auto_blank.network_id, -3);
        assert_eq!(auto_blank.ton_network, TonNetwork::Testnet);

        let auto_whitespace = load_oracle_relayer_config(&env(&[
            ("TON_NETWORK", "testnet"),
            ("ORACLE_NETWORK_ID", "   "),
        ]))
        .unwrap();
        assert_eq!(auto_whitespace.network_id, -3);
        assert_eq!(auto_whitespace.ton_network, TonNetwork::Testnet);

        // Explicit ORACLE_NETWORK_ID=-239 + TON_NETWORK=testnet still fails closed.
        let err = load_oracle_relayer_config(&env(&[
            ("TON_NETWORK", "testnet"),
            ("ORACLE_NETWORK_ID", "-239"),
        ]))
        .unwrap_err();
        assert!(err.to_string().contains("conflicts"), "{err}");
    }

    #[tokio::test]
    async fn f01_onchain_epoch_preflight_reconciles_from_onchain_epoch() {
        let dir = tempdir().unwrap();
        let passphrase = b"preflight-pass";
        let ks_paths = make_test_keystores(dir.path(), passphrase, 1);
        let contract = [0x33u8; 32];
        let now = 1_700_000_000u64;
        let transport = Arc::new(MockEpochTransport::new(1, [0xAA; 32]));
        let broadcaster = Arc::new(ChainUpdatingBroadcaster::new(transport.clone(), false));
        let signer = Arc::new(
            OracleSigner::new(
                ks_paths[0].clone(),
                0,
                SecretVec::new(passphrase.to_vec()),
                1,
                contract,
                -239,
                300,
            )
            .unwrap(),
        );
        let mut config = base_config(dir.path());
        config.oracle_epoch_address = Some(TonAddress::new(0, contract));
        config.min_quorum_signatures = 1;
        config.max_source_age_sec = 1000;
        config.confirm_timeout_ms = 100;
        config.confirm_poll_ms = 5;
        config.leaf_warning_threshold = 1;
        let mut daemon = OracleDaemon::new(
            config.clone(),
            fixed_adapters(now as u32),
            None,
            broadcaster.clone(),
        )
        .with_signers(vec![signer])
        .with_rpc_transport(transport.clone());
        let cp = daemon.run_cycle(Some(now)).await.unwrap();
        assert_eq!(
            cp.last_epoch_id, 2,
            "checkpoint epoch 0 + on-chain epoch 1 must broadcast epoch 2"
        );
        assert_eq!(cp.cycle_count, 1);
        assert!(cp.pending_broadcast.is_none());
        {
            let subs = broadcaster.submissions.lock().unwrap();
            assert_eq!(subs.len(), 1);
            assert_eq!(subs[0].epoch_id, 2);
        }
        assert!(
            transport.epoch_calls() >= 2,
            "preflight + post-broadcast confirmation must call getEpochState"
        );
        let saved = CheckpointStore::<OracleCheckpointV1>::new(&config.checkpoint_path)
            .load()
            .unwrap()
            .unwrap();
        assert_eq!(saved.last_epoch_id, 2);
        assert!(saved.pending_broadcast.is_none());
    }

    #[tokio::test]
    async fn f01_preflight_epoch_state_rpc_failure_returns_err_without_burning_leaf() {
        struct FailingEpochStateTransport;
        #[async_trait]
        impl TonRpcTransport for FailingEpochStateTransport {
            async fn run_get_method(
                &self,
                _address: &TonAddress,
                method: &str,
                _stack: Vec<StackValue>,
            ) -> CoreResult<aegis_core::ton::stack::GetMethodResult> {
                Err(CoreError::RpcTransport(format!(
                    "simulated preflight RPC failure for {method}"
                )))
            }
            async fn send_boc(
                &self,
                _boc: &[u8],
            ) -> CoreResult<aegis_core::ton::stack::SendBocResult> {
                Err(CoreError::RpcTransport(
                    "send_boc must not be called".to_string(),
                ))
            }
        }
        let dir = tempdir().unwrap();
        let passphrase = b"preflight-rpc-fail-pass";
        let ks_paths = make_test_keystores(dir.path(), passphrase, 1);
        let contract = [0x33u8; 32];
        let now = 1_700_000_000u64;
        let signer = Arc::new(
            OracleSigner::new(
                ks_paths[0].clone(),
                0,
                SecretVec::new(passphrase.to_vec()),
                1,
                contract,
                -239,
                300,
            )
            .unwrap(),
        );
        let broadcaster = Arc::new(RecordingBroadcaster {
            submissions: Mutex::new(Vec::new()),
            fail: Mutex::new(false),
        });
        let mut config = base_config(dir.path());
        config.oracle_epoch_address = Some(TonAddress::new(0, contract));
        config.min_quorum_signatures = 1;
        config.max_source_age_sec = 1000;
        config.leaf_warning_threshold = 1;
        let mut daemon = OracleDaemon::new(
            config.clone(),
            fixed_adapters(now as u32),
            None,
            broadcaster.clone(),
        )
        .with_signers(vec![signer])
        .with_rpc_transport(Arc::new(FailingEpochStateTransport));
        let err = daemon.run_cycle(Some(now)).await.unwrap_err();
        assert!(
            err.to_string().contains("preflight getEpochState failed"),
            "{err}"
        );
        assert_eq!(
            load_keystore(&ks_paths[0]).unwrap().public.slots[0].next_leaf,
            0,
            "preflight getEpochState failure must not burn a WOTS leaf"
        );
        assert!(broadcaster.submissions.lock().unwrap().is_empty());
        assert!(
            !config.checkpoint_path.exists(),
            "preflight failure must not write a checkpoint"
        );
    }

    #[tokio::test]
    async fn wave5a_onchain_threshold_and_epoch_ts_are_enforced_before_signing() {
        let dir = tempdir().unwrap();
        let passphrase = b"wave5a-preflight-pass";
        let ks_paths = make_test_keystores(dir.path(), passphrase, 2);
        let contract = [0x33u8; 32];
        let now = 1_700_000_000u64;

        // (a) On-chain threshold raised from 2 to 3: 2 local signers satisfy
        // min_quorum=2 but not threshold=3 -> reject BEFORE burning any leaf.
        let transport = Arc::new(MockEpochTransport::new(0, [0u8; 32]));
        transport.set_threshold(3);
        let broadcaster = Arc::new(RecordingBroadcaster {
            submissions: Mutex::new(Vec::new()),
            fail: Mutex::new(false),
        });
        let signers: Vec<Arc<OracleSigner>> = (0..2u8)
            .map(|i| {
                Arc::new(
                    OracleSigner::new(
                        ks_paths[i as usize].clone(),
                        0,
                        SecretVec::new(passphrase.to_vec()),
                        i + 1,
                        contract,
                        -239,
                        300,
                    )
                    .unwrap(),
                )
            })
            .collect();
        let mut config = base_config(dir.path());
        config.oracle_epoch_address = Some(TonAddress::new(0, contract));
        config.min_quorum_signatures = 2;
        config.max_source_age_sec = 1000;
        let mut daemon = OracleDaemon::new(
            config.clone(),
            fixed_adapters(now as u32),
            None,
            broadcaster.clone(),
        )
        .with_signers(signers)
        .with_rpc_transport(transport);
        let err = daemon.run_cycle(Some(now)).await.unwrap_err();
        assert!(err.to_string().contains("quorum insufficient"), "{err}");
        assert!(err.to_string().contains("on-chain threshold=3"), "{err}");
        for path in &ks_paths {
            assert_eq!(
                load_keystore(path).unwrap().public.slots[0].next_leaf,
                0,
                "threshold rejection must not burn a WOTS leaf"
            );
        }
        assert!(broadcaster.submissions.lock().unwrap().is_empty());
        assert!(!config.checkpoint_path.exists());

        // (b) invalid on-chain threshold == 0 is rejected fail-closed.
        let ks_zero_dir = dir.path().join("zero");
        std::fs::create_dir_all(&ks_zero_dir).unwrap();
        let ks_zero = make_test_keystores(&ks_zero_dir, passphrase, 1)[0].clone();
        let transport_zero = Arc::new(MockEpochTransport::new(0, [0u8; 32]));
        transport_zero.set_threshold(0);
        let signer_zero = Arc::new(
            OracleSigner::new(
                ks_zero.clone(),
                0,
                SecretVec::new(passphrase.to_vec()),
                1,
                contract,
                -239,
                300,
            )
            .unwrap(),
        );
        let mut cfg_zero = base_config(&ks_zero_dir);
        cfg_zero.oracle_epoch_address = Some(TonAddress::new(0, contract));
        cfg_zero.min_quorum_signatures = 1;
        cfg_zero.max_source_age_sec = 1000;
        let mut d_zero = OracleDaemon::new(
            cfg_zero.clone(),
            fixed_adapters(now as u32),
            None,
            Arc::new(RecordingBroadcaster {
                submissions: Mutex::new(Vec::new()),
                fail: Mutex::new(false),
            }),
        )
        .with_signers(vec![signer_zero])
        .with_rpc_transport(transport_zero);
        let err = d_zero.run_cycle(Some(now)).await.unwrap_err();
        assert!(err.to_string().contains("threshold=0"), "{err}");
        assert_eq!(
            load_keystore(&ks_zero).unwrap().public.slots[0].next_leaf,
            0
        );

        // (c) bundle.epoch_ts < on-chain epoch_ts is rejected before signing
        // (matching oracle_epoch.tolk assert(epochTs >= st.epochTs)).
        let ks_ts_dir = dir.path().join("ts");
        std::fs::create_dir_all(&ks_ts_dir).unwrap();
        let ks_ts = make_test_keystores(&ks_ts_dir, passphrase, 1)[0].clone();
        let transport_ts = Arc::new(MockEpochTransport::new(0, [0u8; 32]));
        transport_ts.set_epoch_ts((now + 10) as u32);
        let signer_ts = Arc::new(
            OracleSigner::new(
                ks_ts.clone(),
                0,
                SecretVec::new(passphrase.to_vec()),
                1,
                contract,
                -239,
                300,
            )
            .unwrap(),
        );
        let mut cfg_ts = base_config(&ks_ts_dir);
        cfg_ts.oracle_epoch_address = Some(TonAddress::new(0, contract));
        cfg_ts.min_quorum_signatures = 1;
        cfg_ts.max_source_age_sec = 1000;
        let b_ts = Arc::new(RecordingBroadcaster {
            submissions: Mutex::new(Vec::new()),
            fail: Mutex::new(false),
        });
        let mut d_ts = OracleDaemon::new(
            cfg_ts.clone(),
            fixed_adapters(now as u32),
            None,
            b_ts.clone(),
        )
        .with_signers(vec![signer_ts])
        .with_rpc_transport(transport_ts);
        let err = d_ts.run_cycle(Some(now)).await.unwrap_err();
        assert!(
            err.to_string().contains("older than on-chain epoch_ts"),
            "{err}"
        );
        assert_eq!(
            load_keystore(&ks_ts).unwrap().public.slots[0].next_leaf,
            0,
            "epoch_ts regression must not burn a WOTS leaf"
        );
        assert!(b_ts.submissions.lock().unwrap().is_empty());
        assert!(!cfg_ts.checkpoint_path.exists());
    }

    #[tokio::test]
    async fn wave5a_per_cycle_get_epoch_state_tracks_other_relayer_advance() {
        let dir = tempdir().unwrap();
        let passphrase = b"wave5a-fresh-preflight-pass";
        let ks_paths = make_test_keystores(dir.path(), passphrase, 1);
        let contract = [0x33u8; 32];
        let now = 1_700_000_000u64;
        let transport = Arc::new(MockEpochTransport::new(1, [0x11; 32]));
        let broadcaster = Arc::new(ChainUpdatingBroadcaster::new(transport.clone(), false));
        let signer = Arc::new(
            OracleSigner::new(
                ks_paths[0].clone(),
                0,
                SecretVec::new(passphrase.to_vec()),
                1,
                contract,
                -239,
                300,
            )
            .unwrap(),
        );
        let mut config = base_config(dir.path());
        config.oracle_epoch_address = Some(TonAddress::new(0, contract));
        config.min_quorum_signatures = 1;
        config.max_source_age_sec = 1000;
        config.confirm_timeout_ms = 100;
        config.confirm_poll_ms = 5;
        config.leaf_warning_threshold = 1;
        let mut daemon = OracleDaemon::new(
            config,
            fixed_adapters(now as u32),
            None,
            broadcaster.clone(),
        )
        .with_signers(vec![signer])
        .with_rpc_transport(transport.clone());
        let cp1 = daemon.run_cycle(Some(now)).await.unwrap();
        assert_eq!(cp1.last_epoch_id, 2);
        assert_eq!(
            load_keystore(&ks_paths[0]).unwrap().public.slots[0].next_leaf,
            1
        );
        // Another relayer advances the on-chain epoch to 5.
        transport.set_epoch(5, [0x22; 32]);
        let cp2 = daemon.run_cycle(Some(now + 30)).await.unwrap();
        assert_eq!(
            cp2.last_epoch_id, 6,
            "fresh per-cycle getEpochState must advance to max(prev,onchain)+1"
        );
        assert_eq!(
            cp2.last_signed_bundle.as_ref().unwrap().signature.leaf_idx,
            1
        );
        assert_eq!(
            load_keystore(&ks_paths[0]).unwrap().public.slots[0].next_leaf,
            2,
            "no extra WOTS leaf may be burned on ERR_ORACLE_EPOCH_OLD"
        );
        assert!(
            transport.epoch_calls() >= 4,
            "each live cycle must call getEpochState for preflight + confirmation"
        );
        let subs = broadcaster.submissions.lock().unwrap();
        assert_eq!(subs.len(), 2);
        assert_eq!(subs[1].epoch_id, 6);
    }

    #[tokio::test]
    async fn wave5a_registered_pool_id5_discovered_deduped_and_counted_in_gas_floor() {
        let dir = tempdir().unwrap();
        let passphrase = b"wave5a-pool5-pass";
        let ks_paths = make_test_keystores(dir.path(), passphrase, 1);
        let contract = TonAddress::new(0, [0x33u8; 32]);
        let now = 1_700_000_000u64;
        let pool5 = TonAddress::new(0, [0x55u8; 32]);
        let transport = Arc::new(MockEpochTransport::new(0, [0u8; 32]));
        transport.set_registered_pool(5, pool5);
        let transport_dyn: Arc<dyn TonRpcTransport> = transport.clone();
        let found = fetch_registered_pool_addresses(
            &transport_dyn,
            &contract,
            DEFAULT_ORACLE_REGISTERED_POOL_SCAN_LIMIT,
        )
        .await
        .unwrap();
        assert_eq!(found, vec![pool5], "scan 0..32 must find market id 5");
        let broadcaster = Arc::new(ChainUpdatingBroadcaster::new(transport.clone(), false));
        let signer = Arc::new(
            OracleSigner::new(
                ks_paths[0].clone(),
                0,
                SecretVec::new(passphrase.to_vec()),
                1,
                contract.hash,
                -239,
                300,
            )
            .unwrap(),
        );
        let mut config = base_config(dir.path());
        config.oracle_epoch_address = Some(contract);
        config.min_quorum_signatures = 1;
        config.max_source_age_sec = 1000;
        config.confirm_timeout_ms = 100;
        config.confirm_poll_ms = 5;
        config.leaf_warning_threshold = 1;
        config.inline_pools = vec![pool5];
        // Exactly 1 pool push (the registered pool) is required for 1 sig.
        config.forward_ton_amount = oracle_forward_required_nano_with_pools(1, 1);
        let exact_floor = config.forward_ton_amount;
        config.forward_ton_amount = exact_floor - 1;
        let mut daemon = OracleDaemon::new(
            config.clone(),
            fixed_adapters(now as u32),
            None,
            broadcaster.clone(),
        )
        .with_signers(vec![signer.clone()])
        .with_rpc_transport(transport.clone());
        let err = daemon.run_cycle(Some(now)).await.unwrap_err();
        assert!(err.to_string().contains("gas floor"), "{err}");
        assert_eq!(
            load_keystore(&ks_paths[0]).unwrap().public.slots[0].next_leaf,
            0
        );
        assert!(broadcaster.submissions.lock().unwrap().is_empty());

        config.forward_ton_amount = exact_floor;
        let mut daemon = OracleDaemon::new(
            config.clone(),
            fixed_adapters(now as u32),
            None,
            broadcaster.clone(),
        )
        .with_signers(vec![signer])
        .with_rpc_transport(transport);
        let cp = daemon.run_cycle(Some(now)).await.unwrap();
        assert_eq!(cp.last_epoch_id, 1);
        let effective = daemon.resolve_effective_inline_pools().await.unwrap();
        assert!(
            effective.is_empty(),
            "registered pool id5 must be deduped out of inline pools"
        );
        assert_eq!(
            compute_pool_push_count(
                &effective,
                daemon.registered_pool_addresses.as_deref(),
                DEFAULT_REGISTERED_POOL_COUNT
            ),
            1
        );
        let subs = broadcaster.submissions.lock().unwrap();
        assert_eq!(subs.len(), 1);
        assert!(subs[0].inline_pools.is_empty());
        assert_eq!(
            load_keystore(&ks_paths[0]).unwrap().public.slots[0].next_leaf,
            1
        );
    }

    #[tokio::test]
    async fn wave5a_registered_pool_removed_between_cycles_returns_to_inline_pools() {
        let dir = tempdir().unwrap();
        let passphrase = b"wave5a-pool-remove-pass";
        let ks_paths = make_test_keystores(dir.path(), passphrase, 1);
        let contract = TonAddress::new(0, [0x33u8; 32]);
        let now = 1_700_000_000u64;
        let pool5 = TonAddress::new(0, [0x55u8; 32]);
        let transport = Arc::new(MockEpochTransport::new(0, [0u8; 32]));
        transport.set_registered_pool(5, pool5);
        let broadcaster = Arc::new(ChainUpdatingBroadcaster::new(transport.clone(), false));
        let signer = Arc::new(
            OracleSigner::new(
                ks_paths[0].clone(),
                0,
                SecretVec::new(passphrase.to_vec()),
                1,
                contract.hash,
                -239,
                300,
            )
            .unwrap(),
        );
        let mut config = base_config(dir.path());
        config.oracle_epoch_address = Some(contract);
        config.min_quorum_signatures = 1;
        config.max_source_age_sec = 1000;
        config.confirm_timeout_ms = 100;
        config.confirm_poll_ms = 5;
        config.leaf_warning_threshold = 1;
        config.inline_pools = vec![pool5];
        let mut daemon = OracleDaemon::new(
            config,
            fixed_adapters(now as u32),
            None,
            broadcaster.clone(),
        )
        .with_signers(vec![signer])
        .with_rpc_transport(transport.clone());
        let cp1 = daemon.run_cycle(Some(now)).await.unwrap();
        assert_eq!(cp1.last_epoch_id, 1);
        transport.clear_registered_pools();
        let cp2 = daemon.run_cycle(Some(now + 30)).await.unwrap();
        assert_eq!(cp2.last_epoch_id, 2);
        let subs = broadcaster.submissions.lock().unwrap();
        assert_eq!(subs.len(), 2);
        assert!(
            subs[0].inline_pools.is_empty(),
            "cycle 1: registered pool must be stripped from inline_pools"
        );
        assert_eq!(
            subs[1].inline_pools,
            vec![pool5],
            "cycle 2: unregistered pool must stay in inline_pools"
        );
    }

    #[tokio::test]
    async fn wave5a_registered_pool_rpc_error_fails_closed_before_leaf_burn() {
        let dir = tempdir().unwrap();
        let passphrase = b"wave5a-pool-rpc-err-pass";
        let ks_paths = make_test_keystores(dir.path(), passphrase, 1);
        let contract = [0x33u8; 32];
        let now = 1_700_000_000u64;
        let transport = Arc::new(MockEpochTransport::new(0, [0u8; 32]));
        transport.set_registered_pool_error(true);
        let broadcaster = Arc::new(RecordingBroadcaster {
            submissions: Mutex::new(Vec::new()),
            fail: Mutex::new(false),
        });
        let signer = Arc::new(
            OracleSigner::new(
                ks_paths[0].clone(),
                0,
                SecretVec::new(passphrase.to_vec()),
                1,
                contract,
                -239,
                300,
            )
            .unwrap(),
        );
        let mut config = base_config(dir.path());
        config.oracle_epoch_address = Some(TonAddress::new(0, contract));
        config.min_quorum_signatures = 1;
        config.max_source_age_sec = 1000;
        let mut daemon = OracleDaemon::new(
            config.clone(),
            fixed_adapters(now as u32),
            None,
            broadcaster.clone(),
        )
        .with_signers(vec![signer])
        .with_rpc_transport(transport);
        let err = daemon.run_cycle(Some(now)).await.unwrap_err();
        assert!(
            err.to_string().contains("getRegisteredPool")
                && err.to_string().contains("registered pool preflight failed"),
            "{err}"
        );
        assert_eq!(
            load_keystore(&ks_paths[0]).unwrap().public.slots[0].next_leaf,
            0,
            "getRegisteredPool RPC failure must not burn a WOTS leaf"
        );
        assert!(broadcaster.submissions.lock().unwrap().is_empty());
        assert!(!config.checkpoint_path.exists());
    }

    #[test]
    fn wave5a_registered_pool_scan_limit_env_bounds() {
        let mut env = EnvMap::new();
        env.insert("ORACLE_DRY_RUN".to_string(), "true".to_string());
        for bad in ["", "0", "2", "257", "abc"] {
            env.insert(
                "ORACLE_REGISTERED_POOL_SCAN_LIMIT".to_string(),
                bad.to_string(),
            );
            if bad.is_empty() {
                assert!(load_oracle_relayer_config(&env).is_ok());
            } else {
                assert!(load_oracle_relayer_config(&env).is_err(), "{bad}");
            }
        }
        for ok in ["3", "32", "256"] {
            env.insert(
                "ORACLE_REGISTERED_POOL_SCAN_LIMIT".to_string(),
                ok.to_string(),
            );
            assert!(load_oracle_relayer_config(&env).is_ok(), "{ok}");
        }
    }

    #[test]
    fn wave5b_registered_pool_scan_limit_propagates_from_config() {
        let dir = tempdir().unwrap();
        let mut env = EnvMap::new();
        env.insert("ORACLE_DRY_RUN".to_string(), "true".to_string());
        env.insert(
            "CHECKPOINT_PATH".to_string(),
            dir.path().join("scan-limit-daemon.json").to_string_lossy().to_string(),
        );
        env.insert(
            "ORACLE_REGISTERED_POOL_SCAN_LIMIT".to_string(),
            "7".to_string(),
        );
        let config = load_oracle_relayer_config(&env).unwrap();
        assert_eq!(config.registered_pool_scan_limit(), 7);
        let daemon = OracleDaemon::new(
            config.clone(),
            HashMap::new(),
            None,
            Arc::new(NoopBroadcaster),
        );
        assert_eq!(daemon.registered_pool_scan_limit(), 7);

        let mut live_env = EnvMap::new();
        live_env.insert(
            "ORACLE_EPOCH_ADDRESS".to_string(),
            "EQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAM9c".to_string(),
        );
        live_env.insert("ORACLE_WALLET_SEED_ENV".to_string(), "11".repeat(32));
        live_env.insert("MIN_SOURCES".to_string(), "2".to_string());
        live_env.insert(
            "CHECKPOINT_PATH".to_string(),
            dir.path().join("scan-limit-live.json").to_string_lossy().to_string(),
        );
        live_env.insert(
            "ORACLE_REGISTERED_POOL_SCAN_LIMIT".to_string(),
            "9".to_string(),
        );
        let live_cfg = load_oracle_relayer_config(&live_env).unwrap();
        let transport = Arc::new(BroadcasterGuardTransport {
            epoch_id: 0,
            epoch_ts: 1_700_000_000,
            threshold: 1,
            fail_epoch_state: false,
            sent: Mutex::new(Vec::new()),
        });
        let broadcaster =
            build_toncenter_broadcaster_with_transport(&live_cfg, transport, None).unwrap();
        assert_eq!(broadcaster.registered_pool_scan_limit(), 9);
    }

    #[test]
    fn wave8c_registered_pool_scan_limit_is_isolated_per_config_same_checkpoint_path() {
        let dir = tempdir().unwrap();
        let shared_checkpoint = dir.path().join("shared-scan-limit.json");

        let mut env_a = EnvMap::new();
        env_a.insert("ORACLE_DRY_RUN".to_string(), "true".to_string());
        env_a.insert(
            "CHECKPOINT_PATH".to_string(),
            shared_checkpoint.to_string_lossy().to_string(),
        );
        env_a.insert(
            "ORACLE_REGISTERED_POOL_SCAN_LIMIT".to_string(),
            "5".to_string(),
        );
        let config_a = load_oracle_relayer_config(&env_a).unwrap();

        let mut env_b = EnvMap::new();
        env_b.insert("ORACLE_DRY_RUN".to_string(), "true".to_string());
        env_b.insert(
            "CHECKPOINT_PATH".to_string(),
            shared_checkpoint.to_string_lossy().to_string(),
        );
        env_b.insert(
            "ORACLE_REGISTERED_POOL_SCAN_LIMIT".to_string(),
            "29".to_string(),
        );
        let config_b = load_oracle_relayer_config(&env_b).unwrap();

        assert_eq!(config_a.checkpoint_path, config_b.checkpoint_path);
        assert_eq!(config_a.registered_pool_scan_limit(), 5);
        assert_eq!(config_b.registered_pool_scan_limit(), 29);

        let daemon_a = OracleDaemon::new(
            config_a.clone(),
            HashMap::new(),
            None,
            Arc::new(NoopBroadcaster),
        );
        let daemon_b = OracleDaemon::new(
            config_b.clone(),
            HashMap::new(),
            None,
            Arc::new(NoopBroadcaster),
        );
        assert_eq!(daemon_a.registered_pool_scan_limit(), 5);
        assert_eq!(daemon_b.registered_pool_scan_limit(), 29);

        let mut live_a = config_a.clone();
        live_a.oracle_epoch_address = Some(TonAddress::new(0, [0x33; 32]));
        live_a.wallet_seed_env = Some("11".repeat(32));
        live_a.min_quorum_signatures = 1;
        let mut live_b = config_b.clone();
        live_b.oracle_epoch_address = Some(TonAddress::new(0, [0x33; 32]));
        live_b.wallet_seed_env = Some("11".repeat(32));
        live_b.min_quorum_signatures = 1;
        let transport_a = Arc::new(BroadcasterGuardTransport {
            epoch_id: 0,
            epoch_ts: 1_700_000_000,
            threshold: 1,
            fail_epoch_state: false,
            sent: Mutex::new(Vec::new()),
        });
        let transport_b = Arc::new(BroadcasterGuardTransport {
            epoch_id: 0,
            epoch_ts: 1_700_000_000,
            threshold: 1,
            fail_epoch_state: false,
            sent: Mutex::new(Vec::new()),
        });
        let broadcaster_a =
            build_toncenter_broadcaster_with_transport(&live_a, transport_a, None).unwrap();
        let broadcaster_b =
            build_toncenter_broadcaster_with_transport(&live_b, transport_b, None).unwrap();
        assert_eq!(broadcaster_a.registered_pool_scan_limit(), 5);
        assert_eq!(broadcaster_b.registered_pool_scan_limit(), 29);
        assert_eq!(config_a.registered_pool_scan_limit(), 5);
        assert_eq!(config_b.registered_pool_scan_limit(), 29);
        assert_eq!(daemon_a.registered_pool_scan_limit(), 5);
        assert_eq!(daemon_b.registered_pool_scan_limit(), 29);
    }

    #[tokio::test]
    async fn f02_confirmed_matching_root_clears_pending_broadcast() {
        let dir = tempdir().unwrap();
        let passphrase = b"confirm-ok-pass";
        let ks_paths = make_test_keystores(dir.path(), passphrase, 1);
        let contract = [0x33u8; 32];
        let now = 1_700_000_000u64;
        let transport = Arc::new(MockEpochTransport::new(0, [0u8; 32]));
        let broadcaster = Arc::new(ChainUpdatingBroadcaster::new(transport.clone(), false));
        let signer = Arc::new(
            OracleSigner::new(
                ks_paths[0].clone(),
                0,
                SecretVec::new(passphrase.to_vec()),
                1,
                contract,
                -239,
                300,
            )
            .unwrap(),
        );
        let mut config = base_config(dir.path());
        config.oracle_epoch_address = Some(TonAddress::new(0, contract));
        config.min_quorum_signatures = 1;
        config.max_source_age_sec = 1000;
        config.confirm_timeout_ms = 100;
        config.confirm_poll_ms = 5;
        config.leaf_warning_threshold = 1;
        let mut daemon = OracleDaemon::new(
            config.clone(),
            fixed_adapters(now as u32),
            None,
            broadcaster,
        )
        .with_signers(vec![signer])
        .with_rpc_transport(transport);
        let cp = daemon.run_cycle(Some(now)).await.unwrap();
        assert_eq!(cp.last_epoch_id, 1);
        assert!(cp.pending_broadcast.is_none());
        let saved = CheckpointStore::<OracleCheckpointV1>::new(&config.checkpoint_path)
            .load()
            .unwrap()
            .unwrap();
        assert!(saved.pending_broadcast.is_none());
    }

    #[tokio::test]
    async fn f02_confirmation_timeout_retains_pending_broadcast_and_alerts() {
        let dir = tempdir().unwrap();
        let passphrase = b"confirm-timeout-pass";
        let ks_paths = make_test_keystores(dir.path(), passphrase, 1);
        let contract = [0x33u8; 32];
        let now = 1_700_000_000u64;
        let transport = Arc::new(MockEpochTransport::new(0, [0u8; 32]));
        let broadcaster = Arc::new(RecordingBroadcaster {
            submissions: Mutex::new(Vec::new()),
            fail: Mutex::new(false),
        });
        let signer = Arc::new(
            OracleSigner::new(
                ks_paths[0].clone(),
                0,
                SecretVec::new(passphrase.to_vec()),
                1,
                contract,
                -239,
                300,
            )
            .unwrap(),
        );
        let (alerts, dispatcher) = collecting_dispatcher();
        let mut config = base_config(dir.path());
        config.oracle_epoch_address = Some(TonAddress::new(0, contract));
        config.min_quorum_signatures = 1;
        config.max_source_age_sec = 1000;
        config.confirm_timeout_ms = 20;
        config.confirm_poll_ms = 5;
        config.leaf_warning_threshold = 1;
        let mut daemon = OracleDaemon::new(
            config.clone(),
            fixed_adapters(now as u32),
            None,
            broadcaster.clone(),
        )
        .with_signers(vec![signer])
        .with_rpc_transport(transport)
        .with_alert_dispatcher(Some(dispatcher));
        let err = daemon.run_cycle(Some(now)).await.unwrap_err();
        let msg = err.to_string();
        assert!(
            msg.contains("confirmation") || msg.contains("timed out"),
            "{msg}"
        );
        assert_eq!(broadcaster.submissions.lock().unwrap().len(), 1);
        let saved = CheckpointStore::<OracleCheckpointV1>::new(&config.checkpoint_path)
            .load()
            .unwrap()
            .unwrap();
        let pending = saved
            .pending_broadcast
            .as_ref()
            .expect("unconfirmed broadcast must retain pending_broadcast");
        assert_eq!(pending.epoch_id, 1);
        assert_eq!(saved.last_epoch_id, 1);
        assert!(daemon.state().unwrap().pending_broadcast.is_some());
        let sent = alerts.alerts.lock().unwrap();
        assert!(sent
            .iter()
            .any(|a| a.kind == AlertKind::MonitoringDegraded
                && a.message.contains("confirmation")));
    }

    #[tokio::test]
    async fn f02_confirmation_root_mismatch_fails_loudly_without_clearing_pending() {
        let dir = tempdir().unwrap();
        let passphrase = b"confirm-mismatch-pass";
        let ks_paths = make_test_keystores(dir.path(), passphrase, 1);
        let contract = [0x33u8; 32];
        let now = 1_700_000_000u64;
        let transport = Arc::new(MockEpochTransport::new(0, [0u8; 32]));
        let broadcaster = Arc::new(
            ChainUpdatingBroadcaster::new(transport.clone(), false).with_wrong_root([0xEE; 32]),
        );
        let signer = Arc::new(
            OracleSigner::new(
                ks_paths[0].clone(),
                0,
                SecretVec::new(passphrase.to_vec()),
                1,
                contract,
                -239,
                300,
            )
            .unwrap(),
        );
        let (alerts, dispatcher) = collecting_dispatcher();
        let mut config = base_config(dir.path());
        config.oracle_epoch_address = Some(TonAddress::new(0, contract));
        config.min_quorum_signatures = 1;
        config.max_source_age_sec = 1000;
        config.confirm_timeout_ms = 20;
        config.confirm_poll_ms = 5;
        config.leaf_warning_threshold = 1;
        let mut daemon = OracleDaemon::new(
            config.clone(),
            fixed_adapters(now as u32),
            None,
            broadcaster,
        )
        .with_signers(vec![signer])
        .with_rpc_transport(transport)
        .with_alert_dispatcher(Some(dispatcher));
        let err = daemon.run_cycle(Some(now)).await.unwrap_err();
        let msg = err.to_string();
        assert!(
            msg.contains("price_root mismatch") || msg.contains("confirmation"),
            "{msg}"
        );
        let saved = CheckpointStore::<OracleCheckpointV1>::new(&config.checkpoint_path)
            .load()
            .unwrap()
            .unwrap();
        assert!(saved.pending_broadcast.is_some());
        assert_eq!(saved.last_epoch_id, 1);
        let sent = alerts.alerts.lock().unwrap();
        assert!(sent
            .iter()
            .any(|a| a.kind == AlertKind::MonitoringDegraded
                && a.message.contains("confirmation")));
    }

    #[tokio::test]
    async fn f02_crash_restart_with_confirmed_pending_broadcast_advances_to_next_epoch() {
        let dir = tempdir().unwrap();
        let passphrase = b"crash-restart-pass";
        let ks_paths = make_test_keystores(dir.path(), passphrase, 1);
        let contract = [0x33u8; 32];
        let now = 1_700_000_000u64;
        let transport = Arc::new(MockEpochTransport::new(0, [0u8; 32]));
        let signer = Arc::new(
            OracleSigner::new(
                ks_paths[0].clone(),
                0,
                SecretVec::new(passphrase.to_vec()),
                1,
                contract,
                -239,
                300,
            )
            .unwrap(),
        );
        let mut config = base_config(dir.path());
        config.oracle_epoch_address = Some(TonAddress::new(0, contract));
        config.min_quorum_signatures = 1;
        config.max_source_age_sec = 1000;
        config.confirm_timeout_ms = 100;
        config.confirm_poll_ms = 5;
        config.leaf_warning_threshold = 1;

        let broadcaster1 = Arc::new(ChainUpdatingBroadcaster::new(transport.clone(), false));
        let mut daemon1 = OracleDaemon::new(
            config.clone(),
            fixed_adapters(now as u32),
            None,
            broadcaster1.clone(),
        )
        .with_signers(vec![signer.clone()])
        .with_rpc_transport(transport.clone());
        let cp1 = daemon1.run_cycle(Some(now)).await.unwrap();
        assert_eq!(cp1.last_epoch_id, 1);
        assert!(cp1.pending_broadcast.is_none());
        assert_eq!(transport.epoch.lock().unwrap().0, 1);

        // Simulate a crash after broadcast/on-chain confirmation but before
        // the final checkpoint clear: pending_broadcast remains recorded for
        // epoch 1 while the chain is already at epoch 1 with the matching root.
        let mut crashed = cp1.clone();
        crashed.pending_broadcast = Some(PendingOracleBroadcast {
            epoch_id: 1,
            payload_hash_hex: cp1.last_payload_hash_hex.clone(),
            reserved_ts: now,
        });
        CheckpointStore::<OracleCheckpointV1>::new(&config.checkpoint_path)
            .save(&crashed)
            .unwrap();

        // Restart: preflight sees on-chain epoch 1, so the daemon advances
        // cleanly to epoch 2 using leaf 1 without re-broadcasting epoch 1.
        let broadcaster2 = Arc::new(ChainUpdatingBroadcaster::new(transport.clone(), false));
        let mut daemon2 = OracleDaemon::new(
            config.clone(),
            fixed_adapters((now + 30) as u32),
            None,
            broadcaster2.clone(),
        )
        .with_signers(vec![signer])
        .with_rpc_transport(transport);
        let cp2 = daemon2.run_cycle(Some(now + 30)).await.unwrap();
        assert_eq!(cp2.last_epoch_id, 2);
        assert_eq!(cp2.cycle_count, 2);
        assert!(cp2.pending_broadcast.is_none());
        assert_eq!(
            cp2.last_signed_bundle
                .as_ref()
                .unwrap()
                .signature
                .leaf_idx,
            1
        );
        {
            let subs = broadcaster2.submissions.lock().unwrap();
            assert_eq!(subs.len(), 1);
            assert_eq!(
                subs[0].epoch_id, 2,
                "must not re-broadcast already-confirmed epoch 1"
            );
        }
        let saved = CheckpointStore::<OracleCheckpointV1>::new(&config.checkpoint_path)
            .load()
            .unwrap()
            .unwrap();
        assert_eq!(saved.last_epoch_id, 2);
        assert!(saved.pending_broadcast.is_none());
        assert_eq!(
            load_keystore(&ks_paths[0]).unwrap().public.slots[0].next_leaf,
            2
        );
    }

    #[tokio::test]
    async fn confirms_onchain_broadcaster_skips_redundant_daemon_confirmation_poll() {
        struct TrustedConfirmBroadcaster {
            transport: Arc<MockEpochTransport>,
            submissions: Mutex<Vec<u64>>,
        }
        #[async_trait]
        impl EpochBroadcaster for TrustedConfirmBroadcaster {
            fn confirms_onchain(&self) -> bool {
                true
            }
            async fn broadcast(&self, submission: &EpochSubmission) -> CoreResult<()> {
                // Simulate a broadcaster that already confirmed epoch+root on-chain.
                self.transport
                    .set_epoch(submission.epoch_id, submission.epoch_price_root);
                self.submissions.lock().unwrap().push(submission.epoch_id);
                Ok(())
            }
        }
        let dir = tempdir().unwrap();
        let passphrase = b"confirm-skip-pass";
        let ks_paths = make_test_keystores(dir.path(), passphrase, 1);
        let contract = [0x33u8; 32];
        let now = 1_700_000_000u64;
        let transport = Arc::new(MockEpochTransport::new(0, [0u8; 32]));
        let signer = Arc::new(
            OracleSigner::new(
                ks_paths[0].clone(),
                0,
                SecretVec::new(passphrase.to_vec()),
                1,
                contract,
                -239,
                300,
            )
            .unwrap(),
        );
        let broadcaster = Arc::new(TrustedConfirmBroadcaster {
            transport: transport.clone(),
            submissions: Mutex::new(Vec::new()),
        });
        let mut config = base_config(dir.path());
        config.oracle_epoch_address = Some(TonAddress::new(0, contract));
        config.min_quorum_signatures = 1;
        config.max_source_age_sec = 1000;
        config.confirm_timeout_ms = 100;
        config.confirm_poll_ms = 5;
        config.leaf_warning_threshold = 1;
        let mut daemon = OracleDaemon::new(
            config,
            fixed_adapters(now as u32),
            None,
            broadcaster.clone(),
        )
        .with_signers(vec![signer])
        .with_rpc_transport(transport.clone());
        let cp = daemon.run_cycle(Some(now)).await.unwrap();
        assert_eq!(cp.last_epoch_id, 1);
        assert_eq!(broadcaster.submissions.lock().unwrap().as_slice(), &[1]);
        assert_eq!(
            transport.epoch_calls(),
            1,
            "daemon must not redundantly poll getEpochState when broadcaster confirms on-chain"
        );
        assert_eq!(daemon.onchain_epoch_id, Some(1));
        assert!(cp.pending_broadcast.is_none());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn f04_builtin_wallet_v4r2_signer_broadcast_path_and_strict_boc_validation() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempdir().unwrap();
        let seed_bytes = [0x11u8; 32];
        let seed_hex = hex::encode(seed_bytes);
        let seed_path = dir.path().join("wallet.seed");
        std::fs::write(&seed_path, format!("{seed_hex}\n")).unwrap();
        std::fs::set_permissions(&seed_path, std::fs::Permissions::from_mode(0o600)).unwrap();

        let oracle = TonAddress::new(0, [0x33; 32]);
        let mut env = EnvMap::new();
        env.insert(
            "ORACLE_EPOCH_ADDRESS".to_string(),
            "EQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAM9c".to_string(),
        );
        env.insert(
            "RPC_ENDPOINT".to_string(),
            "https://toncenter.example.com/api/v2/jsonRPC".to_string(),
        );
        env.insert(
            "ORACLE_WALLET_SEED_FILE".to_string(),
            seed_path.to_string_lossy().to_string(),
        );
        let config = load_oracle_relayer_config(&env).unwrap();
        assert_eq!(config.wallet_subwallet_id, WALLET_V4R2_DEFAULT_SUBWALLET_ID);
        let wallet_signer = build_builtin_wallet_signer_from_config(&config)
            .unwrap()
            .expect("built-in wallet signer");
        let wallet_addr = wallet_signer.address();

        // Direct ORACLE_WALLET_SEED_ENV seed and env-var-name indirection both work.
        let mut direct_env = EnvMap::new();
        direct_env.insert("ORACLE_DRY_RUN".to_string(), "true".to_string());
        direct_env.insert("ORACLE_WALLET_SEED_ENV".to_string(), seed_hex.clone());
        let direct_cfg = load_oracle_relayer_config(&direct_env).unwrap();
        assert_eq!(
            build_builtin_wallet_signer_from_config(&direct_cfg)
                .unwrap()
                .unwrap()
                .address(),
            wallet_addr
        );
        let mut indirect_env = EnvMap::new();
        indirect_env.insert("ORACLE_DRY_RUN".to_string(), "true".to_string());
        indirect_env.insert(
            "ORACLE_WALLET_SEED_ENV".to_string(),
            "WALLET_SEED_SECRET".to_string(),
        );
        indirect_env.insert("WALLET_SEED_SECRET".to_string(), seed_hex.clone());
        indirect_env.insert("ORACLE_WALLET_SUBWALLET_ID".to_string(), "42".to_string());
        let indirect_cfg = load_oracle_relayer_config(&indirect_env).unwrap();
        assert_eq!(indirect_cfg.wallet_subwallet_id, 42);
        assert_eq!(
            build_builtin_wallet_signer_from_config(&indirect_cfg)
                .unwrap()
                .unwrap()
                .address(),
            WalletV4R2Signer::from_seed_with_subwallet_id(seed_bytes, 42)
                .unwrap()
                .address()
        );

        // Hook + built-in seed conflict is rejected closed.
        let hook = dir.path().join("hook.sh");
        std::fs::write(&hook, "#!/bin/sh\nexit 1\n").unwrap();
        std::fs::set_permissions(&hook, std::fs::Permissions::from_mode(0o755)).unwrap();
        let mut conflict = env.clone();
        conflict.insert(
            "ORACLE_SIGNER_HOOK_PATH".to_string(),
            hook.to_string_lossy().to_string(),
        );
        let conflict_err = load_oracle_relayer_config(&conflict).unwrap_err();
        assert!(conflict_err.to_string().contains("conflicts"), "{conflict_err}");

        // Built-in WalletV4R2OracleBocSigner broadcast path fetches seqno and
        // emits a strictly valid external-in transfer BOC.
        let transport = Arc::new(MockEpochTransport::new(0, [0x55; 32]));
        let boc_signer = Arc::new(
            WalletV4R2OracleBocSigner::new(wallet_signer, transport.clone(), 300).unwrap(),
        );
        let broadcaster = ToncenterEpochBroadcaster::new(
            transport.clone(),
            oracle,
            boc_signer,
            DEFAULT_ORACLE_FORWARD_TON_AMOUNT_NANO,
        )
        .unwrap()
        .with_confirmation(100, 5)
        .unwrap();
        let submission = test_submission(1);
        broadcaster.broadcast(&submission).await.unwrap();
        assert!(transport.seqno_calls() >= 1);
        let sent_boc = {
            let sent = transport.sent_bocs.lock().unwrap();
            assert_eq!(sent.len(), 1);
            sent[0].clone()
        };
        let params = OracleEpochUpdateParams {
            op_id: 1,
            new_epoch: 1,
            epoch_ts: submission.epoch_ts,
            epoch_price_root: submission.epoch_price_root,
            sigs: submission.sigs.clone(),
            inline_pools: submission.inline_pools.clone(),
        };
        let built = build_oracle_update_epoch(&params).unwrap();
        validate_external_in_epoch_boc_with_wallet(
            &sent_boc,
            Some(&wallet_addr),
            &oracle,
            DEFAULT_ORACLE_FORWARD_TON_AMOUNT_NANO,
            &built.body,
        )
        .unwrap();

        // Strict validation rejects tampered destination/body and nested decoy
        // internal messages (no recursive cell scan).
        let other_wallet = TonAddress::new(0, [0x77; 32]);
        let wrong_wallet_boc = build_external_in_wrapper_boc(
            &other_wallet,
            &oracle,
            DEFAULT_ORACLE_FORWARD_TON_AMOUNT_NANO,
            &built.body,
        );
        assert!(validate_external_in_epoch_boc_with_wallet(
            &wrong_wallet_boc,
            Some(&wallet_addr),
            &oracle,
            DEFAULT_ORACLE_FORWARD_TON_AMOUNT_NANO,
            &built.body,
        )
        .is_err());
        let tampered_body = CellBuilder::new()
            .store_uint_u64(0xdead_beef, 32)
            .unwrap()
            .build()
            .unwrap();
        assert!(validate_external_in_epoch_boc_with_wallet(
            &sent_boc,
            Some(&wallet_addr),
            &oracle,
            DEFAULT_ORACLE_FORWARD_TON_AMOUNT_NANO,
            &tampered_body,
        )
        .is_err());

        let internal = build_direct_internal_message_cell(
            &wallet_addr,
            &oracle,
            DEFAULT_ORACLE_FORWARD_TON_AMOUNT_NANO,
            &built.body,
        );
        let mut decoy = CellBuilder::new();
        decoy.store_bit(true).unwrap();
        decoy.store_ref(internal.clone()).unwrap();
        let decoy = decoy.build().unwrap();
        let decoy_wallet_body = build_v4r2_wallet_body_with_refs(vec![decoy]);
        let decoy_boc = build_external_in_boc_with_wallet_body(&wallet_addr, decoy_wallet_body);
        let decoy_err = validate_external_in_epoch_boc_with_wallet(
            &decoy_boc,
            Some(&wallet_addr),
            &oracle,
            DEFAULT_ORACLE_FORWARD_TON_AMOUNT_NANO,
            &built.body,
        )
        .unwrap_err();
        assert!(
            decoy_err.to_string().contains("no direct internal message")
                || decoy_err.to_string().contains("direct internal message"),
            "{decoy_err}"
        );
        assert!(validate_external_in_epoch_boc(&decoy_boc, &oracle, &built.body).is_err());

        // Extra sibling direct-ref decoys are rejected in either order, even
        // when the legitimate direct child is present.
        let decoy_dest = TonAddress::new(0, [0x99; 32]);
        let decoy_internal = build_direct_internal_message_cell(
            &wallet_addr,
            &decoy_dest,
            DEFAULT_ORACLE_FORWARD_TON_AMOUNT_NANO,
            &built.body,
        );
        for refs in [
            vec![decoy_internal.clone(), internal.clone()],
            vec![internal.clone(), decoy_internal],
        ] {
            let wallet_body = build_v4r2_wallet_body_with_refs(refs);
            let boc = build_external_in_boc_with_wallet_body(&wallet_addr, wallet_body);
            assert!(validate_external_in_epoch_boc_with_wallet(
                &boc,
                Some(&wallet_addr),
                &oracle,
                DEFAULT_ORACLE_FORWARD_TON_AMOUNT_NANO,
                &built.body,
            )
            .is_err());
            assert!(validate_external_in_epoch_boc(&boc, &oracle, &built.body).is_err());
        }
    }

    #[cfg(unix)]
    #[test]
    fn f04_wallet_seed_file_requires_0600_and_both_seed_sources_conflict() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempdir().unwrap();
        let seed_hex = hex::encode([0x22u8; 32]);
        let seed_path = dir.path().join("insecure.seed");
        std::fs::write(&seed_path, &seed_hex).unwrap();
        std::fs::set_permissions(&seed_path, std::fs::Permissions::from_mode(0o644)).unwrap();
        let mut env = EnvMap::new();
        env.insert("ORACLE_DRY_RUN".to_string(), "true".to_string());
        env.insert(
            "ORACLE_WALLET_SEED_FILE".to_string(),
            seed_path.to_string_lossy().to_string(),
        );
        let cfg = load_oracle_relayer_config(&env).unwrap();
        let err = build_builtin_wallet_signer_from_config(&cfg).unwrap_err();
        assert!(err.to_string().contains("insecure permissions"), "{err}");
        std::fs::set_permissions(&seed_path, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert!(build_builtin_wallet_signer_from_config(&cfg)
            .unwrap()
            .is_some());
        let mut both = env.clone();
        both.insert("ORACLE_WALLET_SEED_ENV".to_string(), seed_hex);
        let err = load_oracle_relayer_config(&both).unwrap_err();
        assert!(err.to_string().contains("mutually exclusive"), "{err}");
    }

    #[test]
    fn f04_f05_f07_config_modes_and_signer_fail_closed() {
        // Empty env fails closed with zero operating mode.
        let err = load_oracle_relayer_config(&EnvMap::new()).unwrap_err();
        let msg = err.to_string();
        assert!(msg.contains("ORACLE_EPOCH_ADDRESS"), "{msg}");
        assert!(msg.contains("ORACLE_DRY_RUN"), "{msg}");
        assert!(msg.contains("ORACLE_BUNDLE_OUT_PATH"), "{msg}");

        // Epoch address without explicit ORACLE_DRY_RUN=true is live mode and
        // requires a real signer backend (never silent Noop).
        let mut live = EnvMap::new();
        live.insert(
            "ORACLE_EPOCH_ADDRESS".to_string(),
            "EQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAM9c".to_string(),
        );
        let err = load_oracle_relayer_config(&live).unwrap_err();
        let msg = err.to_string();
        assert!(
            msg.contains("ORACLE_SIGNER_HOOK_PATH") || msg.contains("ORACLE_WALLET_SEED"),
            "{msg}"
        );
        live.insert("ORACLE_DRY_RUN".to_string(), "true".to_string());
        let cfg = load_oracle_relayer_config(&live).unwrap();
        assert!(!cfg.is_live_broadcast_enabled());

        // Unsigned bundle output is a valid explicit mode without epoch address.
        let mut bundle_env = EnvMap::new();
        bundle_env.insert(
            "ORACLE_BUNDLE_OUT_PATH".to_string(),
            "/tmp/oracle-bundle.json".to_string(),
        );
        let bundle_cfg = load_oracle_relayer_config(&bundle_env).unwrap();
        assert!(!bundle_cfg.is_live_broadcast_enabled());

        // Invalid wallet seed env is rejected without echoing the value.
        let mut bad_seed = EnvMap::new();
        bad_seed.insert("ORACLE_DRY_RUN".to_string(), "true".to_string());
        bad_seed.insert(
            "ORACLE_WALLET_SEED_ENV".to_string(),
            "not-a-valid-seed".to_string(),
        );
        let err = load_oracle_relayer_config(&bad_seed).unwrap_err();
        assert!(err.to_string().contains("ORACLE_WALLET_SEED_ENV"), "{err}");
        assert!(!err.to_string().contains("not-a-valid-seed"), "{err}");

        // Programmatic live config with no signer backend fails broadcaster build.
        let dir = tempdir().unwrap();
        let mut cfg = base_config(dir.path());
        cfg.oracle_epoch_address = Some(TonAddress::new(0, [0x33u8; 32]));
        let transport = Arc::new(MockEpochTransport::new(0, [0u8; 32]));
        assert!(build_broadcaster_with_transport(&cfg, transport, None).is_err());
    }

    #[tokio::test]
    async fn f08_pool_push_count_matches_contract_and_resolve_excludes_registered() {
        let a = TonAddress::new(0, [0x0A; 32]);
        let b = TonAddress::new(0, [0x0B; 32]);
        let c = TonAddress::new(0, [0x0C; 32]);
        let d = TonAddress::new(0, [0x0D; 32]);
        // Contract counts unique registeredCount + raw inlineCount with no
        // cross-list dedupe (oracle_epoch.tolk:240-247).
        assert_eq!(compute_pool_push_count(&[c, d], Some(&[a, b, c]), 3), 5);
        assert_eq!(compute_pool_push_count(&[d], Some(&[]), 3), 1);
        assert_eq!(compute_pool_push_count(&[a, b], None, 3), 5);
        assert_eq!(compute_pool_push_count(&[d], Some(&[a, a, b]), 3), 3);
        assert_eq!(compute_pool_push_count(&[], Some(&[a, b, c]), 3), 3);

        // Duplicate ORACLE_INLINE_POOLS entries are deduped at config load so
        // gas preflight counts each pool address exactly once.
        let mut dup_env = EnvMap::new();
        dup_env.insert("ORACLE_DRY_RUN".to_string(), "true".to_string());
        dup_env.insert("ORACLE_MIN_QUORUM_SIGNATURES".to_string(), "1".to_string());
        dup_env.insert(
            "ORACLE_INLINE_POOLS".to_string(),
            vec![d.to_raw_string(); 10].join(","),
        );
        let cfg = load_oracle_relayer_config(&dup_env).unwrap();
        assert_eq!(cfg.inline_pools.len(), 1);

        let distinct: Vec<String> = (0u8..10)
            .map(|i| TonAddress::new(0, [0x50 + i; 32]).to_raw_string())
            .collect();
        let mut distinct_env = dup_env.clone();
        distinct_env.insert("ORACLE_INLINE_POOLS".to_string(), distinct.join(","));
        let err = load_oracle_relayer_config(&distinct_env).unwrap_err();
        assert!(err.to_string().contains("gas floor"), "{err}");

        // Registered pools fetched during preflight are excluded from inline
        // pools: 3 registered active pools + 1 sunset pool yields inline.len()
        // == 1 and total push count 3 + 1 = 4, which fits the 0.40 TON floor
        // for 3 signatures (370m required).
        let dir = tempdir().unwrap();
        let now = 1_700_000_000u64;
        let registry = TonAddress::new(0, [0x99; 32]);
        let active = [
            TonAddress::new(0, [0x11; 32]),
            TonAddress::new(0, [0x21; 32]),
            TonAddress::new(0, [0x31; 32]),
        ];
        let sunset = TonAddress::new(0, [0x12; 32]);
        let mut registry_cfg = base_config(dir.path());
        registry_cfg.protocol_registry_address = Some(registry);
        registry_cfg.rpc_endpoint =
            Some("https://toncenter.example.com/api/v2/jsonRPC".to_string());
        registry_cfg.inline_pools = Vec::new();
        let transport = Arc::new(RegistryOracleTransport {
            registry,
            active,
            sunset,
            sunset_b_total: Mutex::new(1_000_000),
            requested_markets: Mutex::new(Vec::new()),
            fail_markets: Mutex::new(Vec::new()),
        });
        let mut daemon = OracleDaemon::new(
            registry_cfg,
            fixed_adapters(now as u32),
            None,
            Arc::new(RecordingBroadcaster {
                submissions: Mutex::new(Vec::new()),
                fail: Mutex::new(false),
            }),
        )
        .with_registry_transport(transport)
        .unwrap();
        daemon.registered_pool_addresses = Some(active.to_vec());
        let effective_inline = daemon.resolve_effective_inline_pools().await.unwrap();
        assert_eq!(effective_inline, vec![sunset]);
        let total_push_count = compute_pool_push_count(&effective_inline, Some(&active), 3);
        assert_eq!(total_push_count, 4);
        validate_oracle_forward_value_with_pools(
            DEFAULT_ORACLE_FORWARD_TON_AMOUNT_NANO,
            3,
            total_push_count,
        )
        .unwrap();
        // 4 signatures at the same 4 pushes need 430m > 0.40 TON floor.
        assert!(validate_oracle_forward_value_with_pools(
            DEFAULT_ORACLE_FORWARD_TON_AMOUNT_NANO,
            4,
            total_push_count,
        )
        .is_err());
    }

    #[tokio::test]
    async fn f09_f13_cosigner_valid_until_cap_and_network_id_mismatch_rejected() {
        let dir = tempdir().unwrap();
        let passphrase = b"cosigner-cap-pass";
        let ks_paths = make_test_keystores(dir.path(), passphrase, 1);
        let contract = [0x33u8; 32];
        let now = 1_700_000_000u64;
        let witness_signer = Arc::new(
            OracleSigner::new(
                ks_paths[0].clone(),
                0,
                SecretVec::new(passphrase.to_vec()),
                2,
                contract,
                -239,
                MAX_ORACLE_VALID_UNTIL_SEC as u32,
            )
            .unwrap(),
        );
        let mut witness_cfg = base_config(dir.path());
        witness_cfg.oracle_epoch_address = Some(TonAddress::new(0, contract));
        witness_cfg.dry_run = true;
        witness_cfg.max_source_age_sec = 1000;
        witness_cfg.leaf_warning_threshold = 1;
        witness_cfg.checkpoint_path = dir.path().join("witness-cap-state.json");
        let mut witness = OracleDaemon::new(
            witness_cfg,
            fixed_adapters(now as u32),
            Some(witness_signer),
            Arc::new(RecordingBroadcaster {
                submissions: Mutex::new(Vec::new()),
                fail: Mutex::new(false),
            }),
        );
        let bundle = witness
            .run_cycle(Some(now))
            .await
            .unwrap()
            .last_signed_bundle
            .clone()
            .unwrap();
        let cosig_dir = dir.path().join("cap-cosigs");
        std::fs::create_dir_all(&cosig_dir).unwrap();
        std::fs::write(
            cosig_dir.join("signer-2.json"),
            serde_json::to_vec(&bundle).unwrap(),
        )
        .unwrap();
        let payload_hash = decode_hash32_hex(&bundle.payload_hash_hex, "payload").unwrap();
        let local_ids = std::collections::BTreeSet::from([1u8]);
        let accepted = collect_cosigner_attestations(
            &cosig_dir,
            bundle.epoch_id,
            bundle.epoch_ts,
            &bundle.root_hex,
            &payload_hash,
            &contract,
            -239,
            now,
            &local_ids,
            &[],
            &[],
        )
        .unwrap();
        assert_eq!(accepted.len(), 1);
        // One second earlier makes valid_until = now + MAX + 1 > cap.
        let rejected = collect_cosigner_attestations(
            &cosig_dir,
            bundle.epoch_id,
            bundle.epoch_ts,
            &bundle.root_hex,
            &payload_hash,
            &contract,
            -239,
            now - 1,
            &local_ids,
            &[],
            &[],
        )
        .unwrap();
        assert!(rejected.is_empty());

        // Per-signer networkId mismatching effective oracle network_id is
        // rejected at config load and signer construction.
        let signers_json = serde_json::json!([
            {"keystorePath": ks_paths[0].to_string_lossy(), "slot": 0, "signerId": 1, "networkId": -239}
        ])
        .to_string();
        let mut env = EnvMap::new();
        env.insert("ORACLE_DRY_RUN".to_string(), "true".to_string());
        env.insert(
            "ORACLE_EPOCH_ADDRESS".to_string(),
            "EQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAM9c".to_string(),
        );
        env.insert("ORACLE_NETWORK_ID".to_string(), "-3".to_string());
        env.insert("ORACLE_QUORUM_SIGNERS_JSON".to_string(), signers_json);
        env.insert(
            "AEGIS_PASSPHRASE".to_string(),
            String::from_utf8(passphrase.to_vec()).unwrap(),
        );
        let err = load_oracle_relayer_config(&env).unwrap_err();
        let msg = err.to_string();
        assert!(msg.contains("networkId") && msg.contains("conflicts"), "{msg}");

        let mut cfg = base_config(dir.path());
        cfg.network_id = -3;
        cfg.oracle_epoch_address = Some(TonAddress::new(0, contract));
        cfg.quorum_signers = vec![QuorumSignerConfig {
            keystore_path: ks_paths[0].clone(),
            keystore_slot: 0,
            signer_id: 1,
            passphrase_file: None,
            passphrase_env: None,
            network_id: Some(-239),
            valid_until_sec: None,
        }];
        let err = build_signers_from_env(&cfg, &env).unwrap_err();
        let msg = err.to_string();
        assert!(msg.contains("networkId") && msg.contains("conflicts"), "{msg}");
    }

    #[tokio::test]
    async fn f12_cycle_price_jump_circuit_breaker_halts_spike_and_allows_normal_move() {
        let dir = tempdir().unwrap();
        let now = 1_700_000_000u64;
        let mut cfg = base_config(dir.path());
        cfg.max_source_age_sec = 1000;
        cfg.max_cycle_jump_bps = DEFAULT_MAX_CYCLE_JUMP_BPS;
        let (alerts, dispatcher) = collecting_dispatcher();
        let mut daemon = OracleDaemon::new(
            cfg.clone(),
            fixed_adapters(now as u32),
            None,
            Arc::new(NoopBroadcaster),
        )
        .with_alert_dispatcher(Some(dispatcher.clone()));
        let cp1 = daemon.run_cycle(Some(now)).await.unwrap();
        assert_eq!(cp1.last_epoch_id, 1);

        let spike_ts = (now + 30) as u32;
        let spike_price = 3_750_000_000_000_000_000u128; // +50% vs 2.5
        let mut spike_adapters = fixed_adapters(spike_ts);
        spike_adapters.insert(
            FEED_ID_TON,
            three_fixed("ton-spike", spike_price, spike_ts),
        );
        let mut daemon2 = OracleDaemon::new(
            cfg.clone(),
            spike_adapters,
            None,
            Arc::new(NoopBroadcaster),
        )
        .with_alert_dispatcher(Some(dispatcher));
        let err = daemon2.run_cycle(Some(now + 30)).await.unwrap_err();
        let msg = err.to_string();
        assert!(
            msg.contains("price-jump circuit breaker") && msg.contains("> max"),
            "{msg}"
        );
        let saved = CheckpointStore::<OracleCheckpointV1>::new(&cfg.checkpoint_path)
            .load()
            .unwrap()
            .unwrap();
        assert_eq!(saved.last_epoch_id, 1, "breaker must not advance epoch");
        {
            let sent = alerts.alerts.lock().unwrap();
            assert!(sent
                .iter()
                .any(|a| a.kind == AlertKind::PriceJump && a.message.contains("circuit breaker")));
        }

        let normal_ts = (now + 60) as u32;
        let normal_price = 2_625_000_000_000_000_000u128; // +5% vs 2.5
        let mut normal_adapters = fixed_adapters(normal_ts);
        normal_adapters.insert(
            FEED_ID_TON,
            three_fixed("ton-normal", normal_price, normal_ts),
        );
        let mut daemon3 = OracleDaemon::new(
            cfg.clone(),
            normal_adapters,
            None,
            Arc::new(NoopBroadcaster),
        );
        let cp2 = daemon3.run_cycle(Some(now + 60)).await.unwrap();
        assert_eq!(cp2.last_epoch_id, 2);

        // Setting ORACLE_MAX_CYCLE_JUMP_BPS=0 disables the breaker.
        let mut disabled = cfg;
        disabled.max_cycle_jump_bps = 0;
        disabled.checkpoint_path = dir.path().join("jump-disabled-state.json");
        let mut d0 = OracleDaemon::new(
            disabled.clone(),
            fixed_adapters(now as u32),
            None,
            Arc::new(NoopBroadcaster),
        );
        d0.run_cycle(Some(now)).await.unwrap();
        let mut disabled_spike = fixed_adapters((now + 30) as u32);
        disabled_spike.insert(
            FEED_ID_TON,
            three_fixed("ton-disabled-spike", 10_000_000_000_000_000_000u128, (now + 30) as u32),
        );
        let mut d1 = OracleDaemon::new(
            disabled,
            disabled_spike,
            None,
            Arc::new(NoopBroadcaster),
        );
        assert_eq!(d1.run_cycle(Some(now + 30)).await.unwrap().last_epoch_id, 2);
    }

    fn three_fixed(id: &str, price: u128, ts: u32) -> Vec<Arc<dyn PriceSourceAdapter>> {
        vec![
            Arc::new(FixedAdapter {
                id: format!("{id}-a"),
                price,
                sigma: 10_000_000_000_000_000,
                ts,
            }),
            Arc::new(FixedAdapter {
                id: format!("{id}-b"),
                price,
                sigma: 10_000_000_000_000_000,
                ts,
            }),
            Arc::new(FixedAdapter {
                id: format!("{id}-c"),
                price,
                sigma: 10_000_000_000_000_000,
                ts,
            }),
        ]
    }

    #[tokio::test]
    async fn f03_leaf_budget_warning_emitted_with_hours_to_exhaustion() {
        let dir = tempdir().unwrap();
        let passphrase = b"leaf-budget-pass";
        let ks_paths = make_test_keystores(dir.path(), passphrase, 1);
        let contract = [0x33u8; 32];
        let now = 1_700_000_000u64;
        let signer = Arc::new(
            OracleSigner::new(
                ks_paths[0].clone(),
                0,
                SecretVec::new(passphrase.to_vec()),
                1,
                contract,
                -239,
                300,
            )
            .unwrap(),
        );
        let (alerts, dispatcher) = collecting_dispatcher();
        let mut cfg = base_config(dir.path());
        cfg.max_source_age_sec = 1000;
        cfg.dry_run = true;
        cfg.dry_run_sign = true;
        cfg.leaf_warning_threshold = 4;
        cfg.poll_interval_ms = 3_600_000;
        cfg.checkpoint_path = dir.path().join("leaf-warning-state.json");
        let mut daemon = OracleDaemon::new(
            cfg,
            fixed_adapters(now as u32),
            Some(signer),
            Arc::new(NoopBroadcaster),
        )
        .with_alert_dispatcher(Some(dispatcher));
        let cp = daemon.run_cycle(Some(now)).await.unwrap();
        assert_eq!(cp.last_epoch_id, 1);
        let sent = alerts.alerts.lock().unwrap();
        let alert = sent
            .iter()
            .find(|a| a.key.contains("leaf-budget"))
            .expect("leaf budget warning alert");
        assert_eq!(alert.kind, AlertKind::MonitoringDegraded);
        assert!(alert.message.contains("leaf budget LOW"), "{}", alert.message);
        assert!(alert.message.contains("remaining=3/4"), "{}", alert.message);
        assert!(alert.message.contains("3.00 hours"), "{}", alert.message);
        assert!(
            alert
                .message
                .contains("ORACLE_POLL_INTERVAL_MS=3600000ms"),
            "{}",
            alert.message
        );
    }

    #[tokio::test]
    async fn f11_live_2026_feed_wiring_has_independent_sources_and_urls() {
        struct RecordingOfflineHttp {
            requests: Mutex<Vec<String>>,
        }
        #[async_trait]
        impl HttpTransport for RecordingOfflineHttp {
            async fn send(
                &self,
                request: aegis_core::http::HttpRequest,
            ) -> CoreResult<aegis_core::http::HttpResponse> {
                self.requests.lock().unwrap().push(request.url.clone());
                Err(CoreError::Http("offline test".to_string()))
            }
        }
        let dir = tempdir().unwrap();
        let cfg = base_config(dir.path());
        let http = Arc::new(RecordingOfflineHttp {
            requests: Mutex::new(Vec::new()),
        });
        let adapters = build_default_price_providers(
            &cfg,
            http.clone(),
            Some(1_700_000_000),
        )
        .unwrap();
        for (feed_id, min_sources) in [
            (FEED_ID_TON, 7usize),
            (FEED_ID_USDT, 6usize),
            (FEED_ID_TSTON, 7usize),
        ] {
            let list = adapters.get(&feed_id).unwrap();
            assert!(list.len() >= min_sources, "feed {feed_id} adapters: {}", list.len());
            let _ = collect_quotes(list).await;
        }
        let tston_ids: Vec<String> = adapters
            .get(&FEED_ID_TSTON)
            .unwrap()
            .iter()
            .map(|a| a.source_id().to_string())
            .collect();
        for required in [
            "tonstakers-x-kraken-ton",
            "tonstakers-x-coinbase-ton",
            "defillama-tston-usd",
            "stonfi-tston-usd",
        ] {
            assert!(
                tston_ids.iter().any(|id| id == required),
                "missing tsTON source {required}: {tston_ids:?}"
            );
        }
        let urls = http.requests.lock().unwrap().clone();
        assert!(
            urls.iter()
                .any(|u| u == "https://api.kraken.com/0/public/Ticker?pair=TONUSD"),
            "{urls:?}"
        );
        assert!(
            urls.iter()
                .any(|u| u.ends_with("/products/TON-USD/ticker")),
            "{urls:?}"
        );
        for coin in [
            "coingecko%3Athe%2Dopen%2Dnetwork",
            "coingecko%3Atether",
            "coingecko%3Atonstakers",
        ] {
            assert!(
                urls.iter().any(|u| u.contains("coins.llama.fi/prices/current/")
                    && u.ends_with(coin)),
                "missing DefiLlama URL for {coin}: {urls:?}"
            );
        }
    }
}
