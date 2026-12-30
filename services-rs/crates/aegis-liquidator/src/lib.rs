//! Aegis TON-PQ liquidator daemon library: H-8 parity scanner wiring,
//! bounded policy engine, SUBOP_LIQUIDATE payload builder, cooldown-deduped
//! alerts, atomic checkpointing and graceful daemon lifecycle.

pub mod policy;

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use aegis_core::address::{canonicalize_basechain, TonAddress};
use aegis_core::alerts::{
    create_alert_dispatcher_from_env, derive_operational_alerts, truncate_chars, AlertDispatcher,
    GasAlertSnapshot, MarketAlertSnapshot, OperationalSnapshot,
};
use aegis_core::checkpoint::CheckpointStore;
use aegis_core::daemon::{log_info, log_warn, run_daemon_loop};
use aegis_core::env::{
    optional_env, parse_boolean_env, parse_checkpoint_path_env, parse_healthcheck_path_env,
    parse_integer_env, parse_non_negative_bigint_env, parse_ton_to_nano_env, parse_u64_env,
    parse_wad_decimal_env, validate_path_env, EnvMap,
};
use aegis_core::error::{CoreError, CoreResult};
use aegis_core::http::{HttpTransport, UreqHttpTransport};
use aegis_core::kyt::{KytConfig, KytGateway};
use aegis_core::liquidation::{
    scan_position, FeedSnapshot, MarketConfig, PoolStateSnapshot, PositionSnapshot,
    ScannedOpportunity,
};
use aegis_core::math::{compute_irm_accrual, WAD};
use aegis_core::oracle::bundle::OracleBundle;
use aegis_core::oracle::sources::system_now_sec;
use aegis_core::signer_hook::{
    run_signer_hook, validate_signer_hook_file as core_validate_signer_hook_file,
    DEFAULT_SIGNER_HOOK_TIMEOUT_MS, MAX_SIGNER_HOOK_STDERR_BYTES, MAX_SIGNER_HOOK_STDOUT_BYTES,
    MAX_SIGNER_HOOK_TIMEOUT_MS,
};
use aegis_core::ton::discovery::{
    DiscoveredPosition, DiscoveryConfig, DiscoveryState, PoolSubscription, PositionDiscovery,
    DEFAULT_DISCOVERY_PAGE_SIZE, DEFAULT_MAX_PAGES_PER_POLL, DEFAULT_MAX_TRACKED_POSITIONS,
};
use aegis_core::ton::payloads::{
    build_jetton_transfer_body, build_liquidate_forward_payload, pack_dual_oracle_proof_cell,
    MAX_COINS, MIN_OP_GAS_CLAIM,
};
pub use aegis_core::ton::payloads::build_claim_refund_body;
use aegis_core::ton::registry::{resolve_registry_markets_selected, ProtocolRegistryClient};
use aegis_core::ton::lite::{LiteClientPool, TonNetwork};
use aegis_core::ton::rpc::{
    build_ton_rpc_stack, parse_daemon_rpc_env, AegisTonRpc, TonRpcSource, TonRpcStackConfig,
    TonRpcTransport,
};
use aegis_core::ton::stack::{PoolIrmState, PoolRiskParams, PoolState, StackValue};
use aegis_core::ton::wallet::{
    fetch_wallet_seqno, load_wallet_seed_file, parse_wallet_seed_text,
    validate_signed_wallet_external_boc_with_policy, WalletV4R2Signer,
    WALLET_V4R2_DEFAULT_SUBWALLET_ID,
};
use aegis_core::{Cell, OracleProof, U256};
use async_trait::async_trait;
use serde::{Deserialize, Serialize};

use crate::policy::{
    is_valid_zombie_cleanup_candidate, LiquidationCandidate, PolicyConfig, PolicyDecision,
    PolicyEngine, PolicyEngineSnapshot,
};

pub const DEFAULT_MAX_RELATIVE_SPREAD_WAD: u128 = 50_000_000_000_000_000; // 5%
pub const DEFAULT_GAS_COST_USD_WAD: u128 = 50_000_000_000_000_000; // $0.05
/// Dynamic off-chain market ceiling: markets 0..=31 are supported.
pub const MAX_MARKET_COUNT: usize = 32;
/// Strict JSON input cap for watchlist / oracle bundle files (4 MiB).
pub const MAX_LOCAL_JSON_BYTES: usize = 4 * 1024 * 1024;
/// Minimum `LIQUIDATOR_FORWARD_TON_AMOUNT_TON` (0.20 TON): on-chain
/// `MIN_OP_GAS_LIQ` (0.15 TON) plus forwarding-fee margin. Default 0.25 TON.
pub const MIN_LIQUIDATOR_FORWARD_TON_NANO: u128 = 200_000_000;
/// Default `LIQUIDATOR_FORWARD_TON_AMOUNT_TON` (0.25 TON).
pub const DEFAULT_LIQUIDATOR_FORWARD_TON_NANO: u128 = 250_000_000;
/// On-chain `MIN_OP_GAS_CLAIM` (0.12 TON) + 0.03 TON margin for
/// `OP_POOL_CLAIM_REFUND` message value.
pub const MIN_REFUND_CLAIM_VALUE_NANO: u128 = MIN_OP_GAS_CLAIM + 30_000_000;
/// Default direct refund-claim message value (0.15 TON).
pub const DEFAULT_REFUND_CLAIM_VALUE_NANO: u128 = 150_000_000;
/// Extra wallet TON fee margin reserved for external-in message fees.
pub const LIQUIDATOR_WALLET_FEE_MARGIN_NANO: u128 = 50_000_000;
/// Per-pool refund sweep cooldown after an attempt (seconds).
pub const DEFAULT_REFUND_SWEEP_COOLDOWN_SEC: u64 = 60;
/// Maximum exponential failure backoff for a failing refund claim pool.
pub const MAX_REFUND_SWEEP_BACKOFF_SEC: u64 = 900;
/// TON value overhead attached on top of `forward_ton_amount` for the Jetton
/// wallet inner gas/forwarding when building an external-in transfer.
pub const JETTON_TRANSFER_OUTER_GAS_OVERHEAD_NANO: u128 = 70_000_000;
/// Default minimum refund amount (loan/collateral units) eligible for an
/// automatic refund sweep.
pub const DEFAULT_MIN_REFUND_SWEEP_UNITS: u128 = 1_000_000;
/// Default TTL for in-flight TON/Jetton reservation accounting (seconds).
pub const DEFAULT_RESERVATION_TTL_SEC: u64 = 120;

/// Validates the `OP_POOL_CLAIM_REFUND` message value floor.
pub fn validate_refund_claim_value_nano(value_nano: u128) -> CoreResult<()> {
    if !(MIN_REFUND_CLAIM_VALUE_NANO..=MAX_COINS).contains(&value_nano) {
        return Err(CoreError::Config(format!(
            "OP_POOL_CLAIM_REFUND value_nano {} must be in [{MIN_REFUND_CLAIM_VALUE_NANO}, {MAX_COINS}] (MIN_OP_GAS_CLAIM={MIN_OP_GAS_CLAIM} + margin)",
            value_nano
        )));
    }
    Ok(())
}

/// Validates `LIQUIDATOR_FORWARD_TON_AMOUNT_TON` (on-chain gas floor + forwarding-fee margin).
pub fn validate_liquidator_forward_ton_amount(forward_ton_amount: u128) -> CoreResult<()> {
    if forward_ton_amount < MIN_LIQUIDATOR_FORWARD_TON_NANO {
        return Err(CoreError::Config(format!(
            "LIQUIDATOR_FORWARD_TON_AMOUNT_TON must be >= {} nanoTON (0.20 TON = MIN_OP_GAS_LIQ 0.15 TON + forwarding-fee margin)",
            MIN_LIQUIDATOR_FORWARD_TON_NANO
        )));
    }
    if forward_ton_amount > MAX_COINS {
        return Err(CoreError::Config(
            "LIQUIDATOR_FORWARD_TON_AMOUNT_TON exceeds coins bound".to_string(),
        ));
    }
    Ok(())
}

/// Explicit off-chain market config lookup supporting markets 0..=31.
///
/// Canonical markets `0..=2` use the core risk/feed/decimals config. Optional
/// markets `>= 3` MUST NOT clone Market 0's TON/USD feed ids/decimals/LLTV/IRM:
/// when no explicit config exists they return `None` and callers fail closed
/// (skip scanning/pre-flight), while static pool/wallet configuration remains
/// safe (H2).
fn liquidator_market_config(market_id: u16) -> Option<MarketConfig> {
    if (market_id as usize) >= MAX_MARKET_COUNT {
        return None;
    }
    aegis_core::liquidation::market_config(market_id).ok()
}

// ============================================================================
// On-chain risk-param reconciliation, IRM accrual & oracle parity helpers
// ============================================================================

/// Exact per-market IRM constants matching `contracts/wrappers/MarketConfigs.ts`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct MarketIrmConstants {
    kd_wad: u128,
    ku_wad: u128,
    kp_wad: u128,
    dz_max_wad: u128,
    r_star_min_wad: u128,
    r_star_max_wad: u128,
    r_min_wad: u128,
    r_max_wad: u128,
}

fn market_irm_constants(market_id: u16) -> CoreResult<MarketIrmConstants> {
    match market_id {
        0 | 1 => Ok(MarketIrmConstants {
            kd_wad: 4_000_000_000_000_000_000,
            ku_wad: 6_000_000_000_000_000_000,
            kp_wad: 35_000_000_000_000_000_000,
            dz_max_wad: 350_000_000_000_000_000,
            r_star_min_wad: 5_000_000_000_000_000,
            r_star_max_wad: 800_000_000_000_000_000,
            r_min_wad: 1_000_000_000_000_000,
            r_max_wad: 3_000_000_000_000_000_000,
        }),
        2 => Ok(MarketIrmConstants {
            kd_wad: 4_000_000_000_000_000_000,
            ku_wad: 5_000_000_000_000_000_000,
            kp_wad: 40_000_000_000_000_000_000,
            dz_max_wad: 300_000_000_000_000_000,
            r_star_min_wad: 5_000_000_000_000_000,
            r_star_max_wad: 500_000_000_000_000_000,
            r_min_wad: 1_000_000_000_000_000,
            r_max_wad: 2_000_000_000_000_000_000,
        }),
        other => Err(CoreError::invalid(format!(
            "no explicit IRM constants configured for market {other}"
        ))),
    }
}

/// Reconciles the static `MarketConfig` with the 13 risk parameters read
/// live from `IsolatedPool.getRiskParams()`, failing closed on malformed
/// on-chain values.
pub fn reconcile_market_risk_params(
    base: &MarketConfig,
    onchain: &PoolRiskParams,
) -> CoreResult<MarketConfig> {
    if onchain.col_decimals == 0 || onchain.col_decimals > 18 {
        return Err(CoreError::Protocol(format!(
            "getRiskParams: invalid colDecimals {} (must be in 1..=18)",
            onchain.col_decimals
        )));
    }
    if onchain.loan_decimals == 0 || onchain.loan_decimals > 18 {
        return Err(CoreError::Protocol(format!(
            "getRiskParams: invalid loanDecimals {} (must be in 1..=18)",
            onchain.loan_decimals
        )));
    }
    if onchain.lltv_wad == 0 || onchain.lltv_wad >= WAD {
        return Err(CoreError::Protocol(format!(
            "getRiskParams: invalid lltvWad {} (must be in (0, WAD))",
            onchain.lltv_wad
        )));
    }
    if onchain.hf_target_wad == 0 || onchain.hf_crit_wad == 0 {
        return Err(CoreError::Protocol(
            "getRiskParams: hfTargetWad and hfCritWad must be non-zero".to_string(),
        ));
    }
    if onchain.lif_min_wad == 0 || onchain.lif_max_wad < onchain.lif_min_wad {
        return Err(CoreError::Protocol(
            "getRiskParams: lifMinWad/lifMaxWad bounds are invalid".to_string(),
        ));
    }
    if onchain.epsilon_wad > WAD || onchain.phi_liq_wad > WAD {
        return Err(CoreError::Protocol(
            "getRiskParams: epsilonWad/phiLiqWad exceeds WAD".to_string(),
        ));
    }
    let mut market = base.clone();
    market.col_decimals = u32::from(onchain.col_decimals);
    market.loan_decimals = u32::from(onchain.loan_decimals);
    market.col_feed_id = onchain.col_feed_id;
    market.loan_feed_id = onchain.loan_feed_id;
    market.lltv_wad = onchain.lltv_wad;
    market.hf_target_wad = onchain.hf_target_wad;
    market.hf_crit_wad = onchain.hf_crit_wad;
    market.lif_min_wad = onchain.lif_min_wad;
    market.lif_max_wad = onchain.lif_max_wad;
    market.epsilon_wad = onchain.epsilon_wad;
    market.phi_liq_wad = onchain.phi_liq_wad;
    market.dust_loan_units = onchain.dust_loan_units;
    market.t_lock_sec = onchain.t_lock_sec;
    Ok(market)
}

/// Projects on-chain pool balances forward to `now_ts` with pending IRM
/// interest accrual before HF / repay math (parity with `accrueIrm`).
pub fn project_pool_state_with_irm(
    market: &MarketConfig,
    pool: &PoolState,
    irm: &PoolIrmState,
    now_ts: u64,
) -> CoreResult<PoolStateSnapshot> {
    let mut snapshot = PoolStateSnapshot {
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
    if irm.last_accrual_ts > 0
        && now_ts > u64::from(irm.last_accrual_ts)
        && pool.b_total > 0
    {
        let constants = market_irm_constants(market.market_id)?;
        let dt_sec = u128::from(now_ts - u64::from(irm.last_accrual_ts));
        let accrual = compute_irm_accrual(
            pool.s_total,
            pool.b_total,
            irm.r_star_wad,
            dt_sec,
            market.u_star_wad,
            constants.kd_wad,
            constants.ku_wad,
            constants.kp_wad,
            constants.dz_max_wad,
            constants.r_star_min_wad,
            constants.r_star_max_wad,
            constants.r_min_wad,
            constants.r_max_wad,
            irm.reserve_factor_wad,
        )?;
        let delta_borrow = accrual.delta_borrow;
        let delta_reserve = accrual.delta_reserve.min(delta_borrow);
        let delta_supply = delta_borrow.saturating_sub(delta_reserve);
        snapshot.b_total = snapshot.b_total.saturating_add(delta_borrow);
        snapshot.s_total = snapshot.s_total.saturating_add(delta_supply);
        snapshot.r_reserve = snapshot.r_reserve.saturating_add(delta_reserve);
    }
    Ok(snapshot)
}

/// Effective liquidation oracle age ceiling: operator limit clamped to the
/// per-market on-chain `tMaxLiq` bound.
fn effective_max_oracle_age_sec(user_max_oracle_age_sec: u64, market: &MarketConfig) -> u64 {
    user_max_oracle_age_sec.min(u64::from(market.t_max_liq))
}

/// Validates the on-chain oracle epoch root/timestamp and both feed timestamps
/// against `isolated_pool.tolk` `tryVerifyDualOracle` rules, returning feeds
/// with conservative effective `sample_ts = min(sample_ts, epoch_ts)`.
fn validate_oracle_state_and_feeds(
    oracle_state: &aegis_core::ton::stack::PoolOracleState,
    now_ts: u64,
    expected_root: U256,
    col_feed: &FeedSnapshot,
    loan_feed: &FeedSnapshot,
) -> CoreResult<(FeedSnapshot, FeedSnapshot, u64)> {
    if oracle_state.epoch_price_root.is_zero() {
        return Err(CoreError::Protocol(
            "on-chain oracle epoch_price_root is zero (fail-closed)".to_string(),
        ));
    }
    if oracle_state.epoch_price_root != expected_root {
        return Err(CoreError::Protocol(format!(
            "local oracle bundle root {} does not match on-chain epoch root {}",
            hex::encode(expected_root.to_be_bytes()),
            oracle_state.epoch_price_root.to_hex_string()
        )));
    }
    if oracle_state.epoch_ts == 0 {
        return Err(CoreError::Protocol(
            "on-chain oracle epoch_ts is zero (fail-closed)".to_string(),
        ));
    }
    let epoch_ts = u64::from(oracle_state.epoch_ts);
    if epoch_ts > now_ts.saturating_add(30) {
        return Err(CoreError::Protocol(format!(
            "on-chain oracle epoch_ts {epoch_ts} is more than 30s in the future (now {now_ts})"
        )));
    }
    for (label, feed) in [("col", col_feed), ("loan", loan_feed)] {
        let sample_ts = u64::from(feed.sample_ts);
        if sample_ts > now_ts.saturating_add(30) {
            return Err(CoreError::Protocol(format!(
                "{label} oracle feed sample_ts {sample_ts} is more than 30s in the future (now {now_ts})"
            )));
        }
        if sample_ts > epoch_ts.saturating_add(5) {
            return Err(CoreError::Protocol(format!(
                "{label} oracle feed sample_ts {sample_ts} exceeds epoch_ts + 5 ({epoch_ts})"
            )));
        }
    }
    let mut effective_col = col_feed.clone();
    let mut effective_loan = loan_feed.clone();
    effective_col.sample_ts = col_feed.sample_ts.min(oracle_state.epoch_ts);
    effective_loan.sample_ts = loan_feed.sample_ts.min(oracle_state.epoch_ts);
    Ok((
        effective_col,
        effective_loan,
        now_ts.saturating_sub(epoch_ts),
    ))
}

fn validate_oracle_feed_future_skew(
    feed: &FeedSnapshot,
    now_ts: u64,
    label: &str,
) -> CoreResult<()> {
    let sample_ts = u64::from(feed.sample_ts);
    if sample_ts > now_ts.saturating_add(30) {
        return Err(CoreError::Protocol(format!(
            "{label} oracle feed sample_ts {sample_ts} is more than 30s in the future (now {now_ts})"
        )));
    }
    Ok(())
}

fn decode_wallet_data_stack(stack: &[StackValue]) -> CoreResult<(u128, Option<TonAddress>)> {
    let balance = match stack.first() {
        Some(StackValue::Int(v)) => v.to_u128().map_err(|e| {
            CoreError::Protocol(format!("get_wallet_data invalid balance: {e}"))
        })?,
        _ => {
            return Err(CoreError::Protocol(
                "get_wallet_data stack missing integer balance".to_string(),
            ))
        }
    };
    let owner = match stack.get(1) {
        Some(StackValue::Slice(boc)) | Some(StackValue::Cell(boc)) => {
            let roots = Cell::from_boc(boc)?;
            if roots.len() != 1 {
                return Err(CoreError::Protocol(
                    "get_wallet_data owner BOC must contain exactly 1 root".to_string(),
                ));
            }
            let cell = roots.first().ok_or_else(|| {
                CoreError::Protocol("get_wallet_data owner BOC is empty".to_string())
            })?;
            Some(cell.parse_basechain_address_slice()?)
        }
        _ => None,
    };
    Ok((balance, owner))
}

/// Explicit optional-market ids (3..=31) from static pool/wallet config.
/// A generic `LIQUIDATOR_JETTON_WALLET_ADDRESS` fills every slot with the same
/// wallet and must not turn into 29 optional registry probes; only explicit
/// per-market differences are treated as configured optional markets (M1/M2).
fn explicit_optional_wallet_markets<F>(wallet_at: F) -> BTreeSet<u16>
where
    F: Fn(u16) -> Option<TonAddress>,
{
    let fallback = wallet_at(0).filter(|w| wallet_at(1) == Some(*w) && wallet_at(2) == Some(*w));
    let mut filled: Vec<(u16, TonAddress)> = Vec::new();
    for market_id in 3..MAX_MARKET_COUNT as u16 {
        if let Some(w) = wallet_at(market_id) {
            filled.push((market_id, w));
        }
    }
    if filled.len() == MAX_MARKET_COUNT - 3 && fallback.is_some() {
        return filled
            .into_iter()
            .filter_map(|(market_id, w)| {
                if Some(w) != fallback {
                    Some(market_id)
                } else {
                    None
                }
            })
            .collect();
    }
    filled.into_iter().map(|(market_id, _)| market_id).collect()
}

fn configured_optional_market_ids(config: &LiquidatorConfig) -> BTreeSet<u16> {
    let mut out = BTreeSet::new();
    for market_id in 3..MAX_MARKET_COUNT as u16 {
        if config
            .market_pool_addresses
            .get(market_id as usize)
            .copied()
            .flatten()
            .is_some()
        {
            out.insert(market_id);
        }
    }
    for &market_id in &config.explicit_jetton_wallet_markets {
        if (3..MAX_MARKET_COUNT as u16).contains(&market_id) {
            out.insert(market_id);
        }
    }
    out
}

fn required_live_jetton_wallets(
    config: &LiquidatorConfig,
    markets: &[(u16, TonAddress)],
    registry_mode: bool,
) -> CoreResult<Vec<(u16, TonAddress)>> {
    let mut required_markets: BTreeSet<u16> = if registry_mode {
        [0u16, 1, 2].into_iter().collect()
    } else {
        markets.iter().map(|(market_id, _)| *market_id).collect()
    };
    if registry_mode {
        for (market_id, _) in markets {
            required_markets.insert(*market_id);
        }
    }
    // M2: wallet-only optional markets (e.g. registry-discovered market 3
    // configured explicitly via LIQUIDATOR_JETTON_WALLET_MARKET_3) must be
    // included without dragging in generic-fallback slots 3..31.
    for &market_id in &config.explicit_jetton_wallet_markets {
        if (market_id as usize) < MAX_MARKET_COUNT {
            required_markets.insert(market_id);
        }
    }
    let mut jetton_wallets = Vec::with_capacity(required_markets.len());
    for market_id in required_markets {
        let idx = market_id as usize;
        if idx >= MAX_MARKET_COUNT {
            return Err(CoreError::Config(format!(
                "marketId {market_id} out of supported range 0..=31"
            )));
        }
        let jw = config
            .jetton_wallet_addresses
            .get(idx)
            .copied()
            .flatten()
            .ok_or_else(|| {
                CoreError::Config(format!(
                    "missing liquidator jetton wallet for market {market_id}"
                ))
            })?;
        jetton_wallets.push((market_id, jw));
    }
    if !registry_mode {
        let allowed: BTreeSet<u16> = markets.iter().map(|(market_id, _)| *market_id).collect();
        jetton_wallets.retain(|(market_id, _)| allowed.contains(market_id));
    }
    Ok(jetton_wallets)
}

// ============================================================================
// Configuration
// ============================================================================

#[derive(Clone)]
pub struct LiquidatorConfig {
    pub checkpoint_path: PathBuf,
    pub poll_interval_ms: u64,
    pub max_consecutive_errors: u32,
    pub healthcheck_path: Option<PathBuf>,
    pub cooldown_sec: u64,
    pub min_margin_usd_wad: u128,
    pub max_global_tx_per_minute: usize,
    pub in_flight_ttl_sec: u64,
    pub last_attempt_ttl_sec: u64,
    pub max_entries: usize,
    pub max_oracle_age_sec: u64,
    pub max_relative_spread_wad: u128,
    pub gas_cost_usd_wad: u128,
    pub min_gas_reserve_nano: u128,
    pub rpc_endpoint: Option<String>,
    pub rpc_api_key: Option<String>,
    pub ton_rpc_source: TonRpcSource,
    pub ton_network: TonNetwork,
    pub rpc_fallback_endpoints: Vec<String>,
    pub ton_liteserver_config_path: Option<PathBuf>,
    pub ton_adnl_max_connections: usize,
    pub ton_adnl_timeout_ms: u64,
    /// Legacy single-market pool address (market 0 alias).
    pub pool_address: Option<TonAddress>,
    /// Dynamic marketId-indexed IsolatedPool addresses (markets 0..=31).
    pub market_pool_addresses: Vec<Option<TonAddress>>,
    pub watchlist_path: Option<PathBuf>,
    pub oracle_bundle_path: Option<PathBuf>,
    /// Safe default is `true`; live broadcasting is opt-in via `LIQUIDATOR_DRY_RUN=false`.
    pub dry_run: bool,
    /// Explicit opt-in for zombie bad-debt cleanup liquidations
    /// (`LIQUIDATOR_ALLOW_ZOMBIE_CLEANUP=true`, default false).
    pub allow_zombie_cleanup: bool,
    pub wallet_address: Option<TonAddress>,
    /// Dynamic marketId-indexed liquidator loan jetton wallets (markets 0..=31).
    pub jetton_wallet_addresses: Vec<Option<TonAddress>>,
    /// Markets whose wallet came from an explicit `LIQUIDATOR_JETTON_WALLET_MARKET_{i}`
    /// env override rather than the generic `LIQUIDATOR_JETTON_WALLET_ADDRESS` fallback.
    pub explicit_jetton_wallet_markets: BTreeSet<u16>,
    pub signer_hook_path: Option<PathBuf>,
    pub signer_hook_timeout_ms: u64,
    /// Built-in Wallet v4r2 seed file (`LIQUIDATOR_WALLET_SEED_FILE`,
    /// 0600-guarded hex/base64 32-byte seed). Mutually exclusive with
    /// `signer_hook_path` and `wallet_seed_env`.
    pub wallet_seed_file: Option<PathBuf>,
    /// Built-in Wallet v4r2 seed material resolved from
    /// `LIQUIDATOR_WALLET_SEED_ENV` (direct hex/base64 seed or env var name).
    /// Redacted from `Debug` output.
    pub wallet_seed_env: Option<String>,
    /// Wallet v4r2 subwallet id (`LIQUIDATOR_WALLET_SUBWALLET_ID`).
    pub wallet_subwallet_id: u32,
    pub forward_ton_amount: u128,
    /// Minimum refund amount (loan/collateral units) eligible for automatic
    /// claim-refund sweeps (`LIQUIDATOR_MIN_REFUND_SWEEP_UNITS`).
    pub min_refund_sweep_units: u128,
    pub protocol_registry_address: Option<TonAddress>,
    pub discovery_config: DiscoveryConfig,
}

impl std::fmt::Debug for LiquidatorConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LiquidatorConfig")
            .field("checkpoint_path", &self.checkpoint_path)
            .field("poll_interval_ms", &self.poll_interval_ms)
            .field("cooldown_sec", &self.cooldown_sec)
            .field("max_entries", &self.max_entries)
            .field("rpc_endpoint", &self.rpc_endpoint)
            .field("ton_rpc_source", &self.ton_rpc_source)
            .field("ton_network", &self.ton_network)
            .field("rpc_fallback_endpoints", &self.rpc_fallback_endpoints)
            .field(
                "ton_liteserver_config_path",
                &self.ton_liteserver_config_path,
            )
            .field("ton_adnl_max_connections", &self.ton_adnl_max_connections)
            .field("ton_adnl_timeout_ms", &self.ton_adnl_timeout_ms)
            .field("pool_address", &self.pool_address)
            .field("market_pool_addresses", &self.market_pool_addresses)
            .field("dry_run", &self.dry_run)
            .field("allow_zombie_cleanup", &self.allow_zombie_cleanup)
            .field("wallet_address", &self.wallet_address)
            .field("jetton_wallet_addresses", &self.jetton_wallet_addresses)
            .field(
                "explicit_jetton_wallet_markets",
                &self.explicit_jetton_wallet_markets,
            )
            .field("signer_hook_path", &self.signer_hook_path)
            .field("signer_hook_timeout_ms", &self.signer_hook_timeout_ms)
            .field("wallet_seed_file", &self.wallet_seed_file)
            .field(
                "wallet_seed_env",
                &self.wallet_seed_env.as_ref().map(|_| "<redacted>"),
            )
            .field("wallet_subwallet_id", &self.wallet_subwallet_id)
            .field("min_refund_sweep_units", &self.min_refund_sweep_units)
            .field("protocol_registry_address", &self.protocol_registry_address)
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

fn optional_basechain_env_alias(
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

fn optional_path_env_alias(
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
        return Ok(Some(PathBuf::from(validate_path_env(&raw, label)?)));
    }
    Ok(None)
}

fn validate_signer_hook_file(path: &Path) -> CoreResult<()> {
    core_validate_signer_hook_file(path, "LIQUIDATOR_SIGNER_HOOK_PATH")
}

/// Resolves `LIQUIDATOR_WALLET_SEED_ENV`: accepts a direct 32-byte hex/base64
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

fn build_wallet_signer_from_sources(
    wallet_seed_file: Option<&Path>,
    wallet_seed_env: Option<&str>,
    subwallet_id: u32,
) -> CoreResult<Option<WalletV4R2Signer>> {
    if wallet_seed_file.is_some() && wallet_seed_env.is_some() {
        return Err(CoreError::Config(
            "LIQUIDATOR_WALLET_SEED_FILE and LIQUIDATOR_WALLET_SEED_ENV are mutually exclusive; configure exactly one built-in wallet seed source"
                .to_string(),
        ));
    }
    if let Some(path) = wallet_seed_file {
        let seed = load_wallet_seed_file(path).map_err(|err| {
            CoreError::Config(format!(
                "LIQUIDATOR_WALLET_SEED_FILE {}: {err}",
                path.display()
            ))
        })?;
        let signer = WalletV4R2Signer::from_seed_with_subwallet_id(seed, subwallet_id)
            .map_err(|err| CoreError::Config(format!("LIQUIDATOR_WALLET_SEED_FILE: {err}")))?;
        return Ok(Some(signer));
    }
    if let Some(raw) = wallet_seed_env {
        let seed = parse_wallet_seed_text(raw)
            .map_err(|err| CoreError::Config(format!("LIQUIDATOR_WALLET_SEED_ENV: {err}")))?;
        let signer = WalletV4R2Signer::from_seed_with_subwallet_id(seed, subwallet_id)
            .map_err(|err| CoreError::Config(format!("LIQUIDATOR_WALLET_SEED_ENV: {err}")))?;
        return Ok(Some(signer));
    }
    Ok(None)
}

/// Returns all configured `(market_id, pool_address)` pairs (market 0 legacy
/// `POOL_ADDRESS` fallback applies only when per-market addresses are unset).
pub fn configured_market_pools(config: &LiquidatorConfig) -> Vec<(u16, TonAddress)> {
    let mut out = Vec::new();
    for (i, slot) in config.market_pool_addresses.iter().enumerate() {
        if let Some(addr) = slot {
            out.push((i as u16, *addr));
        }
    }
    if out.is_empty() {
        if let Some(addr) = config.pool_address {
            out.push((0u16, addr));
        }
    }
    out
}

/// Fail-fast validation for live (`LIQUIDATOR_DRY_RUN=false`) mode. Ensures a
/// wallet/sender address, per-market liquidator jetton wallet address, signer
/// hook and RPC/pool wiring all exist before the daemon starts polling.
pub fn validate_live_liquidator_config(config: &LiquidatorConfig) -> CoreResult<()> {
    if config.dry_run {
        return Ok(());
    }
    let markets = configured_market_pools(config);
    if markets.is_empty() && config.protocol_registry_address.is_none() {
        return Err(CoreError::Config(
            "LIQUIDATOR_DRY_RUN=false requires POOL_ADDRESS_MARKET_0..2, PROTOCOL_REGISTRY_ADDRESS (or legacy POOL_ADDRESS)"
                .to_string(),
        ));
    }
    if config.rpc_endpoint.is_none() && config.ton_rpc_source != TonRpcSource::Adnl {
        return Err(CoreError::Config(
            "LIQUIDATOR_DRY_RUN=false requires RPC_ENDPOINT".to_string(),
        ));
    }
    let derived_wallet_for_check = if config.wallet_address.is_none()
        && (config.wallet_seed_file.is_some() || config.wallet_seed_env.is_some())
    {
        Some(
            build_wallet_signer_from_sources(
                config.wallet_seed_file.as_deref(),
                config.wallet_seed_env.as_deref(),
                config.wallet_subwallet_id,
            )?
            .ok_or_else(|| {
                CoreError::Config(
                    "LIQUIDATOR_DRY_RUN=false requires a valid WalletV4R2 seed".to_string(),
                )
            })?
            .address(),
        )
    } else {
        None
    };
    let Some(wallet) = config.wallet_address.or(derived_wallet_for_check) else {
        return Err(CoreError::Config(
            "LIQUIDATOR_DRY_RUN=false requires LIQUIDATOR_WALLET_ADDRESS (Basechain sender/response destination)"
                .to_string(),
        ));
    };
    if !wallet.is_basechain() {
        return Err(CoreError::Config(
            "LIQUIDATOR_WALLET_ADDRESS must be Basechain (wc=0)".to_string(),
        ));
    }
    let mut required_markets: BTreeSet<u16> = if config.protocol_registry_address.is_some() {
        [0u16, 1, 2].into_iter().collect()
    } else {
        markets.iter().map(|(market_id, _)| *market_id).collect()
    };
    if config.protocol_registry_address.is_some() {
        for (market_id, _) in &markets {
            required_markets.insert(*market_id);
        }
    }
    // M2: validate wallet-only optional markets (including registry-discovered
    // market 3 configured explicitly via LIQUIDATOR_JETTON_WALLET_MARKET_3).
    for &market_id in &config.explicit_jetton_wallet_markets {
        if (market_id as usize) < MAX_MARKET_COUNT {
            required_markets.insert(market_id);
        }
    }
    for market_id in required_markets {
        let idx = market_id as usize;
        let Some(jw) = config.jetton_wallet_addresses.get(idx).copied().flatten() else {
            return Err(CoreError::Config(format!(
                "LIQUIDATOR_DRY_RUN=false requires LIQUIDATOR_JETTON_WALLET_ADDRESS or LIQUIDATOR_JETTON_WALLET_MARKET_{market_id} for configured market {market_id}"
            )));
        };
        if !jw.is_basechain() {
            return Err(CoreError::Config(format!(
                "liquidator jetton wallet for market {market_id} must be Basechain (wc=0)"
            )));
        }
    }
    let has_wallet_seed =
        config.wallet_seed_file.is_some() || config.wallet_seed_env.is_some();
    if config.wallet_seed_file.is_some() && config.wallet_seed_env.is_some() {
        return Err(CoreError::Config(
            "LIQUIDATOR_WALLET_SEED_FILE and LIQUIDATOR_WALLET_SEED_ENV are mutually exclusive; configure exactly one built-in wallet seed source"
                .to_string(),
        ));
    }
    match (&config.signer_hook_path, has_wallet_seed) {
        (Some(_), true) => {
            return Err(CoreError::Config(
                "LIQUIDATOR_SIGNER_HOOK_PATH conflicts with built-in WalletV4R2 seed configuration (LIQUIDATOR_WALLET_SEED_FILE / LIQUIDATOR_WALLET_SEED_ENV); configure exactly one signer backend"
                    .to_string(),
            ));
        }
        (None, false) => {
            return Err(CoreError::Config(
                "LIQUIDATOR_DRY_RUN=false requires exactly one signer backend: LIQUIDATOR_SIGNER_HOOK_PATH or a built-in WalletV4R2 seed (LIQUIDATOR_WALLET_SEED_FILE / LIQUIDATOR_WALLET_SEED_ENV)"
                    .to_string(),
            ));
        }
        _ => {}
    }
    if let Some(hook) = &config.signer_hook_path {
        validate_signer_hook_file(hook)?;
    }
    if has_wallet_seed {
        let derived = build_wallet_signer_from_sources(
            config.wallet_seed_file.as_deref(),
            config.wallet_seed_env.as_deref(),
            config.wallet_subwallet_id,
        )?
        .ok_or_else(|| {
            CoreError::Config(
                "LIQUIDATOR_DRY_RUN=false requires a valid WalletV4R2 seed".to_string(),
            )
        })?;
        if derived.address() != wallet {
            return Err(CoreError::Config(format!(
                "LIQUIDATOR_WALLET_ADDRESS {} does not match the address derived from the configured WalletV4R2 seed {}",
                wallet,
                derived.address()
            )));
        }
    }
    let Some(oracle_bundle_path) = &config.oracle_bundle_path else {
        return Err(CoreError::Config(
            "LIQUIDATOR_DRY_RUN=false requires ORACLE_BUNDLE_PATH (or ORACLE_CHECKPOINT_PATH) pointing to a readable oracle bundle/checkpoint file"
                .to_string(),
        ));
    };
    let _feeds = load_feed_snapshots_from_file(oracle_bundle_path).map_err(|err| {
        CoreError::Config(format!(
            "ORACLE_BUNDLE_PATH {} is not a readable valid oracle bundle/checkpoint: {}",
            oracle_bundle_path.display(),
            truncate_chars(&err.to_string(), 200)
        ))
    })?;
    validate_liquidator_forward_ton_amount(config.forward_ton_amount)?;
    Ok(())
}

pub fn load_liquidator_config(env: &EnvMap) -> CoreResult<LiquidatorConfig> {
    let checkpoint_path = PathBuf::from(parse_checkpoint_path_env(
        env,
        "./data/liquidator-state.json",
    )?);
    let healthcheck_path = parse_healthcheck_path_env(env)?.map(PathBuf::from);
    let poll_interval_ms = parse_poll_interval(
        env,
        "LIQUIDATOR_POLL_INTERVAL_MS",
        "POLL_INTERVAL_MS",
        15_000,
    )?;
    let max_consecutive_errors = parse_u64_env(env, "MAX_CONSECUTIVE_ERRORS", 10, 1, 1_000)? as u32;
    let cooldown_sec = parse_u64_env(env, "POLICY_COOLDOWN_SEC", 30, 0, 86_400)?;
    let min_margin_usd_wad = parse_wad_decimal_env(env, "POLICY_MIN_MARGIN_USD", "1.0", false)?;
    let max_global_tx_per_minute =
        parse_u64_env(env, "POLICY_MAX_GLOBAL_TX_PER_MINUTE", 20, 1, 1_000)? as usize;
    let in_flight_ttl_sec = parse_u64_env(env, "POLICY_IN_FLIGHT_TTL_SEC", 180, 1, 86_400)?;
    let default_attempt_ttl = 3_600u64.max(cooldown_sec);
    let last_attempt_ttl_sec = parse_u64_env(
        env,
        "POLICY_LAST_ATTEMPT_TTL_SEC",
        default_attempt_ttl,
        cooldown_sec.max(1),
        86_400 * 30,
    )?;
    let max_entries = parse_u64_env(env, "POLICY_MAX_ENTRIES", 4096, 1, 1_000_000)? as usize;
    let max_oracle_age_sec = parse_u64_env(env, "MAX_ORACLE_AGE_SEC", 120, 1, 86_400)?;
    let max_relative_spread_wad =
        parse_wad_decimal_env(env, "POLICY_MAX_RELATIVE_SPREAD", "0.05", false)?;
    let gas_cost_usd_wad = parse_wad_decimal_env(env, "POLICY_GAS_COST_USD", "0.05", true)?;
    let min_gas_reserve_nano = parse_ton_to_nano_env(env, "MIN_GAS_RESERVE_TON", "0.5")?;
    let dry_run = parse_boolean_env(env, "LIQUIDATOR_DRY_RUN", true)?;
    let allow_zombie_cleanup =
        parse_boolean_env(env, "LIQUIDATOR_ALLOW_ZOMBIE_CLEANUP", false)?;
    let forward_ton_amount =
        parse_ton_to_nano_env(env, "LIQUIDATOR_FORWARD_TON_AMOUNT_TON", "0.25")?;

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

    let rpc_raw = env
        .get("RPC_ENDPOINT")
        .map(|s| s.trim().to_string())
        .unwrap_or_default();
    let market_names: Vec<String> = (0..MAX_MARKET_COUNT)
        .map(|i| format!("POOL_ADDRESS_MARKET_{i}"))
        .collect();
    let market_values: Vec<String> = market_names
        .iter()
        .map(|n| {
            env.get(n)
                .map(|s| s.trim().to_string())
                .unwrap_or_default()
        })
        .collect();
    let any_market = market_values.iter().any(|v| !v.is_empty());
    let core_market = (0..3).all(|i| !market_values[i].is_empty());
    if any_market && !core_market {
        return Err(CoreError::Config(
            "POOL_ADDRESS_MARKET_0, POOL_ADDRESS_MARKET_1 and POOL_ADDRESS_MARKET_2 must all be set"
                .to_string(),
        ));
    }
    let legacy_pool_raw = env
        .get("POOL_ADDRESS")
        .map(|s| s.trim().to_string())
        .unwrap_or_default();
    let protocol_registry_address = optional_basechain_env_alias(
        env,
        &["PROTOCOL_REGISTRY_ADDRESS"],
        "protocol registry address",
    )?;
    let explicit_adnl = env
        .get("TON_RPC_SOURCE")
        .map(|s| s.trim().eq_ignore_ascii_case("adnl"))
        .unwrap_or(false);
    let has_any_pool = any_market || !legacy_pool_raw.is_empty() || protocol_registry_address.is_some();
    if rpc_raw.is_empty() != !has_any_pool && !(explicit_adnl && rpc_raw.is_empty()) {
        return Err(CoreError::Config(
            "RPC_ENDPOINT and pool address(es) or PROTOCOL_REGISTRY_ADDRESS must both be set (or both unset)".to_string(),
        ));
    }
    let parsed_rpc_env = parse_daemon_rpc_env(env, None)?;
    let rpc_endpoint = parsed_rpc_env.rpc_endpoint.clone();
    let mut market_pool_addresses: Vec<Option<TonAddress>> = vec![None; MAX_MARKET_COUNT];
    let mut pool_address: Option<TonAddress> = None;
    if any_market {
        for (i, raw) in market_values.iter().enumerate() {
            if raw.is_empty() {
                continue;
            }
            let addr = TonAddress::parse_basechain(raw).map_err(|e| {
                CoreError::Config(format!("Environment variable {}: {e}", market_names[i]))
            })?;
            market_pool_addresses[i] = Some(addr);
        }
        pool_address = market_pool_addresses[0];
        if !legacy_pool_raw.is_empty() {
            let legacy = TonAddress::parse_basechain(&legacy_pool_raw)?;
            if Some(legacy) != pool_address {
                return Err(CoreError::Config(
                    "POOL_ADDRESS conflicts with POOL_ADDRESS_MARKET_0".to_string(),
                ));
            }
        }
    } else if !legacy_pool_raw.is_empty() {
        let addr = TonAddress::parse_basechain(&legacy_pool_raw)?;
        pool_address = Some(addr);
        market_pool_addresses[0] = Some(addr);
    }
    let rpc_api_key = parsed_rpc_env.rpc_api_key.clone();
    let rpc_fallback_endpoints = parsed_rpc_env.rpc_fallback_endpoints.clone();
    let rpc_stack_cfg = parsed_rpc_env.stack_config;

    let watchlist_path = optional_path_env_alias(
        env,
        &["LIQUIDATOR_WATCHLIST_PATH"],
        "LIQUIDATOR_WATCHLIST_PATH",
    )?;
    let oracle_bundle_path = optional_path_env_alias(
        env,
        &["ORACLE_BUNDLE_PATH", "ORACLE_CHECKPOINT_PATH"],
        "ORACLE_BUNDLE_PATH",
    )?;
    let mut wallet_address = optional_basechain_env_alias(
        env,
        &["LIQUIDATOR_WALLET_ADDRESS", "LIQUIDATOR_SENDER_ADDRESS"],
        "liquidator sender wallet",
    )?;
    let generic_jetton_wallet = optional_basechain_env_alias(
        env,
        &["LIQUIDATOR_JETTON_WALLET_ADDRESS"],
        "liquidator loan jetton wallet",
    )?;
    let mut jetton_wallet_addresses: Vec<Option<TonAddress>> = vec![None; MAX_MARKET_COUNT];
    let mut explicit_jetton_wallet_markets: BTreeSet<u16> = BTreeSet::new();
    for (i, slot) in jetton_wallet_addresses.iter_mut().enumerate() {
        let name = format!("LIQUIDATOR_JETTON_WALLET_MARKET_{i}");
        let per_market = optional_basechain_env_alias(
            env,
            &[name.as_str()],
            "liquidator loan jetton wallet",
        )?;
        if per_market.is_some() {
            explicit_jetton_wallet_markets.insert(i as u16);
        }
        *slot = per_market.or(generic_jetton_wallet);
    }
    let signer_hook_path = optional_path_env_alias(
        env,
        &["LIQUIDATOR_SIGNER_HOOK_PATH", "LIQUIDATOR_SIGNER_HOOK"],
        "LIQUIDATOR_SIGNER_HOOK_PATH",
    )?;
    let signer_hook_timeout_ms = parse_u64_env(
        env,
        "LIQUIDATOR_SIGNER_HOOK_TIMEOUT_MS",
        DEFAULT_SIGNER_HOOK_TIMEOUT_MS,
        100,
        MAX_SIGNER_HOOK_TIMEOUT_MS,
    )?;
    let wallet_seed_file = optional_path_env_alias(
        env,
        &["LIQUIDATOR_WALLET_SEED_FILE"],
        "LIQUIDATOR_WALLET_SEED_FILE",
    )?;
    let wallet_seed_env = resolve_wallet_seed_env(env, "LIQUIDATOR_WALLET_SEED_ENV")?;
    let wallet_subwallet_id = parse_u64_env(
        env,
        "LIQUIDATOR_WALLET_SUBWALLET_ID",
        u64::from(WALLET_V4R2_DEFAULT_SUBWALLET_ID),
        0,
        u64::from(u32::MAX),
    )? as u32;
    if wallet_seed_file.is_some() && wallet_seed_env.is_some() {
        return Err(CoreError::Config(
            "LIQUIDATOR_WALLET_SEED_FILE and LIQUIDATOR_WALLET_SEED_ENV are mutually exclusive; configure exactly one built-in wallet seed source"
                .to_string(),
        ));
    }
    let has_wallet_seed = wallet_seed_file.is_some() || wallet_seed_env.is_some();
    if has_wallet_seed && signer_hook_path.is_some() {
        return Err(CoreError::Config(
            "LIQUIDATOR_SIGNER_HOOK_PATH conflicts with built-in WalletV4R2 seed configuration (LIQUIDATOR_WALLET_SEED_FILE / LIQUIDATOR_WALLET_SEED_ENV); configure exactly one signer backend"
                .to_string(),
        ));
    }
    if let Some(signer) = build_wallet_signer_from_sources(
        wallet_seed_file.as_deref(),
        wallet_seed_env.as_deref(),
        wallet_subwallet_id,
    )? {
        let derived = signer.address();
        if let Some(configured) = wallet_address {
            if configured != derived {
                return Err(CoreError::Config(format!(
                    "LIQUIDATOR_WALLET_ADDRESS {} does not match the address derived from the configured WalletV4R2 seed {}",
                    configured, derived
                )));
            }
        } else {
            wallet_address = Some(derived);
        }
    }
    let min_refund_sweep_units = parse_non_negative_bigint_env(
        env,
        "LIQUIDATOR_MIN_REFUND_SWEEP_UNITS",
        DEFAULT_MIN_REFUND_SWEEP_UNITS,
    )?;
    if min_refund_sweep_units == 0 {
        return Err(CoreError::Config(
            "LIQUIDATOR_MIN_REFUND_SWEEP_UNITS must be >= 1".to_string(),
        ));
    }

    aegis_core::alerts::validate_alert_env(env)?;
    let _ = parse_integer_env(env, "ALERT_COOLDOWN_SEC", 300, 0, 86_400)?;
    let _ = optional_env(env, "CHECKPOINT_PATH", "./data/liquidator-state.json")?;

    let config = LiquidatorConfig {
        checkpoint_path,
        poll_interval_ms,
        max_consecutive_errors,
        healthcheck_path,
        cooldown_sec,
        min_margin_usd_wad,
        max_global_tx_per_minute,
        in_flight_ttl_sec,
        last_attempt_ttl_sec,
        max_entries,
        max_oracle_age_sec,
        max_relative_spread_wad,
        gas_cost_usd_wad,
        min_gas_reserve_nano,
        rpc_endpoint,
        rpc_api_key,
        ton_rpc_source: rpc_stack_cfg.source,
        ton_network: rpc_stack_cfg.network,
        rpc_fallback_endpoints,
        ton_liteserver_config_path: rpc_stack_cfg.liteserver_config_path,
        ton_adnl_max_connections: rpc_stack_cfg.adnl_max_connections,
        ton_adnl_timeout_ms: rpc_stack_cfg.adnl_timeout_ms,
        pool_address,
        market_pool_addresses,
        watchlist_path,
        oracle_bundle_path,
        dry_run,
        allow_zombie_cleanup,
        wallet_address,
        jetton_wallet_addresses,
        explicit_jetton_wallet_markets,
        signer_hook_path,
        signer_hook_timeout_ms,
        wallet_seed_file,
        wallet_seed_env,
        wallet_subwallet_id,
        forward_ton_amount,
        min_refund_sweep_units,
        protocol_registry_address,
        discovery_config,
    };
    validate_liquidator_forward_ton_amount(config.forward_ton_amount)?;
    validate_live_liquidator_config(&config)?;
    Ok(config)
}

// ============================================================================
// SUBOP_LIQUIDATE payload builder
// ============================================================================

/// Builds the exact TEP-74 `SUBOP_LIQUIDATE` forward payload for a liquidation
/// using the dual oracle proof cells. Enforces Basechain target owner (T-08).
pub fn build_subop_liquidate_payload(
    owner: &str,
    op_id: u64,
    min_seize: u128,
    col_proof: &OracleProof,
    loan_proof: &OracleProof,
) -> CoreResult<Cell> {
    let target = TonAddress::parse_basechain(owner)?;
    let dual = pack_dual_oracle_proof_cell(col_proof, loan_proof)?;
    build_liquidate_forward_payload(op_id, &target, min_seize, &dual)
}

/// Builds a liquidation payload from a scanned opportunity, enforcing the
/// H-8 seizure cap (`seize_shares <= actual_col_shares`) and refusing
/// non-liquidatable opportunities.
pub fn build_liquidation_payload_for_opportunity(
    opportunity: &ScannedOpportunity,
    op_id: u64,
    min_seize: u128,
    col_proof: &OracleProof,
    loan_proof: &OracleProof,
) -> CoreResult<Cell> {
    if !opportunity.is_liquidatable {
        return Err(CoreError::invalid(
            "position is not liquidatable in scanned opportunity",
        ));
    }
    if opportunity.seize_shares > opportunity.actual_col_shares {
        return Err(CoreError::Protocol(
            "seize shares exceed actual colShares (H-8 cap violation)".to_string(),
        ));
    }
    build_subop_liquidate_payload(&opportunity.owner, op_id, min_seize, col_proof, loan_proof)
}

// ============================================================================
// Providers and broadcasters
// ============================================================================

#[async_trait]
pub trait LiquidationOpportunityProvider: Send + Sync {
    async fn list_candidates(&self, now_ts: u64) -> CoreResult<Vec<LiquidationCandidate>>;
    async fn get_operational_snapshot(
        &self,
        _now_ts: u64,
    ) -> CoreResult<Option<OperationalSnapshot>> {
        Ok(None)
    }

    /// Restores persisted discovery cursors/positions from the atomic daemon
    /// checkpoint (providers without discovery keep the default no-op).
    async fn restore_discovery_state(&self, _state: DiscoveryState) -> CoreResult<()> {
        Ok(())
    }

    /// Exports the latest discovery state to be saved atomically with policy
    /// state in the liquidator checkpoint.
    async fn export_discovery_state(&self) -> CoreResult<Option<DiscoveryState>> {
        Ok(None)
    }
}

/// Serializable per-pool refund sweep backoff state persisted in the
/// liquidator checkpoint so sweep cooldown/backoff survives daemon restarts.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RefundSweepBackoffSnapshot {
    #[serde(default)]
    pub failures: u32,
    #[serde(default)]
    pub next_allowed_ts: u64,
}

#[async_trait]
pub trait LiquidationBroadcaster: Send + Sync {
    async fn broadcast(
        &self,
        candidate: &LiquidationCandidate,
        decision: &PolicyDecision,
    ) -> CoreResult<()>;

    /// True only when the most recent `broadcast()` error was a definitive
    /// pre-broadcast rejection (nothing signed/sent), so the daemon may safely
    /// release its write-ahead in-flight reservation. Defaults to false
    /// (ambiguous -> keep in-flight) for custom/mock broadcasters.
    fn last_broadcast_error_pre_broadcast(&self) -> bool {
        false
    }

    /// Automatic claim-refund sweep (`OP_POOL_CLAIM_REFUND`) for pull-claimable
    /// `refundC`/`refundL` balances accrued by this broadcaster. Returns the
    /// number of claims submitted; dry-run broadcasters default to 0.
    async fn sweep_refunds(&self, _now_ts: u64) -> CoreResult<u64> {
        Ok(0)
    }

    /// Exports per-pool refund sweep backoff state for checkpoint persistence.
    fn export_sweep_state(&self) -> BTreeMap<String, RefundSweepBackoffSnapshot> {
        BTreeMap::new()
    }

    /// Restores per-pool refund sweep backoff state once on daemon startup.
    fn restore_sweep_state(
        &self,
        _state: BTreeMap<String, RefundSweepBackoffSnapshot>,
    ) -> CoreResult<()> {
        Ok(())
    }
}

pub struct EmptyProvider;

#[async_trait]
impl LiquidationOpportunityProvider for EmptyProvider {
    async fn list_candidates(&self, _now_ts: u64) -> CoreResult<Vec<LiquidationCandidate>> {
        Ok(Vec::new())
    }
}

pub struct DryRunBroadcaster;

#[async_trait]
impl LiquidationBroadcaster for DryRunBroadcaster {
    async fn broadcast(
        &self,
        candidate: &LiquidationCandidate,
        decision: &PolicyDecision,
    ) -> CoreResult<()> {
        log_info(
            "aegis-liquidator",
            &format!(
                "dry-run liquidation market={} owner={} netProfitWad={}",
                candidate.market_id, candidate.owner, decision.net_profit_usd_wad
            ),
        );
        Ok(())
    }
}

/// Complete unsigned TEP-74 liquidation transfer plan handed to the signer
/// hook. The hook wraps `body` (addressed to `jetton_wallet`) into a signed
/// external-in message BOC ready for `/sendBoc` or `/api/v3/message`.
#[derive(Clone, Debug)]
pub struct LiquidationTxRequest {
    pub market_id: u16,
    pub owner: String,
    pub target_owner: TonAddress,
    pub pool_address: TonAddress,
    pub jetton_wallet: TonAddress,
    pub response_destination: TonAddress,
    pub op_id: u64,
    pub amount: u128,
    pub forward_ton_amount: u128,
    /// Total TON value attached to the outer Wallet v4r2 -> jetton wallet
    /// transfer: `forward_ton_amount + JETTON_TRANSFER_OUTER_GAS_OVERHEAD_NANO`.
    pub outer_ton_amount_nano: u128,
    pub min_seize: u128,
    pub body: Cell,
}

/// Complete unsigned direct Pool claim-refund plan handed to the signer hook.
#[derive(Clone, Debug)]
pub struct RefundClaimTxRequest {
    pub market_id: u16,
    pub pool_address: TonAddress,
    pub owner_hash: [u8; 32],
    pub op_id: u64,
    pub is_col: bool,
    pub amount: u128,
    /// TON value attached to the direct `OP_POOL_CLAIM_REFUND` internal
    /// message (must be >= on-chain floor + margin; default 0.12 TON).
    pub value_nano: u128,
    pub body: Cell,
}

#[async_trait]
pub trait BocSigner: Send + Sync {
    async fn sign_transfer(&self, request: &LiquidationTxRequest) -> CoreResult<Vec<u8>>;

    /// Wraps a direct `OP_POOL_CLAIM_REFUND` internal message to the Pool in a
    /// signed external-in wallet transaction BOC.
    async fn sign_claim_refund(&self, request: &RefundClaimTxRequest) -> CoreResult<Vec<u8>> {
        let _ = request;
        Err(CoreError::Protocol(
            "configured signer hook does not support OP_POOL_CLAIM_REFUND".to_string(),
        ))
    }

    /// Drops any locally cached monotonic wallet seqno hint so the next
    /// signature re-synchronizes from the on-chain `seqno` getter. Default
    /// no-op for stateless external hooks.
    fn reset_seqno(&self) {}

    /// Expected wallet subwallet id when the signer owns a built-in Wallet
    /// v4r2 key; `None` for external hooks whose wallet policy is unknown.
    fn expected_subwallet_id(&self) -> Option<u32> {
        None
    }
}

/// Production signer hook backed by an operator-supplied executable (e.g. a
/// KMS/HSM wrapper). The hook receives the JSON request on stdin and must
/// print `{"boc":"<base64 BOC>"}` (or a bare base64/hex BOC) on stdout.
pub struct CommandBocSigner {
    program: PathBuf,
    timeout_ms: u64,
}

impl std::fmt::Debug for CommandBocSigner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CommandBocSigner")
            .field("program", &self.program)
            .field("timeout_ms", &self.timeout_ms)
            .finish()
    }
}

impl CommandBocSigner {
    pub fn new(program: PathBuf) -> CoreResult<Self> {
        validate_signer_hook_file(&program)?;
        Ok(Self {
            program,
            timeout_ms: DEFAULT_SIGNER_HOOK_TIMEOUT_MS,
        })
    }

    pub fn with_timeout_ms(mut self, timeout_ms: u64) -> CoreResult<Self> {
        if !(100..=MAX_SIGNER_HOOK_TIMEOUT_MS).contains(&timeout_ms) {
            return Err(CoreError::Config(format!(
                "LIQUIDATOR_SIGNER_HOOK_TIMEOUT_MS must be in [100, {MAX_SIGNER_HOOK_TIMEOUT_MS}]"
            )));
        }
        self.timeout_ms = timeout_ms;
        Ok(self)
    }
}

fn decode_boc_output(raw: &str) -> CoreResult<Vec<u8>> {
    use base64::Engine;
    let text = raw.trim();
    if text.is_empty() {
        return Err(CoreError::Protocol(
            "signer hook produced empty output".to_string(),
        ));
    }
    let token = if text.starts_with('{') {
        let value: serde_json::Value = serde_json::from_str(text)
            .map_err(|_| CoreError::Protocol("signer hook returned malformed JSON".to_string()))?;
        value
            .get("boc")
            .or_else(|| value.get("boc_base64"))
            .or_else(|| value.get("signed_boc"))
            .and_then(|v| v.as_str())
            .ok_or_else(|| CoreError::Protocol("signer hook JSON missing boc".to_string()))?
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
        .map_err(|_| CoreError::Protocol("signer hook output is not base64/hex".to_string()))?;
    if bytes.len() < 4 || bytes[..4] != [0xb5, 0xee, 0x9c, 0x72] {
        return Err(CoreError::Protocol(
            "signer hook output is not a valid BOC".to_string(),
        ));
    }
    if bytes.len() > 4_000_000 {
        return Err(CoreError::Protocol(
            "signer hook output BOC exceeds max 4 MiB".to_string(),
        ));
    }
    Ok(bytes)
}

#[async_trait]
impl BocSigner for CommandBocSigner {
    async fn sign_transfer(&self, request: &LiquidationTxRequest) -> CoreResult<Vec<u8>> {
        use base64::Engine;
        let body_boc = request.body.to_boc();
        let payload = serde_json::json!({
            "marketId": request.market_id,
            "owner": request.owner,
            "targetOwner": request.target_owner.to_raw_string(),
            "poolAddress": request.pool_address.to_raw_string(),
            "jettonWallet": request.jetton_wallet.to_raw_string(),
            "responseDestination": request.response_destination.to_raw_string(),
            "opId": request.op_id,
            "amount": request.amount.to_string(),
            "forwardTonAmount": request.forward_ton_amount.to_string(),
            "outerTonAmountNano": request.outer_ton_amount_nano.to_string(),
            "minSeize": request.min_seize.to_string(),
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
        .map_err(|e| CoreError::Io(format!("signer hook join error: {e}")))??;
        if output.timed_out {
            return Err(CoreError::Protocol(format!(
                "signer hook timed out after {timeout_ms} ms"
            )));
        }
        if !output.status_success {
            return Err(CoreError::Protocol(format!(
                "signer hook exited with status {:?} (stderr capped at {} bytes)",
                output.status_code,
                output.stderr.len()
            )));
        }
        if output.stdout_truncated || output.stdout.len() > MAX_SIGNER_HOOK_STDOUT_BYTES {
            return Err(CoreError::Protocol(
                "signer hook stdout exceeds max 4 MiB".to_string(),
            ));
        }
        let text = String::from_utf8_lossy(&output.stdout);
        decode_boc_output(&text)
    }

    async fn sign_claim_refund(&self, request: &RefundClaimTxRequest) -> CoreResult<Vec<u8>> {
        use base64::Engine;
        validate_refund_claim_value_nano(request.value_nano)?;
        let body_boc = request.body.to_boc();
        let payload = serde_json::json!({
            "action": "OP_POOL_CLAIM_REFUND",
            "marketId": request.market_id,
            "poolAddress": request.pool_address.to_raw_string(),
            "destination": request.pool_address.to_raw_string(),
            "ownerHash": hex::encode(request.owner_hash),
            "opId": request.op_id,
            "isCol": request.is_col,
            "amount": request.amount.to_string(),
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
        .map_err(|e| CoreError::Io(format!("signer hook join error: {e}")))??;
        if output.timed_out {
            return Err(CoreError::Protocol(format!(
                "signer hook timed out after {timeout_ms} ms"
            )));
        }
        if !output.status_success {
            return Err(CoreError::Protocol(format!(
                "signer hook exited with status {:?} (stderr capped at {} bytes)",
                output.status_code,
                output.stderr.len()
            )));
        }
        if output.stdout_truncated || output.stdout.len() > MAX_SIGNER_HOOK_STDOUT_BYTES {
            return Err(CoreError::Protocol(
                "signer hook stdout exceeds max 4 MiB".to_string(),
            ));
        }
        let text = String::from_utf8_lossy(&output.stdout);
        decode_boc_output(&text)
    }
}

/// Built-in pure-Rust Wallet v4r2 signer for liquidations and refund claims.
/// Fetches the live wallet `seqno` before every signature, applies a monotonic
/// local `next_seqno` floor across multi-send cycles (so consecutive sends
/// before RPC reflects the previous broadcast stay strictly monotonic), and
/// builds a signed external-in transfer BOC (send_mode=3, valid_until=now+60,
/// state_init only on effective seqno == 0).
pub struct WalletV4R2BocSigner {
    signer: WalletV4R2Signer,
    transport: Arc<dyn TonRpcTransport>,
    next_seqno: Mutex<Option<u32>>,
}

impl std::fmt::Debug for WalletV4R2BocSigner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WalletV4R2BocSigner")
            .field("address", &self.signer.address().to_raw_string())
            .field("subwallet_id", &self.signer.subwallet_id())
            .finish()
    }
}

impl WalletV4R2BocSigner {
    pub fn new(signer: WalletV4R2Signer, transport: Arc<dyn TonRpcTransport>) -> Self {
        Self {
            signer,
            transport,
            next_seqno: Mutex::new(None),
        }
    }

    pub fn from_config(
        config: &LiquidatorConfig,
        transport: Arc<dyn TonRpcTransport>,
    ) -> CoreResult<Self> {
        let signer = build_wallet_signer_from_sources(
            config.wallet_seed_file.as_deref(),
            config.wallet_seed_env.as_deref(),
            config.wallet_subwallet_id,
        )?
        .ok_or_else(|| {
            CoreError::Config(
                "built-in WalletV4R2 signer requires LIQUIDATOR_WALLET_SEED_FILE or LIQUIDATOR_WALLET_SEED_ENV"
                    .to_string(),
            )
        })?;
        Ok(Self::new(signer, transport))
    }

    pub fn from_seed(
        seed: impl AsRef<[u8]>,
        subwallet_id: u32,
        transport: Arc<dyn TonRpcTransport>,
    ) -> CoreResult<Self> {
        let signer = WalletV4R2Signer::from_seed_with_subwallet_id(seed, subwallet_id)?;
        Ok(Self::new(signer, transport))
    }

    pub fn wallet_address(&self) -> TonAddress {
        self.signer.address()
    }

    fn valid_until_now() -> u32 {
        let now = system_now_sec();
        now.saturating_add(60).min(u64::from(u32::MAX)) as u32
    }

    async fn next_effective_seqno(&self) -> CoreResult<u32> {
        let rpc_seqno = fetch_wallet_seqno(self.transport.as_ref(), &self.signer.address()).await?;
        let mut cached = self.next_seqno.lock().unwrap_or_else(|e| e.into_inner());
        let effective = match *cached {
            Some(n) if n > rpc_seqno => n,
            _ => rpc_seqno,
        };
        let next = effective.checked_add(1).ok_or_else(|| {
            CoreError::Protocol(format!(
                "wallet seqno overflow: cannot sign with seqno {effective}"
            ))
        })?;
        *cached = Some(next);
        Ok(effective)
    }

    fn sign_transfer_with_seqno(
        &self,
        dest: &TonAddress,
        amount_nano: u128,
        body: Cell,
        seqno: u32,
    ) -> CoreResult<Vec<u8>> {
        self.signer.build_signed_v4r2_transfer_boc(
            dest,
            amount_nano,
            body,
            seqno,
            Self::valid_until_now(),
            3,
            seqno == 0,
        )
    }
}

#[async_trait]
impl BocSigner for WalletV4R2BocSigner {
    async fn sign_transfer(&self, request: &LiquidationTxRequest) -> CoreResult<Vec<u8>> {
        let seqno = self.next_effective_seqno().await?;
        let built = self.sign_transfer_with_seqno(
            &request.jetton_wallet,
            request.outer_ton_amount_nano,
            request.body.clone(),
            seqno,
        );
        if built.is_err() {
            self.reset_seqno();
        }
        built
    }

    async fn sign_claim_refund(&self, request: &RefundClaimTxRequest) -> CoreResult<Vec<u8>> {
        validate_refund_claim_value_nano(request.value_nano)?;
        let seqno = self.next_effective_seqno().await?;
        let built = self.sign_transfer_with_seqno(
            &request.pool_address,
            request.value_nano,
            request.body.clone(),
            seqno,
        );
        if built.is_err() {
            self.reset_seqno();
        }
        built
    }

    fn reset_seqno(&self) {
        *self.next_seqno.lock().unwrap_or_else(|e| e.into_inner()) = None;
    }

    fn expected_subwallet_id(&self) -> Option<u32> {
        Some(self.signer.subwallet_id())
    }
}

#[derive(Clone, Debug)]
pub struct LiveMarketBinding {
    pub pool_address: TonAddress,
    pub jetton_wallet: TonAddress,
}

/// Real multi-market broadcaster: builds the full TEP-74 `OP_JETTON_TRANSFER`
/// carrying `SUBOP_LIQUIDATE` + dual Merkle proofs, runs strict pre-flight
/// checks and submits the signer-wrapped BOC through `TonRpcTransport::send_boc`
/// (Toncenter v2 `/sendBoc` / v3 `/api/v3/message`).
pub struct LiveTonBroadcaster {
    transport: Arc<dyn TonRpcTransport>,
    signer: Arc<dyn BocSigner>,
    wallet_address: TonAddress,
    markets: BTreeMap<(u16, String), LiveMarketBinding>,
    jetton_wallets: BTreeMap<u16, TonAddress>,
    configured_markets: BTreeSet<u16>,
    /// Explicitly configured optional markets (3..=31) resolved through the
    /// ProtocolRegistry in addition to canonical 0..=2 (M1).
    optional_market_ids: BTreeSet<u16>,
    registry_client: Option<ProtocolRegistryClient>,
    feed_provider: Arc<dyn OracleFeedProvider>,
    forward_ton_amount: u128,
    min_gas_reserve_nano: u128,
    refund_claim_value_nano: u128,
    min_refund_sweep_units: u128,
    fee_margin_nano: u128,
    sweep_cooldown_sec: u64,
    sweep_max_backoff_sec: u64,
    sweep_state: Mutex<BTreeMap<String, RefundSweepBackoffSnapshot>>,
    op_id_next: AtomicU64,
    allow_zombie_cleanup: bool,
    min_margin_usd_wad: u128,
    max_oracle_age_sec: u64,
    kyt_gateway: Arc<KytGateway>,
    reservation_ttl_sec: u64,
    reserved_ton: Mutex<Vec<(u64, u128)>>,
    reserved_jetton: Mutex<BTreeMap<String, Vec<(u64, u128)>>>,
    last_error_pre_broadcast: AtomicBool,
}

impl std::fmt::Debug for LiveTonBroadcaster {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LiveTonBroadcaster")
            .field("wallet_address", &self.wallet_address)
            .field("markets", &self.markets)
            .field("jetton_wallets", &self.jetton_wallets)
            .field("forward_ton_amount", &self.forward_ton_amount)
            .finish_non_exhaustive()
    }
}

impl LiveTonBroadcaster {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        transport: Arc<dyn TonRpcTransport>,
        signer: Arc<dyn BocSigner>,
        wallet_address: TonAddress,
        market_pools: Vec<(u16, TonAddress)>,
        jetton_wallets: Vec<(u16, TonAddress)>,
        feed_provider: Arc<dyn OracleFeedProvider>,
        forward_ton_amount: u128,
    ) -> CoreResult<Self> {
        Self::build_internal(
            transport,
            signer,
            wallet_address,
            market_pools,
            jetton_wallets,
            feed_provider,
            forward_ton_amount,
            None,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn new_with_registry(
        transport: Arc<dyn TonRpcTransport>,
        signer: Arc<dyn BocSigner>,
        wallet_address: TonAddress,
        registry_address: TonAddress,
        jetton_wallets: Vec<(u16, TonAddress)>,
        feed_provider: Arc<dyn OracleFeedProvider>,
        forward_ton_amount: u128,
    ) -> CoreResult<Self> {
        let registry = ProtocolRegistryClient::new(transport.clone(), registry_address)?;
        Self::build_internal(
            transport,
            signer,
            wallet_address,
            Vec::new(),
            jetton_wallets,
            feed_provider,
            forward_ton_amount,
            Some(registry),
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn build_internal(
        transport: Arc<dyn TonRpcTransport>,
        signer: Arc<dyn BocSigner>,
        wallet_address: TonAddress,
        market_pools: Vec<(u16, TonAddress)>,
        jetton_wallets: Vec<(u16, TonAddress)>,
        feed_provider: Arc<dyn OracleFeedProvider>,
        forward_ton_amount: u128,
        registry_client: Option<ProtocolRegistryClient>,
    ) -> CoreResult<Self> {
        if !wallet_address.is_basechain() {
            return Err(CoreError::Address(
                "liquidator wallet address must be Basechain (wc=0)".to_string(),
            ));
        }
        validate_liquidator_forward_ton_amount(forward_ton_amount)?;
        let registry_mode = registry_client.is_some();
        if market_pools.is_empty() && !registry_mode {
            return Err(CoreError::Config(
                "LiveTonBroadcaster requires at least one configured market pool".to_string(),
            ));
        }
        let jw_map: BTreeMap<u16, TonAddress> = jetton_wallets.into_iter().collect();
        let mut optional_market_ids: BTreeSet<u16> = market_pools
            .iter()
            .filter_map(|(market_id, _)| {
                if (3..MAX_MARKET_COUNT as u16).contains(market_id) {
                    Some(*market_id)
                } else {
                    None
                }
            })
            .collect();
        optional_market_ids
            .extend(explicit_optional_wallet_markets(|id| jw_map.get(&id).copied()));
        let mut markets = BTreeMap::new();
        let mut configured_markets = BTreeSet::new();
        let mut seen_pools = BTreeSet::new();
        for (market_id, pool_address) in market_pools {
            let Some(_) = liquidator_market_config(market_id) else {
                if market_id >= 3 {
                    log_warn(
                        "aegis-liquidator",
                        &format!(
                            "skipping pool for optional market {market_id}: no explicit risk/feed/decimals config (degraded fail-closed)"
                        ),
                    );
                    continue;
                }
                return Err(CoreError::invalid(format!(
                    "missing explicit risk/feed/decimals config for canonical market {market_id}"
                )));
            };
            if !pool_address.is_basechain() {
                return Err(CoreError::Address(format!(
                    "pool address for market {market_id} must be Basechain (wc=0)"
                )));
            }
            if !seen_pools.insert((market_id, pool_address.to_raw_string())) {
                continue;
            }
            let jetton_wallet = jw_map.get(&market_id).copied().ok_or_else(|| {
                CoreError::Config(format!(
                    "missing liquidator loan jetton wallet for market {market_id}"
                ))
            })?;
            if !jetton_wallet.is_basechain() {
                return Err(CoreError::Address(format!(
                    "liquidator jetton wallet for market {market_id} must be Basechain (wc=0)"
                )));
            }
            markets.insert(
                (market_id, pool_address.to_raw_string()),
                LiveMarketBinding {
                    pool_address,
                    jetton_wallet,
                },
            );
            configured_markets.insert(market_id);
        }
        if registry_mode {
            for market_id in 0u16..3 {
                let jetton_wallet = jw_map.get(&market_id).copied().ok_or_else(|| {
                    CoreError::Config(format!(
                        "missing liquidator loan jetton wallet for market {market_id}"
                    ))
                })?;
                if !jetton_wallet.is_basechain() {
                    return Err(CoreError::Address(format!(
                        "liquidator jetton wallet for market {market_id} must be Basechain (wc=0)"
                    )));
                }
                configured_markets.insert(market_id);
            }
            for market_id in jw_map.keys() {
                if (*market_id as usize) >= MAX_MARKET_COUNT {
                    return Err(CoreError::invalid(format!(
                        "jetton wallet configured for unsupported market {market_id}"
                    )));
                }
                // Optional markets 3..=31 configured with a wallet are valid in
                // registry auto-discovery mode.
                configured_markets.insert(*market_id);
            }
        } else {
            for market_id in jw_map.keys() {
                if (*market_id as usize) >= MAX_MARKET_COUNT {
                    return Err(CoreError::invalid(format!(
                        "jetton wallet configured for unsupported market {market_id}"
                    )));
                }
                // Optional markets >= 3 without explicit risk config are
                // fail-closed at pre-flight (never scored with Market 0 feeds);
                // keeping their wallet mapping is safe (M2).
                if *market_id < 3 && !configured_markets.contains(market_id) {
                    return Err(CoreError::invalid(format!(
                        "jetton wallet configured for unconfigured market {market_id}"
                    )));
                }
            }
        }
        let seed = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos() as u64)
            .unwrap_or(1)
            .max(1);
        Ok(Self {
            transport,
            signer,
            wallet_address,
            markets,
            jetton_wallets: jw_map,
            configured_markets,
            optional_market_ids,
            registry_client,
            feed_provider,
            forward_ton_amount,
            min_gas_reserve_nano: 0,
            refund_claim_value_nano: DEFAULT_REFUND_CLAIM_VALUE_NANO,
            min_refund_sweep_units: DEFAULT_MIN_REFUND_SWEEP_UNITS,
            fee_margin_nano: LIQUIDATOR_WALLET_FEE_MARGIN_NANO,
            sweep_cooldown_sec: DEFAULT_REFUND_SWEEP_COOLDOWN_SEC,
            sweep_max_backoff_sec: MAX_REFUND_SWEEP_BACKOFF_SEC,
            sweep_state: Mutex::new(BTreeMap::new()),
            op_id_next: AtomicU64::new(seed.max(1)),
            allow_zombie_cleanup: false,
            min_margin_usd_wad: WAD,
            max_oracle_age_sec: 120,
            kyt_gateway: Arc::new(KytGateway::offline_empty()),
            reservation_ttl_sec: DEFAULT_RESERVATION_TTL_SEC,
            reserved_ton: Mutex::new(Vec::new()),
            reserved_jetton: Mutex::new(BTreeMap::new()),
            last_error_pre_broadcast: AtomicBool::new(true),
        })
    }

    /// Explicitly opts optional market ids (3..=31) into ProtocolRegistry
    /// resolution for refund sweeps (canonical 0..=2 always resolved).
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
        for market_id in 0u16..3 {
            let jw = self.jetton_wallets.get(&market_id).copied().ok_or_else(|| {
                CoreError::Config(format!(
                    "missing liquidator loan jetton wallet for market {market_id}"
                ))
            })?;
            if !jw.is_basechain() {
                return Err(CoreError::Address(format!(
                    "liquidator jetton wallet for market {market_id} must be Basechain (wc=0)"
                )));
            }
            self.configured_markets.insert(market_id);
        }
        for (market_id, jw) in &self.jetton_wallets {
            if (*market_id as usize) >= MAX_MARKET_COUNT {
                return Err(CoreError::invalid(format!(
                    "jetton wallet configured for unsupported market {market_id}"
                )));
            }
            if !jw.is_basechain() {
                return Err(CoreError::Address(format!(
                    "liquidator jetton wallet for market {market_id} must be Basechain (wc=0)"
                )));
            }
            self.configured_markets.insert(*market_id);
        }
        Ok(self)
    }

    pub fn with_op_id_seed(mut self, seed: u64) -> Self {
        self.op_id_next = AtomicU64::new(seed.max(1));
        self
    }

    /// Sets policy parity limits used by broadcaster preflight and fresh
    /// pre-signing re-scans: explicit zombie cleanup opt-in + min profit margin.
    pub fn with_policy_limits(
        mut self,
        allow_zombie_cleanup: bool,
        min_margin_usd_wad: u128,
    ) -> Self {
        self.allow_zombie_cleanup = allow_zombie_cleanup;
        self.min_margin_usd_wad = min_margin_usd_wad;
        self
    }

    pub fn with_kyt_gateway(mut self, kyt_gateway: Arc<KytGateway>) -> Self {
        self.kyt_gateway = kyt_gateway;
        self
    }

    pub fn with_max_oracle_age_sec(mut self, max_oracle_age_sec: u64) -> Self {
        self.max_oracle_age_sec = max_oracle_age_sec.max(1);
        self
    }

    pub fn with_reservation_ttl_sec(mut self, reservation_ttl_sec: u64) -> Self {
        self.reservation_ttl_sec = reservation_ttl_sec.max(1);
        self
    }

    pub fn with_min_refund_sweep_units(mut self, min_refund_sweep_units: u128) -> Self {
        self.min_refund_sweep_units = min_refund_sweep_units.max(1);
        self
    }

    pub fn with_forward_ton_amount(mut self, amount: u128) -> CoreResult<Self> {
        validate_liquidator_forward_ton_amount(amount)?;
        self.forward_ton_amount = amount;
        Ok(self)
    }

    /// Sets the wallet minimum TON reserve enforced before signing/broadcasting.
    pub fn with_min_gas_reserve_nano(mut self, min_gas_reserve_nano: u128) -> Self {
        self.min_gas_reserve_nano = min_gas_reserve_nano;
        self
    }

    /// Sets the TON value attached to direct `OP_POOL_CLAIM_REFUND` messages.
    pub fn with_refund_claim_value_nano(mut self, value_nano: u128) -> CoreResult<Self> {
        validate_refund_claim_value_nano(value_nano)?;
        self.refund_claim_value_nano = value_nano;
        Ok(self)
    }

    /// Configures per-pool refund sweep cooldown and failure backoff bounds.
    pub fn with_refund_sweep_policy(
        mut self,
        cooldown_sec: u64,
        max_backoff_sec: u64,
    ) -> Self {
        self.sweep_cooldown_sec = cooldown_sec.max(1);
        self.sweep_max_backoff_sec = max_backoff_sec.max(self.sweep_cooldown_sec);
        self
    }

    fn sweep_pool_allowed(&self, pool_key: &str, now_ts: u64) -> bool {
        let state = self.sweep_state.lock().unwrap_or_else(|e| e.into_inner());
        state
            .get(pool_key)
            .map(|entry| now_ts >= entry.next_allowed_ts)
            .unwrap_or(true)
    }

    fn record_sweep_success(&self, pool_key: &str, now_ts: u64) {
        let mut state = self.sweep_state.lock().unwrap_or_else(|e| e.into_inner());
        state.insert(
            pool_key.to_string(),
            RefundSweepBackoffSnapshot {
                failures: 0,
                next_allowed_ts: now_ts.saturating_add(self.sweep_cooldown_sec),
            },
        );
    }

    fn record_sweep_failure(&self, pool_key: &str, now_ts: u64) {
        let mut state = self.sweep_state.lock().unwrap_or_else(|e| e.into_inner());
        let failures = state
            .get(pool_key)
            .map(|entry| entry.failures.saturating_add(1))
            .unwrap_or(1);
        let shift = failures.saturating_sub(1).min(20);
        let delay = self
            .sweep_cooldown_sec
            .saturating_mul(1u64 << shift)
            .min(self.sweep_max_backoff_sec);
        state.insert(
            pool_key.to_string(),
            RefundSweepBackoffSnapshot {
                failures,
                next_allowed_ts: now_ts.saturating_add(delay),
            },
        );
    }

    fn prune_reserved_ton(&self, now_ts: u64) {
        let mut reserved = self.reserved_ton.lock().unwrap_or_else(|e| e.into_inner());
        reserved.retain(|(expires_at, _)| *expires_at > now_ts);
    }

    fn total_reserved_ton(&self, now_ts: u64) -> u128 {
        self.prune_reserved_ton(now_ts);
        let reserved = self.reserved_ton.lock().unwrap_or_else(|e| e.into_inner());
        reserved
            .iter()
            .fold(0u128, |acc, (_, amount)| acc.saturating_add(*amount))
    }

    fn commit_ton_reservation(&self, now_ts: u64, amount: u128) {
        if amount == 0 {
            return;
        }
        self.prune_reserved_ton(now_ts);
        let expires_at = now_ts.saturating_add(self.reservation_ttl_sec);
        let mut reserved = self.reserved_ton.lock().unwrap_or_else(|e| e.into_inner());
        reserved.push((expires_at, amount));
    }

    fn prune_reserved_jetton_for(&self, wallet_key: &str, now_ts: u64) {
        let mut reserved = self
            .reserved_jetton
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if let Some(entries) = reserved.get_mut(wallet_key) {
            entries.retain(|(expires_at, _)| *expires_at > now_ts);
            if entries.is_empty() {
                reserved.remove(wallet_key);
            }
        }
    }

    fn total_reserved_jetton(&self, wallet_key: &str, now_ts: u64) -> u128 {
        self.prune_reserved_jetton_for(wallet_key, now_ts);
        let reserved = self
            .reserved_jetton
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        reserved
            .get(wallet_key)
            .map(|entries| {
                entries
                    .iter()
                    .fold(0u128, |acc, (_, amount)| acc.saturating_add(*amount))
            })
            .unwrap_or(0)
    }

    fn commit_jetton_reservation(&self, wallet_key: &str, now_ts: u64, amount: u128) {
        if amount == 0 {
            return;
        }
        self.prune_reserved_jetton_for(wallet_key, now_ts);
        let expires_at = now_ts.saturating_add(self.reservation_ttl_sec);
        let mut reserved = self
            .reserved_jetton
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        reserved
            .entry(wallet_key.to_string())
            .or_default()
            .push((expires_at, amount));
    }

    async fn ensure_wallet_gas_for(
        &self,
        budget_nano: u128,
        action: &str,
        now_ts: u64,
    ) -> CoreResult<()> {
        let reserved_ton = self.total_reserved_ton(now_ts);
        let required = self
            .min_gas_reserve_nano
            .saturating_add(budget_nano)
            .saturating_add(self.fee_margin_nano)
            .saturating_add(reserved_ton);
        match self.transport.get_address_balance(&self.wallet_address).await {
            Ok(Some(balance)) => {
                if balance < required {
                    let message = format!(
                        "wallet TON balance underfunded for {action}: have {} nanoTON < required {} nanoTON (min_gas_reserve={} + value={} + fee_margin={} + reserved={})",
                        balance,
                        required,
                        self.min_gas_reserve_nano,
                        budget_nano,
                        self.fee_margin_nano,
                        reserved_ton
                    );
                    log_warn("aegis-liquidator", &message);
                    return Err(CoreError::Config(message));
                }
                Ok(())
            }
            Ok(None) => {
                let message = format!(
                    "wallet TON balance lookup unavailable for {action}; refusing to sign/broadcast (fail-closed gas reserve pre-check)"
                );
                log_warn("aegis-liquidator", &message);
                Err(CoreError::RpcTransport(message))
            }
            Err(err) => {
                log_warn(
                    "aegis-liquidator",
                    &format!("wallet TON balance lookup failed for {action}: {err}"),
                );
                Err(err)
            }
        }
    }

    async fn ensure_jetton_balance_for(
        &self,
        jetton_wallet: &TonAddress,
        repay_amount: u128,
        now_ts: u64,
    ) -> CoreResult<()> {
        let res = self
            .transport
            .run_get_method(jetton_wallet, "get_wallet_data", Vec::new())
            .await?;
        if res.exit_code != 0 {
            return Err(CoreError::Rpc {
                method: "get_wallet_data".to_string(),
                exit_code: res.exit_code,
            });
        }
        let (balance, owner) = decode_wallet_data_stack(&res.stack)?;
        if let Some(owner) = owner {
            if owner != self.wallet_address {
                return Err(CoreError::Protocol(format!(
                    "get_wallet_data owner mismatch for jetton wallet {}: got {}, expected {}",
                    jetton_wallet, owner, self.wallet_address
                )));
            }
        }
        let wallet_key = jetton_wallet.to_raw_string();
        let reserved = self.total_reserved_jetton(&wallet_key, now_ts);
        let available = balance.saturating_sub(reserved);
        if available < repay_amount {
            return Err(CoreError::Protocol(format!(
                "insufficient liquidator loan jetton balance in {}: available {} (balance {} - reserved {}) < repay_amount {}",
                jetton_wallet, available, balance, reserved, repay_amount
            )));
        }
        Ok(())
    }

    fn allocate_op_id(&self) -> u64 {
        self.op_id_next.fetch_add(1, Ordering::Relaxed)
    }

    pub fn validate_candidate_preflight(
        &self,
        candidate: &LiquidationCandidate,
    ) -> CoreResult<(u16, aegis_core::liquidation::MarketConfig)> {
        let market_id = u16::try_from(candidate.market_id)
            .map_err(|_| CoreError::invalid("candidate marketId out of u16 range"))?;
        let market = liquidator_market_config(market_id).ok_or_else(|| {
            CoreError::invalid(format!(
                "market {market_id} lacks explicit risk/feed/decimals config (fail-closed)"
            ))
        })?;
        if !self.configured_markets.contains(&market_id) {
            return Err(CoreError::invalid(format!(
                "market {market_id} is not configured in LiveTonBroadcaster"
            )));
        }
        if candidate.relative_spread_wad > market.delta_max_liq_wad {
            return Err(CoreError::invalid(format!(
                "pre-flight rejected: relative_spread_wad {} exceeds market {market_id} delta_max_liq_wad {}",
                candidate.relative_spread_wad, market.delta_max_liq_wad
            )));
        }
        let effective_max_oracle_age = effective_max_oracle_age_sec(self.max_oracle_age_sec, &market);
        if candidate.oracle_age_sec < 0
            || candidate.oracle_age_sec as u64 > effective_max_oracle_age
        {
            return Err(CoreError::invalid(format!(
                "pre-flight rejected: oracle_age_sec {} exceeds effective max oracle age {} (MAX_ORACLE_AGE_SEC clamped by market t_max_liq {})",
                candidate.oracle_age_sec, effective_max_oracle_age, market.t_max_liq
            )));
        }
        if let Some(pool) = candidate.pool_address {
            if !pool.is_basechain() {
                return Err(CoreError::Address(format!(
                    "candidate pool address for market {market_id} must be Basechain (wc=0)"
                )));
            }
            if self.registry_client.is_none()
                && !self.markets.contains_key(&(market_id, pool.to_raw_string()))
            {
                return Err(CoreError::invalid(format!(
                    "market {market_id} pool {pool} is not configured in LiveTonBroadcaster"
                )));
            }
        } else if self.registry_client.is_none()
            && self
                .markets
                .keys()
                .all(|(mid, _)| *mid != market_id)
        {
            return Err(CoreError::invalid(format!(
                "market {market_id} is not configured in LiveTonBroadcaster"
            )));
        }
        let _owner = TonAddress::parse_basechain(&candidate.owner)?;
        if candidate.is_zombie {
            if !self.allow_zombie_cleanup {
                return Err(CoreError::invalid(
                    "pre-flight rejected: zombie cleanup path is disabled (LIQUIDATOR_ALLOW_ZOMBIE_CLEANUP=false)",
                ));
            }
            if !is_valid_zombie_cleanup_candidate(candidate) {
                return Err(CoreError::invalid(format!(
                    "pre-flight rejected: invalid zombie cleanup shape (repay_amount={}, max_debt_repay={}, seize_amt={}, min_seize={}, expected_profit={})",
                    candidate.repay_amount,
                    candidate.max_debt_repay,
                    candidate.seize_amt,
                    candidate.min_seize,
                    candidate.expected_profit_usd_wad
                )));
            }
        } else {
            let required_profit = candidate
                .gas_cost_usd_wad
                .saturating_add(self.min_margin_usd_wad);
            if candidate.expected_profit_usd_wad <= required_profit {
                return Err(CoreError::invalid(format!(
                    "pre-flight rejected: estimated_profit {} <= estimated_gas_cost {} + min_margin {}",
                    candidate.expected_profit_usd_wad,
                    candidate.gas_cost_usd_wad,
                    self.min_margin_usd_wad
                )));
            }
        }
        if candidate.repay_amount == 0
            || candidate.max_debt_repay == 0
            || candidate.repay_amount > candidate.max_debt_repay
        {
            return Err(CoreError::invalid(format!(
                "pre-flight rejected: repay_amount {} outside [1, max_debt_repay {}]",
                candidate.repay_amount, candidate.max_debt_repay
            )));
        }
        if candidate.repay_amount > MAX_COINS
            || candidate.min_seize > MAX_COINS
            || candidate.seize_amt > MAX_COINS
        {
            return Err(CoreError::invalid(
                "pre-flight rejected: amount/min_seize/seize exceeds coins bound",
            ));
        }
        if candidate.min_seize > candidate.seize_amt {
            return Err(CoreError::invalid(format!(
                "pre-flight rejected: min_seize {} exceeds expected seize {}",
                candidate.min_seize, candidate.seize_amt
            )));
        }
        if !candidate.is_zombie && candidate.seize_amt == 0 {
            return Err(CoreError::invalid(
                "pre-flight rejected: seize_amt must be in [1, MAX_COINS]",
            ));
        }
        // Re-check the H-8 seizure cap (`seize_shares <= actual_col_shares`)
        // before any leaf/signature is spent. Zombie cleanup has zero
        // collaterals/seize by exact shape above.
        match (candidate.seize_shares, candidate.actual_col_shares) {
            (Some(seize_shares), Some(actual_col_shares)) => {
                let zero_collateral_violation = !candidate.is_zombie
                    && (seize_shares == 0 || actual_col_shares == 0);
                if zero_collateral_violation || seize_shares > actual_col_shares {
                    return Err(CoreError::Protocol(format!(
                        "pre-flight rejected: H-8 seizure cap violated (seize_shares {} > actual_col_shares {})",
                        seize_shares, actual_col_shares
                    )));
                }
            }
            (None, None) => {}
            _ => {
                return Err(CoreError::invalid(
                    "pre-flight rejected: incomplete H-8 seizure metadata",
                ))
            }
        }
        if self.forward_ton_amount < MIN_LIQUIDATOR_FORWARD_TON_NANO {
            return Err(CoreError::invalid(format!(
                "pre-flight rejected: forward_ton_amount {} below minimum {} (MIN_OP_GAS_LIQ + forwarding-fee margin)",
                self.forward_ton_amount, MIN_LIQUIDATOR_FORWARD_TON_NANO
            )));
        }
        Ok((market_id, market))
    }

    async fn resolve_binding(
        &self,
        market_id: u16,
        candidate_pool: Option<TonAddress>,
    ) -> CoreResult<LiveMarketBinding> {
        let Some(pool) = candidate_pool else {
            if let Some(registry) = &self.registry_client {
                let resolved = registry.resolve_market(market_id).await?;
                let jetton_wallet = self.jetton_wallets.get(&market_id).copied().ok_or_else(|| {
                    CoreError::Config(format!(
                        "missing liquidator loan jetton wallet for market {market_id}"
                    ))
                })?;
                return Ok(LiveMarketBinding {
                    pool_address: resolved.active.pool_addr,
                    jetton_wallet,
                });
            }
            return self
                .markets
                .iter()
                .find(|((mid, _), _)| *mid == market_id)
                .map(|(_, b)| b.clone())
                .ok_or_else(|| {
                    CoreError::invalid(format!(
                        "market {market_id} is not configured in LiveTonBroadcaster"
                    ))
                });
        };
        if let Some(registry) = &self.registry_client {
            let resolved = registry.resolve_market(market_id).await?;
            let active_match = resolved.active.pool_addr == pool;
            let sunset_match = resolved
                .sunset
                .as_ref()
                .map(|s| s.pool_addr == pool)
                .unwrap_or(false);
            if !active_match && !sunset_match {
                return Err(CoreError::Protocol(format!(
                    "pool {pool} is not a registered active/sunset pool for market {market_id}"
                )));
            }
            if sunset_match {
                let rpc = AegisTonRpc::new(self.transport.clone(), pool, None, None)?;
                let ps = rpc.get_pool_state().await?;
                if ps.b_total == 0 {
                    return Err(CoreError::invalid(format!(
                        "sunset pool {pool} has B_total == 0; refusing liquidation"
                    )));
                }
            }
            let jetton_wallet = self.jetton_wallets.get(&market_id).copied().ok_or_else(|| {
                CoreError::Config(format!(
                    "missing liquidator loan jetton wallet for market {market_id}"
                ))
            })?;
            return Ok(LiveMarketBinding {
                pool_address: pool,
                jetton_wallet,
            });
        }
        self.markets
            .get(&(market_id, pool.to_raw_string()))
            .cloned()
            .ok_or_else(|| {
                CoreError::invalid(format!(
                    "market {market_id} pool {pool} is not configured in LiveTonBroadcaster"
                ))
            })
    }
}

#[async_trait]
impl LiquidationBroadcaster for LiveTonBroadcaster {
    async fn broadcast(
        &self,
        candidate: &LiquidationCandidate,
        decision: &PolicyDecision,
    ) -> CoreResult<()> {
        // Assume definitive pre-broadcast until we actually reach send_boc.
        self.last_error_pre_broadcast.store(true, Ordering::SeqCst);
        if !decision.allow {
            return Err(CoreError::invalid(format!(
                "policy denied liquidation: {}",
                decision.reasons.join(",")
            )));
        }
        let (market_id, mut market) = self.validate_candidate_preflight(candidate)?;
        let binding = self
            .resolve_binding(market_id, candidate.pool_address)
            .await?;
        let target_owner = TonAddress::parse_basechain(&candidate.owner)?;
        // F-01: production KYT screening happens BEFORE any signing/sending
        // while `last_error_pre_broadcast` is still true so blocked liquidations
        // release their write-ahead in-flight reservation cleanly.
        if self.kyt_gateway.is_enabled() {
            match self
                .kyt_gateway
                .screen_at(&target_owner.to_raw_string(), candidate.now_ts)
                .await
            {
                Ok(screen) if screen.allowed => {}
                Ok(screen) => {
                    return Err(CoreError::Protocol(format!(
                        "KYT screening blocked liquidation for {}: {} ({:?})",
                        target_owner, screen.reason, screen.risk_level
                    )));
                }
                Err(err) => {
                    return Err(CoreError::Protocol(format!(
                        "KYT screening failed for {}: {}",
                        target_owner,
                        truncate_chars(&err.to_string(), 200)
                    )));
                }
            }
        }
        let feeds = self.feed_provider.feed_snapshots(candidate.now_ts).await?;
        let bundle = OracleBundle::from_feed_snapshots(&feeds)?;
        let expected_root = U256::from_be_bytes(bundle.root());
        // AUD2-L8: when the provider supplies the concrete UserPosition
        // address, re-read fresh on-chain state and re-run the exact H-8/C1
        // scanner immediately before any leaf/signature is spent.
        if let Some(position_address) = candidate.position_address {
            if !position_address.is_basechain() {
                return Err(CoreError::Address(
                    "position_address must be Basechain (wc=0)".to_string(),
                ));
            }
            let rpc = AegisTonRpc::new(
                self.transport.clone(),
                binding.pool_address,
                None,
                None,
            )?;
            let pos_state = rpc.get_position_state(&position_address).await?;
            if !pos_state.initialized || pos_state.debt_shares == 0 {
                return Err(CoreError::Protocol(
                    "fresh on-chain re-scan: position is uninitialized or has no debt"
                        .to_string(),
                ));
            }
            if pos_state.pool_addr != binding.pool_address {
                return Err(CoreError::Protocol(
                    "fresh on-chain re-scan: position reports a different pool address"
                        .to_string(),
                ));
            }
            let fresh_owner = TonAddress::new(0, pos_state.owner_hash.to_be_bytes());
            if fresh_owner != target_owner {
                return Err(CoreError::Protocol(
                    "fresh on-chain re-scan: position owner hash mismatch".to_string(),
                ));
            }
            let pool_state = rpc.get_pool_state().await?;
            if pool_state.market_id != market_id {
                return Err(CoreError::Protocol(
                    "fresh on-chain re-scan: pool market id mismatch".to_string(),
                ));
            }
            let oracle_state = rpc.get_oracle_state().await?;
            let risk_params = rpc.get_risk_params(&binding.pool_address).await?;
            market = reconcile_market_risk_params(&market, &risk_params)?;
            let irm_state = rpc.get_irm_state().await?;
            let col_feed = feeds
                .iter()
                .find(|f| f.feed_id == market.col_feed_id)
                .cloned()
                .ok_or_else(|| {
                    CoreError::NotFound(format!("oracle feed {}", market.col_feed_id))
                })?;
            let loan_feed = feeds
                .iter()
                .find(|f| f.feed_id == market.loan_feed_id)
                .cloned()
                .ok_or_else(|| {
                    CoreError::NotFound(format!("oracle feed {}", market.loan_feed_id))
                })?;
            validate_oracle_feed_future_skew(&col_feed, candidate.now_ts, "col")
                .map_err(|err| {
                    CoreError::Protocol(format!("fresh on-chain re-scan: {err}"))
                })?;
            validate_oracle_feed_future_skew(&loan_feed, candidate.now_ts, "loan")
                .map_err(|err| {
                    CoreError::Protocol(format!("fresh on-chain re-scan: {err}"))
                })?;
            let (effective_col_feed, effective_loan_feed, _epoch_age) =
                validate_oracle_state_and_feeds(
                    &oracle_state,
                    candidate.now_ts,
                    expected_root,
                    &col_feed,
                    &loan_feed,
                )
                .map_err(|err| {
                    CoreError::Protocol(format!("fresh on-chain re-scan: {err}"))
                })?;
            let pool_snapshot =
                project_pool_state_with_irm(&market, &pool_state, &irm_state, candidate.now_ts)?;
            let position_snapshot = PositionSnapshot {
                market_id,
                owner: fresh_owner.to_raw_string(),
                col_shares: pos_state.col_shares,
                sup_shares: pos_state.sup_shares,
                debt_shares: pos_state.debt_shares,
                pending_wd_col: pos_state.pending_wd_col,
                pending_wd_sup: pos_state.pending_wd_sup,
            };
            // W1A F-07: fresh pool halted-insolvent state invalidates any
            // pre-signed liquidation candidate, including zombie cleanup.
            if pool_snapshot.halted_insolvent {
                return Err(CoreError::Protocol(
                    "fresh on-chain re-scan: pool is halted_insolvent".to_string(),
                ));
            }
            let scan = scan_position(
                &market,
                &pool_snapshot,
                &position_snapshot,
                &effective_col_feed,
                &effective_loan_feed,
                candidate.now_ts,
            )?;
            if scan.relative_spread_wad > market.delta_max_liq_wad {
                return Err(CoreError::Protocol(format!(
                    "fresh on-chain re-scan: relative_spread_wad {} exceeds market {market_id} delta_max_liq_wad {}",
                    scan.relative_spread_wad, market.delta_max_liq_wad
                )));
            }
            let effective_max_oracle_age =
                effective_max_oracle_age_sec(self.max_oracle_age_sec, &market);
            if scan.oracle_age_sec > effective_max_oracle_age {
                return Err(CoreError::Protocol(format!(
                    "fresh on-chain re-scan: oracle age {} exceeds effective max {} (MAX_ORACLE_AGE_SEC clamped by t_max_liq {})",
                    scan.oracle_age_sec, effective_max_oracle_age, market.t_max_liq
                )));
            }
            if !scan.is_liquidatable {
                return Err(CoreError::Protocol(
                    "fresh on-chain re-scan: position is no longer liquidatable"
                        .to_string(),
                ));
            }
            if candidate.is_zombie {
                if !self.allow_zombie_cleanup
                    || !is_valid_zombie_cleanup_candidate(candidate)
                {
                    return Err(CoreError::Protocol(
                        "fresh on-chain re-scan: zombie cleanup is disabled or candidate shape is invalid"
                            .to_string(),
                    ));
                }
                if !scan.is_zombie
                    || scan.debt_amount == 0
                    || scan.repay_amount_loan_units != 0
                    || scan.seize_amount_col_units != 0
                    || scan.expected_profit_usd_wad != 0
                {
                    return Err(CoreError::Protocol(
                        "fresh on-chain re-scan: position no longer matches zombie cleanup path"
                            .to_string(),
                    ));
                }
                if let Some(seize_shares) = candidate.seize_shares {
                    if seize_shares > scan.actual_col_shares {
                        return Err(CoreError::Protocol(format!(
                            "fresh on-chain re-scan: H-8 seizure cap violated (seize_shares {} > actual_col_shares {})",
                            seize_shares, scan.actual_col_shares
                        )));
                    }
                }
                if let Some(actual_col_shares) = candidate.actual_col_shares {
                    if actual_col_shares != scan.actual_col_shares {
                        return Err(CoreError::Protocol(
                            "fresh on-chain re-scan: candidate collateral shares are stale"
                                .to_string(),
                        ));
                    }
                }
            } else {
                if scan.is_zombie {
                    return Err(CoreError::Protocol(
                        "fresh on-chain re-scan: position became a zombie; normal liquidation rejected"
                            .to_string(),
                    ));
                }
                if scan.seize_shares == 0 || scan.actual_col_shares == 0 {
                    return Err(CoreError::Protocol(
                        "fresh on-chain re-scan: position has no seizable collateral"
                            .to_string(),
                    ));
                }
                if let Some(seize_shares) = candidate.seize_shares {
                    if seize_shares == 0 || seize_shares > scan.actual_col_shares {
                        return Err(CoreError::Protocol(format!(
                            "fresh on-chain re-scan: H-8 seizure cap violated (seize_shares {} > actual_col_shares {})",
                            seize_shares, scan.actual_col_shares
                        )));
                    }
                }
                if let Some(actual_col_shares) = candidate.actual_col_shares {
                    if actual_col_shares != scan.actual_col_shares {
                        return Err(CoreError::Protocol(
                            "fresh on-chain re-scan: candidate collateral shares are stale"
                                .to_string(),
                        ));
                    }
                }
                if candidate.min_seize > scan.seize_amount_col_units {
                    return Err(CoreError::Protocol(
                        "fresh on-chain re-scan: min_seize exceeds fresh seizable collateral"
                            .to_string(),
                    ));
                }
                // W1A F-07: fresh repay amount must still match the payload and
                // fresh expected profit must clear gas + configured min margin.
                if scan.repay_amount_loan_units != candidate.repay_amount {
                    return Err(CoreError::Protocol(format!(
                        "fresh on-chain re-scan: repay_amount changed ({} != candidate {})",
                        scan.repay_amount_loan_units, candidate.repay_amount
                    )));
                }
                let required_profit = candidate
                    .gas_cost_usd_wad
                    .saturating_add(self.min_margin_usd_wad);
                if scan.expected_profit_usd_wad <= required_profit {
                    return Err(CoreError::Protocol(format!(
                        "fresh on-chain re-scan: expected_profit_usd_wad {} <= gas_cost {} + min_margin {}",
                        scan.expected_profit_usd_wad,
                        candidate.gas_cost_usd_wad,
                        self.min_margin_usd_wad
                    )));
                }
            }
        } else {
            if let Some(col_feed) = feeds.iter().find(|f| f.feed_id == market.col_feed_id) {
                validate_oracle_feed_future_skew(col_feed, candidate.now_ts, "col")?;
            }
            if let Some(loan_feed) = feeds.iter().find(|f| f.feed_id == market.loan_feed_id) {
                validate_oracle_feed_future_skew(loan_feed, candidate.now_ts, "loan")?;
            }
        }
        let col_proof = bundle.proof_for_feed(market.col_feed_id)?;
        let loan_proof = bundle.proof_for_feed(market.loan_feed_id)?;
        let dual = pack_dual_oracle_proof_cell(&col_proof, &loan_proof)?;
        let op_id = self.allocate_op_id();
        let forward_payload = build_liquidate_forward_payload(
            op_id,
            &target_owner,
            candidate.min_seize,
            &dual,
        )?;
        let body = build_jetton_transfer_body(
            op_id,
            candidate.repay_amount,
            &binding.pool_address,
            &self.wallet_address,
            self.forward_ton_amount,
            Some(&forward_payload),
        )?;
        let outer_ton_amount_nano = self
            .forward_ton_amount
            .saturating_add(JETTON_TRANSFER_OUTER_GAS_OVERHEAD_NANO);
        if outer_ton_amount_nano > MAX_COINS {
            return Err(CoreError::invalid(
                "outer_ton_amount_nano exceeds coins bound",
            ));
        }
        let request = LiquidationTxRequest {
            market_id,
            owner: target_owner.to_raw_string(),
            target_owner,
            pool_address: binding.pool_address,
            jetton_wallet: binding.jetton_wallet,
            response_destination: self.wallet_address,
            op_id,
            amount: candidate.repay_amount,
            forward_ton_amount: self.forward_ton_amount,
            outer_ton_amount_nano,
            min_seize: candidate.min_seize,
            body,
        };
        // F-07: budget the full outer TON value (including Jetton wallet gas
        // overhead) and verify the loan-side Jetton wallet balance/owner
        // before signing.
        self.ensure_wallet_gas_for(
            outer_ton_amount_nano,
            "liquidation",
            candidate.now_ts,
        )
        .await?;
        self.ensure_jetton_balance_for(
            &binding.jetton_wallet,
            candidate.repay_amount,
            candidate.now_ts,
        )
        .await?;
        let boc = match self.signer.sign_transfer(&request).await {
            Ok(boc) => boc,
            Err(err) => {
                self.signer.reset_seqno();
                return Err(err);
            }
        };
        if boc.is_empty() || boc.len() > 4_000_000 {
            self.signer.reset_seqno();
            return Err(CoreError::Protocol(
                "signer returned empty or oversized BOC".to_string(),
            ));
        }
        // F-03: validate EVERY signed BOC structurally (built-in or external
        // hook) before send_boc; built-in WalletV4R2 signers also enforce
        // their subwallet id.
        if let Err(err) = validate_signed_wallet_external_boc_with_policy(
            &boc,
            Some(&self.wallet_address),
            &binding.jetton_wallet,
            outer_ton_amount_nano,
            &request.body.hash(),
            self.signer.expected_subwallet_id(),
            None,
            0,
        ) {
            self.signer.reset_seqno();
            return Err(err);
        }
        // From here on any RPC error is ambiguous (BOC may have been sent):
        // the daemon must retain the write-ahead in-flight reservation.
        self.last_error_pre_broadcast.store(false, Ordering::SeqCst);
        let send_result = self.transport.send_boc(&boc).await;
        // Commit TON/Jetton reservations after send_boc was attempted (success
        // or ambiguous post-broadcast error), never on pre-broadcast failure.
        self.commit_ton_reservation(candidate.now_ts, outer_ton_amount_nano);
        self.commit_jetton_reservation(
            &binding.jetton_wallet.to_raw_string(),
            candidate.now_ts,
            candidate.repay_amount,
        );
        let result = match send_result {
            Ok(result) if result.accepted => result,
            Ok(_) => {
                self.signer.reset_seqno();
                return Err(CoreError::RpcTransport(
                    "liquidation BOC was not accepted by RPC".to_string(),
                ));
            }
            Err(err) => {
                self.signer.reset_seqno();
                return Err(err);
            }
        };
        let hash = result.hash.unwrap_or_else(|| "unknown".to_string());
        log_info(
            "aegis-liquidator",
            &format!(
                "live liquidation submitted market={market_id} owner={} opId={op_id} amount={} hash={hash}",
                request.owner, request.amount
            ),
        );
        Ok(())
    }

    fn last_broadcast_error_pre_broadcast(&self) -> bool {
        self.last_error_pre_broadcast.load(Ordering::SeqCst)
    }

    async fn sweep_refunds(&self, now_ts: u64) -> CoreResult<u64> {
        let mut pools: BTreeMap<String, (TonAddress, Option<u16>)> = BTreeMap::new();
        for ((mid, _), binding) in &self.markets {
            pools
                .entry(binding.pool_address.to_raw_string())
                .or_insert((binding.pool_address, Some(*mid)));
        }
        if let Some(registry) = &self.registry_client {
            let snapshot = resolve_registry_markets_selected(
                registry,
                self.optional_market_ids.iter().copied(),
                "aegis-liquidator",
            )
            .await?;
            for m in &snapshot.markets {
                pools
                    .entry(m.active.pool_addr.to_raw_string())
                    .or_insert((m.active.pool_addr, Some(m.market_id)));
                if let Some(sunset) = &m.sunset {
                    pools
                        .entry(sunset.pool_addr.to_raw_string())
                        .or_insert((sunset.pool_addr, Some(m.market_id)));
                }
            }
        }
        if pools.is_empty() {
            return Ok(0);
        }
        let owner_hash_u256 = U256::from_be_bytes(self.wallet_address.hash);
        let owner_hash = owner_hash_u256.to_be_bytes();
        let mut swept = 0u64;
        for (_, (pool, market_id)) in pools {
            let pool_key = pool.to_raw_string();
            if !self.sweep_pool_allowed(&pool_key, now_ts) {
                continue;
            }
            let rpc = AegisTonRpc::new(self.transport.clone(), pool, None, None)?;
            let (refund_l, refund_c) = match rpc.get_pending_refund(owner_hash_u256).await {
                Ok(v) => v,
                Err(err) => {
                    log_warn(
                        "aegis-liquidator",
                        &format!(
                            "refund balance lookup failed for pool {}: {}",
                            pool_key, err
                        ),
                    );
                    self.record_sweep_failure(&pool_key, now_ts);
                    continue;
                }
            };
            let min_units = self.min_refund_sweep_units;
            let claim_c = refund_c >= min_units;
            let claim_l = refund_l >= min_units;
            if !claim_c && !claim_l {
                continue;
            }
            // Count every eligible claim side actually sent in this sweep so
            // two-sided sweeps budget both message values and cannot breach
            // MIN_GAS_RESERVE_TON.
            let claim_count = u128::from(claim_c) + u128::from(claim_l);
            let refund_gas_budget = self
                .refund_claim_value_nano
                .saturating_mul(claim_count);
            // M6: enforce wallet TON gas reserve before signing/broadcasting
            // all refund claims (min reserve + total claim values + fee margin
            // + prior in-flight reservations).
            if let Err(err) = self
                .ensure_wallet_gas_for(refund_gas_budget, "refund claim", now_ts)
                .await
            {
                log_warn(
                    "aegis-liquidator",
                    &format!(
                        "skipping refund sweep for pool {}: {}",
                        pool_key,
                        truncate_chars(&err.to_string(), 200)
                    ),
                );
                self.record_sweep_failure(&pool_key, now_ts);
                continue;
            }
            let mut pool_failed = false;
            for (is_col, amount) in [(true, refund_c), (false, refund_l)] {
                if amount < min_units {
                    continue;
                }
                // Re-check TON headroom right before each signature so prior
                // claims committed in this same sweep (or concurrent
                // liquidations) are accounted for.
                if let Err(err) = self
                    .ensure_wallet_gas_for(
                        self.refund_claim_value_nano,
                        "refund claim",
                        now_ts,
                    )
                    .await
                {
                    log_warn(
                        "aegis-liquidator",
                        &format!(
                            "skipping refund claim for pool {} (isCol={}): {}",
                            pool_key,
                            is_col,
                            truncate_chars(&err.to_string(), 200)
                        ),
                    );
                    pool_failed = true;
                    continue;
                }
                let op_id = self.allocate_op_id();
                let body = build_claim_refund_body(op_id, is_col)?;
                let request = RefundClaimTxRequest {
                    market_id: market_id.unwrap_or(0),
                    pool_address: pool,
                    owner_hash,
                    op_id,
                    is_col,
                    amount,
                    value_nano: self.refund_claim_value_nano,
                    body,
                };
                let boc = match self.signer.sign_claim_refund(&request).await {
                    Ok(b) => b,
                    Err(err) => {
                        self.signer.reset_seqno();
                        log_warn(
                            "aegis-liquidator",
                            &format!(
                                "claim-refund signing failed for pool {} (isCol={}): {}",
                                pool_key, is_col, err
                            ),
                        );
                        pool_failed = true;
                        continue;
                    }
                };
                if boc.is_empty() || boc.len() > 4_000_000 {
                    self.signer.reset_seqno();
                    log_warn(
                        "aegis-liquidator",
                        "claim-refund signer returned empty or oversized BOC; skipping",
                    );
                    pool_failed = true;
                    continue;
                }
                if let Err(err) = validate_signed_wallet_external_boc_with_policy(
                    &boc,
                    Some(&self.wallet_address),
                    &pool,
                    request.value_nano,
                    &request.body.hash(),
                    self.signer.expected_subwallet_id(),
                    None,
                    0,
                ) {
                    self.signer.reset_seqno();
                    log_warn(
                        "aegis-liquidator",
                        &format!(
                            "claim-refund BOC failed strict validation for pool {} (isCol={}): {}",
                            pool_key, is_col, err
                        ),
                    );
                    pool_failed = true;
                    continue;
                }
                let send_result = self.transport.send_boc(&boc).await;
                self.commit_ton_reservation(now_ts, request.value_nano);
                match send_result {
                    Ok(res) if res.accepted => {
                        swept = swept.saturating_add(1);
                        log_info(
                            "aegis-liquidator",
                            &format!(
                                "claim-refund submitted pool={} opId={} isCol={} amount={} valueNano={} hash={}",
                                pool_key,
                                op_id,
                                is_col,
                                amount,
                                request.value_nano,
                                res.hash.unwrap_or_else(|| "unknown".to_string())
                            ),
                        );
                    }
                    Ok(_) => {
                        self.signer.reset_seqno();
                        log_warn(
                            "aegis-liquidator",
                            &format!("claim-refund BOC not accepted for pool {}", pool_key),
                        );
                        pool_failed = true;
                    }
                    Err(err) => {
                        self.signer.reset_seqno();
                        log_warn(
                            "aegis-liquidator",
                            &format!("claim-refund send failed for pool {}: {}", pool_key, err),
                        );
                        pool_failed = true;
                    }
                }
            }
            if pool_failed {
                self.record_sweep_failure(&pool_key, now_ts);
            } else {
                self.record_sweep_success(&pool_key, now_ts);
            }
        }
        Ok(swept)
    }

    fn export_sweep_state(&self) -> BTreeMap<String, RefundSweepBackoffSnapshot> {
        self.sweep_state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    fn restore_sweep_state(
        &self,
        state: BTreeMap<String, RefundSweepBackoffSnapshot>,
    ) -> CoreResult<()> {
        let mut sweep = self.sweep_state.lock().unwrap_or_else(|e| e.into_inner());
        *sweep = state;
        Ok(())
    }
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

fn json_u16(v: &serde_json::Value, field: &str) -> CoreResult<u16> {
    let n = aegis_core::oracle::sources::parse_uint_string(v, field)?;
    u16::try_from(n).map_err(|_| CoreError::invalid(format!("{field} out of u16 range")))
}

fn field<'a>(
    obj: &'a serde_json::Map<String, serde_json::Value>,
    names: &[&str],
) -> Option<&'a serde_json::Value> {
    names.iter().find_map(|n| obj.get(*n))
}

fn read_limited_regular_file(path: &Path, max_bytes: usize, label: &str) -> CoreResult<String> {
    aegis_core::oracle::bundle::read_bounded_regular_file_utf8(path, max_bytes, label)
}

/// Reads feed snapshots from a simple `{"feeds":[...]}` JSON array or from an
/// `OracleCheckpointV1` / `UnsignedEpochBundle` / relayer checkpoint shape
/// (`last_unsigned_bundle.leaves` / `lastUnsignedBundle.feeds` / `proofs` /
/// top-level `leaves`).
pub fn load_feed_snapshots_from_file(path: &Path) -> CoreResult<Vec<FeedSnapshot>> {
    aegis_core::oracle::bundle::load_feed_snapshots_from_file(path)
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

#[derive(Clone, Debug)]
pub struct PositionTarget {
    pub market_id: u16,
    pub owner: String,
    pub position_address: TonAddress,
}

pub fn load_watchlist_file(path: &Path) -> CoreResult<Vec<PositionTarget>> {
    let text = read_limited_regular_file(path, MAX_LOCAL_JSON_BYTES, "watchlist file")?;
    let value: serde_json::Value = serde_json::from_str(&text)?;
    let arr = if let Some(a) = value.as_array() {
        a.clone()
    } else if let Some(obj) = value.as_object() {
        obj.get("positions")
            .and_then(|v| v.as_array())
            .cloned()
            .ok_or_else(|| CoreError::invalid("watchlist must contain positions array"))?
    } else {
        return Err(CoreError::invalid("watchlist must be JSON array or object"));
    };
    if arr.len() > 10_000 {
        return Err(CoreError::invalid("watchlist contains too many positions"));
    }
    let mut out = Vec::with_capacity(arr.len());
    for (i, item) in arr.iter().enumerate() {
        let obj = item
            .as_object()
            .ok_or_else(|| CoreError::invalid(format!("positions[{i}] must be an object")))?;
        let market_id = json_u16(
            field(obj, &["market_id", "marketId"])
                .ok_or_else(|| CoreError::invalid(format!("positions[{i}].market_id missing")))?,
            "market_id",
        )?;
        let owner_raw = field(obj, &["owner"])
            .and_then(|v| v.as_str())
            .ok_or_else(|| CoreError::invalid(format!("positions[{i}].owner missing")))?;
        let owner = canonicalize_basechain(owner_raw)?;
        let pos_raw = field(obj, &["position_address", "positionAddress"])
            .and_then(|v| v.as_str())
            .ok_or_else(|| {
                CoreError::invalid(format!("positions[{i}].position_address missing"))
            })?;
        let position_address = TonAddress::parse_basechain(pos_raw)?;
        out.push(PositionTarget {
            market_id,
            owner,
            position_address,
        });
    }
    Ok(out)
}

/// RPC-backed provider that scans watched positions using the exact
/// `aegis-core` H-8/C1 scanner (effective colShares, zombie branch, seizure cap).
pub struct RpcScanningProvider {
    rpc: AegisTonRpc,
    market: MarketConfig,
    targets: Vec<PositionTarget>,
    feed_provider: Arc<dyn OracleFeedProvider>,
    max_oracle_age_sec: u64,
    max_relative_spread_wad: u128,
    gas_cost_usd_wad: u128,
    min_gas_reserve_nano: u128,
}

impl RpcScanningProvider {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        transport: Arc<dyn TonRpcTransport>,
        pool_address: TonAddress,
        market: MarketConfig,
        targets: Vec<PositionTarget>,
        feed_provider: Arc<dyn OracleFeedProvider>,
        max_oracle_age_sec: u64,
        max_relative_spread_wad: u128,
        gas_cost_usd_wad: u128,
    ) -> CoreResult<Self> {
        for t in &targets {
            if t.market_id != market.market_id {
                return Err(CoreError::invalid(format!(
                    "watchlist target market {} does not match provider market {}",
                    t.market_id, market.market_id
                )));
            }
            if !t.position_address.is_basechain() {
                return Err(CoreError::Address(
                    "watchlist position address must be Basechain (wc=0)".to_string(),
                ));
            }
        }
        let rpc = AegisTonRpc::new(transport, pool_address, None, None)?;
        Ok(Self {
            rpc,
            market,
            targets,
            feed_provider,
            max_oracle_age_sec,
            max_relative_spread_wad,
            gas_cost_usd_wad,
            min_gas_reserve_nano: 0,
        })
    }

    pub fn with_min_gas_reserve_nano(mut self, min_gas_reserve_nano: u128) -> Self {
        self.min_gas_reserve_nano = min_gas_reserve_nano;
        self
    }

    fn feed_for(feeds: &[FeedSnapshot], feed_id: u16) -> CoreResult<FeedSnapshot> {
        feeds
            .iter()
            .find(|f| f.feed_id == feed_id)
            .cloned()
            .ok_or_else(|| CoreError::NotFound(format!("oracle feed {feed_id} not found")))
    }
}

#[async_trait]
impl LiquidationOpportunityProvider for RpcScanningProvider {
    async fn list_candidates(&self, now_ts: u64) -> CoreResult<Vec<LiquidationCandidate>> {
        if self.targets.is_empty() {
            return Ok(Vec::new());
        }
        let feeds = self.feed_provider.feed_snapshots(now_ts).await?;
        let bundle = OracleBundle::from_feed_snapshots(&feeds)?;
        let expected_root = U256::from_be_bytes(bundle.root());
        let pool_state = self.rpc.get_pool_state().await?;
        let oracle_state = self.rpc.get_oracle_state().await?;
        let risk_params = self.rpc.get_risk_params(self.rpc.pool_address()).await?;
        let market = reconcile_market_risk_params(&self.market, &risk_params)?;
        let irm_state = self.rpc.get_irm_state().await?;
        let col_feed_raw = Self::feed_for(&feeds, market.col_feed_id)?;
        let loan_feed_raw = Self::feed_for(&feeds, market.loan_feed_id)?;
        validate_oracle_feed_future_skew(&col_feed_raw, now_ts, "col")?;
        validate_oracle_feed_future_skew(&loan_feed_raw, now_ts, "loan")?;
        let (col_feed, loan_feed, _epoch_age) = validate_oracle_state_and_feeds(
            &oracle_state,
            now_ts,
            expected_root,
            &col_feed_raw,
            &loan_feed_raw,
        )?;
        let pool = project_pool_state_with_irm(&market, &pool_state, &irm_state, now_ts)?;
        let max_oracle_age_sec = effective_max_oracle_age_sec(self.max_oracle_age_sec, &market);
        let max_relative_spread_wad = self
            .max_relative_spread_wad
            .min(market.delta_max_liq_wad);
        let mut candidates = Vec::new();
        for target in &self.targets {
            let pos_state = self
                .rpc
                .get_position_state(&target.position_address)
                .await?;
            if !pos_state.initialized || pos_state.debt_shares == 0 {
                continue;
            }
            let pos = PositionSnapshot {
                market_id: market.market_id,
                owner: target.owner.clone(),
                col_shares: pos_state.col_shares,
                sup_shares: pos_state.sup_shares,
                debt_shares: pos_state.debt_shares,
                pending_wd_col: pos_state.pending_wd_col,
                pending_wd_sup: pos_state.pending_wd_sup,
            };
            let scan = scan_position(&market, &pool, &pos, &col_feed, &loan_feed, now_ts)?;
            if !scan.is_liquidatable {
                continue;
            }
            if scan.oracle_age_sec > max_oracle_age_sec {
                continue;
            }
            let oracle_age_sec = scan.oracle_age_sec;
            let repay_amount = if scan.is_zombie {
                1u128
            } else {
                scan.repay_amount_loan_units
            };
            let max_debt_repay = scan.debt_amount.max(repay_amount);
            let min_seize = scan.min_seize_recommended.min(scan.seize_amount_col_units);
            candidates.push(LiquidationCandidate {
                market_id: market.market_id as u32,
                owner: target.owner.clone(),
                health_factor_wad: i128::try_from(scan.health_factor_wad).unwrap_or(i128::MAX),
                oracle_age_sec: oracle_age_sec.min(i64::MAX as u64) as i64,
                max_oracle_age_sec,
                relative_spread_wad: scan.relative_spread_wad,
                max_relative_spread_wad,
                debt_amt: scan.debt_amount,
                repay_amount,
                max_debt_repay,
                min_seize,
                seize_amt: scan.seize_amount_col_units,
                seize_shares: Some(scan.seize_shares),
                actual_col_shares: Some(scan.actual_col_shares),
                expected_profit_usd_wad: scan.expected_profit_usd_wad,
                gas_cost_usd_wad: self.gas_cost_usd_wad,
                market_halted_insolvent: pool.halted_insolvent,
                is_zombie: scan.is_zombie,
                now_ts,
                pool_address: Some(*self.rpc.pool_address()),
                position_address: Some(target.position_address),
            });
        }
        Ok(candidates)
    }

    async fn get_operational_snapshot(
        &self,
        now_ts: u64,
    ) -> CoreResult<Option<OperationalSnapshot>> {
        if self.targets.is_empty() {
            return Ok(None);
        }
        let pool = self.rpc.get_pool_state().await?;
        let oracle = self.rpc.get_oracle_state().await?;
        let escrow = self.rpc.get_escrow_counts().await?;
        let cb = self.rpc.get_circuit_breaker_state().await?;
        let threshold = aegis_core::u256::mul_div_floor_u128(cb.tvl_ref_ema, cb.cb_gamma_wad, WAD)?;
        let cb_triggered = threshold > 0 && cb.outflow_ewma >= threshold;
        let cb_utilization_pct = if threshold > 0 {
            Some(aegis_core::env::ratio_pct(cb.outflow_ewma, threshold, 2))
        } else {
            Some(0.0)
        };
        let oracle_age_sec = if oracle.epoch_ts == 0 {
            (self.max_oracle_age_sec + 1) as i64
        } else {
            now_ts.saturating_sub(oracle.epoch_ts as u64) as i64
        };
        let mut gas = Vec::new();
        if let Some(balance) = self.rpc.get_address_balance().await? {
            gas.push(GasAlertSnapshot {
                account: format!("pool-{}", self.market.market_id),
                gas_reserve_nano: balance,
                min_gas_reserve_nano: self.min_gas_reserve_nano,
            });
        }
        Ok(Some(OperationalSnapshot {
            now_ts,
            markets: vec![MarketAlertSnapshot {
                market_id: self.market.market_id as u32,
                name: self.market.name.clone(),
                paused: pool.paused,
                halted_insolvent: pool.halted_insolvent,
                bad_debt_socialized: pool.bad_debt_socialized,
                cb_triggered,
                cb_utilization_pct,
                quarantined_count: escrow.quarantine,
                quarantine_amount_loan: 0,
                oracle_age_sec,
                max_oracle_age_sec: self.max_oracle_age_sec,
            }],
            gas,
        }))
    }
}

/// Multi-market provider scanning ALL configured IsolatedPools using live
/// discovered positions merged with an optional static watchlist. Each market
/// uses its own pool client, live oracle feed snapshots (with `OracleMerkleTree`
/// proof eligibility), and the exact H-8 scanner.
///
/// When `PROTOCOL_REGISTRY_ADDRESS` is configured, active (V2) and sunset (V1)
/// pools for markets 0, 1, 2 are resolved from `ProtocolRegistry` each cycle.
/// Sunset pools are serviced automatically while `B_total > 0` and retired once
/// `B_total == 0` so bad debt can never hide in a sunset market.
pub struct MultiMarketScanningProvider {
    transport: Arc<dyn TonRpcTransport>,
    markets: tokio::sync::Mutex<Vec<MarketBinding>>,
    registry_client: Option<ProtocolRegistryClient>,
    /// Explicitly configured optional markets (3..=31) resolved through the
    /// ProtocolRegistry alongside canonical 0..=2 (M1).
    optional_market_ids: BTreeSet<u16>,
    retired_sunset: tokio::sync::Mutex<BTreeSet<String>>,
    discovery: tokio::sync::Mutex<PositionDiscovery>,
    static_targets: Vec<PositionTarget>,
    feed_provider: Arc<dyn OracleFeedProvider>,
    max_oracle_age_sec: u64,
    max_relative_spread_wad: u128,
    gas_cost_usd_wad: u128,
    min_gas_reserve_nano: u128,
    wallet_address: Option<TonAddress>,
    max_tracked_positions: usize,
}

#[derive(Clone)]
struct MarketBinding {
    market: MarketConfig,
    pool_address: TonAddress,
    rpc: AegisTonRpc,
    is_sunset: bool,
}

impl MultiMarketScanningProvider {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        transport: Arc<dyn TonRpcTransport>,
        market_pools: Vec<(u16, TonAddress)>,
        discovery_config: DiscoveryConfig,
        targets: Vec<PositionTarget>,
        feed_provider: Arc<dyn OracleFeedProvider>,
        max_oracle_age_sec: u64,
        max_relative_spread_wad: u128,
        gas_cost_usd_wad: u128,
    ) -> CoreResult<Self> {
        Self::build_internal(
            transport,
            market_pools,
            None,
            false,
            discovery_config,
            targets,
            feed_provider,
            max_oracle_age_sec,
            max_relative_spread_wad,
            gas_cost_usd_wad,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn new_with_registry(
        transport: Arc<dyn TonRpcTransport>,
        registry_address: TonAddress,
        discovery_config: DiscoveryConfig,
        targets: Vec<PositionTarget>,
        feed_provider: Arc<dyn OracleFeedProvider>,
        max_oracle_age_sec: u64,
        max_relative_spread_wad: u128,
        gas_cost_usd_wad: u128,
    ) -> CoreResult<Self> {
        let registry_client =
            ProtocolRegistryClient::new(transport.clone(), registry_address)?;
        Self::build_internal(
            transport,
            Vec::new(),
            Some(registry_client),
            true,
            discovery_config,
            targets,
            feed_provider,
            max_oracle_age_sec,
            max_relative_spread_wad,
            gas_cost_usd_wad,
        )
    }

    pub fn with_protocol_registry(mut self, registry_address: TonAddress) -> CoreResult<Self> {
        self.registry_client =
            Some(ProtocolRegistryClient::new(self.transport.clone(), registry_address)?);
        Ok(self)
    }

    #[allow(clippy::too_many_arguments)]
    fn build_internal(
        transport: Arc<dyn TonRpcTransport>,
        market_pools: Vec<(u16, TonAddress)>,
        registry_client: Option<ProtocolRegistryClient>,
        allow_multiple_per_market: bool,
        discovery_config: DiscoveryConfig,
        targets: Vec<PositionTarget>,
        feed_provider: Arc<dyn OracleFeedProvider>,
        max_oracle_age_sec: u64,
        max_relative_spread_wad: u128,
        gas_cost_usd_wad: u128,
    ) -> CoreResult<Self> {
        if market_pools.is_empty() && registry_client.is_none() {
            return Err(CoreError::invalid(
                "MultiMarketScanningProvider requires at least one configured market pool or PROTOCOL_REGISTRY_ADDRESS",
            ));
        }
        let mut bindings = Vec::with_capacity(market_pools.len());
        let mut optional_market_ids: BTreeSet<u16> = BTreeSet::new();
        let mut seen_markets = BTreeSet::new();
        let mut seen_pools = BTreeSet::new();
        let mut subscriptions = Vec::with_capacity(market_pools.len());
        for (market_id, pool_address) in market_pools {
            if (3..MAX_MARKET_COUNT as u16).contains(&market_id) {
                optional_market_ids.insert(market_id);
            }
            if !allow_multiple_per_market && !seen_markets.insert(market_id) {
                return Err(CoreError::invalid(format!(
                    "duplicate market {market_id} in MultiMarketScanningProvider"
                )));
            }
            if !seen_pools.insert((market_id, pool_address.to_raw_string())) {
                continue;
            }
            let Some(market) = liquidator_market_config(market_id) else {
                if market_id >= 3 {
                    log_warn(
                        "aegis-liquidator",
                        &format!(
                            "skipping risk scanning for optional market {market_id}: no explicit risk/feed/decimals config (degraded fail-closed)"
                        ),
                    );
                    continue;
                }
                return Err(CoreError::invalid(format!(
                    "missing explicit risk/feed/decimals config for canonical market {market_id}"
                )));
            };
            if !pool_address.is_basechain() {
                return Err(CoreError::Address(format!(
                    "pool address for market {market_id} must be Basechain (wc=0)"
                )));
            }
            let rpc = AegisTonRpc::new(transport.clone(), pool_address, None, None)?;
            bindings.push(MarketBinding {
                market,
                pool_address,
                rpc,
                is_sunset: false,
            });
            subscriptions.push(PoolSubscription {
                market_id,
                pool_address,
            });
        }
        let known_markets: BTreeSet<u16> = if registry_client.is_some() {
            (0u16..MAX_MARKET_COUNT as u16).collect()
        } else {
            bindings.iter().map(|b| b.market.market_id).collect()
        };
        let mut active_targets = Vec::with_capacity(targets.len());
        for t in targets {
            if !known_markets.contains(&t.market_id) {
                return Err(CoreError::invalid(format!(
                    "watchlist target market {} is not configured in provider",
                    t.market_id
                )));
            }
            if (3..MAX_MARKET_COUNT as u16).contains(&t.market_id) {
                optional_market_ids.insert(t.market_id);
            }
            if liquidator_market_config(t.market_id).is_none() {
                if t.market_id >= 3 {
                    log_warn(
                        "aegis-liquidator",
                        &format!(
                            "skipping watchlist target for optional market {}: no explicit risk/feed/decimals config (degraded fail-closed)",
                            t.market_id
                        ),
                    );
                    continue;
                }
                return Err(CoreError::invalid(format!(
                    "missing explicit risk/feed/decimals config for canonical market {}",
                    t.market_id
                )));
            }
            if !t.position_address.is_basechain() {
                return Err(CoreError::Address(
                    "watchlist position address must be Basechain (wc=0)".to_string(),
                ));
            }
            let _ = TonAddress::parse_basechain(&t.owner)?;
            active_targets.push(t);
        }
        let discovery =
            PositionDiscovery::new(transport.clone(), subscriptions, discovery_config)?;
        let max_tracked_positions = discovery.config().max_tracked_positions;
        Ok(Self {
            transport,
            markets: tokio::sync::Mutex::new(bindings),
            registry_client,
            optional_market_ids,
            retired_sunset: tokio::sync::Mutex::new(BTreeSet::new()),
            discovery: tokio::sync::Mutex::new(discovery),
            static_targets: active_targets,
            feed_provider,
            max_oracle_age_sec,
            max_relative_spread_wad,
            gas_cost_usd_wad,
            min_gas_reserve_nano: 0,
            wallet_address: None,
            max_tracked_positions,
        })
    }

    /// Explicitly opts optional market ids (3..=31) into ProtocolRegistry
    /// resolution in addition to canonical 0..=2 (M1).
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

    pub fn with_min_gas_reserve_nano(mut self, min_gas_reserve_nano: u128) -> Self {
        self.min_gas_reserve_nano = min_gas_reserve_nano;
        self
    }

    pub fn with_wallet_address(mut self, wallet_address: Option<TonAddress>) -> Self {
        self.wallet_address = wallet_address;
        self
    }

    fn feed_for(feeds: &[FeedSnapshot], feed_id: u16) -> CoreResult<FeedSnapshot> {
        feeds
            .iter()
            .find(|f| f.feed_id == feed_id)
            .cloned()
            .ok_or_else(|| CoreError::NotFound(format!("oracle feed {feed_id} not found")))
    }

    async fn refresh_or_current_bindings(&self) -> CoreResult<Vec<MarketBinding>> {
        let Some(client) = &self.registry_client else {
            return Ok(self.markets.lock().await.clone());
        };
        let snapshot = resolve_registry_markets_selected(
            client,
            self.optional_market_ids.iter().copied(),
            "aegis-liquidator",
        )
        .await?;
        let mut new_bindings = Vec::new();
        let mut subscriptions = Vec::new();
        let mut seen = BTreeSet::new();
        for m in &snapshot.markets {
            if (m.market_id as usize) >= MAX_MARKET_COUNT {
                continue;
            }
            let Some(market) = liquidator_market_config(m.market_id) else {
                if m.market_id >= 3 {
                    log_warn(
                        "aegis-liquidator",
                        &format!(
                            "skipping registry risk scan for optional market {}: no explicit risk/feed/decimals config (degraded fail-closed)",
                            m.market_id
                        ),
                    );
                    continue;
                }
                return Err(CoreError::invalid(format!(
                    "missing explicit risk/feed/decimals config for canonical market {}",
                    m.market_id
                )));
            };
            let active_key = (m.market_id, m.active.pool_addr.to_raw_string());
            if seen.insert(active_key) {
                let rpc =
                    AegisTonRpc::new(self.transport.clone(), m.active.pool_addr, None, None)?;
                new_bindings.push(MarketBinding {
                    market: market.clone(),
                    pool_address: m.active.pool_addr,
                    rpc,
                    is_sunset: false,
                });
                subscriptions.push(PoolSubscription {
                    market_id: m.market_id,
                    pool_address: m.active.pool_addr,
                });
            }
            if let Some(sunset) = &m.sunset {
                let raw = sunset.pool_addr.to_raw_string();
                let already_retired = {
                    let retired = self.retired_sunset.lock().await;
                    retired.contains(&raw)
                };
                if already_retired {
                    continue;
                }
                let rpc =
                    AegisTonRpc::new(self.transport.clone(), sunset.pool_addr, None, None)?;
                // Fail-safe: include on RPC error so bad debt can never hide;
                // retire only once a successful getter reports B_total == 0.
                let has_debt = match rpc.get_pool_state().await {
                    Ok(ps) => ps.b_total > 0,
                    Err(_) => true,
                };
                if !has_debt {
                    self.retired_sunset.lock().await.insert(raw);
                    continue;
                }
                if seen.insert((m.market_id, raw)) {
                    new_bindings.push(MarketBinding {
                        market: market.clone(),
                        pool_address: sunset.pool_addr,
                        rpc,
                        is_sunset: true,
                    });
                    subscriptions.push(PoolSubscription {
                        market_id: m.market_id,
                        pool_address: sunset.pool_addr,
                    });
                }
            }
        }
        self.discovery.lock().await.set_pools(subscriptions)?;
        *self.markets.lock().await = new_bindings.clone();
        Ok(new_bindings)
    }

    fn collect_targets(
        &self,
        discovered: &[DiscoveredPosition],
        bindings: &[MarketBinding],
    ) -> CoreResult<Vec<PositionTarget>> {
        let mut dedup: BTreeMap<(u16, String), PositionTarget> = BTreeMap::new();
        for t in &self.static_targets {
            let owner = canonicalize_basechain(&t.owner)?;
            dedup.insert(
                (t.market_id, t.position_address.to_raw_string()),
                PositionTarget {
                    market_id: t.market_id,
                    owner,
                    position_address: t.position_address,
                },
            );
        }
        for d in discovered {
            if !bindings.iter().any(|b| b.market.market_id == d.market_id) {
                continue;
            }
            let pos_addr = TonAddress::parse_basechain(&d.position_address)?;
            let owner = match &d.owner {
                Some(o) => canonicalize_basechain(o)?,
                None => String::new(),
            };
            dedup
                .entry((d.market_id, pos_addr.to_raw_string()))
                .or_insert(PositionTarget {
                    market_id: d.market_id,
                    owner,
                    position_address: pos_addr,
                });
        }
        let mut targets: Vec<PositionTarget> = dedup.into_values().collect();
        targets.truncate(self.max_tracked_positions);
        Ok(targets)
    }

    /// Collects one market's operational alert snapshot. Any RPC error is
    /// returned to the caller for per-market isolation; a pool balance lookup
    /// failure only omits that pool's gas alert so oracle/market alerts are
    /// still emitted.
    async fn collect_market_operational_snapshot(
        &self,
        binding: &MarketBinding,
        now_ts: u64,
    ) -> CoreResult<(MarketAlertSnapshot, Option<GasAlertSnapshot>)> {
        let pool = binding.rpc.get_pool_state().await?;
        let oracle = binding.rpc.get_oracle_state().await?;
        let escrow = binding.rpc.get_escrow_counts().await?;
        let cb = binding.rpc.get_circuit_breaker_state().await?;
        let threshold =
            aegis_core::u256::mul_div_floor_u128(cb.tvl_ref_ema, cb.cb_gamma_wad, WAD)?;
        let cb_triggered = threshold > 0 && cb.outflow_ewma >= threshold;
        let cb_utilization_pct = if threshold > 0 {
            Some(aegis_core::env::ratio_pct(cb.outflow_ewma, threshold, 2))
        } else {
            Some(0.0)
        };
        let oracle_age_sec = if oracle.epoch_ts == 0 {
            (self.max_oracle_age_sec + 1) as i64
        } else {
            now_ts.saturating_sub(oracle.epoch_ts as u64) as i64
        };
        let gas = match binding.rpc.get_address_balance().await {
            Ok(Some(balance)) => Some(GasAlertSnapshot {
                account: if binding.is_sunset {
                    format!("pool-{}-sunset", binding.market.market_id)
                } else {
                    format!("pool-{}", binding.market.market_id)
                },
                gas_reserve_nano: balance,
                min_gas_reserve_nano: self.min_gas_reserve_nano,
            }),
            Ok(None) => None,
            Err(err) => {
                log_warn(
                    "aegis-liquidator",
                    &format!(
                        "pool {} gas balance lookup failed for operational snapshot: {}",
                        binding.pool_address,
                        truncate_chars(&err.to_string(), 200)
                    ),
                );
                None
            }
        };
        Ok((
            MarketAlertSnapshot {
                market_id: binding.market.market_id as u32,
                name: binding.market.name.clone(),
                paused: pool.paused,
                halted_insolvent: pool.halted_insolvent,
                bad_debt_socialized: pool.bad_debt_socialized,
                cb_triggered,
                cb_utilization_pct,
                quarantined_count: escrow.quarantine,
                quarantine_amount_loan: 0,
                oracle_age_sec,
                max_oracle_age_sec: self.max_oracle_age_sec,
            },
            gas,
        ))
    }
}

#[async_trait]
impl LiquidationOpportunityProvider for MultiMarketScanningProvider {
    async fn list_candidates(&self, now_ts: u64) -> CoreResult<Vec<LiquidationCandidate>> {
        let bindings = self.refresh_or_current_bindings().await?;
        let discovered = {
            let mut disc = self.discovery.lock().await;
            let _poll = disc.poll_once(now_ts).await?;
            if !self.static_targets.is_empty() {
                let static_positions: Vec<DiscoveredPosition> = self
                    .static_targets
                    .iter()
                    .map(|t| DiscoveredPosition {
                        market_id: t.market_id,
                        position_address: t.position_address.to_raw_string(),
                        pool_address: String::new(),
                        owner: Some(
                            TonAddress::parse_basechain(&t.owner)
                                .map(|a| a.to_raw_string())
                                .unwrap_or_else(|_| t.owner.clone()),
                        ),
                        last_seen_lt: 0,
                        first_seen_ts: 0,
                        last_seen_ts: 0,
                    })
                    .collect();
                disc.merge_static_positions(&static_positions);
            }
            disc.positions().to_vec()
        };
        let targets = self.collect_targets(&discovered, &bindings)?;
        if targets.is_empty() {
            return Ok(Vec::new());
        }
        let feeds = self.feed_provider.feed_snapshots(now_ts).await?;
        if feeds.is_empty() {
            return Err(CoreError::invalid(
                "oracle feed provider returned no feeds for multi-market scan",
            ));
        }
        let bundle = OracleBundle::from_feed_snapshots(&feeds)?;
        let expected_root = U256::from_be_bytes(bundle.root());
        let mut candidates = Vec::new();
        let targets_total = targets.len();
        let mut markets_with_targets = 0usize;
        let mut markets_evaluated = 0usize;
        let mut targets_evaluated = 0usize;
        let mut last_scan_error: Option<String> = None;
        for binding in &bindings {
            let market_id = binding.market.market_id;
            let market_targets: Vec<&PositionTarget> = targets
                .iter()
                .filter(|t| t.market_id == market_id)
                .collect();
            if market_targets.is_empty() {
                continue;
            }
            markets_with_targets += 1;
            // M7: isolate per-market binding failures so one degraded market
            // never aborts scanning/liquidation of healthy markets.
            let pool_state = match binding.rpc.get_pool_state().await {
                Ok(state) => state,
                Err(err) => {
                    let reason = format!(
                        "market {market_id} scan skipped (degraded fail-closed): getPoolState failed: {err}"
                    );
                    log_warn("aegis-liquidator", &reason);
                    last_scan_error = Some(reason);
                    continue;
                }
            };
            let oracle_state = match binding.rpc.get_oracle_state().await {
                Ok(state) => state,
                Err(err) => {
                    let reason = format!(
                        "market {market_id} scan skipped (degraded fail-closed): getOracleState failed: {err}"
                    );
                    log_warn("aegis-liquidator", &reason);
                    last_scan_error = Some(reason);
                    continue;
                }
            };
            let risk_params = match binding.rpc.get_risk_params(&binding.pool_address).await {
                Ok(params) => params,
                Err(err) => {
                    let reason = format!(
                        "market {market_id} scan skipped (degraded fail-closed): getRiskParams failed: {err}"
                    );
                    log_warn("aegis-liquidator", &reason);
                    last_scan_error = Some(reason);
                    continue;
                }
            };
            let market = match reconcile_market_risk_params(&binding.market, &risk_params) {
                Ok(market) => market,
                Err(err) => {
                    let reason = format!(
                        "market {market_id} scan skipped (degraded fail-closed): invalid on-chain risk params: {err}"
                    );
                    log_warn("aegis-liquidator", &reason);
                    last_scan_error = Some(reason);
                    continue;
                }
            };
            let irm_state = match binding.rpc.get_irm_state().await {
                Ok(state) => state,
                Err(err) => {
                    let reason = format!(
                        "market {market_id} scan skipped (degraded fail-closed): getIrmState failed: {err}"
                    );
                    log_warn("aegis-liquidator", &reason);
                    last_scan_error = Some(reason);
                    continue;
                }
            };
            let col_feed_raw = match Self::feed_for(&feeds, market.col_feed_id) {
                Ok(feed) => feed,
                Err(err) => {
                    let reason = format!(
                        "market {market_id} scan skipped (degraded fail-closed): oracle feed {} unavailable: {err}",
                        market.col_feed_id
                    );
                    log_warn("aegis-liquidator", &reason);
                    last_scan_error = Some(reason);
                    continue;
                }
            };
            let loan_feed_raw = match Self::feed_for(&feeds, market.loan_feed_id) {
                Ok(feed) => feed,
                Err(err) => {
                    let reason = format!(
                        "market {market_id} scan skipped (degraded fail-closed): oracle feed {} unavailable: {err}",
                        market.loan_feed_id
                    );
                    log_warn("aegis-liquidator", &reason);
                    last_scan_error = Some(reason);
                    continue;
                }
            };
            if let Err(err) = validate_oracle_feed_future_skew(&col_feed_raw, now_ts, "col") {
                let reason = format!(
                    "market {market_id} scan skipped (degraded fail-closed): oracle feed skew: {err}"
                );
                log_warn("aegis-liquidator", &reason);
                last_scan_error = Some(reason);
                continue;
            }
            if let Err(err) = validate_oracle_feed_future_skew(&loan_feed_raw, now_ts, "loan") {
                let reason = format!(
                    "market {market_id} scan skipped (degraded fail-closed): oracle feed skew: {err}"
                );
                log_warn("aegis-liquidator", &reason);
                last_scan_error = Some(reason);
                continue;
            }
            let (col_feed, loan_feed, _epoch_age) = match validate_oracle_state_and_feeds(
                &oracle_state,
                now_ts,
                expected_root,
                &col_feed_raw,
                &loan_feed_raw,
            ) {
                Ok(v) => v,
                Err(err) => {
                    let reason = format!(
                        "market {market_id} scan skipped (degraded fail-closed): {err}"
                    );
                    log_warn("aegis-liquidator", &reason);
                    last_scan_error = Some(reason);
                    continue;
                }
            };
            let pool = match project_pool_state_with_irm(&market, &pool_state, &irm_state, now_ts)
            {
                Ok(pool) => pool,
                Err(err) => {
                    let reason = format!(
                        "market {market_id} scan skipped (degraded fail-closed): IRM accrual failed: {err}"
                    );
                    log_warn("aegis-liquidator", &reason);
                    last_scan_error = Some(reason);
                    continue;
                }
            };
            let max_oracle_age_sec = effective_max_oracle_age_sec(self.max_oracle_age_sec, &market);
            let max_relative_spread_wad = self
                .max_relative_spread_wad
                .min(market.delta_max_liq_wad);
            markets_evaluated += 1;
            for target in market_targets {
                let pos_state = match binding
                    .rpc
                    .get_position_state(&target.position_address)
                    .await
                {
                    Ok(state) => state,
                    Err(err) => {
                        let reason = format!(
                            "position {} in market {market_id} scan skipped (degraded fail-closed): getPositionState failed: {err}",
                            target.position_address
                        );
                        log_warn("aegis-liquidator", &reason);
                        last_scan_error = Some(reason);
                        continue;
                    }
                };
                if !pos_state.initialized || pos_state.debt_shares == 0 {
                    targets_evaluated += 1;
                    continue;
                }
                if pos_state.pool_addr != binding.pool_address {
                    targets_evaluated += 1;
                    continue;
                }
                let owner_addr = TonAddress::new(0, pos_state.owner_hash.to_be_bytes());
                let owner = owner_addr.to_raw_string();
                let pos = PositionSnapshot {
                    market_id,
                    owner: owner.clone(),
                    col_shares: pos_state.col_shares,
                    sup_shares: pos_state.sup_shares,
                    debt_shares: pos_state.debt_shares,
                    pending_wd_col: pos_state.pending_wd_col,
                    pending_wd_sup: pos_state.pending_wd_sup,
                };
                let scan = match scan_position(
                    &market,
                    &pool,
                    &pos,
                    &col_feed,
                    &loan_feed,
                    now_ts,
                ) {
                    Ok(scan) => scan,
                    Err(err) => {
                        let reason = format!(
                            "position {} in market {market_id} scan skipped (degraded fail-closed): {err}",
                            target.position_address
                        );
                        log_warn("aegis-liquidator", &reason);
                        last_scan_error = Some(reason);
                        continue;
                    }
                };
                targets_evaluated += 1;
                if !scan.is_liquidatable {
                    continue;
                }
                if scan.oracle_age_sec > max_oracle_age_sec {
                    continue;
                }
                let oracle_age_sec = scan.oracle_age_sec;
                let repay_amount = if scan.is_zombie {
                    1u128
                } else {
                    scan.repay_amount_loan_units
                };
                let max_debt_repay = scan.debt_amount.max(repay_amount);
                let min_seize = scan.min_seize_recommended.min(scan.seize_amount_col_units);
                candidates.push(LiquidationCandidate {
                    market_id: market_id as u32,
                    owner,
                    health_factor_wad: i128::try_from(scan.health_factor_wad)
                        .unwrap_or(i128::MAX),
                    oracle_age_sec: oracle_age_sec.min(i128::MAX as u64) as i64,
                    max_oracle_age_sec,
                    relative_spread_wad: scan.relative_spread_wad,
                    max_relative_spread_wad,
                    debt_amt: scan.debt_amount,
                    repay_amount,
                    max_debt_repay,
                    min_seize,
                    seize_amt: scan.seize_amount_col_units,
                    seize_shares: Some(scan.seize_shares),
                    actual_col_shares: Some(scan.actual_col_shares),
                    expected_profit_usd_wad: scan.expected_profit_usd_wad,
                    gas_cost_usd_wad: self.gas_cost_usd_wad,
                    market_halted_insolvent: pool.halted_insolvent,
                    is_zombie: scan.is_zombie,
                    now_ts,
                    pool_address: Some(binding.pool_address),
                    position_address: Some(target.position_address),
                });
            }
        }
        if (markets_with_targets > 0 && markets_evaluated == 0)
            || (targets_total > 0 && targets_evaluated == 0)
        {
            let detail = last_scan_error
                .unwrap_or_else(|| "no market or target could be evaluated".to_string());
            return Err(CoreError::RpcTransport(format!(
                "multi-market scan failed: evaluated {} of {} target(s) across {} market(s); all markets/targets were skipped: {}",
                targets_evaluated, targets_total, markets_with_targets, detail
            )));
        }
        Ok(candidates)
    }

    async fn get_operational_snapshot(
        &self,
        now_ts: u64,
    ) -> CoreResult<Option<OperationalSnapshot>> {
        let bindings = self.refresh_or_current_bindings().await?;
        if bindings.is_empty() {
            return Ok(None);
        }
        let mut markets = Vec::with_capacity(bindings.len());
        let mut gas = Vec::new();
        let mut successful_markets = 0usize;
        let mut market_errors: Vec<(u16, CoreError)> = Vec::new();
        for binding in &bindings {
            match self
                .collect_market_operational_snapshot(binding, now_ts)
                .await
            {
                Ok((market, gas_alert)) => {
                    markets.push(market);
                    if let Some(gas_alert) = gas_alert {
                        gas.push(gas_alert);
                    }
                    successful_markets += 1;
                }
                Err(err) => {
                    log_warn(
                        "aegis-liquidator",
                        &format!(
                            "market {} operational snapshot skipped (degraded): {}",
                            binding.market.market_id,
                            truncate_chars(&err.to_string(), 200)
                        ),
                    );
                    market_errors.push((binding.market.market_id, err));
                }
            }
        }
        if successful_markets == 0 {
            let detail = market_errors
                .iter()
                .map(|(market_id, err)| {
                    format!(
                        "market {market_id}: {}",
                        truncate_chars(&err.to_string(), 160)
                    )
                })
                .collect::<Vec<_>>()
                .join("; ");
            return Err(CoreError::RpcTransport(format!(
                "operational snapshot failed for all {} market(s): {}",
                bindings.len(),
                detail
            )));
        }
        if let Some(wallet) = self.wallet_address {
            match self.transport.get_address_balance(&wallet).await {
                Ok(Some(balance)) => gas.push(GasAlertSnapshot {
                    account: "liquidator".to_string(),
                    gas_reserve_nano: balance,
                    min_gas_reserve_nano: self.min_gas_reserve_nano,
                }),
                Ok(None) => {}
                Err(err) => {
                    log_warn(
                        "aegis-liquidator",
                        &format!(
                            "liquidator wallet balance lookup failed for operational snapshot: {}",
                            truncate_chars(&err.to_string(), 200)
                        ),
                    );
                }
            }
        }
        Ok(Some(OperationalSnapshot {
            now_ts,
            markets,
            gas,
        }))
    }

    async fn restore_discovery_state(&self, state: DiscoveryState) -> CoreResult<()> {
        if self.registry_client.is_some() {
            let _ = self.refresh_or_current_bindings().await?;
        }
        self.discovery.lock().await.restore_state(state)
    }

    async fn export_discovery_state(&self) -> CoreResult<Option<DiscoveryState>> {
        Ok(Some(self.discovery.lock().await.export_state()))
    }
}

// ============================================================================
// Checkpoint and daemon
// ============================================================================

/// Write-ahead pending/in-flight reservation persisted BEFORE `send_boc`
/// (W1A F-06). Ambiguous RPC errors keep the entry so retries remain blocked
/// until the in-flight TTL expires; only definitive pre-broadcast failures or
/// settlement release it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PendingLiquidationBroadcast {
    pub market_id: u32,
    pub owner: String,
    #[serde(default)]
    pub pool_address: Option<String>,
    pub reserved_ts: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LiquidatorCheckpointV1 {
    pub version: u32,
    pub cycle_count: u64,
    pub processed_candidates: u64,
    #[serde(default)]
    pub broadcasts: u64,
    /// Automatic pull-claimable refund claims (`OP_POOL_CLAIM_REFUND`) submitted.
    #[serde(default)]
    pub refunds_swept: u64,
    pub last_run_ts: u64,
    #[serde(default)]
    pub last_broadcast_keys: Vec<String>,
    #[serde(default)]
    pub policy_state: PolicyEngineSnapshot,
    #[serde(default)]
    pub discovery_state: DiscoveryState,
    #[serde(default)]
    pub pending_broadcasts: BTreeMap<String, PendingLiquidationBroadcast>,
    #[serde(default)]
    pub refund_sweep_state: BTreeMap<String, RefundSweepBackoffSnapshot>,
}

impl Default for LiquidatorCheckpointV1 {
    fn default() -> Self {
        Self {
            version: 1,
            cycle_count: 0,
            processed_candidates: 0,
            broadcasts: 0,
            refunds_swept: 0,
            last_run_ts: 0,
            last_broadcast_keys: Vec::new(),
            policy_state: PolicyEngineSnapshot::default(),
            discovery_state: DiscoveryState::default(),
            pending_broadcasts: BTreeMap::new(),
            refund_sweep_state: BTreeMap::new(),
        }
    }
}

pub struct LiquidatorDaemon {
    config: LiquidatorConfig,
    provider: Arc<dyn LiquidationOpportunityProvider>,
    broadcaster: Arc<dyn LiquidationBroadcaster>,
    store: CheckpointStore<LiquidatorCheckpointV1>,
    engine: PolicyEngine,
    dispatcher: Option<Arc<AlertDispatcher>>,
    state: Option<LiquidatorCheckpointV1>,
    provider_state_restored: bool,
    broadcaster_state_restored: bool,
}

impl LiquidatorDaemon {
    pub fn new(
        config: LiquidatorConfig,
        provider: Arc<dyn LiquidationOpportunityProvider>,
        broadcaster: Arc<dyn LiquidationBroadcaster>,
        dispatcher: Option<Arc<AlertDispatcher>>,
    ) -> CoreResult<Self> {
        let engine = PolicyEngine::new(PolicyConfig {
            min_margin_usd_wad: config.min_margin_usd_wad,
            cooldown_sec: config.cooldown_sec,
            max_global_tx_per_minute: config.max_global_tx_per_minute,
            in_flight_ttl_sec: config.in_flight_ttl_sec,
            last_attempt_ttl_sec: config.last_attempt_ttl_sec,
            max_entries: config.max_entries,
            allow_zombie_cleanup: config.allow_zombie_cleanup,
        })?;
        let store = CheckpointStore::new(config.checkpoint_path.clone());
        Ok(Self {
            config,
            provider,
            broadcaster,
            store,
            engine,
            dispatcher,
            state: None,
            provider_state_restored: false,
            broadcaster_state_restored: false,
        })
    }

    fn ensure_state(&mut self) -> CoreResult<&LiquidatorCheckpointV1> {
        if self.state.is_none() {
            let loaded = self.store.load()?;
            let cp = match loaded {
                Some(cp) => {
                    if cp.version != 1 {
                        return Err(CoreError::invalid(format!(
                            "unsupported liquidator checkpoint version {}",
                            cp.version
                        )));
                    }
                    self.engine.restore_state(cp.policy_state.clone())?;
                    cp
                }
                None => LiquidatorCheckpointV1::default(),
            };
            self.state = Some(cp);
        }
        self.state
            .as_ref()
            .ok_or_else(|| CoreError::invalid("liquidator state not initialized"))
    }

    pub fn state(&self) -> Option<&LiquidatorCheckpointV1> {
        self.state.as_ref()
    }

    pub fn engine(&self) -> &PolicyEngine {
        &self.engine
    }

    pub async fn run_cycle(&mut self, now_ts: Option<u64>) -> CoreResult<LiquidatorCheckpointV1> {
        let now = now_ts.unwrap_or_else(system_now_sec);
        let prev = self.ensure_state()?.clone();
        if !self.provider_state_restored {
            self.provider
                .restore_discovery_state(prev.discovery_state.clone())
                .await?;
            self.provider_state_restored = true;
        }
        if !self.broadcaster_state_restored {
            self.broadcaster
                .restore_sweep_state(prev.refund_sweep_state.clone())?;
            self.broadcaster_state_restored = true;
        }
        let candidates = self.provider.list_candidates(now).await?;
        let provider_discovery = self.provider.export_discovery_state().await?;
        let mut broadcast_keys: Vec<String> = Vec::new();
        let mut broadcast_count: u64 = 0;
        let mut pending_broadcasts = prev.pending_broadcasts.clone();
        pending_broadcasts.retain(|_, pending| {
            pending
                .reserved_ts
                .saturating_add(self.config.in_flight_ttl_sec)
                > now
        });
        for raw_candidate in &candidates {
            let mut candidate = raw_candidate.clone();
            // Provider timestamps cannot fast-forward policy cooldowns/rate limits.
            candidate.now_ts = now;
            let decision = self.engine.evaluate(&candidate, false);
            if !decision.allow {
                continue;
            }
            let canonical_owner = canonicalize_basechain(&candidate.owner)?;
            let key = PolicyEngine::key_for(
                candidate.market_id,
                candidate.pool_address,
                &candidate.owner,
            )?;
            let pool_raw = candidate.pool_address.map(|p| p.to_raw_string());
            // W1A F-06: write-ahead reserve + persist checkpoint BEFORE
            // broadcast()/send_boc so a crash or ambiguous RPC error cannot
            // retry immediately or double-send.
            self.engine.reserve_broadcast_for_pool(
                candidate.market_id,
                candidate.pool_address,
                &candidate.owner,
                now,
            )?;
            pending_broadcasts.insert(
                key.clone(),
                PendingLiquidationBroadcast {
                    market_id: candidate.market_id,
                    owner: canonical_owner,
                    pool_address: pool_raw,
                    reserved_ts: now,
                },
            );
            let mut write_ahead = prev.clone();
            write_ahead.policy_state = self.engine.export_state();
            write_ahead.pending_broadcasts = pending_broadcasts.clone();
            write_ahead.refund_sweep_state = self.broadcaster.export_sweep_state();
            write_ahead.last_run_ts = now;
            if let Err(err) = self.store.save(&write_ahead) {
                let _ = self.engine.release_reservation_for_pool(
                    candidate.market_id,
                    candidate.pool_address,
                    &candidate.owner,
                );
                pending_broadcasts.remove(&key);
                return Err(err);
            }
            match self.broadcaster.broadcast(&candidate, &decision).await {
                Ok(()) => {
                    self.engine.record_broadcast_for_pool(
                        candidate.market_id,
                        candidate.pool_address,
                        &candidate.owner,
                        now,
                    )?;
                    pending_broadcasts.remove(&key);
                    broadcast_count += 1;
                    broadcast_keys.push(key);
                }
                Err(err) => {
                    if self.broadcaster.last_broadcast_error_pre_broadcast() {
                        // Definitive pre-broadcast rejection: release reservation.
                        self.engine.release_reservation_for_pool(
                            candidate.market_id,
                            candidate.pool_address,
                            &candidate.owner,
                        )?;
                        pending_broadcasts.remove(&key);
                        let mut released = prev.clone();
                        released.policy_state = self.engine.export_state();
                        released.pending_broadcasts = pending_broadcasts.clone();
                        released.refund_sweep_state =
                            self.broadcaster.export_sweep_state();
                        released.last_run_ts = now;
                        self.store.save(&released)?;
                    }
                    // Otherwise the RPC result is ambiguous (post-send): keep
                    // the in-flight reservation/pending marker until TTL/settlement.
                    let short = truncate_chars(&err.to_string(), 200);
                    log_warn("aegis-liquidator", &format!("broadcast rejected: {short}"));
                }
            }
        }
        let mut next = prev.clone();
        next.pending_broadcasts = pending_broadcasts;
        let mut refunds_swept = 0u64;
        match self.broadcaster.sweep_refunds(now).await {
            Ok(n) => refunds_swept = n,
            Err(err) => {
                let short = truncate_chars(&err.to_string(), 200);
                log_warn(
                    "aegis-liquidator",
                    &format!("automatic claim-refund sweep failed: {short}"),
                );
            }
        }
        next.cycle_count = prev.cycle_count.saturating_add(1);
        next.processed_candidates = prev
            .processed_candidates
            .saturating_add(candidates.len() as u64);
        next.broadcasts = prev.broadcasts.saturating_add(broadcast_count);
        next.refunds_swept = prev.refunds_swept.saturating_add(refunds_swept);
        next.last_run_ts = now;
        next.last_broadcast_keys.extend(broadcast_keys);
        if next.last_broadcast_keys.len() > 100 {
            let excess = next.last_broadcast_keys.len() - 100;
            next.last_broadcast_keys.drain(0..excess);
        }
        next.policy_state = self.engine.export_state();
        next.refund_sweep_state = self.broadcaster.export_sweep_state();
        if let Some(discovery_state) = provider_discovery {
            next.discovery_state = discovery_state;
        }
        // Persist policy/broadcast state BEFORE operational alert collection so
        // alert-snapshot errors can never abort the checkpoint save (AUD2-L7).
        self.store.save(&next)?;
        self.state = Some(next.clone());

        if let Some(dispatcher) = &self.dispatcher {
            match self.provider.get_operational_snapshot(now).await {
                Ok(Some(snapshot)) => match derive_operational_alerts(&snapshot) {
                    Ok(alerts) if !alerts.is_empty() => {
                        if let Err(err) = dispatcher.dispatch_many(&alerts, Some(now)).await {
                            log_warn(
                                "aegis-liquidator",
                                &format!(
                                    "alert dispatch failed (checkpoint preserved): {}",
                                    truncate_chars(&err.to_string(), 200)
                                ),
                            );
                        }
                    }
                    Ok(_) => {}
                    Err(err) => {
                        log_warn(
                            "aegis-liquidator",
                            &format!(
                                "alert derivation failed (checkpoint preserved): {}",
                                truncate_chars(&err.to_string(), 200)
                            ),
                        );
                    }
                },
                Ok(None) => {}
                Err(err) => {
                    log_warn(
                        "aegis-liquidator",
                        &format!(
                            "operational snapshot failed (checkpoint preserved): {}",
                            truncate_chars(&err.to_string(), 200)
                        ),
                    );
                }
            }
        }
        Ok(next)
    }

    pub fn config(&self) -> &LiquidatorConfig {
        &self.config
    }
}

pub struct LiquidatorDaemonDeps {
    pub provider: Arc<dyn LiquidationOpportunityProvider>,
    pub broadcaster: Arc<dyn LiquidationBroadcaster>,
    pub dispatcher: Option<Arc<AlertDispatcher>>,
    pub lite_pool: Option<Arc<LiteClientPool>>,
}

pub async fn run_liquidator_daemon(
    config: LiquidatorConfig,
    deps: LiquidatorDaemonDeps,
) -> CoreResult<()> {
    let poll_interval_ms = config.poll_interval_ms;
    let max_errors = config.max_consecutive_errors;
    let healthcheck = config.healthcheck_path.clone();
    let lite_pool = deps.lite_pool;
    let daemon = Arc::new(tokio::sync::Mutex::new(LiquidatorDaemon::new(
        config,
        deps.provider,
        deps.broadcaster,
        deps.dispatcher,
    )?));
    let result = run_daemon_loop(
        "aegis-liquidator",
        poll_interval_ms,
        max_errors,
        healthcheck,
        move || {
            let daemon = daemon.clone();
            async move {
                let cp = daemon.lock().await.run_cycle(None).await?;
                log_info(
                    "aegis-liquidator",
                    &format!(
                        "cycle={} processed={} broadcasts={}",
                        cp.cycle_count, cp.processed_candidates, cp.broadcasts
                    ),
                );
                Ok(())
            }
        },
    )
    .await;
    if let Some(pool) = lite_pool {
        pool.close_all();
    }
    result
}

type DaemonComponents = (
    Arc<dyn LiquidationOpportunityProvider>,
    Arc<dyn LiquidationBroadcaster>,
    Option<Arc<LiteClientPool>>,
);

/// Builds the production daemon dependencies from environment configuration.
pub fn build_daemon_from_env(
    config: &LiquidatorConfig,
    env: &EnvMap,
    http: Arc<dyn HttpTransport>,
) -> CoreResult<LiquidatorDaemonDeps> {
    let dispatcher = create_alert_dispatcher_from_env(env, http.clone())?;
    let kyt_config = KytConfig::from_env(env)?;
    let kyt_gateway = Arc::new(KytGateway::new(kyt_config, http.clone())?);
    let markets = configured_market_pools(config);
    if !config.dry_run {
        validate_live_liquidator_config(config)?;
    }
    let (provider, broadcaster, lite_pool): DaemonComponents = match (
        config.rpc_endpoint.is_some() || config.ton_rpc_source == TonRpcSource::Adnl,
        markets.is_empty() && config.protocol_registry_address.is_none(),
    ) {
        (true, false) => {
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
            let stack = build_ton_rpc_stack(&stack_cfg, http)?;
            let transport: Arc<dyn TonRpcTransport> = stack.transport;
            let lite_pool = stack.lite_pool;
            let feeds: Arc<dyn OracleFeedProvider> = match &config.oracle_bundle_path {
                Some(path) => Arc::new(FileFeedProvider::new(path.clone())),
                None => Arc::new(StaticFeedProvider::new(Vec::new())),
            };
            let targets = match &config.watchlist_path {
                Some(path) => load_watchlist_file(path)?,
                None => Vec::new(),
            };
            let optional_market_ids = configured_optional_market_ids(config);
            let provider: Arc<dyn LiquidationOpportunityProvider> =
                if let Some(registry) = config.protocol_registry_address {
                    Arc::new(
                        MultiMarketScanningProvider::new_with_registry(
                            transport.clone(),
                            registry,
                            config.discovery_config.clone(),
                            targets,
                            feeds.clone(),
                            config.max_oracle_age_sec,
                            config.max_relative_spread_wad,
                            config.gas_cost_usd_wad,
                        )?
                        .with_optional_markets(optional_market_ids.iter().copied())
                        .with_min_gas_reserve_nano(config.min_gas_reserve_nano)
                        .with_wallet_address(config.wallet_address),
                    )
                } else {
                    Arc::new(
                        MultiMarketScanningProvider::new(
                            transport.clone(),
                            markets.clone(),
                            config.discovery_config.clone(),
                            targets,
                            feeds.clone(),
                            config.max_oracle_age_sec,
                            config.max_relative_spread_wad,
                            config.gas_cost_usd_wad,
                        )?
                        .with_optional_markets(optional_market_ids.iter().copied())
                        .with_min_gas_reserve_nano(config.min_gas_reserve_nano)
                        .with_wallet_address(config.wallet_address),
                    )
                };
            let broadcaster: Arc<dyn LiquidationBroadcaster> = if config.dry_run {
                Arc::new(DryRunBroadcaster)
            } else {
                let wallet = match config.wallet_address {
                    Some(wallet) => wallet,
                    None => build_wallet_signer_from_sources(
                        config.wallet_seed_file.as_deref(),
                        config.wallet_seed_env.as_deref(),
                        config.wallet_subwallet_id,
                    )?
                    .map(|signer| signer.address())
                    .ok_or_else(|| {
                        CoreError::Config(
                            "LIQUIDATOR_DRY_RUN=false requires LIQUIDATOR_WALLET_ADDRESS (or a built-in WalletV4R2 seed)"
                                .to_string(),
                        )
                    })?,
                };
                let has_wallet_seed =
                    config.wallet_seed_file.is_some() || config.wallet_seed_env.is_some();
                let signer: Arc<dyn BocSigner> =
                    match (&config.signer_hook_path, has_wallet_seed) {
                        (Some(path), false) => Arc::new(
                            CommandBocSigner::new(path.clone())?
                                .with_timeout_ms(config.signer_hook_timeout_ms)?,
                        ),
                        (None, true) => Arc::new(WalletV4R2BocSigner::from_config(
                            config,
                            transport.clone(),
                        )?),
                        (Some(_), true) => {
                            return Err(CoreError::Config(
                                "LIQUIDATOR_SIGNER_HOOK_PATH conflicts with built-in WalletV4R2 seed configuration (LIQUIDATOR_WALLET_SEED_FILE / LIQUIDATOR_WALLET_SEED_ENV); configure exactly one signer backend"
                                    .to_string(),
                            ));
                        }
                        (None, false) => {
                            return Err(CoreError::Config(
                                "LIQUIDATOR_DRY_RUN=false requires exactly one signer backend: LIQUIDATOR_SIGNER_HOOK_PATH or a built-in WalletV4R2 seed (LIQUIDATOR_WALLET_SEED_FILE / LIQUIDATOR_WALLET_SEED_ENV)"
                                    .to_string(),
                            ));
                        }
                    };
                let registry_mode = config.protocol_registry_address.is_some();
                let jetton_wallets =
                    required_live_jetton_wallets(config, &markets, registry_mode)?;
                if let Some(registry) = config.protocol_registry_address {
                    Arc::new(
                        LiveTonBroadcaster::new_with_registry(
                            transport.clone(),
                            signer,
                            wallet,
                            registry,
                            jetton_wallets,
                            feeds.clone(),
                            config.forward_ton_amount,
                        )?
                        .with_optional_markets(optional_market_ids.iter().copied())
                        .with_min_gas_reserve_nano(config.min_gas_reserve_nano)
                        .with_policy_limits(
                            config.allow_zombie_cleanup,
                            config.min_margin_usd_wad,
                        )
                        .with_max_oracle_age_sec(config.max_oracle_age_sec)
                        .with_min_refund_sweep_units(config.min_refund_sweep_units)
                        .with_reservation_ttl_sec(config.in_flight_ttl_sec)
                        .with_kyt_gateway(kyt_gateway.clone()),
                    )
                } else {
                    Arc::new(
                        LiveTonBroadcaster::new(
                            transport.clone(),
                            signer,
                            wallet,
                            markets.clone(),
                            jetton_wallets,
                            feeds.clone(),
                            config.forward_ton_amount,
                        )?
                        .with_min_gas_reserve_nano(config.min_gas_reserve_nano)
                        .with_policy_limits(
                            config.allow_zombie_cleanup,
                            config.min_margin_usd_wad,
                        )
                        .with_max_oracle_age_sec(config.max_oracle_age_sec)
                        .with_min_refund_sweep_units(config.min_refund_sweep_units)
                        .with_reservation_ttl_sec(config.in_flight_ttl_sec)
                        .with_kyt_gateway(kyt_gateway.clone()),
                    )
                }
            };
            (provider, broadcaster, lite_pool)
        }
        _ => (Arc::new(EmptyProvider), Arc::new(DryRunBroadcaster), None),
    };
    Ok(LiquidatorDaemonDeps {
        provider,
        broadcaster,
        dispatcher,
        lite_pool,
    })
}

/// Loads config from process env and runs the daemon (used by `main.rs`).
pub async fn run_from_env(env: &EnvMap) -> CoreResult<()> {
    let config = load_liquidator_config(env)?;
    if configured_market_pools(&config).is_empty() && config.protocol_registry_address.is_none() {
        return Err(CoreError::Config(
            "aegis-liquidator requires at least one configured market pool (POOL_ADDRESS_MARKET_0..2 or legacy POOL_ADDRESS) or PROTOCOL_REGISTRY_ADDRESS"
                .to_string(),
        ));
    }
    if config.rpc_endpoint.is_none() && config.ton_rpc_source != TonRpcSource::Adnl {
        return Err(CoreError::Config(
            "aegis-liquidator requires RPC_ENDPOINT (or TON_RPC_SOURCE=adnl)".to_string(),
        ));
    }
    let http: Arc<dyn HttpTransport> = Arc::new(UreqHttpTransport);
    let deps = build_daemon_from_env(&config, env, http)?;
    run_liquidator_daemon(config, deps).await
}

/// Helper to compute `map` of account balances etc. for tests.
pub fn empty_operational_snapshot(now_ts: u64) -> OperationalSnapshot {
    OperationalSnapshot {
        now_ts,
        markets: Vec::new(),
        gas: Vec::new(),
    }
}

/// Deterministic placeholder used by tests to ensure `BTreeMap` import is used
/// in public API contexts without exposing internals.
pub fn canonical_broadcast_keys(keys: &[String]) -> BTreeMap<String, usize> {
    let mut map = BTreeMap::new();
    for k in keys {
        *map.entry(k.clone()).or_insert(0) += 1;
    }
    map
}

#[cfg(test)]
mod tests {
    use super::*;
    use aegis_core::alerts::{AlertEvent, AlertSender};
    use aegis_core::liquidation::simulate_liquidation;
    use aegis_core::ton::stack::{GetMethodResult, SendBocResult, StackValue};
    use aegis_core::ton::wallet::validate_signed_wallet_external_boc;
    use async_trait::async_trait;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::Mutex;
    use tempfile::tempdir;

    fn test_config(dir: &Path) -> LiquidatorConfig {
        LiquidatorConfig {
            checkpoint_path: dir.join("liquidator-state.json"),
            poll_interval_ms: 1000,
            max_consecutive_errors: 10,
            healthcheck_path: None,
            cooldown_sec: 30,
            min_margin_usd_wad: WAD,
            max_global_tx_per_minute: 20,
            in_flight_ttl_sec: 180,
            last_attempt_ttl_sec: 3600,
            max_entries: 64,
            max_oracle_age_sec: 120,
            max_relative_spread_wad: DEFAULT_MAX_RELATIVE_SPREAD_WAD,
            gas_cost_usd_wad: DEFAULT_GAS_COST_USD_WAD,
            min_gas_reserve_nano: 500_000_000,
            rpc_endpoint: None,
            rpc_api_key: None,
            ton_rpc_source: TonRpcSource::default(),
            ton_network: TonNetwork::Mainnet,
            rpc_fallback_endpoints: Vec::new(),
            ton_liteserver_config_path: None,
            ton_adnl_max_connections: aegis_core::DEFAULT_TON_ADNL_MAX_CONNECTIONS,
            ton_adnl_timeout_ms: aegis_core::DEFAULT_TON_ADNL_TIMEOUT_MS,
            pool_address: None,
            market_pool_addresses: vec![None; MAX_MARKET_COUNT],
            watchlist_path: None,
            oracle_bundle_path: None,
            dry_run: true,
            allow_zombie_cleanup: false,
            wallet_address: None,
            jetton_wallet_addresses: vec![None; MAX_MARKET_COUNT],
            explicit_jetton_wallet_markets: BTreeSet::new(),
            signer_hook_path: None,
            signer_hook_timeout_ms: DEFAULT_SIGNER_HOOK_TIMEOUT_MS,
            wallet_seed_file: None,
            wallet_seed_env: None,
            wallet_subwallet_id: WALLET_V4R2_DEFAULT_SUBWALLET_ID,
            forward_ton_amount: DEFAULT_LIQUIDATOR_FORWARD_TON_NANO,
            min_refund_sweep_units: DEFAULT_MIN_REFUND_SWEEP_UNITS,
            protocol_registry_address: None,
            discovery_config: DiscoveryConfig::default(),
        }
    }

    struct NeverTestHttp;

    #[async_trait]
    impl HttpTransport for NeverTestHttp {
        async fn send(&self, _request: HttpRequest) -> CoreResult<HttpResponse> {
            Err(CoreError::Http(
                "disabled test KYT gateway must not call HTTP".to_string(),
            ))
        }
    }

    fn disabled_kyt_gateway() -> Arc<KytGateway> {
        Arc::new(
            KytGateway::new(
                KytConfig {
                    enabled: false,
                    ..KytConfig::default()
                },
                Arc::new(NeverTestHttp),
            )
            .unwrap(),
        )
    }

    fn test_wallet_signer() -> WalletV4R2Signer {
        WalletV4R2Signer::from_seed([0x42u8; 32]).unwrap()
    }

    fn test_wallet_address() -> TonAddress {
        test_wallet_signer().address()
    }

    fn risk_params_stack_for_market(market: &MarketConfig) -> Vec<StackValue> {
        vec![
            StackValue::int(u128::from(market.col_decimals)),
            StackValue::int(u128::from(market.loan_decimals)),
            StackValue::int(u128::from(market.col_feed_id)),
            StackValue::int(u128::from(market.loan_feed_id)),
            StackValue::int(market.lltv_wad),
            StackValue::int(market.hf_target_wad),
            StackValue::int(market.hf_crit_wad),
            StackValue::int(market.lif_min_wad),
            StackValue::int(market.lif_max_wad),
            StackValue::int(market.epsilon_wad),
            StackValue::int(market.phi_liq_wad),
            StackValue::int(market.dust_loan_units),
            StackValue::int(u128::from(market.t_lock_sec)),
        ]
    }

    fn default_risk_params_stack(market_id: u16) -> Vec<StackValue> {
        risk_params_stack_for_market(&liquidator_market_config(market_id).unwrap())
    }

    fn default_irm_state_stack() -> Vec<StackValue> {
        vec![
            StackValue::int(u128::from(u32::MAX)),
            StackValue::int(0),
            StackValue::int(0),
            StackValue::int(0),
        ]
    }

    fn default_wallet_data_stack(balance: u128) -> Vec<StackValue> {
        vec![
            StackValue::int(balance),
            StackValue::Null,
            StackValue::Null,
            StackValue::Cell(CellBuilder::new().build().unwrap().to_boc()),
        ]
    }

    fn feed_bundle_root(feeds: &[FeedSnapshot]) -> U256 {
        U256::from_be_bytes(OracleBundle::from_feed_snapshots(feeds).unwrap().root())
    }

    fn owner_raw(i: u32) -> String {
        format!("0:{:064x}", i + 1)
    }

    fn good_candidate(now: u64, owner: &str) -> LiquidationCandidate {
        LiquidationCandidate {
            market_id: 0,
            owner: owner.to_string(),
            health_factor_wad: 900_000_000_000_000_000,
            oracle_age_sec: 10,
            max_oracle_age_sec: 120,
            relative_spread_wad: 10_000_000_000_000_000,
            max_relative_spread_wad: DEFAULT_MAX_RELATIVE_SPREAD_WAD,
            debt_amt: 1_000_000,
            repay_amount: 1_000_000,
            max_debt_repay: 1_000_000,
            min_seize: 0,
            seize_amt: 1_100_000,
            seize_shares: Some(1_090_000),
            actual_col_shares: Some(1_100_000),
            expected_profit_usd_wad: 5_000_000_000_000_000_000,
            gas_cost_usd_wad: DEFAULT_GAS_COST_USD_WAD,
            market_halted_insolvent: false,
            is_zombie: false,
            now_ts: now,
            pool_address: None,
            position_address: None,
        }
    }

    struct MockProvider {
        candidates: Mutex<Vec<LiquidationCandidate>>,
        snapshot: Mutex<Option<OperationalSnapshot>>,
    }

    #[async_trait]
    impl LiquidationOpportunityProvider for MockProvider {
        async fn list_candidates(&self, now_ts: u64) -> CoreResult<Vec<LiquidationCandidate>> {
            let mut candidates = self.candidates.lock().unwrap().clone();
            for c in &mut candidates {
                c.now_ts = now_ts;
            }
            Ok(candidates)
        }
        async fn get_operational_snapshot(
            &self,
            _now_ts: u64,
        ) -> CoreResult<Option<OperationalSnapshot>> {
            Ok(self.snapshot.lock().unwrap().clone())
        }
    }

    struct MockBroadcaster {
        calls: Mutex<Vec<String>>,
        fail: AtomicUsize,
    }

    #[async_trait]
    impl LiquidationBroadcaster for MockBroadcaster {
        async fn broadcast(
            &self,
            candidate: &LiquidationCandidate,
            _decision: &PolicyDecision,
        ) -> CoreResult<()> {
            if self.fail.load(Ordering::SeqCst) > 0 {
                self.fail.fetch_sub(1, Ordering::SeqCst);
                return Err(CoreError::Http("broadcast failed".to_string()));
            }
            self.calls
                .lock()
                .unwrap()
                .push(format!("{}:{}", candidate.market_id, candidate.owner));
            Ok(())
        }
    }

    struct MockAlertSender {
        sent: Mutex<Vec<AlertEvent>>,
    }

    #[async_trait]
    impl AlertSender for MockAlertSender {
        async fn send(&self, alert: &AlertEvent) -> CoreResult<()> {
            self.sent.lock().unwrap().push(alert.clone());
            Ok(())
        }
    }

    #[test]
    fn config_env_alignment_and_t08_pool_validation() {
        let mut env = EnvMap::new();
        env.insert(
            "LIQUIDATOR_POLL_INTERVAL_MS".to_string(),
            "5000".to_string(),
        );
        env.insert("POLICY_COOLDOWN_SEC".to_string(), "45".to_string());
        env.insert("POLICY_MIN_MARGIN_USD".to_string(), "2.5".to_string());
        env.insert(
            "POLICY_MAX_GLOBAL_TX_PER_MINUTE".to_string(),
            "10".to_string(),
        );
        env.insert("POLICY_IN_FLIGHT_TTL_SEC".to_string(), "90".to_string());
        env.insert("MAX_ORACLE_AGE_SEC".to_string(), "60".to_string());
        env.insert("MIN_GAS_RESERVE_TON".to_string(), "0.25".to_string());
        env.insert("CHECKPOINT_PATH".to_string(), "/tmp/liq.json".to_string());
        env.insert(
            "RPC_ENDPOINT".to_string(),
            "https://toncenter.example.com/api/v2/jsonRPC".to_string(),
        );
        env.insert(
            "POOL_ADDRESS".to_string(),
            "EQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAM9c".to_string(),
        );
        env.insert("RPC_API_KEY".to_string(), "secret-liq-key".to_string());
        let cfg = load_liquidator_config(&env).unwrap();
        let dbg = format!("{cfg:?}");
        assert!(!dbg.contains("secret-liq-key"));
        assert!(dbg.contains("redacted"));
        assert_eq!(cfg.poll_interval_ms, 5000);
        assert_eq!(cfg.cooldown_sec, 45);
        assert_eq!(cfg.min_margin_usd_wad, 2_500_000_000_000_000_000);
        assert_eq!(cfg.max_global_tx_per_minute, 10);
        assert_eq!(cfg.in_flight_ttl_sec, 90);
        assert_eq!(cfg.max_oracle_age_sec, 60);
        assert_eq!(cfg.min_gas_reserve_nano, 250_000_000);
        assert!(cfg.pool_address.unwrap().is_basechain());
        // Default min_sources style defaults: last_attempt ttl >= cooldown, max_entries bounded.
        assert!(cfg.last_attempt_ttl_sec >= cfg.cooldown_sec);
        assert_eq!(cfg.max_entries, 4096);

        // RPC without pool rejected.
        let mut bad = env.clone();
        bad.remove("POOL_ADDRESS");
        assert!(load_liquidator_config(&bad).is_err());
        // Masterchain pool rejected (T-08).
        let mut mc = env.clone();
        mc.insert("POOL_ADDRESS".to_string(), format!("-1:{:064x}", 1));
        assert!(load_liquidator_config(&mc).is_err());
        // Both unset => dry-run allowed.
        let mut dry = EnvMap::new();
        dry.insert("POLL_INTERVAL_MS".to_string(), "1000".to_string());
        let cfg = load_liquidator_config(&dry).unwrap();
        assert!(cfg.rpc_endpoint.is_none());
        assert_eq!(cfg.poll_interval_ms, 1000);
    }

    #[test]
    fn subop_liquidate_payload_builder_and_h8_cap_check() {
        let proof = OracleProof {
            feed_id: 0,
            price_wad: WAD,
            sigma_wad: 0,
            sample_ts: 1_700_000_000,
            steps: vec![aegis_core::OracleMerkleStep {
                is_right: true,
                sibling: [0xaa; 32],
            }],
        };
        let owner = owner_raw(1);
        let cell = build_subop_liquidate_payload(&owner, 77, 123, &proof, &proof).unwrap();
        assert_eq!(cell.refs().len(), 1);
        assert_eq!(cell.bit_len(), 351);
        // Masterchain owner rejected.
        assert!(
            build_subop_liquidate_payload(&format!("-1:{:064x}", 1), 1, 0, &proof, &proof).is_err()
        );
        // Non-liquidatable opportunity rejected.
        let market = aegis_core::liquidation::market_config(0).unwrap();
        let pool = PoolStateSnapshot {
            market_id: 0,
            c_total: 1_000_000_000_000_000_000,
            c_shares: 1_000_000_000_000_000_000,
            b_total: 1_000_000_000_000_000_000,
            b_shares: 1_000_000_000_000_000_000,
            s_total: 1_000_000_000_000_000_000,
            s_shares: 1_000_000_000_000_000_000,
            r_reserve: 0,
            bad_debt_socialized: 0,
            halted_insolvent: false,
            paused: false,
        };
        let pos = PositionSnapshot {
            market_id: 0,
            owner: owner.clone(),
            col_shares: 1_500_000_000_000,
            sup_shares: 0,
            debt_shares: 900_000_000,
            pending_wd_col: 500_000_000_000,
            pending_wd_sup: 0,
        };
        let col_feed = FeedSnapshot {
            feed_id: 0,
            price_wad: WAD,
            sigma0_wad: 0,
            sample_ts: 1_700_000_000,
        };
        let loan_feed = FeedSnapshot {
            feed_id: 1,
            price_wad: WAD,
            sigma0_wad: 0,
            sample_ts: 1_700_000_000,
        };
        let scan =
            scan_position(&market, &pool, &pos, &col_feed, &loan_feed, 1_700_000_000).unwrap();
        assert!(!scan.is_liquidatable);
        assert!(build_liquidation_payload_for_opportunity(&scan, 1, 0, &proof, &proof).is_err());
        // Direct simulation on-chain parity still holds (healthy position => no liquidation).
        let sim = simulate_liquidation(
            &market,
            &pool,
            &pos,
            &col_feed,
            &loan_feed,
            1_700_000_000,
            1000,
            0,
        )
        .unwrap();
        assert!(!sim.is_liquidatable);
        assert_eq!(sim.seize_cs, 0);
    }

    #[tokio::test]
    async fn daemon_cycle_broadcasts_checkpoints_restores_and_dedups_alerts() {
        let dir = tempdir().unwrap();
        let config = test_config(dir.path());
        let provider = Arc::new(MockProvider {
            candidates: Mutex::new(vec![good_candidate(1000, &owner_raw(0))]),
            snapshot: Mutex::new(Some(OperationalSnapshot {
                now_ts: 1000,
                markets: vec![MarketAlertSnapshot {
                    market_id: 0,
                    name: "TON / USDT".to_string(),
                    paused: true,
                    halted_insolvent: false,
                    bad_debt_socialized: 0,
                    cb_triggered: true,
                    cb_utilization_pct: Some(101.0),
                    quarantined_count: 1,
                    quarantine_amount_loan: 42,
                    oracle_age_sec: 200,
                    max_oracle_age_sec: 120,
                }],
                gas: Vec::new(),
            })),
        });
        let broadcaster = Arc::new(MockBroadcaster {
            calls: Mutex::new(Vec::new()),
            fail: AtomicUsize::new(0),
        });
        let alert_sender = Arc::new(MockAlertSender {
            sent: Mutex::new(Vec::new()),
        });
        let dispatcher = Arc::new(AlertDispatcher::new(alert_sender.clone(), 300).unwrap());
        let mut daemon = LiquidatorDaemon::new(
            config.clone(),
            provider.clone(),
            broadcaster.clone(),
            Some(dispatcher.clone()),
        )
        .unwrap();
        let cp = daemon.run_cycle(Some(1000)).await.unwrap();
        assert_eq!(cp.cycle_count, 1);
        assert_eq!(cp.processed_candidates, 1);
        assert_eq!(cp.broadcasts, 1);
        assert_eq!(broadcaster.calls.lock().unwrap().len(), 1);
        assert_eq!(cp.last_broadcast_keys, vec![format!("0:{}", owner_raw(0))]);
        assert_eq!(alert_sender.sent.lock().unwrap().len(), 4); // cb-trip, quarantine, oracle-stale, paused
                                                                // Second cycle: in-flight/cooldown blocks broadcast; alerts deduped.
        let cp2 = daemon.run_cycle(Some(1001)).await.unwrap();
        assert_eq!(cp2.broadcasts, 1);
        assert_eq!(broadcaster.calls.lock().unwrap().len(), 1);
        assert_eq!(alert_sender.sent.lock().unwrap().len(), 4);
        // Restart daemon from checkpoint: policy state restored, still blocked.
        let mut daemon2 = LiquidatorDaemon::new(
            config.clone(),
            provider.clone(),
            broadcaster.clone(),
            Some(dispatcher.clone()),
        )
        .unwrap();
        let cp3 = daemon2.run_cycle(Some(1010)).await.unwrap();
        assert_eq!(cp3.broadcasts, 1);
        assert_eq!(cp3.cycle_count, 3);
        assert_eq!(broadcaster.calls.lock().unwrap().len(), 1);
        // Advance beyond in-flight TTL (180) and cooldown (30): allowed again.
        let cp4 = daemon2.run_cycle(Some(1200)).await.unwrap();
        assert_eq!(cp4.broadcasts, 2);
        assert_eq!(broadcaster.calls.lock().unwrap().len(), 2);
        // Failure does not consume broadcast count/state.
        broadcaster.fail.store(1, Ordering::SeqCst);
        let cp5 = daemon2.run_cycle(Some(1400)).await.unwrap();
        assert_eq!(cp5.broadcasts, 2);
        assert_eq!(broadcaster.calls.lock().unwrap().len(), 2);
        // Checkpoint file exists and roundtrips.
        let store = CheckpointStore::<LiquidatorCheckpointV1>::new(&config.checkpoint_path);
        let saved = store.load().unwrap().unwrap();
        assert_eq!(saved.cycle_count, 5);
        assert_eq!(saved.policy_state, daemon2.engine().export_state());
    }

    #[derive(Default)]
    struct MockTransport {
        responses: Mutex<std::collections::VecDeque<GetMethodResult>>,
        calls: Mutex<Vec<String>>,
    }

    #[async_trait]
    impl TonRpcTransport for MockTransport {
        async fn run_get_method(
            &self,
            _address: &TonAddress,
            method: &str,
            _stack: Vec<StackValue>,
        ) -> CoreResult<GetMethodResult> {
            self.calls.lock().unwrap().push(method.to_string());
            self.responses
                .lock()
                .unwrap()
                .pop_front()
                .ok_or_else(|| CoreError::RpcTransport(format!("no mock response for {method}")))
        }
        async fn send_boc(&self, _boc: &[u8]) -> CoreResult<SendBocResult> {
            Ok(SendBocResult {
                accepted: true,
                hash: None,
            })
        }
    }

    #[tokio::test]
    async fn rpc_scanning_provider_uses_effective_col_shares_and_reports_candidates() {
        let addr_boc = aegis_core::CellBuilder::new()
            .store_address(&TonAddress::new(0, [0u8; 32]))
            .unwrap()
            .build()
            .unwrap()
            .to_boc();
        let pool_stack = |market_id: u16| -> Vec<StackValue> {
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
        };
        let pos_stack = |col_shares: u128, pending: u128, debt_shares: u128| -> Vec<StackValue> {
            vec![
                StackValue::bool(true),
                StackValue::Slice(addr_boc.clone()),
                StackValue::int(1),
                StackValue::int(0),
                StackValue::int(col_shares),
                StackValue::int(debt_shares),
                StackValue::int(pending),
                StackValue::int(0),
                StackValue::int(0),
                StackValue::int(0),
                StackValue::int(0),
            ]
        };
        let market = aegis_core::liquidation::market_config(0).unwrap();
        let feeds_vec = vec![
            FeedSnapshot {
                feed_id: 0,
                price_wad: WAD,
                sigma0_wad: 0,
                sample_ts: 1_700_000_000,
            },
            FeedSnapshot {
                feed_id: 1,
                price_wad: WAD,
                sigma0_wad: 0,
                sample_ts: 1_700_000_000,
            },
        ];
        let oracle_root = feed_bundle_root(&feeds_vec);
        let oracle_stack = vec![
            StackValue::int(1),
            StackValue::int(1_700_000_000),
            StackValue::Int(TonInt::from_u256(oracle_root)),
        ];
        let transport = Arc::new(MockTransport::default());
        {
            let mut q = transport.responses.lock().unwrap();
            // Each cycle: getPoolState, getOracleState, getRiskParams, getIrmState,
            // getPositionState.
            for pos in [
                pos_stack(1_500_000_000_000, 500_000_000_000, 1_300_000_000),
                pos_stack(1_500_000_000_000, 0, 1_300_000_000),
            ] {
                for stack in [
                    pool_stack(0),
                    oracle_stack.clone(),
                    risk_params_stack_for_market(&market),
                    default_irm_state_stack(),
                    pos,
                ] {
                    q.push_back(GetMethodResult {
                        exit_code: 0,
                        stack,
                        gas_used: None,
                    });
                }
            }
        }
        let feeds = Arc::new(StaticFeedProvider::new(feeds_vec));
        let provider = RpcScanningProvider::new(
            transport.clone(),
            TonAddress::new(0, [0u8; 32]),
            market,
            vec![PositionTarget {
                market_id: 0,
                owner: owner_raw(0),
                position_address: TonAddress::new(0, [0u8; 32]),
            }],
            feeds,
            120,
            DEFAULT_MAX_RELATIVE_SPREAD_WAD,
            DEFAULT_GAS_COST_USD_WAD,
        )
        .unwrap();
        // With pendingWdCol=500 the effective colShares keep HF healthy -> no candidate.
        let candidates = provider.list_candidates(1_700_000_010).await.unwrap();
        assert!(candidates.is_empty());
        // Without pendingWdCol and same shares/debt, position is liquidatable at market LLTV 0.77.
        let candidates = provider.list_candidates(1_700_000_010).await.unwrap();
        assert_eq!(candidates.len(), 1);
        assert!(candidates[0].health_factor_wad < WAD as i128);
        assert!(candidates[0].seize_amt > 0);
        let calls = transport.calls.lock().unwrap();
        assert_eq!(calls[0], "getPoolState");
        assert_eq!(calls[1], "getOracleState");
        assert_eq!(calls[2], "getRiskParams");
        assert_eq!(calls[3], "getIrmState");
        assert_eq!(calls[4], "getPositionState");
    }

    #[test]
    fn feed_and_watchlist_file_loaders_validate_inputs() {
        let dir = tempdir().unwrap();
        let feed_path = dir.path().join("feeds.json");
        std::fs::write(
            &feed_path,
            r#"{"feeds":[{"feed_id":0,"price_wad":"2500000000000000000","sigma0_wad":"10000000000000000","sample_ts":1700000000}]}"#,
        )
        .unwrap();
        let feeds = load_feed_snapshots_from_file(&feed_path).unwrap();
        assert_eq!(feeds.len(), 1);
        assert_eq!(feeds[0].price_wad, 2_500_000_000_000_000_000);
        // Relayer checkpoint bundle leaves shape.
        let cp_path = dir.path().join("oracle.json");
        std::fs::write(
            &cp_path,
            r#"{"last_unsigned_bundle":{"leaves":[{"feed_id":1,"price_wad":"1000000000000000000","sigma0_wad":"5000000000000000","sample_ts":1700000001}]}}"#,
        )
        .unwrap();
        let feeds = load_feed_snapshots_from_file(&cp_path).unwrap();
        assert_eq!(feeds[0].feed_id, 1);

        let wl = dir.path().join("watchlist.json");
        std::fs::write(
            &wl,
            format!(
                r#"{{"positions":[{{"market_id":0,"owner":"{}","position_address":"0:{}"}}]}}"#,
                "EQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAM9c",
                "00".repeat(32)
            ),
        )
        .unwrap();
        let targets = load_watchlist_file(&wl).unwrap();
        assert_eq!(targets.len(), 1);
        assert_eq!(targets[0].owner, format!("0:{}", "00".repeat(32)));
        // Masterchain watchlist owner rejected.
        std::fs::write(
            &wl,
            format!(
                r#"{{"positions":[{{"market_id":0,"owner":"-1:{}","position_address":"0:{}"}}]}}"#,
                "00".repeat(32),
                "00".repeat(32)
            ),
        )
        .unwrap();
        assert!(load_watchlist_file(&wl).is_err());
    }
    #[test]
    fn local_json_files_are_size_capped_and_symlink_safe() {
        let dir = tempdir().unwrap();
        let big = dir.path().join("big.json");
        std::fs::write(&big, vec![b' '; MAX_LOCAL_JSON_BYTES + 1]).unwrap();
        assert!(load_feed_snapshots_from_file(&big).is_err());
        assert!(load_watchlist_file(&big).is_err());
        let good = dir.path().join("feeds.json");
        std::fs::write(
            &good,
            br#"{"feeds":[{"feedId":0,"priceWad":"100","sigmaWad":"1","sampleTs":10}]}"#,
        )
        .unwrap();
        assert_eq!(load_feed_snapshots_from_file(&good).unwrap().len(), 1);
        #[cfg(unix)]
        {
            let link = dir.path().join("link.json");
            std::os::unix::fs::symlink(&good, &link).unwrap();
            let err = load_feed_snapshots_from_file(&link).err().unwrap();
            assert!(err.to_string().contains("symlink"), "{err}");
        }
    }

    #[tokio::test]
    async fn multibyte_broadcast_error_does_not_panic_and_provider_time_cannot_bypass_cooldown() {
        struct FixedProvider {
            candidate: LiquidationCandidate,
        }
        #[async_trait]
        impl LiquidationOpportunityProvider for FixedProvider {
            async fn list_candidates(&self, _now_ts: u64) -> CoreResult<Vec<LiquidationCandidate>> {
                Ok(vec![self.candidate.clone()])
            }
        }
        struct FailBroadcaster {
            calls: AtomicUsize,
        }
        #[async_trait]
        impl LiquidationBroadcaster for FailBroadcaster {
            async fn broadcast(
                &self,
                _candidate: &LiquidationCandidate,
                _decision: &PolicyDecision,
            ) -> CoreResult<()> {
                self.calls.fetch_add(1, Ordering::SeqCst);
                Err(CoreError::Http(format!("失败{}", "💥".repeat(400))))
            }
        }
        let dir = tempdir().unwrap();
        let config = test_config(dir.path());
        let mut c = good_candidate(1000, &owner_raw(0));
        // Provider lies with a far-future timestamp; daemon must clamp to now.
        c.now_ts = u64::MAX;
        let provider = Arc::new(FixedProvider { candidate: c });
        let broadcaster = Arc::new(FailBroadcaster {
            calls: AtomicUsize::new(0),
        });
        let mut daemon =
            LiquidatorDaemon::new(config, provider, broadcaster.clone(), None).unwrap();
        let cp = daemon.run_cycle(Some(1000)).await.unwrap();
        assert_eq!(broadcaster.calls.load(Ordering::SeqCst), 1);
        assert_eq!(cp.broadcasts, 0);
        assert_eq!(cp.last_run_ts, 1000);
    }

    use aegis_core::http::{HttpRequest, HttpResponse, HttpTransport};
    use aegis_core::ton::cell::CellBuilder;
    use aegis_core::ton::payloads::{pack_oracle_proof_cell, SUBOP_LIQUIDATE};
    use aegis_core::ton::rpc::{TonMessage, TonTransaction};
    use aegis_core::ton::stack::TonInt;
    use std::collections::{HashMap, VecDeque};

    fn lfeed(id: u16, price: u128, ts: u32) -> FeedSnapshot {
        FeedSnapshot {
            feed_id: id,
            price_wad: price,
            sigma0_wad: 0,
            sample_ts: ts,
        }
    }

    fn liquidator_feeds(now_ts: u64) -> Vec<FeedSnapshot> {
        let ts = now_ts as u32;
        vec![
            lfeed(0, WAD, ts),
            lfeed(1, WAD, ts),
            lfeed(2, WAD, ts),
        ]
    }

    fn pool_stack(market_id: u16) -> Vec<StackValue> {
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

    fn address_slice_boc(addr: &TonAddress) -> Vec<u8> {
        CellBuilder::new()
            .store_address(addr)
            .unwrap()
            .build()
            .unwrap()
            .to_boc()
    }

    fn position_stack(
        pool: &TonAddress,
        owner_hash: [u8; 32],
        col_shares: u128,
        debt_shares: u128,
    ) -> Vec<StackValue> {
        vec![
            StackValue::bool(true),
            StackValue::Slice(address_slice_boc(pool)),
            StackValue::Int(TonInt::from_u256(U256::from_be_bytes(owner_hash))),
            StackValue::int(0), // supShares
            StackValue::int(col_shares),
            StackValue::int(debt_shares),
            StackValue::int(0), // pendingWdCol
            StackValue::int(0), // pendingWdSup
            StackValue::int_u64(0),
            StackValue::int(0),
            StackValue::int(0),
        ]
    }

    type TxCallRecord = (String, Option<u64>, Option<String>);

    struct RoutingTransport {
        pools: HashMap<String, u16>,
        halted_pools: std::collections::HashSet<String>,
        pool_states: HashMap<String, Vec<StackValue>>,
        positions: HashMap<String, Vec<StackValue>>,
        transactions: HashMap<String, Vec<TonTransaction>>,
        risk_params: HashMap<String, Vec<StackValue>>,
        irm_states: HashMap<String, Vec<StackValue>>,
        wallet_data: HashMap<String, Vec<StackValue>>,
        oracle_root: U256,
        oracle_ts: u32,
        address_balance: u128,
        sends: Mutex<Vec<Vec<u8>>>,
        position_calls: Mutex<Vec<String>>,
        poll_calls: Mutex<Vec<String>>,
        tx_calls: Mutex<Vec<TxCallRecord>>,
    }

    impl RoutingTransport {
        fn new(oracle_root: U256, oracle_ts: u32) -> Self {
            Self {
                pools: HashMap::new(),
                halted_pools: std::collections::HashSet::new(),
                pool_states: HashMap::new(),
                positions: HashMap::new(),
                transactions: HashMap::new(),
                risk_params: HashMap::new(),
                irm_states: HashMap::new(),
                wallet_data: HashMap::new(),
                oracle_root,
                oracle_ts,
                address_balance: 1_000_000_000,
                sends: Mutex::new(Vec::new()),
                position_calls: Mutex::new(Vec::new()),
                poll_calls: Mutex::new(Vec::new()),
                tx_calls: Mutex::new(Vec::new()),
            }
        }
    }

    #[async_trait]
    impl TonRpcTransport for RoutingTransport {
        async fn run_get_method(
            &self,
            address: &TonAddress,
            method: &str,
            _stack: Vec<StackValue>,
        ) -> CoreResult<GetMethodResult> {
            let key = address.to_raw_string();
            match method {
                "getPoolState" => {
                    self.poll_calls.lock().unwrap().push(key.clone());
                    let market_id = *self
                        .pools
                        .get(&key)
                        .ok_or_else(|| CoreError::NotFound(format!("pool {key}")))?;
                    let mut stack = self
                        .pool_states
                        .get(&key)
                        .cloned()
                        .unwrap_or_else(|| pool_stack(market_id));
                    if self.halted_pools.contains(&key) && stack.len() > 2 {
                        stack[2] = StackValue::bool(true);
                    }
                    Ok(GetMethodResult {
                        exit_code: 0,
                        stack,
                        gas_used: None,
                    })
                }
                "getOracleState" => Ok(GetMethodResult {
                    exit_code: 0,
                    stack: vec![
                        StackValue::int_u64(1042),
                        StackValue::int(self.oracle_ts as u128),
                        StackValue::Int(TonInt::from_u256(self.oracle_root)),
                    ],
                    gas_used: None,
                }),
                "getPositionState" => {
                    self.position_calls.lock().unwrap().push(key.clone());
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
                "getRiskParams" => {
                    let market_id = *self
                        .pools
                        .get(&key)
                        .ok_or_else(|| CoreError::NotFound(format!("pool {key}")))?;
                    let stack = self
                        .risk_params
                        .get(&key)
                        .cloned()
                        .unwrap_or_else(|| default_risk_params_stack(market_id));
                    Ok(GetMethodResult {
                        exit_code: 0,
                        stack,
                        gas_used: None,
                    })
                }
                "getIrmState" => {
                    let stack = self
                        .irm_states
                        .get(&key)
                        .cloned()
                        .unwrap_or_else(default_irm_state_stack);
                    Ok(GetMethodResult {
                        exit_code: 0,
                        stack,
                        gas_used: None,
                    })
                }
                "get_wallet_data" => {
                    let stack = self
                        .wallet_data
                        .get(&key)
                        .cloned()
                        .unwrap_or_else(|| default_wallet_data_stack(1_000_000_000_000_000_000));
                    Ok(GetMethodResult {
                        exit_code: 0,
                        stack,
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
                other => Err(CoreError::Rpc {
                    method: other.to_string(),
                    exit_code: 0,
                }),
            }
        }

        async fn send_boc(&self, boc: &[u8]) -> CoreResult<SendBocResult> {
            self.sends.lock().unwrap().push(boc.to_vec());
            Ok(SendBocResult {
                accepted: true,
                hash: Some("live-hash".to_string()),
            })
        }

        async fn get_address_balance(&self, _address: &TonAddress) -> CoreResult<Option<u128>> {
            Ok(Some(self.address_balance))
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

    fn dt_discover_tx(
        market_id: u16,
        pool: TonAddress,
        pos: TonAddress,
        owner_hash: [u8; 32],
        lt: u64,
    ) -> TonTransaction {
        let body = if market_id == 1 {
            let mut b = CellBuilder::new();
            b.store_uint_u64(0xae20_0020, 32).unwrap(); // OP_BRW_REQ
            b.store_uint_u64(1, 64).unwrap();
            b.store_bytes(&owner_hash).unwrap();
            b.store_uint_u64(1, 128).unwrap();
            b.store_uint_u64(1, 128).unwrap();
            b.store_uint_u64(1, 128).unwrap();
            let det = CellBuilder::new()
                .store_address(&pos)
                .unwrap()
                .build()
                .unwrap();
            b.store_ref(det).unwrap();
            b.build().unwrap().to_boc()
        } else {
            let mut b = CellBuilder::new();
            b.store_uint_u64(0xae20_0001, 32).unwrap(); // OP_CREDIT_SUP
            b.store_uint_u64(1, 64).unwrap();
            b.store_uint_u64(100, 128).unwrap();
            b.store_bytes(&owner_hash).unwrap();
            b.build().unwrap().to_boc()
        };
        let msg = if market_id == 1 {
            TonMessage {
                source: Some(pos),
                destination: Some(pool),
                body_boc: body,
                created_lt: 1,
            }
        } else {
            TonMessage {
                source: Some(pool),
                destination: Some(pos),
                body_boc: body,
                created_lt: 1,
            }
        };
        TonTransaction {
            account: pool,
            lt,
            hash: format!("hash-{lt}"),
            now: 1_700_000_000,
            in_msg: if market_id == 1 { Some(msg.clone()) } else { None },
            out_msgs: if market_id == 1 { vec![] } else { vec![msg] },
            success: true,
            aborted: false,
        }
    }

    #[tokio::test]
    async fn multi_market_provider_scans_discovered_and_static_positions_across_all_markets() {
        let now = 1_700_000_000u64;
        // Need a mutable Arc before sharing: build directly without Arc::get_mut alias.
        let feeds = liquidator_feeds(now);
        let bundle = OracleBundle::from_feed_snapshots(&feeds).unwrap();
        let root = U256::from_be_bytes(bundle.root());
        let mut transport = RoutingTransport::new(root, now as u32);
        let pools = vec![
            (0u16, TonAddress::new(0, [0x11u8; 32])),
            (1u16, TonAddress::new(0, [0x12u8; 32])),
            (2u16, TonAddress::new(0, [0x13u8; 32])),
        ];
        let owner_hashes = [[0x31u8; 32], [0x32u8; 32], [0x33u8; 32]];
        let pos_addrs = [
            TonAddress::new(0, [0x21u8; 32]),
            TonAddress::new(0, [0x22u8; 32]),
            TonAddress::new(0, [0x23u8; 32]),
        ];
        let debts: [u128; 3] = [900_000_000, 900_000_000, 1_100_000_000_000];
        for (i, (market_id, pool)) in pools.iter().enumerate() {
            transport
                .pools
                .insert(pool.to_raw_string(), *market_id);
            transport.positions.insert(
                pos_addrs[i].to_raw_string(),
                position_stack(pool, owner_hashes[i], 1_000_000_000_000, debts[i]),
            );
        }
        transport.transactions.insert(
            pools[0].1.to_raw_string(),
            vec![dt_discover_tx(0, pools[0].1, pos_addrs[0], owner_hashes[0], 100)],
        );
        transport.transactions.insert(
            pools[1].1.to_raw_string(),
            vec![dt_discover_tx(1, pools[1].1, pos_addrs[1], owner_hashes[1], 200)],
        );
        let transport = Arc::new(transport);
        let static_targets = vec![PositionTarget {
            market_id: 2,
            owner: TonAddress::new(0, owner_hashes[2]).to_raw_string(),
            position_address: pos_addrs[2],
        }];
        let provider = Arc::new(
            MultiMarketScanningProvider::new(
                transport.clone(),
                pools.clone(),
                DiscoveryConfig::default(),
                static_targets,
                Arc::new(StaticFeedProvider::new(feeds)),
                120,
                DEFAULT_MAX_RELATIVE_SPREAD_WAD,
                DEFAULT_GAS_COST_USD_WAD,
            )
            .unwrap(),
        );
        let candidates = provider.list_candidates(now).await.unwrap();
        assert_eq!(candidates.len(), 3, "candidates: {candidates:?}");
        let market_ids: Vec<u32> = candidates.iter().map(|c| c.market_id).collect();
        assert_eq!(market_ids, vec![0, 1, 2]);
        for (c, owner_hash) in candidates.iter().zip(owner_hashes.iter()) {
            assert_eq!(c.owner, TonAddress::new(0, *owner_hash).to_raw_string());
            assert!(c.health_factor_wad < WAD as i128);
            assert!(c.repay_amount > 0);
            assert!(c.repay_amount <= c.max_debt_repay);
            assert!(c.min_seize > 0);
            assert!(c.min_seize <= c.seize_amt);
            assert!(c.expected_profit_usd_wad > c.gas_cost_usd_wad);
        }
        {
            let calls = transport.position_calls.lock().unwrap();
            for pos in pos_addrs {
                assert!(calls.contains(&pos.to_raw_string()), "missing call for {pos}");
            }
        }
        {
            let polls = transport.poll_calls.lock().unwrap();
            for (_, pool) in &pools {
                assert!(polls.contains(&pool.to_raw_string()));
            }
        }
        // Checkpoint persistence of discovery cursors + positions + policy state.
        let dir = tempdir().unwrap();
        let cfg = test_config(dir.path());
        let broadcaster = Arc::new(MockBroadcaster {
            calls: Mutex::new(Vec::new()),
            fail: AtomicUsize::new(0),
        });
        let mut daemon = LiquidatorDaemon::new(
            cfg.clone(),
            provider.clone(),
            broadcaster.clone(),
            None,
        )
        .unwrap();
        let cp = daemon.run_cycle(Some(now)).await.unwrap();
        assert_eq!(cp.broadcasts, 3);
        let saved = CheckpointStore::<LiquidatorCheckpointV1>::new(&cfg.checkpoint_path)
            .load()
            .unwrap()
            .unwrap();
        assert!(saved
            .discovery_state
            .cursors
            .contains_key(&pools[0].1.to_raw_string()));
        assert!(saved
            .discovery_state
            .cursors
            .contains_key(&pools[1].1.to_raw_string()));
        assert_eq!(saved.discovery_state.positions.len(), 3);
        assert!(saved
            .discovery_state
            .positions
            .iter()
            .any(|p| p.market_id == 2
                && p.position_address == pos_addrs[2].to_raw_string()));
        assert_eq!(saved.policy_state.last_attempt_by_key.len(), 3);
        // Discovery export includes static target merged and cursors resume.
        let exported = provider.export_discovery_state().await.unwrap().unwrap();
        assert_eq!(exported.positions.len(), 3);
        assert_eq!(exported.cursors[&pools[0].1.to_raw_string()].last_lt, 100);
        assert_eq!(exported.cursors[&pools[1].1.to_raw_string()].last_lt, 200);
    }

    struct RecordingSigner {
        requests: Mutex<Vec<LiquidationTxRequest>>,
        wallet_signer: WalletV4R2Signer,
    }

    impl RecordingSigner {
        fn new() -> Self {
            Self {
                requests: Mutex::new(Vec::new()),
                wallet_signer: test_wallet_signer(),
            }
        }
    }

    #[async_trait]
    impl BocSigner for RecordingSigner {
        async fn sign_transfer(&self, request: &LiquidationTxRequest) -> CoreResult<Vec<u8>> {
            self.requests.lock().unwrap().push(request.clone());
            self.wallet_signer.build_signed_v4r2_transfer_boc(
                &request.jetton_wallet,
                request.outer_ton_amount_nano,
                request.body.clone(),
                1,
                1_700_000_060,
                3,
                false,
            )
        }
    }

    #[tokio::test]
    async fn live_broadcaster_builds_full_tep74_payload_preflights_and_submits_boc() {
        let now = 1_700_000_000u64;
        let feeds = liquidator_feeds(now);
        let feed_provider = Arc::new(StaticFeedProvider::new(feeds.clone()));
        let pool = TonAddress::new(0, [0x11u8; 32]);
        let wallet = test_wallet_address();
        let jetton_wallet = TonAddress::new(0, [0x61u8; 32]);
        let transport = Arc::new(RoutingTransport::new(feed_bundle_root(&feeds), now as u32));
        let signer = Arc::new(RecordingSigner::new());
        // Gas floor validation at construction.
        assert!(LiveTonBroadcaster::new(
            transport.clone(),
            signer.clone(),
            wallet,
            vec![(0, pool)],
            vec![(0, jetton_wallet)],
            feed_provider.clone(),
            MIN_LIQUIDATOR_FORWARD_TON_NANO - 1,
        )
        .is_err());
        let broadcaster = LiveTonBroadcaster::new(
            transport.clone(),
            signer.clone(),
            wallet,
            vec![(0, pool)],
            vec![(0, jetton_wallet)],
            feed_provider.clone(),
            MIN_LIQUIDATOR_FORWARD_TON_NANO,
        )
        .unwrap()
        .with_kyt_gateway(disabled_kyt_gateway())
        .with_op_id_seed(77);
        assert!(LiveTonBroadcaster::new(
            transport.clone(),
            signer.clone(),
            wallet,
            vec![(0, pool)],
            vec![(0, jetton_wallet)],
            feed_provider.clone(),
            MIN_LIQUIDATOR_FORWARD_TON_NANO,
        )
        .unwrap()
        .with_forward_ton_amount(MIN_LIQUIDATOR_FORWARD_TON_NANO - 1)
        .is_err());

        let mut candidate = good_candidate(now, &owner_raw(0));
        candidate.repay_amount = 900_000_000;
        candidate.max_debt_repay = 900_000_000;
        candidate.seize_amt = 1_000_000_000_000;
        candidate.min_seize = 5;
        let decision = PolicyDecision {
            allow: true,
            reasons: Vec::new(),
            net_profit_usd_wad: (candidate.expected_profit_usd_wad
                - candidate.gas_cost_usd_wad) as i128,
        };
        broadcaster
            .broadcast(&candidate, &decision)
            .await
            .unwrap();
        {
            let requests = signer.requests.lock().unwrap();
            assert_eq!(requests.len(), 1);
            let req = &requests[0];
            assert_eq!(req.market_id, 0);
            assert_eq!(req.op_id, 77);
            assert_eq!(req.amount, 900_000_000);
            assert_eq!(req.forward_ton_amount, MIN_LIQUIDATOR_FORWARD_TON_NANO);
            assert_eq!(
                req.outer_ton_amount_nano,
                MIN_LIQUIDATOR_FORWARD_TON_NANO + JETTON_TRANSFER_OUTER_GAS_OVERHEAD_NANO
            );
            assert_eq!(req.min_seize, 5);
            assert_eq!(req.pool_address, pool);
            assert_eq!(req.jetton_wallet, jetton_wallet);
            assert_eq!(req.response_destination, wallet);
            assert_eq!(
                req.target_owner,
                TonAddress::parse_basechain(&candidate.owner).unwrap()
            );
            // Exact expected BOC composition: OP_JETTON_TRANSFER(SUBOP_LIQUIDATE + dual proofs).
            let market = aegis_core::liquidation::market_config(0).unwrap();
            let bundle = OracleBundle::from_feed_snapshots(&feeds).unwrap();
            let col_proof = bundle.proof_for_feed(market.col_feed_id).unwrap();
            let loan_proof = bundle.proof_for_feed(market.loan_feed_id).unwrap();
            let dual = pack_dual_oracle_proof_cell(&col_proof, &loan_proof).unwrap();
            let forward = build_liquidate_forward_payload(
                77,
                &req.target_owner,
                5,
                &dual,
            )
            .unwrap();
            let expected_body = build_jetton_transfer_body(
                77,
                900_000_000,
                &pool,
                &wallet,
                MIN_LIQUIDATOR_FORWARD_TON_NANO,
                Some(&forward),
            )
            .unwrap();
            assert_eq!(req.body.to_boc(), expected_body.to_boc());
            // Verify embedded dual proof cells match the Merkle tree proofs.
            let payload = &req.body.refs()[0];
            assert_eq!(payload.read_uint_bits(0, 8).unwrap().low_u64(), SUBOP_LIQUIDATE as u64);
            let dual_cell = &payload.refs()[0];
            assert_eq!(dual_cell.refs().len(), 2);
            assert_eq!(
                dual_cell.refs()[0].hash(),
                pack_oracle_proof_cell(&col_proof).unwrap().hash()
            );
            assert_eq!(
                dual_cell.refs()[1].hash(),
                pack_oracle_proof_cell(&loan_proof).unwrap().hash()
            );
            // Signer-wrapped BOC is submitted verbatim through send_boc.
            let expected_signed = test_wallet_signer()
                .build_signed_v4r2_transfer_boc(
                    &req.jetton_wallet,
                    req.outer_ton_amount_nano,
                    req.body.clone(),
                    1,
                    1_700_000_060,
                    3,
                    false,
                )
                .unwrap();
            let sends = transport.sends.lock().unwrap();
            assert_eq!(sends.len(), 1);
            assert_eq!(sends[0], expected_signed);
        }
        // Profitability > gas pre-flight rejection.
        let mut unprofitable = candidate.clone();
        unprofitable.expected_profit_usd_wad = unprofitable.gas_cost_usd_wad;
        let err = broadcaster
            .broadcast(&unprofitable, &decision)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("pre-flight"), "{err}");
        // max_debt_repay pre-flight rejection.
        let mut over_cap = candidate.clone();
        over_cap.repay_amount = over_cap.max_debt_repay + 1;
        assert!(broadcaster
            .broadcast(&over_cap, &decision)
            .await
            .unwrap_err()
            .to_string()
            .contains("max_debt_repay"));
        // min_seize pre-flight rejection.
        let mut bad_min_seize = candidate.clone();
        bad_min_seize.min_seize = bad_min_seize.seize_amt + 1;
        assert!(broadcaster
            .broadcast(&bad_min_seize, &decision)
            .await
            .unwrap_err()
            .to_string()
            .contains("min_seize"));
        assert_eq!(signer.requests.lock().unwrap().len(), 1);
        assert_eq!(transport.sends.lock().unwrap().len(), 1);
        // Policy engine also rejects estimated_profit <= gas_cost.
        let mut engine = PolicyEngine::new(PolicyConfig {
            min_margin_usd_wad: 0,
            ..PolicyConfig::default()
        })
        .unwrap();
        let mut policy_candidate = candidate.clone();
        policy_candidate.expected_profit_usd_wad = policy_candidate.gas_cost_usd_wad;
        policy_candidate.now_ts = now;
        let d = engine.evaluate(&policy_candidate, false);
        assert!(!d.allow);
        assert!(d.reasons.contains(&"ERR_UNPROFITABLE".to_string()));
    }

    #[tokio::test]
    async fn l8_live_broadcaster_rescans_fresh_onchain_state_before_signing() {
        let now = 1_700_000_000u64;
        let feeds = liquidator_feeds(now);
        let pool = TonAddress::new(0, [0x11u8; 32]);
        let wallet = test_wallet_address();
        let jetton_wallet = TonAddress::new(0, [0x61u8; 32]);
        let pos = TonAddress::new(0, [0x71u8; 32]);
        let mut owner_hash = [0u8; 32];
        owner_hash[31] = 1;
        let owner = owner_raw(0);

        let build_transport = |col_shares: u128, debt_shares: u128| {
            let transport = Arc::new(RoutingTransport::new(feed_bundle_root(&feeds), now as u32));
            let mut t = transport;
            {
                let inner = Arc::get_mut(&mut t).expect("unique test transport");
                inner.pools.insert(pool.to_raw_string(), 0);
                inner.positions.insert(
                    pos.to_raw_string(),
                    position_stack(&pool, owner_hash, col_shares, debt_shares),
                );
            }
            t
        };

        // Fresh on-chain position is liquidatable: scan passes and signs once.
        let transport = build_transport(1_000_000_000_000_000_000, 900_000_000_000_000_000);
        let signer = Arc::new(RecordingSigner::new());
        let broadcaster = LiveTonBroadcaster::new(
            transport.clone(),
            signer.clone(),
            wallet,
            vec![(0, pool)],
            vec![(0, jetton_wallet)],
            Arc::new(StaticFeedProvider::new(feeds.clone())),
            MIN_LIQUIDATOR_FORWARD_TON_NANO,
        )
        .unwrap()
        .with_kyt_gateway(disabled_kyt_gateway());
        let mut candidate = good_candidate(now, &owner);
        candidate.pool_address = Some(pool);
        candidate.position_address = Some(pos);
        candidate.actual_col_shares = Some(1_000_000_000_000_000_000);
        candidate.seize_shares = Some(1);
        candidate.seize_amt = 1_000_000_000;
        candidate.min_seize = 0;
        candidate.repay_amount = 909_090_909_090_001;
        candidate.max_debt_repay = 909_090_909_090_001;
        candidate.debt_amt = 900_000_000_000_000_000;
        let decision = PolicyDecision {
            allow: true,
            reasons: Vec::new(),
            net_profit_usd_wad: 1_000_000_000_000_000_000,
        };
        broadcaster.broadcast(&candidate, &decision).await.unwrap();
        assert_eq!(signer.requests.lock().unwrap().len(), 1);
        assert!(
            transport
                .position_calls
                .lock()
                .unwrap()
                .iter()
                .any(|p| p == &pos.to_raw_string()),
            "fresh position state must be read before signing"
        );

        // Fresh on-chain position is healthy (not liquidatable): refuse before signing.
        let healthy_transport =
            build_transport(1_000_000_000_000_000_000, 1_000_000);
        let healthy_signer = Arc::new(RecordingSigner::new());
        let healthy_broadcaster = LiveTonBroadcaster::new(
            healthy_transport,
            healthy_signer.clone(),
            wallet,
            vec![(0, pool)],
            vec![(0, jetton_wallet)],
            Arc::new(StaticFeedProvider::new(feeds)),
            MIN_LIQUIDATOR_FORWARD_TON_NANO,
        )
        .unwrap()
        .with_kyt_gateway(disabled_kyt_gateway());
        let err = healthy_broadcaster
            .broadcast(&candidate, &decision)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("fresh on-chain re-scan"), "{err}");
        assert!(healthy_signer.requests.lock().unwrap().is_empty());
    }

    fn live_env(dir: &Path, hook: &Path, feeds_path: &Path) -> EnvMap {
        let mut env = EnvMap::new();
        env.insert(
            "RPC_ENDPOINT".to_string(),
            "https://toncenter.example.com/api/v2/jsonRPC".to_string(),
        );
        env.insert(
            "POOL_ADDRESS".to_string(),
            "EQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAM9c".to_string(),
        );
        env.insert(
            "LIQUIDATOR_WALLET_ADDRESS".to_string(),
            format!("0:{}", "42".repeat(32)),
        );
        env.insert(
            "LIQUIDATOR_JETTON_WALLET_ADDRESS".to_string(),
            "EQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAM9c".to_string(),
        );
        env.insert(
            "LIQUIDATOR_SIGNER_HOOK_PATH".to_string(),
            hook.to_string_lossy().to_string(),
        );
        env.insert(
            "ORACLE_BUNDLE_PATH".to_string(),
            feeds_path.to_string_lossy().to_string(),
        );
        env.insert(
            "CHECKPOINT_PATH".to_string(),
            dir.join("liq.json").to_string_lossy().to_string(),
        );
        env.insert("LIQUIDATOR_DRY_RUN".to_string(), "false".to_string());
        env.insert("KYT_ENABLED".to_string(), "false".to_string());
        env
    }

    #[test]
    fn live_config_defaults_dry_run_and_fails_fast_when_wallet_jetton_or_signer_missing() {
        // Default must remain safe dry-run.
        let default_cfg = load_liquidator_config(&EnvMap::new()).unwrap();
        assert!(default_cfg.dry_run);
        assert_eq!(default_cfg.forward_ton_amount, 250_000_000);
        // ORACLE_CHECKPOINT_PATH alias maps to the shared relayer checkpoint.
        let mut alias_env = EnvMap::new();
        alias_env.insert(
            "ORACLE_CHECKPOINT_PATH".to_string(),
            "/tmp/oracle-state.json".to_string(),
        );
        let alias_cfg = load_liquidator_config(&alias_env).unwrap();
        assert_eq!(
            alias_cfg.oracle_bundle_path,
            Some(PathBuf::from("/tmp/oracle-state.json"))
        );

        let dir = tempdir().unwrap();
        let hook = dir.path().join("signer-hook.sh");
        std::fs::write(&hook, "#!/bin/sh\necho bad").unwrap();
        let feeds_path = dir.path().join("feeds.json");
        std::fs::write(
            &feeds_path,
            r#"{"feeds":[{"feed_id":0,"price_wad":"1000000000000000000","sigma0_wad":"0","sample_ts":1700000000}]}"#,
        )
        .unwrap();
        let mut env = live_env(dir.path(), &hook, &feeds_path);
        env.insert("TON_RPC_SOURCE".to_string(), "http".to_string());
        let cfg = load_liquidator_config(&env).unwrap();
        assert!(!cfg.dry_run);
        assert_eq!(configured_market_pools(&cfg).len(), 1);
        assert!(validate_live_liquidator_config(&cfg).is_ok());

        // Missing wallet fails fast.
        let mut no_wallet = env.clone();
        no_wallet.remove("LIQUIDATOR_WALLET_ADDRESS");
        let err = load_liquidator_config(&no_wallet).unwrap_err();
        assert!(err.to_string().contains("LIQUIDATOR_WALLET_ADDRESS"), "{err}");
        // Missing jetton wallet fails fast.
        let mut no_jw = env.clone();
        no_jw.remove("LIQUIDATOR_JETTON_WALLET_ADDRESS");
        let err = load_liquidator_config(&no_jw).unwrap_err();
        assert!(err.to_string().contains("JETTON_WALLET"), "{err}");
        // Missing signer hook fails fast.
        let mut no_hook = env.clone();
        no_hook.remove("LIQUIDATOR_SIGNER_HOOK_PATH");
        let err = load_liquidator_config(&no_hook).unwrap_err();
        assert!(err.to_string().contains("SIGNER_HOOK"), "{err}");
        // Non-existent signer hook path fails fast.
        let mut bad_hook = env.clone();
        bad_hook.insert(
            "LIQUIDATOR_SIGNER_HOOK_PATH".to_string(),
            dir.path().join("missing.sh").to_string_lossy().to_string(),
        );
        assert!(load_liquidator_config(&bad_hook).is_err());
        // Masterchain wallet rejected (T-08).
        let mut mc_wallet = env.clone();
        mc_wallet.insert(
            "LIQUIDATOR_WALLET_ADDRESS".to_string(),
            format!("-1:{}", "00".repeat(32)),
        );
        assert!(load_liquidator_config(&mc_wallet).is_err());
        // Three per-market pools + generic jetton wallet accepted.
        let mut multi = env.clone();
        multi.insert(
            "POOL_ADDRESS".to_string(),
            "EQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAM9c".to_string(),
        );
        for i in 0..3 {
            multi.insert(
                format!("POOL_ADDRESS_MARKET_{i}"),
                "EQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAM9c".to_string(),
            );
        }
        let cfg = load_liquidator_config(&multi).unwrap();
        assert_eq!(configured_market_pools(&cfg).len(), 3);
        assert!(cfg.jetton_wallet_addresses.iter().all(|w| w.is_some()));
    }

    #[derive(Default)]
    struct MockHttpTransport {
        requests: Mutex<Vec<HttpRequest>>,
        responses: Mutex<VecDeque<HttpResponse>>,
    }

    #[async_trait]
    impl HttpTransport for MockHttpTransport {
        async fn send(&self, request: HttpRequest) -> CoreResult<HttpResponse> {
            self.requests.lock().unwrap().push(request);
            self.responses
                .lock()
                .unwrap()
                .pop_front()
                .ok_or_else(|| CoreError::Http("no mock http response".to_string()))
        }
    }

    #[tokio::test]
    async fn build_daemon_from_env_live_uses_builtin_wallet_signer_and_dry_run_never_submits() {
        let dir = tempdir().unwrap();
        let feeds_path = dir.path().join("feeds.json");
        let now = 1_700_000_000u64;
        let feeds = liquidator_feeds(now);
        let feeds_json = serde_json::json!({
            "feeds": feeds.iter().map(|f| serde_json::json!({
                "feed_id": f.feed_id,
                "price_wad": f.price_wad.to_string(),
                "sigma0_wad": f.sigma0_wad.to_string(),
                "sample_ts": f.sample_ts
            })).collect::<Vec<_>>()
        });
        std::fs::write(&feeds_path, feeds_json.to_string()).unwrap();
        let hook = dir.path().join("unused-signer-hook.sh");
        let mut env = live_env(dir.path(), &hook, &feeds_path);
        env.remove("LIQUIDATOR_SIGNER_HOOK_PATH");
        env.insert("TON_RPC_SOURCE".to_string(), "http".to_string());
        let seed_hex = "4242424242424242424242424242424242424242424242424242424242424242";
        env.insert(
            "LIQUIDATOR_WALLET_SEED_ENV".to_string(),
            seed_hex.to_string(),
        );
        env.insert(
            "LIQUIDATOR_WALLET_ADDRESS".to_string(),
            test_wallet_address().to_raw_string(),
        );
        let cfg = load_liquidator_config(&env).unwrap();
        let http = Arc::new(MockHttpTransport::default());
        // 1) getAddressBalance (wallet gas reserve pre-check)
        // 2) runGetMethod(get_wallet_data) 3) runGetMethod(seqno) 4) sendBoc.
        http.responses.lock().unwrap().push_back(HttpResponse {
            status: 200,
            body: br#"{"result":"1000000000"}"#.to_vec(),
            headers: Vec::new(),
        });
        http.responses.lock().unwrap().push_back(HttpResponse {
            status: 200,
            body: br#"{"id":"1","jsonrpc":"2.0","result":{"exit_code":0,"stack":[["num","1000000000000000000"],["null"]]}}"#.to_vec(),
            headers: Vec::new(),
        });
        http.responses.lock().unwrap().push_back(HttpResponse {
            status: 200,
            body: br#"{"id":"1","jsonrpc":"2.0","result":{"exit_code":0,"stack":[["num","1"]]}}"#.to_vec(),
            headers: Vec::new(),
        });
        http.responses.lock().unwrap().push_back(HttpResponse {
            status: 200,
            body: br#"{"ok":true,"result":{}}"#.to_vec(),
            headers: Vec::new(),
        });
        let deps = build_daemon_from_env(&cfg, &env, http.clone()).unwrap();
        let mut candidate = good_candidate(now, &owner_raw(0));
        candidate.repay_amount = 900_000_000;
        candidate.max_debt_repay = 900_000_000;
        candidate.seize_amt = 1_000_000_000_000;
        let decision = PolicyDecision {
            allow: true,
            reasons: Vec::new(),
            net_profit_usd_wad: 1_000_000_000_000_000_000,
        };
        deps.broadcaster
            .broadcast(&candidate, &decision)
            .await
            .unwrap();
        {
            let reqs = http.requests.lock().unwrap();
            assert_eq!(reqs.len(), 4);
            assert!(reqs[0]
                .url
                .starts_with("https://toncenter.example.com/api/v2/getAddressBalance?address="));
            assert_eq!(reqs[1].url, "https://toncenter.example.com/api/v2/jsonRPC");
            assert_eq!(reqs[2].url, "https://toncenter.example.com/api/v2/jsonRPC");
            assert_eq!(reqs[3].url, "https://toncenter.example.com/api/v2/jsonRPC");
            let body1: serde_json::Value =
                serde_json::from_slice(reqs[1].body.as_ref().unwrap()).unwrap();
            assert_eq!(body1["method"], "runGetMethod");
            assert_eq!(body1["params"]["method"], "get_wallet_data");
            let body2: serde_json::Value =
                serde_json::from_slice(reqs[2].body.as_ref().unwrap()).unwrap();
            assert_eq!(body2["method"], "runGetMethod");
            assert_eq!(body2["params"]["method"], "seqno");
            let body3: serde_json::Value =
                serde_json::from_slice(reqs[3].body.as_ref().unwrap()).unwrap();
            assert_eq!(body3["method"], "sendBoc");
            let boc_b64 = body3["params"]["boc"].as_str().unwrap();
            let signed_boc = {
                use base64::Engine;
                base64::engine::general_purpose::STANDARD
                    .decode(boc_b64)
                    .unwrap()
            };
            assert_eq!(Cell::from_boc(&signed_boc).unwrap().len(), 1);
        }

        // Dry-run build never submits even when broadcaster is invoked.
        let mut dry_env = env.clone();
        dry_env.insert("LIQUIDATOR_DRY_RUN".to_string(), "true".to_string());
        dry_env.remove("LIQUIDATOR_WALLET_ADDRESS");
        dry_env.remove("LIQUIDATOR_WALLET_SEED_ENV");
        dry_env.remove("LIQUIDATOR_JETTON_WALLET_ADDRESS");
        let dry_cfg = load_liquidator_config(&dry_env).unwrap();
        assert!(dry_cfg.dry_run);
        let http2 = Arc::new(MockHttpTransport::default());
        let dry_deps = build_daemon_from_env(&dry_cfg, &dry_env, http2.clone()).unwrap();
        dry_deps
            .broadcaster
            .broadcast(&candidate, &decision)
            .await
            .unwrap();
        assert!(http2.requests.lock().unwrap().is_empty());
        let _ = &dry_deps.provider;
    }

    struct RegistryLiquidatorTransport {
        registry: TonAddress,
        active0: TonAddress,
        sunset0: TonAddress,
        active1: TonAddress,
        active2: TonAddress,
        position: TonAddress,
        owner_hash: [u8; 32],
        sunset_b_total: Mutex<u128>,
        now_ts: u32,
        sends: Mutex<Vec<Vec<u8>>>,
        methods: Mutex<Vec<String>>,
    }

    impl RegistryLiquidatorTransport {
        fn addr_boc(a: &TonAddress) -> Vec<u8> {
            CellBuilder::new()
                .store_address(a)
                .unwrap()
                .build()
                .unwrap()
                .to_boc()
        }
        fn addr_none_boc() -> Vec<u8> {
            CellBuilder::new()
                .store_uint_u64(0, 2)
                .unwrap()
                .build()
                .unwrap()
                .to_boc()
        }
        fn info_stack() -> Vec<StackValue> {
            vec![
                StackValue::int(2),
                StackValue::int(1),
                StackValue::Slice(Self::addr_boc(&TonAddress::new(0, [0x90; 32]))),
                StackValue::Slice(Self::addr_boc(&TonAddress::new(0, [0x91; 32]))),
                StackValue::Slice(Self::addr_boc(&TonAddress::new(0, [0x92; 32]))),
                StackValue::int(6),
            ]
        }
        fn version_stack(pool: &TonAddress, status: u8) -> Vec<StackValue> {
            vec![
                StackValue::bool(true),
                StackValue::Slice(Self::addr_boc(pool)),
                StackValue::int(status as u128),
                StackValue::Slice(Self::addr_none_boc()),
                StackValue::int(0xabc),
                StackValue::int(1_700_000_000),
                StackValue::int(1_800_000_000),
            ]
        }
        fn latest_stack(active: &TonAddress, sunset: Option<&TonAddress>) -> Vec<StackValue> {
            vec![
                StackValue::bool(true),
                StackValue::int(2),
                StackValue::Slice(Self::addr_boc(active)),
                StackValue::int(if sunset.is_some() { 1 } else { 0 }),
                match sunset {
                    Some(p) => StackValue::Slice(Self::addr_boc(p)),
                    None => StackValue::Slice(Self::addr_none_boc()),
                },
                StackValue::int(if sunset.is_some() { 1_800_000_000u128 } else { 0 }),
            ]
        }
    }

    #[async_trait]
    impl TonRpcTransport for RegistryLiquidatorTransport {
        async fn run_get_method(
            &self,
            address: &TonAddress,
            method: &str,
            stack: Vec<StackValue>,
        ) -> CoreResult<GetMethodResult> {
            self.methods.lock().unwrap().push(format!("{method}:{}", address.to_raw_string()));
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
                    "getRegistryInfo" => return ok(Self::info_stack()),
                    "getLatestMarketVersion" => {
                        let market = stack[0]
                            .clone()
                            .int_for_test()
                            .to_u16()
                            .unwrap();
                        return ok(match market {
                            0 => Self::latest_stack(&self.active0, Some(&self.sunset0)),
                            1 => Self::latest_stack(&self.active1, None),
                            2 => Self::latest_stack(&self.active2, None),
                            _ => vec![
                                StackValue::bool(false),
                                StackValue::int(0),
                                StackValue::Slice(Self::addr_boc(&TonAddress::zero())),
                                StackValue::int(0),
                                StackValue::Slice(Self::addr_none_boc()),
                                StackValue::int(0),
                            ],
                        });
                    }
                    "getMarketVersion" => {
                        let market = stack[0].clone().int_for_test().to_u16().unwrap();
                        let version = stack[1].clone().int_for_test().to_u16().unwrap();
                        return ok(match (market, version) {
                            (0, 2) => Self::version_stack(&self.active0, 0),
                            (0, 1) => Self::version_stack(&self.sunset0, 1),
                            (1, 2) => Self::version_stack(&self.active1, 0),
                            (2, 2) => Self::version_stack(&self.active2, 0),
                            _ => vec![
                                StackValue::bool(false),
                                StackValue::Slice(Self::addr_boc(&TonAddress::zero())),
                                StackValue::int(0),
                                StackValue::Slice(Self::addr_none_boc()),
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
                "getPoolState" => {
                    let market_id = if key == self.active1 {
                        1
                    } else if key == self.active2 {
                        2
                    } else {
                        0
                    };
                    let mut st = pool_stack(market_id);
                    if key == self.sunset0 {
                        let b = *self.sunset_b_total.lock().unwrap();
                        st[5] = StackValue::int(b);
                        if b == 0 {
                            st[6] = StackValue::int(0);
                        }
                    }
                    return ok(st);
                }
                "getOracleState" => {
                    let root =
                        feed_bundle_root(&liquidator_feeds(u64::from(self.now_ts)));
                    return ok(vec![
                        StackValue::int_u64(1042),
                        StackValue::int(self.now_ts as u128),
                        StackValue::Int(TonInt::from_u256(root)),
                    ]);
                }
                "getRiskParams" => {
                    let market_id = if key == self.active1 {
                        1
                    } else if key == self.active2 {
                        2
                    } else {
                        0
                    };
                    return ok(default_risk_params_stack(market_id));
                }
                "getIrmState" => return ok(default_irm_state_stack()),
                "get_wallet_data" => {
                    return ok(default_wallet_data_stack(1_000_000_000_000_000_000));
                }
                "getPositionState" => {
                    if key == self.position {
                        return ok(position_stack(
                            &self.sunset0,
                            self.owner_hash,
                            1_000_000_000_000,
                            900_000_000,
                        ));
                    }
                    return Err(CoreError::NotFound(format!("position {key}")));
                }
                "getEscrowCounts" => {
                    return ok(vec![
                        StackValue::int(0),
                        StackValue::int(0),
                        StackValue::int(0),
                        StackValue::int(0),
                        StackValue::int(0),
                    ]);
                }
                "getCircuitBreakerState" => {
                    return ok(vec![
                        StackValue::int(0),
                        StackValue::int(1_000_000_000_000_000_000),
                        StackValue::int(0),
                        StackValue::int(150_000_000_000_000_000),
                        StackValue::int(3600),
                        StackValue::int(500_000_000_000_000_000),
                    ]);
                }
                other => Err(CoreError::Protocol(format!("unexpected getter {other}"))),
            }
        }

        async fn send_boc(&self, boc: &[u8]) -> CoreResult<SendBocResult> {
            self.sends.lock().unwrap().push(boc.to_vec());
            Ok(SendBocResult {
                accepted: true,
                hash: Some("sunset-hash".to_string()),
            })
        }

        async fn get_address_balance(&self, _address: &TonAddress) -> CoreResult<Option<u128>> {
            Ok(Some(1_000_000_000))
        }
    }

    struct LiquidatorOptionalMarketErrorTransport {
        inner: Arc<RegistryLiquidatorTransport>,
        fail_market: u16,
        requested_markets: Mutex<Vec<u16>>,
    }

    #[async_trait]
    impl TonRpcTransport for LiquidatorOptionalMarketErrorTransport {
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
        async fn send_boc(&self, boc: &[u8]) -> CoreResult<SendBocResult> {
            self.inner.send_boc(boc).await
        }
    }

    trait StackIntTestExt {
        fn int_for_test(&self) -> aegis_core::ton::stack::TonInt;
    }
    impl StackIntTestExt for StackValue {
        fn int_for_test(&self) -> aegis_core::ton::stack::TonInt {
            match self {
                StackValue::Int(i) => i.clone(),
                other => panic!("expected int, got {other:?}"),
            }
        }
    }

    #[tokio::test]
    async fn registry_auto_discovery_liquidates_sunset_v1_while_b_total_positive_then_skips() {
        let now = 1_700_000_000u64;
        let registry = TonAddress::new(0, [0x99; 32]);
        let active0 = TonAddress::new(0, [0x11; 32]);
        let sunset0 = TonAddress::new(0, [0x12; 32]);
        let active1 = TonAddress::new(0, [0x21; 32]);
        let active2 = TonAddress::new(0, [0x31; 32]);
        let pos = TonAddress::new(0, [0x41; 32]);
        let owner_hash = [0x51u8; 32];
        let transport = Arc::new(RegistryLiquidatorTransport {
            registry,
            active0,
            sunset0,
            active1,
            active2,
            position: pos,
            owner_hash,
            sunset_b_total: Mutex::new(1_000_000_000_000_000_000),
            now_ts: now as u32,
            sends: Mutex::new(Vec::new()),
            methods: Mutex::new(Vec::new()),
        });
        let feeds = Arc::new(StaticFeedProvider::new(liquidator_feeds(now)));
        let targets = vec![PositionTarget {
            market_id: 0,
            owner: owner_raw(5),
            position_address: pos,
        }];
        let provider = MultiMarketScanningProvider::new_with_registry(
            transport.clone(),
            registry,
            DiscoveryConfig::default(),
            targets.clone(),
            feeds.clone(),
            120,
            DEFAULT_MAX_RELATIVE_SPREAD_WAD,
            DEFAULT_GAS_COST_USD_WAD,
        )
        .unwrap();
        let candidates = provider.list_candidates(now).await.unwrap();
        assert_eq!(candidates.len(), 1, "candidates: {candidates:?}");
        let candidate = &candidates[0];
        assert_eq!(candidate.market_id, 0);
        assert_eq!(candidate.pool_address, Some(sunset0));
        assert_eq!(candidate.owner, TonAddress::new(0, owner_hash).to_raw_string());

        // Live broadcaster routes the sunset liquidation to the V1 pool.
        let signer = Arc::new(RecordingSigner::new());
        let wallet = test_wallet_address();
        let jw = TonAddress::new(0, [0x62; 32]);
        let broadcaster = LiveTonBroadcaster::new_with_registry(
            transport.clone(),
            signer.clone(),
            wallet,
            registry,
            vec![(0, jw), (1, jw), (2, jw)],
            feeds.clone(),
            MIN_LIQUIDATOR_FORWARD_TON_NANO,
        )
        .unwrap()
        .with_kyt_gateway(disabled_kyt_gateway());
        let decision = PolicyDecision {
            allow: true,
            reasons: Vec::new(),
            net_profit_usd_wad: 1_000_000_000_000_000_000,
        };
        broadcaster.broadcast(candidate, &decision).await.unwrap();
        {
            let requests = signer.requests.lock().unwrap();
            assert_eq!(requests.len(), 1);
            assert_eq!(requests[0].pool_address, sunset0);
            assert_eq!(requests[0].jetton_wallet, jw);
            assert_eq!(requests[0].market_id, 0);
        }
        assert_eq!(transport.sends.lock().unwrap().len(), 1);

        // Once sunset B_total == 0 it is retired: provider skips it and the
        // broadcaster refuses to liquidate against a debt-free sunset pool.
        *transport.sunset_b_total.lock().unwrap() = 0;
        let candidates2 = provider.list_candidates(now + 10).await.unwrap();
        assert!(candidates2.is_empty(), "retired sunset candidates: {candidates2:?}");
        let err = broadcaster.broadcast(candidate, &decision).await.unwrap_err();
        assert!(
            err.to_string().contains("B_total"),
            "expected sunset B_total refusal, got {err}"
        );
    }

    #[tokio::test]
    async fn registry_optional_market_rpc_error_does_not_abort_canonical_scan() {
        let now = 1_700_000_000u64;
        let registry = TonAddress::new(0, [0x99; 32]);
        let active0 = TonAddress::new(0, [0x11; 32]);
        let sunset0 = TonAddress::new(0, [0x12; 32]);
        let active1 = TonAddress::new(0, [0x21; 32]);
        let active2 = TonAddress::new(0, [0x31; 32]);
        let pos = TonAddress::new(0, [0x41; 32]);
        let owner_hash = [0x51u8; 32];
        let inner = Arc::new(RegistryLiquidatorTransport {
            registry,
            active0,
            sunset0,
            active1,
            active2,
            position: pos,
            owner_hash,
            sunset_b_total: Mutex::new(1_000_000_000_000_000_000),
            now_ts: now as u32,
            sends: Mutex::new(Vec::new()),
            methods: Mutex::new(Vec::new()),
        });
        let transport = Arc::new(LiquidatorOptionalMarketErrorTransport {
            inner,
            fail_market: 3,
            requested_markets: Mutex::new(Vec::new()),
        });
        let feeds = Arc::new(StaticFeedProvider::new(liquidator_feeds(now)));
        let targets = vec![PositionTarget {
            market_id: 0,
            owner: owner_raw(5),
            position_address: pos,
        }];
        let provider = MultiMarketScanningProvider::new_with_registry(
            transport.clone(),
            registry,
            DiscoveryConfig::default(),
            targets,
            feeds,
            120,
            DEFAULT_MAX_RELATIVE_SPREAD_WAD,
            DEFAULT_GAS_COST_USD_WAD,
        )
        .unwrap()
        .with_optional_markets([3u16]);
        let candidates = provider.list_candidates(now).await.unwrap();
        assert_eq!(candidates.len(), 1);
        assert_eq!(candidates[0].market_id, 0);
        let requested = transport.requested_markets.lock().unwrap().clone();
        assert!(requested.contains(&3), "optional market 3 must be probed");
        assert!(
            requested.iter().all(|id| *id <= 3),
            "must not poll unconfigured 4..31: {requested:?}"
        );
    }

    #[test]
    fn registry_env_config_requires_rpc_and_rejects_masterchain() {
        let mut env = EnvMap::new();
        env.insert(
            "RPC_ENDPOINT".to_string(),
            "https://toncenter.example.com/api/v2/jsonRPC".to_string(),
        );
        env.insert(
            "PROTOCOL_REGISTRY_ADDRESS".to_string(),
            "EQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAM9c".to_string(),
        );
        let cfg = load_liquidator_config(&env).unwrap();
        assert!(cfg.protocol_registry_address.is_some());
        assert!(configured_market_pools(&cfg).is_empty());
        let mut no_rpc = env.clone();
        no_rpc.remove("RPC_ENDPOINT");
        assert!(load_liquidator_config(&no_rpc).is_err());
        let mut mc = env.clone();
        mc.insert(
            "PROTOCOL_REGISTRY_ADDRESS".to_string(),
            format!("-1:{}", "00".repeat(32)),
        );
        assert!(load_liquidator_config(&mc).is_err());
        // Live mode with registry requires jetton wallets for markets 0..2.
        let dir = tempdir().unwrap();
        let hook = dir.path().join("hook.sh");
        std::fs::write(&hook, "#!/bin/sh\necho hi").unwrap();
        let mut live = env.clone();
        live.insert(
            "LIQUIDATOR_WALLET_ADDRESS".to_string(),
            format!("0:{}", "42".repeat(32)),
        );
        live.insert(
            "LIQUIDATOR_JETTON_WALLET_ADDRESS".to_string(),
            "EQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAM9c".to_string(),
        );
        live.insert(
            "LIQUIDATOR_SIGNER_HOOK_PATH".to_string(),
            hook.to_string_lossy().to_string(),
        );
        let feeds_path = dir.path().join("feeds.json");
        std::fs::write(
            &feeds_path,
            r#"{"feeds":[{"feed_id":0,"price_wad":"1000000000000000000","sigma0_wad":"0","sample_ts":1700000000}]}"#,
        )
        .unwrap();
        live.insert(
            "ORACLE_BUNDLE_PATH".to_string(),
            feeds_path.to_string_lossy().to_string(),
        );
        live.insert("KYT_ENABLED".to_string(), "false".to_string());
        live.insert("LIQUIDATOR_DRY_RUN".to_string(), "false".to_string());
        let live_cfg = load_liquidator_config(&live).unwrap();
        assert!(live_cfg.jetton_wallet_addresses.iter().all(|w| w.is_some()));
        assert!(validate_live_liquidator_config(&live_cfg).is_ok());
    }

    #[tokio::test]
    async fn l8_command_boc_signer_enforces_timeout_and_preflight_checks_h8_seize_cap() {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let dir = tempdir().unwrap();
            let hang = dir.path().join("hang.sh");
            std::fs::write(&hang, "#!/bin/sh\nsleep 5\n").unwrap();
            std::fs::set_permissions(&hang, std::fs::Permissions::from_mode(0o755)).unwrap();
            let signer = CommandBocSigner::new(hang)
                .unwrap()
                .with_timeout_ms(150)
                .unwrap();
            let body = CellBuilder::new().build().unwrap();
            let request = LiquidationTxRequest {
                market_id: 0,
                owner: owner_raw(0),
                target_owner: TonAddress::new(0, [0x11; 32]),
                pool_address: TonAddress::new(0, [0x21; 32]),
                jetton_wallet: TonAddress::new(0, [0x31; 32]),
                response_destination: TonAddress::new(0, [0x41; 32]),
                op_id: 1,
                amount: 1,
                forward_ton_amount: DEFAULT_LIQUIDATOR_FORWARD_TON_NANO,
                outer_ton_amount_nano: DEFAULT_LIQUIDATOR_FORWARD_TON_NANO
                    + JETTON_TRANSFER_OUTER_GAS_OVERHEAD_NANO,
                min_seize: 0,
                body,
            };
            let started = std::time::Instant::now();
            let err = signer.sign_transfer(&request).await.unwrap_err();
            assert!(err.to_string().contains("timed out"), "{err}");
            assert!(started.elapsed() < std::time::Duration::from_secs(2));
        }

        let now = 1_700_000_000u64;
        let feeds = liquidator_feeds(now);
        let pool = TonAddress::new(0, [0x11u8; 32]);
        let wallet = test_wallet_address();
        let jetton_wallet = TonAddress::new(0, [0x61u8; 32]);
        let transport = Arc::new(RoutingTransport::new(feed_bundle_root(&feeds), now as u32));
        let signer = Arc::new(RecordingSigner::new());
        let broadcaster = LiveTonBroadcaster::new(
            transport,
            signer.clone(),
            wallet,
            vec![(0, pool)],
            vec![(0, jetton_wallet)],
            Arc::new(StaticFeedProvider::new(feeds)),
            MIN_LIQUIDATOR_FORWARD_TON_NANO,
        )
        .unwrap()
        .with_kyt_gateway(disabled_kyt_gateway());
        let mut bad_cap = good_candidate(now, &owner_raw(0));
        bad_cap.seize_shares = Some(bad_cap.actual_col_shares.unwrap() + 1);
        let decision = PolicyDecision {
            allow: true,
            reasons: Vec::new(),
            net_profit_usd_wad: 1_000_000_000_000_000_000,
        };
        let err = broadcaster.broadcast(&bad_cap, &decision).await.unwrap_err();
        assert!(err.to_string().contains("H-8 seizure cap"), "{err}");
        assert!(signer.requests.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn l7_alert_snapshot_failure_cannot_abort_policy_checkpoint_save() {
        struct FailingSnapshotProvider {
            candidate: LiquidationCandidate,
        }
        #[async_trait]
        impl LiquidationOpportunityProvider for FailingSnapshotProvider {
            async fn list_candidates(&self, now_ts: u64) -> CoreResult<Vec<LiquidationCandidate>> {
                let mut c = self.candidate.clone();
                c.now_ts = now_ts;
                Ok(vec![c])
            }
            async fn get_operational_snapshot(
                &self,
                _now_ts: u64,
            ) -> CoreResult<Option<OperationalSnapshot>> {
                Err(CoreError::RpcTransport(
                    "snapshot RPC outage".to_string(),
                ))
            }
        }
        struct NoopSender;
        #[async_trait]
        impl AlertSender for NoopSender {
            async fn send(&self, _alert: &AlertEvent) -> CoreResult<()> {
                Ok(())
            }
        }
        let dir = tempdir().unwrap();
        let cfg = test_config(dir.path());
        let dispatcher = Arc::new(AlertDispatcher::new(Arc::new(NoopSender), 300).unwrap());
        let provider = Arc::new(FailingSnapshotProvider {
            candidate: good_candidate(1_700_000_000, &owner_raw(0)),
        });
        let broadcaster = Arc::new(MockBroadcaster {
            calls: Mutex::new(Vec::new()),
            fail: AtomicUsize::new(0),
        });
        let mut daemon = LiquidatorDaemon::new(cfg.clone(), provider, broadcaster, Some(dispatcher)).unwrap();
        let cp = daemon.run_cycle(Some(1_700_000_000)).await.unwrap();
        assert_eq!(cp.cycle_count, 1);
        assert_eq!(cp.broadcasts, 1);
        let saved = CheckpointStore::<LiquidatorCheckpointV1>::new(&cfg.checkpoint_path)
            .load()
            .unwrap()
            .unwrap();
        assert_eq!(saved.cycle_count, 1);
        assert_eq!(saved.broadcasts, 1);
        assert!(!saved.policy_state.in_flight_keys.is_empty());
    }

    #[test]
    fn sim_h8_claim_refund_body_matches_wrapper_layout() {
        let col = build_claim_refund_body(77, true).unwrap();
        assert_eq!(col.bit_len(), 32 + 64 + 1);
        assert_eq!(col.read_uint_bits(0, 32).unwrap().low_u64(), 0xae30_0001);
        assert_eq!(col.read_uint_bits(32, 64).unwrap().low_u64(), 77);
        assert_eq!(col.read_uint_bits(96, 1).unwrap().low_u64(), 1);
        let loan = build_claim_refund_body(9, false).unwrap();
        assert_eq!(loan.read_uint_bits(0, 32).unwrap().low_u64(), 0xae30_0001);
        assert_eq!(loan.read_uint_bits(96, 1).unwrap().low_u64(), 0);
    }

    #[test]
    fn market_id_three_optional_pools_and_wallets_are_supported() {
        let dir = tempdir().unwrap();
        let hook = dir.path().join("signer-hook.sh");
        std::fs::write(&hook, "#!/bin/sh\necho bad").unwrap();
        let feeds_path = dir.path().join("feeds.json");
        std::fs::write(
            &feeds_path,
            r#"{"feeds":[{"feed_id":0,"price_wad":"1000000000000000000","sigma0_wad":"0","sample_ts":1700000000}]}"#,
        )
        .unwrap();
        let mut env = live_env(dir.path(), &hook, &feeds_path);
        env.remove("LIQUIDATOR_JETTON_WALLET_ADDRESS");
        env.remove("POOL_ADDRESS");
        for (i, byte) in [(0u16, "11"), (1, "22"), (2, "33"), (3, "44")] {
            env.insert(
                format!("POOL_ADDRESS_MARKET_{i}"),
                format!("0:{}", byte.repeat(32)),
            );
            env.insert(
                format!("LIQUIDATOR_JETTON_WALLET_MARKET_{i}"),
                format!("0:{:064x}", 0x80u128 + i as u128),
            );
        }
        let cfg = load_liquidator_config(&env).unwrap();
        let pools = configured_market_pools(&cfg);
        assert_eq!(pools.len(), 4);
        assert!(pools
            .iter()
            .any(|(id, a)| *id == 3 && *a == TonAddress::new(0, [0x44; 32])));
        assert!(cfg.market_pool_addresses[3].is_some());
        assert!(cfg.jetton_wallet_addresses[3].is_some());
        assert!(validate_live_liquidator_config(&cfg).is_ok());
        // H2: market 3 has no explicit risk/feed/decimals config and must NOT
        // clone Market 0's TON/USD feed ids/decimals/LLTV/IRM.
        assert!(liquidator_market_config(3).is_none());
        assert!(liquidator_market_config(32).is_none());
        assert!(configured_optional_market_ids(&cfg).contains(&3));
    }

    #[test]
    fn wallet_only_optional_market_three_is_included_in_registry_jetton_wallets() {
        let dir = tempdir().unwrap();
        let hook = dir.path().join("signer-hook.sh");
        std::fs::write(&hook, "#!/bin/sh\necho bad").unwrap();
        let feeds_path = dir.path().join("feeds.json");
        std::fs::write(
            &feeds_path,
            r#"{"feeds":[{"feed_id":0,"price_wad":"1000000000000000000","sigma0_wad":"0","sample_ts":1700000000}]}"#,
        )
        .unwrap();
        let mut env = live_env(dir.path(), &hook, &feeds_path);
        env.remove("LIQUIDATOR_JETTON_WALLET_ADDRESS");
        env.remove("POOL_ADDRESS");
        env.insert(
            "PROTOCOL_REGISTRY_ADDRESS".to_string(),
            format!("0:{}", "99".repeat(32)),
        );
        for (i, byte) in [(0u16, "11"), (1, "22"), (2, "33"), (3, "44")] {
            env.insert(
                format!("LIQUIDATOR_JETTON_WALLET_MARKET_{i}"),
                format!("0:{:064x}", 0x80u128 + i as u128),
            );
            let _ = byte;
        }
        let cfg = load_liquidator_config(&env).unwrap();
        assert!(validate_live_liquidator_config(&cfg).is_ok());
        assert!(cfg.jetton_wallet_addresses[3].is_some());
        assert_eq!(
            configured_optional_market_ids(&cfg),
            BTreeSet::from([3u16])
        );
        // M2: wallet-only registry-discovered market 3 is included in the
        // full jetton wallet map passed to LiveTonBroadcaster::new_with_registry.
        let wallets = required_live_jetton_wallets(&cfg, &[], true).unwrap();
        let expected_jw3 = TonAddress::new(0, {
            let mut h = [0u8; 32];
            h[31] = 0x83;
            h
        });
        assert!(wallets.contains(&(3, expected_jw3)), "wallets: {wallets:?}");
        assert!(wallets.iter().any(|(id, _)| *id == 0));
        assert!(wallets.iter().any(|(id, _)| *id == 1));
        assert!(wallets.iter().any(|(id, _)| *id == 2));
        let http = Arc::new(MockHttpTransport::default());
        let deps = build_daemon_from_env(&cfg, &env, http).unwrap();
        assert!(validate_live_liquidator_config(&cfg).is_ok());
        let _ = deps;
    }

    #[tokio::test]
    async fn market_id_three_without_explicit_config_is_never_risk_scanned() {
        let now = 1_700_000_000u64;
        let transport: Arc<dyn TonRpcTransport> =
            Arc::new(RoutingTransport::new(U256::ZERO, now as u32));
        let feeds = Arc::new(StaticFeedProvider::new(liquidator_feeds(now)));
        let provider = MultiMarketScanningProvider::new(
            transport,
            vec![
                (0, TonAddress::new(0, [0x11; 32])),
                (3, TonAddress::new(0, [0x44; 32])),
            ],
            DiscoveryConfig::default(),
            Vec::new(),
            feeds,
            120,
            DEFAULT_MAX_RELATIVE_SPREAD_WAD,
            DEFAULT_GAS_COST_USD_WAD,
        )
        .unwrap();
        {
            let bindings = provider.markets.lock().await;
            assert_eq!(bindings.len(), 1);
            assert_eq!(bindings[0].market.market_id, 0);
            assert_eq!(bindings[0].market.col_feed_id, 0);
            assert_eq!(bindings[0].market.loan_feed_id, 1);
            assert!(bindings.iter().all(|b| b.market.market_id != 3));
        }
        // Broadcaster preflight fails closed for market 3 candidates.
        let signer = Arc::new(RecordingSigner::new());
        let broadcaster = LiveTonBroadcaster::new(
            Arc::new(RoutingTransport::new(U256::ZERO, now as u32)),
            signer,
            TonAddress::new(0, [0x51; 32]),
            vec![(0, TonAddress::new(0, [0x11; 32]))],
            vec![(0, TonAddress::new(0, [0x61; 32]))],
            Arc::new(StaticFeedProvider::new(liquidator_feeds(now))),
            MIN_LIQUIDATOR_FORWARD_TON_NANO,
        )
        .unwrap();
        let mut candidate = good_candidate(now, &owner_raw(0));
        candidate.market_id = 3;
        let err = broadcaster
            .validate_candidate_preflight(&candidate)
            .unwrap_err();
        assert!(
            err.to_string().contains("lacks explicit risk/feed/decimals config"),
            "{err}"
        );
    }

    #[tokio::test]
    async fn sim_h8_daemon_counts_automatic_refund_sweeps() {
        struct SweepingBroadcaster;
        #[async_trait]
        impl LiquidationBroadcaster for SweepingBroadcaster {
            async fn broadcast(
                &self,
                _candidate: &LiquidationCandidate,
                _decision: &PolicyDecision,
            ) -> CoreResult<()> {
                Ok(())
            }
            async fn sweep_refunds(&self, _now_ts: u64) -> CoreResult<u64> {
                Ok(2)
            }
        }
        let dir = tempdir().unwrap();
        let cfg = test_config(dir.path());
        let provider = Arc::new(MockProvider {
            candidates: Mutex::new(Vec::new()),
            snapshot: Mutex::new(None),
        });
        let broadcaster = Arc::new(SweepingBroadcaster);
        let mut daemon = LiquidatorDaemon::new(cfg.clone(), provider, broadcaster, None).unwrap();
        let cp = daemon.run_cycle(Some(1_700_000_000)).await.unwrap();
        assert_eq!(cp.refunds_swept, 2);
        let saved = CheckpointStore::<LiquidatorCheckpointV1>::new(&cfg.checkpoint_path)
            .load()
            .unwrap()
            .unwrap();
        assert_eq!(saved.refunds_swept, 2);
    }

    #[tokio::test]
    async fn h1_canonical_registry_not_found_fails_closed() {
        struct CanonicalMissingTransport {
            inner: Arc<RegistryLiquidatorTransport>,
            missing_market: u16,
        }
        #[async_trait]
        impl TonRpcTransport for CanonicalMissingTransport {
            async fn run_get_method(
                &self,
                address: &TonAddress,
                method: &str,
                stack: Vec<StackValue>,
            ) -> CoreResult<GetMethodResult> {
                if *address == self.inner.registry && method == "getLatestMarketVersion" {
                    if let Some(StackValue::Int(i)) = stack.first() {
                        if i.to_u16().ok() == Some(self.missing_market) {
                            return Ok(GetMethodResult {
                                exit_code: 0,
                                gas_used: None,
                                stack: vec![
                                    StackValue::bool(false),
                                    StackValue::int(0),
                                    StackValue::Slice(RegistryLiquidatorTransport::addr_boc(
                                        &TonAddress::zero(),
                                    )),
                                    StackValue::int(0),
                                    StackValue::Slice(RegistryLiquidatorTransport::addr_none_boc()),
                                    StackValue::int(0),
                                ],
                            });
                        }
                    }
                }
                self.inner.run_get_method(address, method, stack).await
            }
            async fn send_boc(&self, boc: &[u8]) -> CoreResult<SendBocResult> {
                self.inner.send_boc(boc).await
            }
        }
        let now = 1_700_000_000u64;
        let registry = TonAddress::new(0, [0x99; 32]);
        let inner = Arc::new(RegistryLiquidatorTransport {
            registry,
            active0: TonAddress::new(0, [0x11; 32]),
            sunset0: TonAddress::new(0, [0x12; 32]),
            active1: TonAddress::new(0, [0x21; 32]),
            active2: TonAddress::new(0, [0x31; 32]),
            position: TonAddress::new(0, [0x41; 32]),
            owner_hash: [0x51u8; 32],
            sunset_b_total: Mutex::new(0),
            now_ts: now as u32,
            sends: Mutex::new(Vec::new()),
            methods: Mutex::new(Vec::new()),
        });
        let transport = Arc::new(CanonicalMissingTransport {
            inner,
            missing_market: 2,
        });
        let feeds = Arc::new(StaticFeedProvider::new(liquidator_feeds(now)));
        let provider = MultiMarketScanningProvider::new_with_registry(
            transport,
            registry,
            DiscoveryConfig::default(),
            Vec::new(),
            feeds,
            120,
            DEFAULT_MAX_RELATIVE_SPREAD_WAD,
            DEFAULT_GAS_COST_USD_WAD,
        )
        .unwrap();
        let err = provider.list_candidates(now).await.unwrap_err();
        assert!(matches!(err, CoreError::NotFound(_)), "expected NotFound, got {err:?}");
    }

    #[test]
    fn m3_generic_fallback_with_distinct_canonical_wallets_does_not_probe_optional_markets() {
        let dir = tempdir().unwrap();
        let hook = dir.path().join("signer-hook.sh");
        std::fs::write(&hook, "#!/bin/sh\necho bad").unwrap();
        let feeds_path = dir.path().join("feeds.json");
        std::fs::write(
            &feeds_path,
            r#"{"feeds":[{"feed_id":0,"price_wad":"1000000000000000000","sigma0_wad":"0","sample_ts":1700000000}]}"#,
        )
        .unwrap();
        let mut env = live_env(dir.path(), &hook, &feeds_path);
        env.remove("POOL_ADDRESS");
        env.insert(
            "PROTOCOL_REGISTRY_ADDRESS".to_string(),
            format!("0:{}", "99".repeat(32)),
        );
        let generic = format!("0:{}", "aa".repeat(32));
        env.insert("LIQUIDATOR_JETTON_WALLET_ADDRESS".to_string(), generic.clone());
        for i in 0u16..3 {
            env.insert(
                format!("LIQUIDATOR_JETTON_WALLET_MARKET_{i}"),
                format!("0:{:064x}", 0x80u128 + i as u128),
            );
        }
        let cfg = load_liquidator_config(&env).unwrap();
        // Generic fallback still populates slot 3 for backwards compatibility,
        // but explicit overrides only track canonical {0, 1, 2}.
        assert_eq!(
            cfg.jetton_wallet_addresses[3],
            Some(TonAddress::new(0, [0xaa; 32]))
        );
        assert_eq!(
            cfg.explicit_jetton_wallet_markets,
            BTreeSet::from([0u16, 1, 2])
        );
        assert!(
            configured_optional_market_ids(&cfg).is_empty(),
            "generic fallback + distinct canonical wallets must NOT populate 3..31: {:?}",
            configured_optional_market_ids(&cfg)
        );
        let wallets = required_live_jetton_wallets(&cfg, &[], true).unwrap();
        let wallet_ids: Vec<u16> = wallets.iter().map(|(id, _)| *id).collect();
        assert_eq!(wallet_ids, vec![0, 1, 2]);
        assert!(validate_live_liquidator_config(&cfg).is_ok());
    }

    #[test]
    fn l1_forward_amount_minimum_includes_forwarding_fee_margin() {
        assert!(validate_liquidator_forward_ton_amount(MIN_LIQUIDATOR_FORWARD_TON_NANO - 1).is_err());
        assert!(validate_liquidator_forward_ton_amount(MIN_LIQUIDATOR_FORWARD_TON_NANO).is_ok());
        assert_eq!(DEFAULT_LIQUIDATOR_FORWARD_TON_NANO, 250_000_000);
        let mut env = EnvMap::new();
        env.insert("LIQUIDATOR_FORWARD_TON_AMOUNT_TON".to_string(), "0.15".to_string());
        let err = load_liquidator_config(&env).unwrap_err();
        assert!(err.to_string().contains("0.20 TON"), "{err}");
        env.insert("LIQUIDATOR_FORWARD_TON_AMOUNT_TON".to_string(), "0.19".to_string());
        assert!(load_liquidator_config(&env).is_err());
        env.insert("LIQUIDATOR_FORWARD_TON_AMOUNT_TON".to_string(), "0.20".to_string());
        assert_eq!(
            load_liquidator_config(&env).unwrap().forward_ton_amount,
            200_000_000
        );
        let default = load_liquidator_config(&EnvMap::new()).unwrap();
        assert_eq!(default.forward_ton_amount, 250_000_000);
    }

    struct RefundRecordingSigner {
        transfers: Mutex<Vec<LiquidationTxRequest>>,
        refunds: Mutex<Vec<RefundClaimTxRequest>>,
        wallet_signer: WalletV4R2Signer,
    }

    impl RefundRecordingSigner {
        fn new() -> Self {
            Self {
                transfers: Mutex::new(Vec::new()),
                refunds: Mutex::new(Vec::new()),
                wallet_signer: test_wallet_signer(),
            }
        }
    }

    #[async_trait]
    impl BocSigner for RefundRecordingSigner {
        async fn sign_transfer(&self, request: &LiquidationTxRequest) -> CoreResult<Vec<u8>> {
            self.transfers.lock().unwrap().push(request.clone());
            self.wallet_signer.build_signed_v4r2_transfer_boc(
                &request.jetton_wallet,
                request.outer_ton_amount_nano,
                request.body.clone(),
                1,
                1_700_000_060,
                3,
                false,
            )
        }
        async fn sign_claim_refund(&self, request: &RefundClaimTxRequest) -> CoreResult<Vec<u8>> {
            self.refunds.lock().unwrap().push(request.clone());
            self.wallet_signer.build_signed_v4r2_transfer_boc(
                &request.pool_address,
                request.value_nano,
                request.body.clone(),
                1,
                1_700_000_060,
                3,
                false,
            )
        }
    }

    struct RefundSweepTransport {
        refund_l: Mutex<u128>,
        refund_c: Mutex<u128>,
        balance: Mutex<Option<u128>>,
        sends: Mutex<Vec<Vec<u8>>>,
        fail_send: AtomicBool,
        send_attempts: AtomicUsize,
        refund_queries: AtomicUsize,
    }

    impl RefundSweepTransport {
        fn new(refund_l: u128, refund_c: u128, balance: Option<u128>) -> Self {
            Self {
                refund_l: Mutex::new(refund_l),
                refund_c: Mutex::new(refund_c),
                balance: Mutex::new(balance),
                sends: Mutex::new(Vec::new()),
                fail_send: AtomicBool::new(false),
                send_attempts: AtomicUsize::new(0),
                refund_queries: AtomicUsize::new(0),
            }
        }
    }

    #[async_trait]
    impl TonRpcTransport for RefundSweepTransport {
        async fn run_get_method(
            &self,
            _address: &TonAddress,
            method: &str,
            _stack: Vec<StackValue>,
        ) -> CoreResult<GetMethodResult> {
            if method == "getRefundBalances" {
                self.refund_queries.fetch_add(1, Ordering::SeqCst);
                let l = *self.refund_l.lock().unwrap();
                let c = *self.refund_c.lock().unwrap();
                return Ok(GetMethodResult {
                    exit_code: 0,
                    gas_used: None,
                    stack: vec![StackValue::int(l), StackValue::int(c)],
                });
            }
            if method == "get_wallet_data" {
                return Ok(GetMethodResult {
                    exit_code: 0,
                    gas_used: None,
                    stack: default_wallet_data_stack(1_000_000_000_000_000_000),
                });
            }
            Err(CoreError::NotFound(format!("unexpected method {method}")))
        }

        async fn send_boc(&self, boc: &[u8]) -> CoreResult<SendBocResult> {
            self.send_attempts.fetch_add(1, Ordering::SeqCst);
            if self.fail_send.load(Ordering::SeqCst) {
                return Err(CoreError::RpcTransport("simulated send failure".to_string()));
            }
            self.sends.lock().unwrap().push(boc.to_vec());
            Ok(SendBocResult {
                accepted: true,
                hash: Some("refund-hash".to_string()),
            })
        }

        async fn get_address_balance(&self, _address: &TonAddress) -> CoreResult<Option<u128>> {
            Ok(*self.balance.lock().unwrap())
        }
    }

    #[tokio::test]
    async fn m3_refund_claim_value_floor_and_signer_json_include_value_nano() {
        assert!(validate_refund_claim_value_nano(MIN_REFUND_CLAIM_VALUE_NANO - 1).is_err());
        assert!(validate_refund_claim_value_nano(MIN_REFUND_CLAIM_VALUE_NANO).is_ok());
        assert_eq!(MIN_REFUND_CLAIM_VALUE_NANO, 150_000_000);
        assert_eq!(DEFAULT_REFUND_CLAIM_VALUE_NANO, 150_000_000);

        let transport = Arc::new(RefundSweepTransport::new(0, 0, Some(1_000_000_000)));
        let signer = Arc::new(RefundRecordingSigner::new());
        let broadcaster = LiveTonBroadcaster::new(
            transport,
            signer,
            test_wallet_address(),
            vec![(0, TonAddress::new(0, [0x11; 32]))],
            vec![(0, TonAddress::new(0, [0x61; 32]))],
            Arc::new(StaticFeedProvider::new(Vec::new())),
            MIN_LIQUIDATOR_FORWARD_TON_NANO,
        )
        .unwrap()
        .with_kyt_gateway(disabled_kyt_gateway());
        assert!(broadcaster
            .with_refund_claim_value_nano(MIN_REFUND_CLAIM_VALUE_NANO - 1)
            .is_err());

        #[cfg(unix)]
        {
            use base64::Engine;
            use std::os::unix::fs::PermissionsExt;
            let dir = tempdir().unwrap();
            let stdin_path = dir.path().join("refund-stdin.json");
            let hook = dir.path().join("refund-hook.sh");
            let empty_boc = CellBuilder::new().build().unwrap().to_boc();
            let empty_b64 = base64::engine::general_purpose::STANDARD.encode(&empty_boc);
            std::fs::write(
                &hook,
                format!(
                    "#!/bin/sh\ncat > '{}'\nprintf '%s' '{{\"boc\":\"{}\"}}'\n",
                    stdin_path.display(),
                    empty_b64
                ),
            )
            .unwrap();
            std::fs::set_permissions(&hook, std::fs::Permissions::from_mode(0o755)).unwrap();
            let signer = CommandBocSigner::new(hook).unwrap();
            let req = RefundClaimTxRequest {
                market_id: 0,
                pool_address: TonAddress::new(0, [0x21; 32]),
                owner_hash: [0x11; 32],
                op_id: 7,
                is_col: true,
                amount: 500,
                value_nano: DEFAULT_REFUND_CLAIM_VALUE_NANO,
                body: CellBuilder::new().build().unwrap(),
            };
            signer.sign_claim_refund(&req).await.unwrap();
            let payload: serde_json::Value =
                serde_json::from_str(&std::fs::read_to_string(&stdin_path).unwrap()).unwrap();
            assert_eq!(payload["action"], "OP_POOL_CLAIM_REFUND");
            assert_eq!(payload["valueNano"], "150000000");
            let mut bad = req;
            bad.value_nano = MIN_REFUND_CLAIM_VALUE_NANO - 1;
            let err = signer.sign_claim_refund(&bad).await.unwrap_err();
            assert!(err.to_string().contains("value_nano"), "{err}");
        }
    }

    #[tokio::test]
    async fn m3_refund_sweep_uses_value_nano_cooldown_and_failure_backoff() {
        let pool = TonAddress::new(0, [0x11; 32]);
        let jw = TonAddress::new(0, [0x61; 32]);
        let wallet = test_wallet_address();
        let transport = Arc::new(RefundSweepTransport::new(
            2_000,
            500,
            Some(5_000_000_000),
        ));
        let signer = Arc::new(RefundRecordingSigner::new());
        let broadcaster = LiveTonBroadcaster::new(
            transport.clone(),
            signer.clone(),
            wallet,
            vec![(0, pool)],
            vec![(0, jw)],
            Arc::new(StaticFeedProvider::new(Vec::new())),
            MIN_LIQUIDATOR_FORWARD_TON_NANO,
        )
        .unwrap()
        .with_kyt_gateway(disabled_kyt_gateway())
        .with_min_refund_sweep_units(1)
        .with_refund_sweep_policy(10, 100);

        // First sweep claims both refundC and refundL with value_nano set.
        assert_eq!(broadcaster.sweep_refunds(1_000).await.unwrap(), 2);
        {
            let requests = signer.refunds.lock().unwrap();
            assert_eq!(requests.len(), 2);
            assert!(requests.iter().all(|r| r.value_nano == DEFAULT_REFUND_CLAIM_VALUE_NANO));
            let total_amount: u128 = requests.iter().map(|r| r.amount).sum();
            assert_eq!(total_amount, 2_500);
        }
        assert_eq!(transport.sends.lock().unwrap().len(), 2);
        assert_eq!(transport.refund_queries.load(Ordering::SeqCst), 1);
        // Within cooldown: no RPC query / signer / send.
        assert_eq!(broadcaster.sweep_refunds(1_005).await.unwrap(), 0);
        assert_eq!(transport.refund_queries.load(Ordering::SeqCst), 1);
        assert_eq!(signer.refunds.lock().unwrap().len(), 2);

        // At cooldown expiry, simulate send failure: records failure & backs off.
        transport.fail_send.store(true, Ordering::SeqCst);
        assert_eq!(broadcaster.sweep_refunds(1_010).await.unwrap(), 0);
        assert_eq!(transport.refund_queries.load(Ordering::SeqCst), 2);
        assert_eq!(signer.refunds.lock().unwrap().len(), 4);
        // Next allowed at 1_010 + 10 = 1_020; failing again doubles backoff to 20s.
        assert_eq!(broadcaster.sweep_refunds(1_025).await.unwrap(), 0);
        assert_eq!(transport.refund_queries.load(Ordering::SeqCst), 3);
        assert_eq!(signer.refunds.lock().unwrap().len(), 6);
        // 1_030 is inside the 20s backoff from 1_025 (next = 1_045).
        assert_eq!(broadcaster.sweep_refunds(1_030).await.unwrap(), 0);
        assert_eq!(transport.refund_queries.load(Ordering::SeqCst), 3);
        assert_eq!(signer.refunds.lock().unwrap().len(), 6);
        // After backoff expiry and recovery, sweep succeeds and resets backoff.
        transport.fail_send.store(false, Ordering::SeqCst);
        assert_eq!(broadcaster.sweep_refunds(1_045).await.unwrap(), 2);
        assert_eq!(transport.refund_queries.load(Ordering::SeqCst), 4);
        assert_eq!(transport.sends.lock().unwrap().len(), 4);
    }

    #[tokio::test]
    async fn m6_two_sided_refund_sweep_budgets_both_claim_values() {
        let pool = TonAddress::new(0, [0x11; 32]);
        let jw = TonAddress::new(0, [0x61; 32]);
        let wallet = test_wallet_address();
        // Required = min reserve 0.50 + 2 * refund value 0.15 + fee margin 0.05 = 0.85 TON.
        let two_sided_required = 500_000_000u128
            + 2 * DEFAULT_REFUND_CLAIM_VALUE_NANO
            + LIQUIDATOR_WALLET_FEE_MARGIN_NANO;
        assert_eq!(two_sided_required, 850_000_000);
        let transport = Arc::new(RefundSweepTransport::new(
            2_000,
            500,
            Some(two_sided_required - 1),
        ));
        let signer = Arc::new(RefundRecordingSigner::new());
        let broadcaster = LiveTonBroadcaster::new(
            transport.clone(),
            signer.clone(),
            wallet,
            vec![(0, pool)],
            vec![(0, jw)],
            Arc::new(StaticFeedProvider::new(Vec::new())),
            MIN_LIQUIDATOR_FORWARD_TON_NANO,
        )
        .unwrap()
        .with_kyt_gateway(disabled_kyt_gateway())
        .with_min_refund_sweep_units(1)
        .with_min_gas_reserve_nano(500_000_000)
        .with_refund_sweep_policy(10, 100);
        // 0.70 TON covers the single-claim budget (0.70 TON) but must
        // NOT allow broadcasting two claims that would breach the reserve.
        *transport.balance.lock().unwrap() = Some(700_000_000);
        assert_eq!(broadcaster.sweep_refunds(3_000).await.unwrap(), 0);
        assert!(signer.refunds.lock().unwrap().is_empty());
        assert_eq!(transport.send_attempts.load(Ordering::SeqCst), 0);

        // Exactly the two-claim budget succeeds after cooldown expiry.
        *transport.balance.lock().unwrap() = Some(two_sided_required);
        assert_eq!(broadcaster.sweep_refunds(3_010).await.unwrap(), 2);
        assert_eq!(signer.refunds.lock().unwrap().len(), 2);
        assert_eq!(transport.send_attempts.load(Ordering::SeqCst), 2);

        // A single-sided refund is still allowed at the single-claim budget.
        let single_transport = Arc::new(RefundSweepTransport::new(
            0,
            500,
            Some(
                500_000_000
                    + DEFAULT_REFUND_CLAIM_VALUE_NANO
                    + LIQUIDATOR_WALLET_FEE_MARGIN_NANO,
            ),
        ));
        let single_signer = Arc::new(RefundRecordingSigner::new());
        let single_broadcaster = LiveTonBroadcaster::new(
            single_transport,
            single_signer.clone(),
            wallet,
            vec![(0, pool)],
            vec![(0, jw)],
            Arc::new(StaticFeedProvider::new(Vec::new())),
            MIN_LIQUIDATOR_FORWARD_TON_NANO,
        )
        .unwrap()
        .with_kyt_gateway(disabled_kyt_gateway())
        .with_min_refund_sweep_units(1)
        .with_min_gas_reserve_nano(500_000_000);
        assert_eq!(single_broadcaster.sweep_refunds(3_020).await.unwrap(), 1);
        assert_eq!(single_signer.refunds.lock().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn m6_underfunded_wallet_skips_liquidation_and_refund_broadcast() {
        let now = 1_700_000_000u64;
        let feeds = Arc::new(StaticFeedProvider::new(liquidator_feeds(now)));
        let pool = TonAddress::new(0, [0x11; 32]);
        let jw = TonAddress::new(0, [0x61; 32]);
        let wallet = test_wallet_address();
        let decision = PolicyDecision {
            allow: true,
            reasons: Vec::new(),
            net_profit_usd_wad: 1_000_000_000_000_000_000,
        };

        // Liquidation: required = min_gas_reserve 0.5 + outer 0.27 + fee 0.05 = 0.82 TON.
        let transport = Arc::new(RefundSweepTransport::new(0, 0, Some(819_999_999)));
        let signer = Arc::new(RefundRecordingSigner::new());
        let broadcaster = LiveTonBroadcaster::new(
            transport.clone(),
            signer.clone(),
            wallet,
            vec![(0, pool)],
            vec![(0, jw)],
            feeds.clone(),
            MIN_LIQUIDATOR_FORWARD_TON_NANO,
        )
        .unwrap()
        .with_kyt_gateway(disabled_kyt_gateway())
        .with_min_gas_reserve_nano(500_000_000);
        let candidate = good_candidate(now, &owner_raw(0));
        let err = broadcaster.broadcast(&candidate, &decision).await.unwrap_err();
        assert!(err.to_string().contains("underfunded"), "{err}");
        assert!(signer.transfers.lock().unwrap().is_empty());
        assert_eq!(transport.send_attempts.load(Ordering::SeqCst), 0);

        // Exactly sufficient balance succeeds.
        *transport.balance.lock().unwrap() = Some(820_000_000);
        broadcaster.broadcast(&candidate, &decision).await.unwrap();
        assert_eq!(signer.transfers.lock().unwrap().len(), 1);
        assert_eq!(transport.send_attempts.load(Ordering::SeqCst), 1);

        // Unknown wallet balance fails closed for liquidation.
        let unknown_transport = Arc::new(RefundSweepTransport::new(0, 0, None));
        let unknown_signer = Arc::new(RefundRecordingSigner::new());
        let unknown_broadcaster = LiveTonBroadcaster::new(
            unknown_transport,
            unknown_signer.clone(),
            wallet,
            vec![(0, pool)],
            vec![(0, jw)],
            feeds,
            MIN_LIQUIDATOR_FORWARD_TON_NANO,
        )
        .unwrap()
        .with_kyt_gateway(disabled_kyt_gateway());
        let err = unknown_broadcaster
            .broadcast(&candidate, &decision)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("unavailable"), "{err}");
        assert!(unknown_signer.transfers.lock().unwrap().is_empty());

        // Refund claim underfunded: required = 0.5 + 0.12 + 0.05 = 0.67 TON.
        let refund_transport = Arc::new(RefundSweepTransport::new(0, 500, Some(669_999_999)));
        let refund_signer = Arc::new(RefundRecordingSigner::new());
        let refund_broadcaster = LiveTonBroadcaster::new(
            refund_transport.clone(),
            refund_signer.clone(),
            wallet,
            vec![(0, pool)],
            vec![(0, jw)],
            Arc::new(StaticFeedProvider::new(Vec::new())),
            MIN_LIQUIDATOR_FORWARD_TON_NANO,
        )
        .unwrap()
        .with_kyt_gateway(disabled_kyt_gateway())
        .with_min_refund_sweep_units(1)
        .with_min_gas_reserve_nano(500_000_000)
        .with_refund_sweep_policy(10, 100);
        assert_eq!(refund_broadcaster.sweep_refunds(2_000).await.unwrap(), 0);
        assert!(refund_signer.refunds.lock().unwrap().is_empty());
        assert_eq!(refund_transport.send_attempts.load(Ordering::SeqCst), 0);
        // Underfunded attempt still records cooldown/backoff.
        *refund_transport.balance.lock().unwrap() = Some(1_000_000_000);
        assert_eq!(refund_broadcaster.sweep_refunds(2_005).await.unwrap(), 0);
        assert_eq!(refund_transport.refund_queries.load(Ordering::SeqCst), 1);
        assert_eq!(refund_broadcaster.sweep_refunds(2_010).await.unwrap(), 1);
        assert_eq!(refund_transport.refund_queries.load(Ordering::SeqCst), 2);
        assert_eq!(refund_signer.refunds.lock().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn m7_multi_market_scan_isolates_root_mismatch_and_position_rpc_failures() {
        struct IsolationTransport {
            inner: Arc<RoutingTransport>,
            bad_oracle_pool: TonAddress,
            bad_position: TonAddress,
        }

        #[async_trait]
        impl TonRpcTransport for IsolationTransport {
            async fn run_get_method(
                &self,
                address: &TonAddress,
                method: &str,
                stack: Vec<StackValue>,
            ) -> CoreResult<GetMethodResult> {
                if method == "getOracleState" && *address == self.bad_oracle_pool {
                    return Ok(GetMethodResult {
                        exit_code: 0,
                        gas_used: None,
                        stack: vec![
                            StackValue::int_u64(1042),
                            StackValue::int(1_700_000_000u128),
                            StackValue::int(99),
                        ],
                    });
                }
                if method == "getPositionState" && *address == self.bad_position {
                    return Err(CoreError::RpcTransport(
                        "isolated position RPC failure".to_string(),
                    ));
                }
                self.inner.run_get_method(address, method, stack).await
            }
            async fn send_boc(&self, boc: &[u8]) -> CoreResult<SendBocResult> {
                self.inner.send_boc(boc).await
            }
            async fn get_transactions(
                &self,
                address: &TonAddress,
                limit: usize,
                after_lt: Option<u64>,
                after_hash: Option<&str>,
            ) -> CoreResult<Vec<TonTransaction>> {
                self.inner
                    .get_transactions(address, limit, after_lt, after_hash)
                    .await
            }
        }

        let now = 1_700_000_000u64;
        let feeds = liquidator_feeds(now);
        let bundle = OracleBundle::from_feed_snapshots(&feeds).unwrap();
        let root = U256::from_be_bytes(bundle.root());
        let mut transport = RoutingTransport::new(root, now as u32);
        let pools = [
            (0u16, TonAddress::new(0, [0x14u8; 32])),
            (1u16, TonAddress::new(0, [0x15u8; 32])),
            (2u16, TonAddress::new(0, [0x16u8; 32])),
        ];
        let owner_hashes = [[0x31u8; 32], [0x32u8; 32], [0x33u8; 32]];
        let pos0 = TonAddress::new(0, [0x21u8; 32]);
        let pos1 = TonAddress::new(0, [0x22u8; 32]);
        let pos1_bad = TonAddress::new(0, [0x24u8; 32]);
        let pos2 = TonAddress::new(0, [0x23u8; 32]);
        for (market_id, pool) in pools.iter() {
            transport.pools.insert(pool.to_raw_string(), *market_id);
        }
        transport.positions.insert(
            pos0.to_raw_string(),
            position_stack(&pools[0].1, owner_hashes[0], 1_000_000_000_000, 900_000_000),
        );
        transport.positions.insert(
            pos1.to_raw_string(),
            position_stack(&pools[1].1, owner_hashes[1], 1_000_000_000_000, 900_000_000),
        );
        transport.positions.insert(
            pos2.to_raw_string(),
            position_stack(&pools[2].1, owner_hashes[2], 1_000_000_000_000, 1_100_000_000_000),
        );
        let transport = Arc::new(IsolationTransport {
            inner: Arc::new(transport),
            bad_oracle_pool: pools[0].1,
            bad_position: pos1_bad,
        });
        let targets = vec![
            PositionTarget {
                market_id: 0,
                owner: TonAddress::new(0, owner_hashes[0]).to_raw_string(),
                position_address: pos0,
            },
            PositionTarget {
                market_id: 1,
                owner: TonAddress::new(0, owner_hashes[1]).to_raw_string(),
                position_address: pos1,
            },
            PositionTarget {
                market_id: 1,
                owner: TonAddress::new(0, owner_hashes[1]).to_raw_string(),
                position_address: pos1_bad,
            },
            PositionTarget {
                market_id: 2,
                owner: TonAddress::new(0, owner_hashes[2]).to_raw_string(),
                position_address: pos2,
            },
        ];
        let provider = MultiMarketScanningProvider::new(
            transport,
            pools.to_vec(),
            DiscoveryConfig::default(),
            targets,
            Arc::new(StaticFeedProvider::new(feeds)),
            120,
            DEFAULT_MAX_RELATIVE_SPREAD_WAD,
            DEFAULT_GAS_COST_USD_WAD,
        )
        .unwrap();
        let candidates = provider.list_candidates(now).await.unwrap();
        let market_ids: Vec<u32> = candidates.iter().map(|c| c.market_id).collect();
        // Market 0 skipped (root mismatch); bad position in market 1 skipped;
        // healthy market 1 position and market 2 still scanned & liquidatable.
        assert_eq!(market_ids, vec![1, 2], "candidates: {candidates:?}");
        assert!(candidates.iter().all(|c| c.min_seize > 0));
        assert!(candidates.iter().any(|c| c.market_id == 1
            && c.position_address == Some(pos1)));
        assert!(candidates.iter().all(|c| c.position_address != Some(pos1_bad)));
    }

    struct FailingScanTransport {
        inner: Arc<RoutingTransport>,
        fail_oracle: bool,
        fail_positions: bool,
    }

    #[async_trait]
    impl TonRpcTransport for FailingScanTransport {
        async fn run_get_method(
            &self,
            address: &TonAddress,
            method: &str,
            stack: Vec<StackValue>,
        ) -> CoreResult<GetMethodResult> {
            if self.fail_oracle && method == "getOracleState" {
                return Err(CoreError::RpcTransport("oracle down".to_string()));
            }
            if self.fail_positions && method == "getPositionState" {
                return Err(CoreError::RpcTransport(
                    "position rpc down".to_string(),
                ));
            }
            self.inner.run_get_method(address, method, stack).await
        }
        async fn send_boc(&self, boc: &[u8]) -> CoreResult<SendBocResult> {
            self.inner.send_boc(boc).await
        }
        async fn get_transactions(
            &self,
            address: &TonAddress,
            limit: usize,
            after_lt: Option<u64>,
            after_hash: Option<&str>,
        ) -> CoreResult<Vec<TonTransaction>> {
            self.inner
                .get_transactions(address, limit, after_lt, after_hash)
                .await
        }
    }

    #[tokio::test]
    async fn all_market_scan_failures_return_error_but_healthy_empty_cycle_is_ok() {
        let now = 1_700_000_000u64;
        let feeds = liquidator_feeds(now);
        let bundle = OracleBundle::from_feed_snapshots(&feeds).unwrap();
        let root = U256::from_be_bytes(bundle.root());
        let pool = TonAddress::new(0, [0x11u8; 32]);
        let pos = TonAddress::new(0, [0x21u8; 32]);
        let owner_hash = [0x31u8; 32];
        let mut inner = RoutingTransport::new(root, now as u32);
        inner.pools.insert(pool.to_raw_string(), 0);
        inner.positions.insert(
            pos.to_raw_string(),
            position_stack(&pool, owner_hash, 1_000_000_000_000, 900_000_000),
        );
        let inner = Arc::new(inner);
        let targets = vec![PositionTarget {
            market_id: 0,
            owner: TonAddress::new(0, owner_hash).to_raw_string(),
            position_address: pos,
        }];
        let make_provider = |transport: Arc<dyn TonRpcTransport>| {
            MultiMarketScanningProvider::new(
                transport,
                vec![(0, pool)],
                DiscoveryConfig::default(),
                targets.clone(),
                Arc::new(StaticFeedProvider::new(feeds.clone())),
                120,
                DEFAULT_MAX_RELATIVE_SPREAD_WAD,
                DEFAULT_GAS_COST_USD_WAD,
            )
            .unwrap()
        };

        let all_oracle_down = make_provider(Arc::new(FailingScanTransport {
            inner: inner.clone(),
            fail_oracle: true,
            fail_positions: false,
        }));
        let err = all_oracle_down.list_candidates(now).await.unwrap_err();
        assert!(
            err.to_string().contains("multi-market scan failed"),
            "{err}"
        );
        assert!(err.to_string().contains("all markets/targets"), "{err}");

        let all_positions_down = make_provider(Arc::new(FailingScanTransport {
            inner: inner.clone(),
            fail_oracle: false,
            fail_positions: true,
        }));
        let err = all_positions_down.list_candidates(now).await.unwrap_err();
        assert!(
            err.to_string().contains("multi-market scan failed"),
            "{err}"
        );

        // Healthy scan that finds only non-liquidatable/zero-debt positions
        // remains a normal empty cycle (not an error).
        let mut healthy = RoutingTransport::new(root, now as u32);
        healthy.pools.insert(pool.to_raw_string(), 0);
        healthy.positions.insert(
            pos.to_raw_string(),
            position_stack(&pool, owner_hash, 1_000_000_000_000, 0),
        );
        let healthy_provider = make_provider(Arc::new(healthy));
        let candidates = healthy_provider.list_candidates(now).await.unwrap();
        assert!(candidates.is_empty());
    }

    struct FailingPoolSnapshotTransport {
        inner: Arc<RoutingTransport>,
        failing_pools: Mutex<BTreeSet<String>>,
    }

    #[async_trait]
    impl TonRpcTransport for FailingPoolSnapshotTransport {
        async fn run_get_method(
            &self,
            address: &TonAddress,
            method: &str,
            stack: Vec<StackValue>,
        ) -> CoreResult<GetMethodResult> {
            if method == "getPoolState"
                && self
                    .failing_pools
                    .lock()
                    .unwrap()
                    .contains(&address.to_raw_string())
            {
                return Err(CoreError::RpcTransport(format!(
                    "pool {address} unavailable"
                )));
            }
            self.inner.run_get_method(address, method, stack).await
        }
        async fn send_boc(&self, boc: &[u8]) -> CoreResult<SendBocResult> {
            self.inner.send_boc(boc).await
        }
        async fn get_transactions(
            &self,
            address: &TonAddress,
            limit: usize,
            after_lt: Option<u64>,
            after_hash: Option<&str>,
        ) -> CoreResult<Vec<TonTransaction>> {
            self.inner
                .get_transactions(address, limit, after_lt, after_hash)
                .await
        }
        async fn get_address_balance(
            &self,
            address: &TonAddress,
        ) -> CoreResult<Option<u128>> {
            self.inner.get_address_balance(address).await
        }
    }

    #[tokio::test]
    async fn operational_snapshot_isolates_market_errors_and_fails_only_if_all_fail() {
        let now = 1_700_000_000u64;
        let pool0 = TonAddress::new(0, [0x14u8; 32]);
        let pool1 = TonAddress::new(0, [0x15u8; 32]);
        let wallet = TonAddress::new(0, [0x51u8; 32]);
        let mut inner = RoutingTransport::new(U256::ZERO, now as u32);
        inner.pools.insert(pool0.to_raw_string(), 0);
        inner.pools.insert(pool1.to_raw_string(), 1);
        let transport = Arc::new(FailingPoolSnapshotTransport {
            inner: Arc::new(inner),
            failing_pools: Mutex::new(BTreeSet::from([pool1.to_raw_string()])),
        });
        let provider = MultiMarketScanningProvider::new(
            transport.clone(),
            vec![(0, pool0), (1, pool1)],
            DiscoveryConfig::default(),
            Vec::new(),
            Arc::new(StaticFeedProvider::new(Vec::new())),
            120,
            DEFAULT_MAX_RELATIVE_SPREAD_WAD,
            DEFAULT_GAS_COST_USD_WAD,
        )
        .unwrap()
        .with_min_gas_reserve_nano(500_000_000)
        .with_wallet_address(Some(wallet));

        let snapshot = provider
            .get_operational_snapshot(now)
            .await
            .unwrap()
            .expect("healthy market should still produce a snapshot");
        assert_eq!(snapshot.markets.len(), 1);
        assert_eq!(snapshot.markets[0].market_id, 0);
        assert!(snapshot.gas.iter().any(|g| g.account == "pool-0"));
        assert!(snapshot.gas.iter().any(|g| g.account == "liquidator"));
        assert!(!snapshot.gas.iter().any(|g| g.account == "pool-1"));

        transport
            .failing_pools
            .lock()
            .unwrap()
            .insert(pool0.to_raw_string());
        let err = provider
            .get_operational_snapshot(now)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("all 2 market"), "{err}");
    }

    #[test]
    fn ton_rpc_source_adnl_allows_missing_rpc_endpoint_and_keeps_live_guards() {
        let dir = tempdir().unwrap();
        let hook = dir.path().join("signer-hook.sh");
        std::fs::write(&hook, "#!/bin/sh\necho '{}'").unwrap();
        let feeds_path = dir.path().join("feeds.json");
        std::fs::write(&feeds_path, r#"{"feeds":[{"feed_id":0,"price_wad":"1000000000000000000","sigma0_wad":"0","sample_ts":1700000000},{"feed_id":1,"price_wad":"1000000000000000000","sigma0_wad":"0","sample_ts":1700000000},{"feed_id":2,"price_wad":"1000000000000000000","sigma0_wad":"0","sample_ts":1700000000}]}"#).unwrap();

        let mut env = EnvMap::new();
        env.insert("TON_RPC_SOURCE".to_string(), "adnl".to_string());
        env.insert(
            "PROTOCOL_REGISTRY_ADDRESS".to_string(),
            "EQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAM9c".to_string(),
        );
        env.insert("RPC_API_KEY".to_string(), "super-secret-liq-key".to_string());
        let cfg = load_liquidator_config(&env).unwrap();
        assert_eq!(cfg.ton_rpc_source, TonRpcSource::Adnl);
        assert_eq!(cfg.ton_network, TonNetwork::Mainnet);
        assert!(cfg.rpc_endpoint.is_none());
        let dbg = format!("{cfg:?}");
        assert!(!dbg.contains("super-secret-liq-key"));
        assert!(dbg.contains("<redacted>"));

        // Pure ADNL with RPC_ENDPOINT set but no pools/registry still preserves mismatch error.
        let mut mismatch = EnvMap::new();
        mismatch.insert("TON_RPC_SOURCE".to_string(), "adnl".to_string());
        mismatch.insert(
            "RPC_ENDPOINT".to_string(),
            "https://toncenter.example.com/api/v2/jsonRPC".to_string(),
        );
        let err = load_liquidator_config(&mismatch).unwrap_err();
        assert_eq!(
            err.to_string(),
            "config error: RPC_ENDPOINT and pool address(es) or PROTOCOL_REGISTRY_ADDRESS must both be set (or both unset)"
        );

        // Live pure ADNL still requires wallet, jetton wallet, and signer hook.
        let mut live = live_env(dir.path(), &hook, &feeds_path);
        live.remove("RPC_ENDPOINT");
        live.insert("TON_RPC_SOURCE".to_string(), "adnl".to_string());

        let mut no_wallet = live.clone();
        no_wallet.remove("LIQUIDATOR_WALLET_ADDRESS");
        assert!(load_liquidator_config(&no_wallet)
            .unwrap_err()
            .to_string()
            .contains("LIQUIDATOR_WALLET_ADDRESS"));

        let mut no_jw = live.clone();
        no_jw.remove("LIQUIDATOR_JETTON_WALLET_ADDRESS");
        assert!(load_liquidator_config(&no_jw)
            .unwrap_err()
            .to_string()
            .contains("LIQUIDATOR_JETTON_WALLET_ADDRESS"));

        let mut no_hook = live.clone();
        no_hook.remove("LIQUIDATOR_SIGNER_HOOK_PATH");
        assert!(load_liquidator_config(&no_hook)
            .unwrap_err()
            .to_string()
            .contains("LIQUIDATOR_SIGNER_HOOK_PATH"));

        let live_cfg = load_liquidator_config(&live).unwrap();
        assert_eq!(live_cfg.ton_rpc_source, TonRpcSource::Adnl);
        assert!(live_cfg.rpc_endpoint.is_none());
        let http = Arc::new(MockHttpTransport::default());
        let deps = build_daemon_from_env(&live_cfg, &live, http).unwrap();
        assert!(deps.lite_pool.is_some());
        if let Some(pool) = &deps.lite_pool {
            pool.close_all();
        }
    }

    #[test]
    fn blank_ton_rpc_source_preserves_rpc_endpoint_errors_verbatim() {
        let mut env = EnvMap::new();
        env.insert("TON_RPC_SOURCE".to_string(), "   ".to_string());
        env.insert(
            "PROTOCOL_REGISTRY_ADDRESS".to_string(),
            "EQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAM9c".to_string(),
        );
        let err = load_liquidator_config(&env).unwrap_err();
        assert_eq!(
            err.to_string(),
            "config error: RPC_ENDPOINT and pool address(es) or PROTOCOL_REGISTRY_ADDRESS must both be set (or both unset)"
        );

        let dir = tempdir().unwrap();
        let mut cfg = test_config(dir.path());
        cfg.dry_run = false;
        cfg.protocol_registry_address = Some(TonAddress::new(0, [0x11; 32]));
        cfg.rpc_endpoint = None;
        cfg.ton_rpc_source = TonRpcSource::AdnlWithHttpFallback;
        let err = validate_live_liquidator_config(&cfg).unwrap_err();
        assert_eq!(
            err.to_string(),
            "config error: LIQUIDATOR_DRY_RUN=false requires RPC_ENDPOINT"
        );
    }

    #[test]
    fn ton_rpc_source_adnl_with_http_fallback_and_http_guards() {
        let dir = tempdir().unwrap();
        let hook = dir.path().join("signer-hook.sh");
        std::fs::write(&hook, "#!/bin/sh\necho '{}'").unwrap();
        let feeds_path = dir.path().join("feeds.json");
        std::fs::write(&feeds_path, r#"{"feeds":[{"feed_id":0,"price_wad":"1000000000000000000","sigma0_wad":"0","sample_ts":1700000000},{"feed_id":1,"price_wad":"1000000000000000000","sigma0_wad":"0","sample_ts":1700000000},{"feed_id":2,"price_wad":"1000000000000000000","sigma0_wad":"0","sample_ts":1700000000}]}"#).unwrap();

        let mut tandem = live_env(dir.path(), &hook, &feeds_path);
        tandem.insert(
            "TON_RPC_SOURCE".to_string(),
            "adnl_with_http_fallback".to_string(),
        );
        tandem.insert(
            "RPC_API_KEY".to_string(),
            "primary-secret-key".to_string(),
        );
        tandem.insert(
            "RPC_FALLBACK_ENDPOINTS".to_string(),
            "https://toncenter.example.com/api/v3,https://other.example.org/api/v2/jsonRPC"
                .to_string(),
        );
        let tandem_cfg = load_liquidator_config(&tandem).unwrap();
        assert_eq!(tandem_cfg.ton_rpc_source, TonRpcSource::AdnlWithHttpFallback);
        assert_eq!(
            tandem_cfg.rpc_fallback_endpoints,
            vec![
                "https://toncenter.example.com/api/v3".to_string(),
                "https://other.example.org/api/v2/jsonRPC".to_string(),
            ]
        );
        assert_eq!(
            aegis_core::rpc_fallback_api_key(
                tandem_cfg.rpc_endpoint.as_deref().unwrap(),
                &tandem_cfg.rpc_fallback_endpoints[0],
                tandem_cfg.rpc_api_key.as_deref(),
            ),
            Some("primary-secret-key".to_string())
        );
        assert_eq!(
            aegis_core::rpc_fallback_api_key(
                tandem_cfg.rpc_endpoint.as_deref().unwrap(),
                &tandem_cfg.rpc_fallback_endpoints[1],
                tandem_cfg.rpc_api_key.as_deref(),
            ),
            None
        );
        let http = Arc::new(MockHttpTransport::default());
        let tandem_deps = build_daemon_from_env(&tandem_cfg, &tandem, http.clone()).unwrap();
        assert!(tandem_deps.lite_pool.is_some());
        if let Some(pool) = &tandem_deps.lite_pool {
            pool.close_all();
        }

        // Tandem without RPC_ENDPOINT preserves verbatim error.
        let mut tandem_no_rpc = tandem.clone();
        tandem_no_rpc.remove("RPC_ENDPOINT");
        assert_eq!(
            load_liquidator_config(&tandem_no_rpc)
                .unwrap_err()
                .to_string(),
            "config error: RPC_ENDPOINT and pool address(es) or PROTOCOL_REGISTRY_ADDRESS must both be set (or both unset)"
        );

        // HTTP without RPC_ENDPOINT rejects both with and without pools.
        let mut http_only_no_pool = EnvMap::new();
        http_only_no_pool.insert("TON_RPC_SOURCE".to_string(), "http".to_string());
        assert_eq!(
            load_liquidator_config(&http_only_no_pool)
                .unwrap_err()
                .to_string(),
            "config error: TON_RPC_SOURCE=http requires RPC_ENDPOINT"
        );

        let mut http_only_with_pool = tandem.clone();
        http_only_with_pool.insert("TON_RPC_SOURCE".to_string(), "http".to_string());
        http_only_with_pool.remove("RPC_ENDPOINT");
        assert_eq!(
            load_liquidator_config(&http_only_with_pool)
                .unwrap_err()
                .to_string(),
            "config error: RPC_ENDPOINT and pool address(es) or PROTOCOL_REGISTRY_ADDRESS must both be set (or both unset)"
        );

        let mut http_ok = tandem;
        http_ok.insert("TON_RPC_SOURCE".to_string(), "http".to_string());
        let http_cfg = load_liquidator_config(&http_ok).unwrap();
        let http_deps = build_daemon_from_env(&http_cfg, &http_ok, http).unwrap();
        assert!(http_deps.lite_pool.is_none());

        // Explicit zombie cleanup opt-in defaults false and parses from env.
        let mut zombie_env = EnvMap::new();
        zombie_env.insert("POLL_INTERVAL_MS".to_string(), "1000".to_string());
        assert!(!load_liquidator_config(&zombie_env)
            .unwrap()
            .allow_zombie_cleanup);
        zombie_env.insert(
            "LIQUIDATOR_ALLOW_ZOMBIE_CLEANUP".to_string(),
            "true".to_string(),
        );
        assert!(load_liquidator_config(&zombie_env)
            .unwrap()
            .allow_zombie_cleanup);
    }

    #[tokio::test]
    async fn w1a_f06_write_ahead_reservation_is_persisted_before_broadcast() {
        let dir = tempdir().unwrap();
        let cfg = test_config(dir.path());
        let candidate = good_candidate(1000, &owner_raw(0));
        let canonical = canonicalize_basechain(&candidate.owner).unwrap();
        let key = format!("{}:{}", candidate.market_id, canonical);

        struct CheckpointInspectingBroadcaster {
            path: std::path::PathBuf,
            observed: Mutex<bool>,
        }
        #[async_trait]
        impl LiquidationBroadcaster for CheckpointInspectingBroadcaster {
            async fn broadcast(
                &self,
                _candidate: &LiquidationCandidate,
                _decision: &PolicyDecision,
            ) -> CoreResult<()> {
                let saved = CheckpointStore::<LiquidatorCheckpointV1>::new(&self.path)
                    .load()
                    .unwrap()
                    .unwrap();
                let key = format!(
                    "{}:{}",
                    _candidate.market_id,
                    canonicalize_basechain(&_candidate.owner).unwrap()
                );
                *self.observed.lock().unwrap() = saved.pending_broadcasts.contains_key(&key)
                    && saved.policy_state.in_flight_keys.contains_key(&key);
                Ok(())
            }
        }

        let broadcaster = Arc::new(CheckpointInspectingBroadcaster {
            path: cfg.checkpoint_path.clone(),
            observed: Mutex::new(false),
        });
        let provider = Arc::new(MockProvider {
            candidates: Mutex::new(vec![candidate]),
            snapshot: Mutex::new(None),
        });
        let mut daemon = LiquidatorDaemon::new(
            cfg.clone(),
            provider,
            broadcaster.clone(),
            None,
        )
        .unwrap();
        let cp = daemon.run_cycle(Some(1000)).await.unwrap();
        assert_eq!(cp.broadcasts, 1);
        assert!(
            *broadcaster.observed.lock().unwrap(),
            "write-ahead pending/in-flight reservation must exist in checkpoint before broadcast"
        );
        // On success the pending marker is cleared at final save but the
        // in-flight reservation remains in policy state.
        let saved = CheckpointStore::<LiquidatorCheckpointV1>::new(&cfg.checkpoint_path)
            .load()
            .unwrap()
            .unwrap();
        assert!(!saved.pending_broadcasts.contains_key(&key));
        assert!(saved.policy_state.in_flight_keys.contains_key(&key));
    }

    #[tokio::test]
    async fn w1a_f06_prebroadcast_release_and_ambiguous_rpc_retention() {
        struct ClassifiedBroadcaster {
            calls: AtomicUsize,
            pre_broadcast: bool,
            fail_first: AtomicUsize,
        }
        #[async_trait]
        impl LiquidationBroadcaster for ClassifiedBroadcaster {
            async fn broadcast(
                &self,
                _candidate: &LiquidationCandidate,
                _decision: &PolicyDecision,
            ) -> CoreResult<()> {
                self.calls.fetch_add(1, Ordering::SeqCst);
                if self.fail_first.load(Ordering::SeqCst) > 0 {
                    self.fail_first.fetch_sub(1, Ordering::SeqCst);
                    return Err(CoreError::Http("simulated failure".to_string()));
                }
                Ok(())
            }
            fn last_broadcast_error_pre_broadcast(&self) -> bool {
                self.pre_broadcast
            }
        }

        // Definitive pre-broadcast rejection releases the reservation so the
        // candidate is immediately retryable on the next cycle.
        let dir = tempdir().unwrap();
        let cfg = test_config(dir.path());
        let provider = Arc::new(MockProvider {
            candidates: Mutex::new(vec![good_candidate(1000, &owner_raw(0))]),
            snapshot: Mutex::new(None),
        });
        let pre = Arc::new(ClassifiedBroadcaster {
            calls: AtomicUsize::new(0),
            pre_broadcast: true,
            fail_first: AtomicUsize::new(10),
        });
        let mut daemon =
            LiquidatorDaemon::new(cfg.clone(), provider.clone(), pre.clone(), None).unwrap();
        let cp = daemon.run_cycle(Some(1000)).await.unwrap();
        assert_eq!(pre.calls.load(Ordering::SeqCst), 1);
        assert_eq!(cp.broadcasts, 0);
        let saved = CheckpointStore::<LiquidatorCheckpointV1>::new(&cfg.checkpoint_path)
            .load()
            .unwrap()
            .unwrap();
        assert!(saved.pending_broadcasts.is_empty());
        assert!(saved.policy_state.in_flight_keys.is_empty());
        daemon.run_cycle(Some(1001)).await.unwrap();
        assert_eq!(
            pre.calls.load(Ordering::SeqCst),
            2,
            "pre-broadcast failure must release reservation for retry"
        );

        // Ambiguous/post-send failure keeps the reservation in-flight: the
        // next cycle must NOT immediately retry; retry only after TTL expiry.
        let dir2 = tempdir().unwrap();
        let cfg2 = test_config(dir2.path());
        let provider2 = Arc::new(MockProvider {
            candidates: Mutex::new(vec![good_candidate(1000, &owner_raw(0))]),
            snapshot: Mutex::new(None),
        });
        let ambiguous = Arc::new(ClassifiedBroadcaster {
            calls: AtomicUsize::new(0),
            pre_broadcast: false,
            fail_first: AtomicUsize::new(1),
        });
        let mut daemon2 = LiquidatorDaemon::new(
            cfg2.clone(),
            provider2,
            ambiguous.clone(),
            None,
        )
        .unwrap();
        let cp2 = daemon2.run_cycle(Some(1000)).await.unwrap();
        assert_eq!(ambiguous.calls.load(Ordering::SeqCst), 1);
        assert_eq!(cp2.broadcasts, 0);
        let saved2 = CheckpointStore::<LiquidatorCheckpointV1>::new(&cfg2.checkpoint_path)
            .load()
            .unwrap()
            .unwrap();
        assert_eq!(saved2.pending_broadcasts.len(), 1);
        assert_eq!(saved2.policy_state.in_flight_keys.len(), 1);
        daemon2.run_cycle(Some(1001)).await.unwrap();
        assert_eq!(
            ambiguous.calls.load(Ordering::SeqCst),
            1,
            "ambiguous RPC failure must stay in-flight and not retry immediately"
        );
        let cp3 = daemon2.run_cycle(Some(1181)).await.unwrap();
        assert_eq!(ambiguous.calls.load(Ordering::SeqCst), 2);
        assert_eq!(cp3.broadcasts, 1);
        let saved3 = CheckpointStore::<LiquidatorCheckpointV1>::new(&cfg2.checkpoint_path)
            .load()
            .unwrap()
            .unwrap();
        assert!(saved3.pending_broadcasts.is_empty());
    }

    #[tokio::test]
    async fn w1a_f05_zombie_cleanup_broadcaster_path_succeeds_while_unprofitable_rejected() {
        let now = 1_700_000_000u64;
        let feeds = liquidator_feeds(now);
        let pool = TonAddress::new(0, [0x11u8; 32]);
        let wallet = test_wallet_address();
        let jetton_wallet = TonAddress::new(0, [0x61u8; 32]);
        let pos = TonAddress::new(0, [0x71u8; 32]);
        let mut owner_hash = [0u8; 32];
        owner_hash[31] = 1;
        let owner = owner_raw(0);
        let transport = Arc::new(RoutingTransport::new(feed_bundle_root(&feeds), now as u32));
        let mut t = transport;
        {
            let inner = Arc::get_mut(&mut t).expect("unique test transport");
            inner.pools.insert(pool.to_raw_string(), 0);
            inner.positions.insert(
                pos.to_raw_string(),
                position_stack(&pool, owner_hash, 0, 1_000_000),
            );
        }
        let signer = Arc::new(RecordingSigner::new());
        let broadcaster = LiveTonBroadcaster::new(
            t.clone(),
            signer.clone(),
            wallet,
            vec![(0, pool)],
            vec![(0, jetton_wallet)],
            Arc::new(StaticFeedProvider::new(feeds)),
            MIN_LIQUIDATOR_FORWARD_TON_NANO,
        )
        .unwrap()
        .with_kyt_gateway(disabled_kyt_gateway())
        .with_policy_limits(true, WAD);

        let mut zombie = good_candidate(now, &owner);
        zombie.is_zombie = true;
        zombie.health_factor_wad = 0;
        zombie.debt_amt = 1_000_000;
        zombie.repay_amount = 1;
        zombie.max_debt_repay = 1_000_000;
        zombie.min_seize = 0;
        zombie.seize_amt = 0;
        zombie.seize_shares = Some(0);
        zombie.actual_col_shares = Some(0);
        zombie.expected_profit_usd_wad = 0;
        zombie.pool_address = Some(pool);
        zombie.position_address = Some(pos);

        // PolicyEngine with explicit opt-in allows exact zombie cleanup shape.
        let mut engine = PolicyEngine::new(PolicyConfig {
            allow_zombie_cleanup: true,
            ..PolicyConfig::default()
        })
        .unwrap();
        let decision = engine.evaluate(&zombie, false);
        assert!(decision.allow, "{:?}", decision.reasons);

        broadcaster
            .broadcast(&zombie, &decision)
            .await
            .unwrap();
        {
            let requests = signer.requests.lock().unwrap();
            assert_eq!(requests.len(), 1);
            assert_eq!(requests[0].amount, 1);
            assert_eq!(requests[0].min_seize, 0);
        }
        assert_eq!(t.sends.lock().unwrap().len(), 1);

        // Normal unprofitable liquidation is still rejected by both policy and
        // broadcaster preflight when zombie cleanup is enabled.
        let mut unprofitable = good_candidate(now, &owner);
        unprofitable.expected_profit_usd_wad = unprofitable.gas_cost_usd_wad;
        let policy_decision = engine.evaluate(&unprofitable, false);
        assert!(!policy_decision.allow);
        assert!(policy_decision
            .reasons
            .contains(&"ERR_UNPROFITABLE".to_string()));
        let allow_decision = PolicyDecision {
            allow: true,
            reasons: Vec::new(),
            net_profit_usd_wad: 0,
        };
        let err = broadcaster
            .broadcast(&unprofitable, &allow_decision)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("pre-flight rejected"), "{err}");
        assert_eq!(signer.requests.lock().unwrap().len(), 1);

        // Zombie cleanup requires explicit opt-in: default broadcaster rejects.
        let disabled_broadcaster = LiveTonBroadcaster::new(
            t.clone(),
            signer.clone(),
            wallet,
            vec![(0, pool)],
            vec![(0, jetton_wallet)],
            Arc::new(StaticFeedProvider::new(liquidator_feeds(now))),
            MIN_LIQUIDATOR_FORWARD_TON_NANO,
        )
        .unwrap()
        .with_kyt_gateway(disabled_kyt_gateway());
        let err = disabled_broadcaster
            .broadcast(&zombie, &decision)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("zombie cleanup"), "{err}");
        assert_eq!(signer.requests.lock().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn w1a_f07_fresh_rescan_rejects_stale_repay_halted_pool_and_low_profit() {
        let now = 1_700_000_000u64;
        let pool = TonAddress::new(0, [0x11u8; 32]);
        let wallet = test_wallet_address();
        let jetton_wallet = TonAddress::new(0, [0x61u8; 32]);
        let pos = TonAddress::new(0, [0x71u8; 32]);
        let mut owner_hash = [0u8; 32];
        owner_hash[31] = 1;
        let owner = owner_raw(0);
        let feeds = liquidator_feeds(now);
        let candidate = || {
            let mut c = good_candidate(now, &owner);
            c.pool_address = Some(pool);
            c.position_address = Some(pos);
            c.actual_col_shares = Some(1_000_000_000_000_000_000);
            c.seize_shares = Some(1);
            c.seize_amt = 1_000_000_000;
            c.min_seize = 0;
            c.repay_amount = 909_090_909_090_001;
            c.max_debt_repay = 909_090_909_090_001;
            c.debt_amt = 900_000_000_000_000_000;
            c
        };
        let decision = PolicyDecision {
            allow: true,
            reasons: Vec::new(),
            net_profit_usd_wad: 1_000_000_000_000_000_000,
        };
        let build = |debt_shares: u128, halted: bool, margin: u128| {
            let transport = Arc::new(RoutingTransport::new(feed_bundle_root(&feeds), now as u32));
            let mut t = transport;
            {
                let inner = Arc::get_mut(&mut t).expect("unique test transport");
                inner.pools.insert(pool.to_raw_string(), 0);
                inner.positions.insert(
                    pos.to_raw_string(),
                    position_stack(
                        &pool,
                        owner_hash,
                        1_000_000_000_000_000_000,
                        debt_shares,
                    ),
                );
                if halted {
                    inner.halted_pools.insert(pool.to_raw_string());
                }
            }
            let signer = Arc::new(RecordingSigner::new());
            let broadcaster = LiveTonBroadcaster::new(
                t.clone(),
                signer.clone(),
                wallet,
                vec![(0, pool)],
                vec![(0, jetton_wallet)],
                Arc::new(StaticFeedProvider::new(feeds.clone())),
                MIN_LIQUIDATOR_FORWARD_TON_NANO,
            )
            .unwrap()
            .with_kyt_gateway(disabled_kyt_gateway())
            .with_policy_limits(false, margin);
            (t, signer, broadcaster)
        };

        // Fresh repay amount changed from the candidate -> reject before signing.
        let (_t, signer, broadcaster) = build(900_000_000_000_000_000, false, WAD);
        let mut stale_repay = candidate();
        stale_repay.repay_amount += 1;
        stale_repay.max_debt_repay += 1;
        let err = broadcaster
            .broadcast(&stale_repay, &decision)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("repay_amount changed"), "{err}");
        assert!(signer.requests.lock().unwrap().is_empty());

        // Fresh pool became halted_insolvent -> reject before signing.
        let (_t, signer, broadcaster) = build(900_000_000_000_000_000, true, WAD);
        let err = broadcaster
            .broadcast(&candidate(), &decision)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("halted_insolvent"), "{err}");
        assert!(signer.requests.lock().unwrap().is_empty());

        // Fresh expected profit below gas + configured min margin -> reject
        // (candidate itself passes preflight with a high reported profit).
        let (_t, signer, broadcaster) =
            build(900_000_000_000_000_000, false, u128::MAX / 2);
        let mut optimistic = candidate();
        optimistic.expected_profit_usd_wad = u128::MAX;
        let err = broadcaster
            .broadcast(&optimistic, &decision)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("expected_profit_usd_wad"), "{err}");
        assert!(signer.requests.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn w1a_f06_live_broadcaster_ambiguous_send_boc_error_stays_in_flight() {
        struct FailingSendTransport {
            attempts: AtomicUsize,
        }
        #[async_trait]
        impl TonRpcTransport for FailingSendTransport {
            async fn run_get_method(
                &self,
                _address: &TonAddress,
                method: &str,
                _stack: Vec<StackValue>,
            ) -> CoreResult<GetMethodResult> {
                if method == "get_wallet_data" {
                    return Ok(GetMethodResult {
                        exit_code: 0,
                        gas_used: None,
                        stack: default_wallet_data_stack(1_000_000_000_000_000_000),
                    });
                }
                Err(CoreError::RpcTransport("unused".to_string()))
            }
            async fn send_boc(&self, _boc: &[u8]) -> CoreResult<SendBocResult> {
                self.attempts.fetch_add(1, Ordering::SeqCst);
                Err(CoreError::RpcTransport(
                    "ambiguous timeout after broadcast".to_string(),
                ))
            }
            async fn get_address_balance(
                &self,
                _address: &TonAddress,
            ) -> CoreResult<Option<u128>> {
                Ok(Some(1_000_000_000))
            }
        }
        let dir = tempdir().unwrap();
        let cfg = test_config(dir.path());
        let now = 1_700_000_000u64;
        let transport = Arc::new(FailingSendTransport {
            attempts: AtomicUsize::new(0),
        });
        let signer = Arc::new(RecordingSigner::new());
        let pool = TonAddress::new(0, [0x11u8; 32]);
        let wallet = test_wallet_address();
        let jetton_wallet = TonAddress::new(0, [0x61u8; 32]);
        let broadcaster = Arc::new(
            LiveTonBroadcaster::new(
                transport.clone(),
                signer,
                wallet,
                vec![(0, pool)],
                vec![(0, jetton_wallet)],
                Arc::new(StaticFeedProvider::new(liquidator_feeds(now))),
                MIN_LIQUIDATOR_FORWARD_TON_NANO,
            )
            .unwrap()
            .with_kyt_gateway(disabled_kyt_gateway())
            .with_policy_limits(false, 0),
        );
        let provider = Arc::new(MockProvider {
            candidates: Mutex::new(vec![good_candidate(now, &owner_raw(0))]),
            snapshot: Mutex::new(None),
        });
        let mut daemon =
            LiquidatorDaemon::new(cfg.clone(), provider, broadcaster, None).unwrap();
        let cp = daemon.run_cycle(Some(now)).await.unwrap();
        assert_eq!(cp.broadcasts, 0);
        assert_eq!(transport.attempts.load(Ordering::SeqCst), 1);
        let saved = CheckpointStore::<LiquidatorCheckpointV1>::new(&cfg.checkpoint_path)
            .load()
            .unwrap()
            .unwrap();
        assert_eq!(saved.pending_broadcasts.len(), 1);
        assert_eq!(saved.policy_state.in_flight_keys.len(), 1);
        daemon.run_cycle(Some(now + 1)).await.unwrap();
        assert_eq!(
            transport.attempts.load(Ordering::SeqCst),
            1,
            "ambiguous send_boc error must remain in-flight and not retry immediately"
        );
    }

    // ========================================================================
    // Wave 4A fix coverage
    // ========================================================================

    fn live_env_with_feeds(dir: &Path) -> (EnvMap, PathBuf, PathBuf) {
        let hook = dir.join("signer-hook.sh");
        std::fs::write(&hook, "#!/bin/sh\ncat >/dev/null\nprintf '%s' '{}'").unwrap();
        let feeds_path = dir.join("feeds.json");
        let feeds = liquidator_feeds(1_700_000_000);
        let feeds_json = serde_json::json!({
            "feeds": feeds.iter().map(|f| serde_json::json!({
                "feed_id": f.feed_id,
                "price_wad": f.price_wad.to_string(),
                "sigma0_wad": f.sigma0_wad.to_string(),
                "sample_ts": f.sample_ts
            })).collect::<Vec<_>>()
        });
        std::fs::write(&feeds_path, feeds_json.to_string()).unwrap();
        let env = live_env(dir, &hook, &feeds_path);
        (env, hook, feeds_path)
    }

    struct SeqnoTransport {
        seqno: Mutex<u32>,
        calls: Mutex<Vec<String>>,
    }

    #[async_trait]
    impl TonRpcTransport for SeqnoTransport {
        async fn run_get_method(
            &self,
            _address: &TonAddress,
            method: &str,
            _stack: Vec<StackValue>,
        ) -> CoreResult<GetMethodResult> {
            self.calls.lock().unwrap().push(method.to_string());
            if method == "seqno" {
                let seqno = *self.seqno.lock().unwrap();
                return Ok(GetMethodResult {
                    exit_code: 0,
                    gas_used: None,
                    stack: vec![StackValue::int(u128::from(seqno))],
                });
            }
            Err(CoreError::NotFound(format!("unexpected method {method}")))
        }

        async fn send_boc(&self, _boc: &[u8]) -> CoreResult<SendBocResult> {
            Ok(SendBocResult {
                accepted: true,
                hash: None,
            })
        }
    }

    #[tokio::test]
    async fn wallet_v4r2_boc_signer_fetches_seqno_and_signs_transfer_and_refund() {
        let transport = Arc::new(SeqnoTransport {
            seqno: Mutex::new(7),
            calls: Mutex::new(Vec::new()),
        });
        let signer = WalletV4R2BocSigner::new(test_wallet_signer(), transport.clone());
        let body = CellBuilder::new()
            .store_uint_u64(0xdead_beef, 32)
            .unwrap()
            .build()
            .unwrap();
        let jetton_wallet = TonAddress::new(0, [0x61u8; 32]);
        let outer_ton_amount_nano =
            DEFAULT_LIQUIDATOR_FORWARD_TON_NANO + JETTON_TRANSFER_OUTER_GAS_OVERHEAD_NANO;
        let req = LiquidationTxRequest {
            market_id: 0,
            owner: owner_raw(0),
            target_owner: TonAddress::new(0, [0x71u8; 32]),
            pool_address: TonAddress::new(0, [0x11u8; 32]),
            jetton_wallet,
            response_destination: test_wallet_address(),
            op_id: 1,
            amount: 100,
            forward_ton_amount: DEFAULT_LIQUIDATOR_FORWARD_TON_NANO,
            outer_ton_amount_nano,
            min_seize: 0,
            body: body.clone(),
        };
        let boc = signer.sign_transfer(&req).await.unwrap();
        validate_signed_wallet_external_boc(
            &boc,
            Some(&test_wallet_address()),
            &jetton_wallet,
            outer_ton_amount_nano,
            &body.hash(),
        )
        .unwrap();
        // Non-zero seqno => no state init: root has only the wallet body ref.
        assert_eq!(Cell::from_boc(&boc).unwrap()[0].refs().len(), 1);

        let pool = TonAddress::new(0, [0x21u8; 32]);
        let refund_req = RefundClaimTxRequest {
            market_id: 0,
            pool_address: pool,
            owner_hash: [1u8; 32],
            op_id: 2,
            is_col: true,
            amount: 5,
            value_nano: DEFAULT_REFUND_CLAIM_VALUE_NANO,
            body: body.clone(),
        };
        let refund_boc = signer.sign_claim_refund(&refund_req).await.unwrap();
        validate_signed_wallet_external_boc(
            &refund_boc,
            Some(&test_wallet_address()),
            &pool,
            refund_req.value_nano,
            &body.hash(),
        )
        .unwrap();

        // seqno == 0 attaches StateInit (root refs: state_init + wallet body).
        // Reset the local monotonic seqno floor first so the signer re-syncs
        // from the RPC's fresh zero value.
        *transport.seqno.lock().unwrap() = 0;
        signer.reset_seqno();
        let boc0 = signer.sign_transfer(&req).await.unwrap();
        validate_signed_wallet_external_boc(
            &boc0,
            Some(&test_wallet_address()),
            &jetton_wallet,
            outer_ton_amount_nano,
            &body.hash(),
        )
        .unwrap();
        assert_eq!(Cell::from_boc(&boc0).unwrap()[0].refs().len(), 2);
        assert_eq!(
            transport
                .calls
                .lock()
                .unwrap()
                .iter()
                .filter(|m| m.as_str() == "seqno")
                .count(),
            3
        );
    }

    fn wallet_body_seqno_from_boc(boc: &[u8]) -> u32 {
        let roots = Cell::from_boc(boc).unwrap();
        assert_eq!(roots.len(), 1);
        let wallet_body = roots[0]
            .refs()
            .iter()
            .find(|r| matches!(r.bit_len(), 624 | 616))
            .expect("signed BOC must contain a wallet body ref");
        wallet_body
            .read_uint_bits(512 + 32 + 32, 32)
            .unwrap()
            .low_u64() as u32
    }

    struct SeqnoCombinedTransport {
        inner: RoutingTransport,
        seqno: Mutex<u32>,
        seqno_calls: AtomicUsize,
        attempts: Mutex<Vec<Vec<u8>>>,
        fail_next_sends: AtomicUsize,
        refund_l: u128,
        refund_c: u128,
    }

    impl SeqnoCombinedTransport {
        fn new(now: u64, seqno: u32, refund_l: u128, refund_c: u128) -> Self {
            let feeds = liquidator_feeds(now);
            let mut inner = RoutingTransport::new(feed_bundle_root(&feeds), now as u32);
            inner.address_balance = 10_000_000_000;
            Self {
                inner,
                seqno: Mutex::new(seqno),
                seqno_calls: AtomicUsize::new(0),
                attempts: Mutex::new(Vec::new()),
                fail_next_sends: AtomicUsize::new(0),
                refund_l,
                refund_c,
            }
        }
    }

    #[async_trait]
    impl TonRpcTransport for SeqnoCombinedTransport {
        async fn run_get_method(
            &self,
            address: &TonAddress,
            method: &str,
            stack: Vec<StackValue>,
        ) -> CoreResult<GetMethodResult> {
            if method == "seqno" {
                self.seqno_calls.fetch_add(1, Ordering::SeqCst);
                let seqno = *self.seqno.lock().unwrap();
                return Ok(GetMethodResult {
                    exit_code: 0,
                    gas_used: None,
                    stack: vec![StackValue::int(u128::from(seqno))],
                });
            }
            if method == "getRefundBalances" {
                return Ok(GetMethodResult {
                    exit_code: 0,
                    gas_used: None,
                    stack: vec![
                        StackValue::int(self.refund_l),
                        StackValue::int(self.refund_c),
                    ],
                });
            }
            self.inner.run_get_method(address, method, stack).await
        }

        async fn send_boc(&self, boc: &[u8]) -> CoreResult<SendBocResult> {
            self.attempts.lock().unwrap().push(boc.to_vec());
            let remaining = self.fail_next_sends.load(Ordering::SeqCst);
            if remaining > 0 {
                self.fail_next_sends.fetch_sub(1, Ordering::SeqCst);
                return Err(CoreError::RpcTransport(
                    "simulated send error".to_string(),
                ));
            }
            Ok(SendBocResult {
                accepted: true,
                hash: Some("seqno-test".to_string()),
            })
        }

        async fn get_address_balance(&self, _address: &TonAddress) -> CoreResult<Option<u128>> {
            Ok(Some(self.inner.address_balance))
        }
    }

    #[tokio::test]
    async fn wallet_v4r2_monotonic_seqno_across_multi_liquidation_and_refund_cycle() {
        let now = 1_700_000_000u64;
        let pool = TonAddress::new(0, [0x11u8; 32]);
        let jw = TonAddress::new(0, [0x61u8; 32]);
        let decision = PolicyDecision {
            allow: true,
            reasons: Vec::new(),
            net_profit_usd_wad: 1_000_000_000_000_000_000,
        };
        let candidate = |owner: String| {
            let mut c = good_candidate(now, &owner);
            c.repay_amount = 900_000_000;
            c.max_debt_repay = 900_000_000;
            c.seize_amt = 1_000_000_000_000;
            c
        };

        // (a) 2+ liquidations in one cycle produce strictly monotonic seqnos.
        let transport_a = Arc::new(SeqnoCombinedTransport::new(now, 10, 0, 0));
        let signer_a = Arc::new(WalletV4R2BocSigner::new(
            test_wallet_signer(),
            transport_a.clone(),
        ));
        let broadcaster_a = LiveTonBroadcaster::new(
            transport_a.clone(),
            signer_a,
            test_wallet_address(),
            vec![(0, pool)],
            vec![(0, jw)],
            Arc::new(StaticFeedProvider::new(liquidator_feeds(now))),
            MIN_LIQUIDATOR_FORWARD_TON_NANO,
        )
        .unwrap()
        .with_kyt_gateway(disabled_kyt_gateway());
        broadcaster_a
            .broadcast(&candidate(owner_raw(0)), &decision)
            .await
            .unwrap();
        broadcaster_a
            .broadcast(&candidate(owner_raw(1)), &decision)
            .await
            .unwrap();
        let seqnos_a: Vec<u32> = transport_a
            .attempts
            .lock()
            .unwrap()
            .iter()
            .map(|boc| wallet_body_seqno_from_boc(boc))
            .collect();
        assert_eq!(seqnos_a, vec![10, 11]);
        assert_eq!(transport_a.seqno_calls.load(Ordering::SeqCst), 2);

        // (b) liquidation followed by a 2-sided refund sweep in one cycle
        // produces seqno, seqno + 1, seqno + 2.
        let transport_b = Arc::new(SeqnoCombinedTransport::new(now, 20, 2_000, 500));
        let signer_b = Arc::new(WalletV4R2BocSigner::new(
            test_wallet_signer(),
            transport_b.clone(),
        ));
        let broadcaster_b = LiveTonBroadcaster::new(
            transport_b.clone(),
            signer_b,
            test_wallet_address(),
            vec![(0, pool)],
            vec![(0, jw)],
            Arc::new(StaticFeedProvider::new(liquidator_feeds(now))),
            MIN_LIQUIDATOR_FORWARD_TON_NANO,
        )
        .unwrap()
        .with_kyt_gateway(disabled_kyt_gateway())
        .with_min_refund_sweep_units(1);
        broadcaster_b
            .broadcast(&candidate(owner_raw(2)), &decision)
            .await
            .unwrap();
        assert_eq!(broadcaster_b.sweep_refunds(now).await.unwrap(), 2);
        let seqnos_b: Vec<u32> = transport_b
            .attempts
            .lock()
            .unwrap()
            .iter()
            .map(|boc| wallet_body_seqno_from_boc(boc))
            .collect();
        assert_eq!(seqnos_b, vec![20, 21, 22]);
        assert_eq!(transport_b.seqno_calls.load(Ordering::SeqCst), 3);
    }

    #[tokio::test]
    async fn wallet_v4r2_send_error_resets_seqno_and_retry_resyncs_from_rpc() {
        let now = 1_700_000_000u64;
        let pool = TonAddress::new(0, [0x11u8; 32]);
        let jw = TonAddress::new(0, [0x61u8; 32]);
        let transport = Arc::new(SeqnoCombinedTransport::new(now, 5, 0, 0));
        transport.fail_next_sends.store(1, Ordering::SeqCst);
        let signer = Arc::new(WalletV4R2BocSigner::new(
            test_wallet_signer(),
            transport.clone(),
        ));
        let broadcaster = LiveTonBroadcaster::new(
            transport.clone(),
            signer,
            test_wallet_address(),
            vec![(0, pool)],
            vec![(0, jw)],
            Arc::new(StaticFeedProvider::new(liquidator_feeds(now))),
            MIN_LIQUIDATOR_FORWARD_TON_NANO,
        )
        .unwrap()
        .with_kyt_gateway(disabled_kyt_gateway());
        let decision = PolicyDecision {
            allow: true,
            reasons: Vec::new(),
            net_profit_usd_wad: 1_000_000_000_000_000_000,
        };
        let mut candidate = good_candidate(now, &owner_raw(7));
        candidate.repay_amount = 900_000_000;
        candidate.max_debt_repay = 900_000_000;
        candidate.seize_amt = 1_000_000_000_000;
        let err = broadcaster
            .broadcast(&candidate, &decision)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("simulated send error"), "{err}");
        // On-chain seqno is still 5; without reset the retry would reuse the
        // locally cached 6. Reset forces a fresh RPC sync back to 5.
        broadcaster
            .broadcast(&candidate, &decision)
            .await
            .unwrap();
        let seqnos: Vec<u32> = transport
            .attempts
            .lock()
            .unwrap()
            .iter()
            .map(|boc| wallet_body_seqno_from_boc(boc))
            .collect();
        assert_eq!(seqnos, vec![5, 5]);
        assert_eq!(transport.seqno_calls.load(Ordering::SeqCst), 2);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn command_boc_signer_json_includes_outer_ton_amount_nano() {
        use base64::Engine;
        use std::os::unix::fs::PermissionsExt;
        let dir = tempdir().unwrap();
        let stdin_path = dir.path().join("transfer-stdin.json");
        let hook = dir.path().join("transfer-hook.sh");
        let empty_boc = CellBuilder::new().build().unwrap().to_boc();
        let empty_b64 = base64::engine::general_purpose::STANDARD.encode(&empty_boc);
        std::fs::write(
            &hook,
            format!(
                "#!/bin/sh\ncat > '{}'\nprintf '%s' '{{\"boc\":\"{}\"}}'\n",
                stdin_path.display(),
                empty_b64
            ),
        )
        .unwrap();
        std::fs::set_permissions(&hook, std::fs::Permissions::from_mode(0o755)).unwrap();
        let signer = CommandBocSigner::new(hook).unwrap();
        let req = LiquidationTxRequest {
            market_id: 0,
            owner: owner_raw(0),
            target_owner: TonAddress::new(0, [0x71u8; 32]),
            pool_address: TonAddress::new(0, [0x11u8; 32]),
            jetton_wallet: TonAddress::new(0, [0x61u8; 32]),
            response_destination: TonAddress::new(0, [0x51u8; 32]),
            op_id: 9,
            amount: 123,
            forward_ton_amount: DEFAULT_LIQUIDATOR_FORWARD_TON_NANO,
            outer_ton_amount_nano: 320_000_000,
            min_seize: 0,
            body: CellBuilder::new().build().unwrap(),
        };
        signer.sign_transfer(&req).await.unwrap();
        let payload: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&stdin_path).unwrap()).unwrap();
        assert_eq!(payload["outerTonAmountNano"], "320000000");
        assert_eq!(payload["forwardTonAmount"], "250000000");
    }

    fn build_decoy_wallet_boc(
        wallet: &TonAddress,
        dest: &TonAddress,
        value: u128,
        body: &Cell,
    ) -> Vec<u8> {
        let mut msg = CellBuilder::new();
        msg.store_bit(false).unwrap();
        msg.store_bit(true).unwrap();
        msg.store_bit(true).unwrap();
        msg.store_bit(false).unwrap();
        msg.store_uint_u64(0, 2).unwrap();
        msg.store_address(dest).unwrap();
        msg.store_coins(value).unwrap();
        msg.store_bit(false).unwrap();
        msg.store_coins(0).unwrap();
        msg.store_coins(0).unwrap();
        msg.store_uint_u64(0, 64).unwrap();
        msg.store_uint_u64(0, 32).unwrap();
        msg.store_bit(false).unwrap();
        msg.store_bit(true).unwrap();
        msg.store_ref(body.clone()).unwrap();
        let msg_cell = msg.build().unwrap();
        let decoy = CellBuilder::new()
            .store_uint_u64(0xdead, 16)
            .unwrap()
            .build()
            .unwrap();
        let mut wallet_body = CellBuilder::new();
        wallet_body.store_bytes(&[0u8; 64]).unwrap();
        wallet_body
            .store_uint_u64(u64::from(WALLET_V4R2_DEFAULT_SUBWALLET_ID), 32)
            .unwrap();
        wallet_body.store_uint_u64(1_700_000_060, 32).unwrap();
        wallet_body.store_uint_u64(1, 32).unwrap();
        wallet_body.store_uint_u64(0, 8).unwrap();
        wallet_body.store_uint_u64(3, 8).unwrap();
        wallet_body.store_ref(msg_cell).unwrap();
        wallet_body.store_ref(decoy).unwrap();
        let wallet_cell = wallet_body.build().unwrap();
        let mut outer = CellBuilder::new();
        outer.store_uint_u64(0b10, 2).unwrap();
        outer.store_uint_u64(0, 2).unwrap();
        outer.store_address(wallet).unwrap();
        outer.store_coins(0).unwrap();
        outer.store_bit(false).unwrap();
        outer.store_bit(true).unwrap();
        outer.store_ref(wallet_cell).unwrap();
        outer.build().unwrap().to_boc()
    }

    #[derive(Clone, Copy, Debug)]
    enum TamperMode {
        Destination,
        Body,
        Value,
        SiblingDecoy,
    }

    struct TamperedTransferSigner {
        mode: TamperMode,
    }

    #[async_trait]
    impl BocSigner for TamperedTransferSigner {
        async fn sign_transfer(
            &self,
            request: &LiquidationTxRequest,
        ) -> CoreResult<Vec<u8>> {
            match self.mode {
                TamperMode::Destination => test_wallet_signer().build_signed_v4r2_transfer_boc(
                    &TonAddress::new(0, [0x77u8; 32]),
                    request.outer_ton_amount_nano,
                    request.body.clone(),
                    1,
                    1_700_000_060,
                    3,
                    false,
                ),
                TamperMode::Body => {
                    let wrong_body = CellBuilder::new()
                        .store_uint_u64(0xbad, 16)
                        .unwrap()
                        .build()
                        .unwrap();
                    test_wallet_signer().build_signed_v4r2_transfer_boc(
                        &request.jetton_wallet,
                        request.outer_ton_amount_nano,
                        wrong_body,
                        1,
                        1_700_000_060,
                        3,
                        false,
                    )
                }
                TamperMode::Value => test_wallet_signer().build_signed_v4r2_transfer_boc(
                    &request.jetton_wallet,
                    request.outer_ton_amount_nano.saturating_sub(1),
                    request.body.clone(),
                    1,
                    1_700_000_060,
                    3,
                    false,
                ),
                TamperMode::SiblingDecoy => Ok(build_decoy_wallet_boc(
                    &test_wallet_address(),
                    &request.jetton_wallet,
                    request.outer_ton_amount_nano,
                    &request.body,
                )),
            }
        }
    }

    #[tokio::test]
    async fn strict_boc_validation_rejects_tampered_transfers_before_send_boc() {
        let now = 1_700_000_000u64;
        let feeds = liquidator_feeds(now);
        let pool = TonAddress::new(0, [0x11u8; 32]);
        let jw = TonAddress::new(0, [0x61u8; 32]);
        let decision = PolicyDecision {
            allow: true,
            reasons: Vec::new(),
            net_profit_usd_wad: 1_000_000_000_000_000_000,
        };
        for mode in [
            TamperMode::Destination,
            TamperMode::Body,
            TamperMode::Value,
            TamperMode::SiblingDecoy,
        ] {
            let transport = Arc::new(RoutingTransport::new(feed_bundle_root(&feeds), now as u32));
            let signer: Arc<dyn BocSigner> = Arc::new(TamperedTransferSigner { mode });
            let broadcaster = LiveTonBroadcaster::new(
                transport.clone(),
                signer,
                test_wallet_address(),
                vec![(0, pool)],
                vec![(0, jw)],
                Arc::new(StaticFeedProvider::new(feeds.clone())),
                MIN_LIQUIDATOR_FORWARD_TON_NANO,
            )
            .unwrap()
            .with_kyt_gateway(disabled_kyt_gateway());
            let candidate = good_candidate(now, &owner_raw(0));
            let err = broadcaster
                .broadcast(&candidate, &decision)
                .await
                .unwrap_err();
            assert!(
                err.to_string().contains("internal message")
                    || err.to_string().contains("signed wallet")
                    || err.to_string().contains("signed BOC"),
                "mode {mode:?} unexpected error: {err}"
            );
            assert!(transport.sends.lock().unwrap().is_empty());
            assert!(broadcaster.last_broadcast_error_pre_broadcast());
        }
    }

    struct TamperedRefundSigner;

    #[async_trait]
    impl BocSigner for TamperedRefundSigner {
        async fn sign_transfer(
            &self,
            _request: &LiquidationTxRequest,
        ) -> CoreResult<Vec<u8>> {
            Err(CoreError::Protocol("unused".to_string()))
        }
        async fn sign_claim_refund(
            &self,
            request: &RefundClaimTxRequest,
        ) -> CoreResult<Vec<u8>> {
            test_wallet_signer().build_signed_v4r2_transfer_boc(
                &TonAddress::new(0, [0x99u8; 32]),
                request.value_nano,
                request.body.clone(),
                1,
                1_700_000_060,
                3,
                false,
            )
        }
    }

    #[tokio::test]
    async fn strict_boc_validation_rejects_tampered_refund_before_send_boc() {
        let pool = TonAddress::new(0, [0x11u8; 32]);
        let jw = TonAddress::new(0, [0x61u8; 32]);
        let transport = Arc::new(RefundSweepTransport::new(
            2_000_000,
            0,
            Some(5_000_000_000),
        ));
        let broadcaster = LiveTonBroadcaster::new(
            transport.clone(),
            Arc::new(TamperedRefundSigner),
            test_wallet_address(),
            vec![(0, pool)],
            vec![(0, jw)],
            Arc::new(StaticFeedProvider::new(Vec::new())),
            MIN_LIQUIDATOR_FORWARD_TON_NANO,
        )
        .unwrap()
        .with_kyt_gateway(disabled_kyt_gateway())
        .with_min_refund_sweep_units(1);
        assert_eq!(broadcaster.sweep_refunds(1_000).await.unwrap(), 0);
        assert!(transport.sends.lock().unwrap().is_empty());
        assert_eq!(transport.send_attempts.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn wallet_seed_env_indirection_redaction_and_conflict_fail_closed() {
        let dir = tempdir().unwrap();
        let (mut env, hook, _feeds_path) = live_env_with_feeds(dir.path());
        let seed_hex = "42".repeat(32);
        env.remove("LIQUIDATOR_SIGNER_HOOK_PATH");
        env.remove("LIQUIDATOR_WALLET_ADDRESS");
        env.insert(
            "LIQUIDATOR_WALLET_SEED_ENV".to_string(),
            seed_hex.clone(),
        );
        let cfg = load_liquidator_config(&env).unwrap();
        assert_eq!(cfg.wallet_address, Some(test_wallet_address()));
        let dbg = format!("{cfg:?}");
        assert!(!dbg.contains(&seed_hex), "{dbg}");
        assert!(dbg.contains("redacted"), "{dbg}");

        // Indirection via another env var name.
        let mut indirect = env.clone();
        indirect.remove("LIQUIDATOR_WALLET_SEED_ENV");
        indirect.insert(
            "LIQUIDATOR_WALLET_SEED_ENV".to_string(),
            "MY_LIQ_WALLET_SEED".to_string(),
        );
        indirect.insert("MY_LIQ_WALLET_SEED".to_string(), seed_hex.clone());
        let cfg = load_liquidator_config(&indirect).unwrap();
        assert_eq!(cfg.wallet_address, Some(test_wallet_address()));
        let dbg = format!("{cfg:?}");
        assert!(!dbg.contains(&seed_hex), "{dbg}");
        assert!(!dbg.contains("MY_LIQ_WALLET_SEED"), "{dbg}");

        // Subwallet id override derives a distinct address.
        let mut subwallet = env.clone();
        subwallet.insert("LIQUIDATOR_WALLET_SUBWALLET_ID".to_string(), "123".to_string());
        let sub_cfg = load_liquidator_config(&subwallet).unwrap();
        let expected_sub = WalletV4R2Signer::from_seed_with_subwallet_id([0x42u8; 32], 123)
            .unwrap()
            .address();
        assert_eq!(sub_cfg.wallet_address, Some(expected_sub));
        assert_ne!(expected_sub, test_wallet_address());

        // Both seed sources fail closed.
        let mut both = env.clone();
        both.insert(
            "LIQUIDATOR_WALLET_SEED_FILE".to_string(),
            dir.path().join("seed.txt").to_string_lossy().to_string(),
        );
        let err = load_liquidator_config(&both).unwrap_err();
        assert!(err.to_string().contains("mutually exclusive"), "{err}");

        // Hook + seed conflicts fail closed.
        let mut hook_and_seed = env.clone();
        hook_and_seed.insert(
            "LIQUIDATOR_SIGNER_HOOK_PATH".to_string(),
            hook.to_string_lossy().to_string(),
        );
        let err = load_liquidator_config(&hook_and_seed).unwrap_err();
        assert!(err.to_string().contains("conflicts"), "{err}");

        // Explicit wallet address mismatch with the derived seed address fails.
        let mut mismatch = env.clone();
        mismatch.insert(
            "LIQUIDATOR_WALLET_ADDRESS".to_string(),
            TonAddress::new(0, [0x55u8; 32]).to_raw_string(),
        );
        let err = load_liquidator_config(&mismatch).unwrap_err();
        assert!(err.to_string().contains("does not match"), "{err}");

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let seed_file = dir.path().join("seed.txt");
            std::fs::write(&seed_file, format!("{seed_hex}\n")).unwrap();
            std::fs::set_permissions(&seed_file, std::fs::Permissions::from_mode(0o600))
                .unwrap();
            let mut file_env = env.clone();
            file_env.remove("LIQUIDATOR_WALLET_SEED_ENV");
            file_env.insert(
                "LIQUIDATOR_WALLET_SEED_FILE".to_string(),
                seed_file.to_string_lossy().to_string(),
            );
            let cfg = load_liquidator_config(&file_env).unwrap();
            assert_eq!(cfg.wallet_address, Some(test_wallet_address()));
        }
    }

    #[test]
    fn live_config_requires_readable_oracle_bundle_and_feed_shapes() {
        let dir = tempdir().unwrap();
        let (mut env, _hook, feeds_path) = live_env_with_feeds(dir.path());
        // Valid baseline.
        assert!(load_liquidator_config(&env).is_ok());
        env.remove("ORACLE_BUNDLE_PATH");
        let err = load_liquidator_config(&env).unwrap_err();
        assert!(err.to_string().contains("ORACLE_BUNDLE_PATH"), "{err}");
        env.insert(
            "ORACLE_BUNDLE_PATH".to_string(),
            dir.path().join("missing-oracle.json").to_string_lossy().to_string(),
        );
        let err = load_liquidator_config(&env).unwrap_err();
        assert!(err.to_string().contains("ORACLE_BUNDLE_PATH"), "{err}");
        env.insert(
            "ORACLE_BUNDLE_PATH".to_string(),
            dir.path().to_string_lossy().to_string(),
        );
        assert!(load_liquidator_config(&env).is_err());
        let bad_json = dir.path().join("bad-feeds.json");
        std::fs::write(&bad_json, b"{not-json").unwrap();
        env.insert(
            "ORACLE_BUNDLE_PATH".to_string(),
            bad_json.to_string_lossy().to_string(),
        );
        assert!(load_liquidator_config(&env).is_err());
        #[cfg(unix)]
        {
            let link = dir.path().join("feed-link.json");
            std::os::unix::fs::symlink(&feeds_path, &link).unwrap();
            env.insert(
                "ORACLE_BUNDLE_PATH".to_string(),
                link.to_string_lossy().to_string(),
            );
            let err = load_liquidator_config(&env).unwrap_err();
            assert!(err.to_string().contains("symlink"), "{err}");
        }

        // OracleCheckpointV1 / UnsignedEpochBundle shapes parse cleanly.
        let checkpoint = dir.path().join("oracle-state.json");
        std::fs::write(
            &checkpoint,
            r#"{
                "version": 1,
                "lastEpochId": 42,
                "lastUnsignedBundle": {
                    "epochId": 42,
                    "feeds": [
                        {"feedId": 1, "medianPriceWad": "2500000000000000000", "sigma0Wad": "5000000000000000", "sampleTs": 1700000001}
                    ]
                }
            }"#,
        )
        .unwrap();
        let feeds = load_feed_snapshots_from_file(&checkpoint).unwrap();
        assert_eq!(feeds.len(), 1);
        assert_eq!(feeds[0].feed_id, 1);
        let bundle_shape = dir.path().join("bundle.json");
        std::fs::write(
            &bundle_shape,
            r#"{"epochId":9,"proofs":[{"feedId":0,"priceWad":"3000000000000000000","sigmaWad":"2000000000000000","sampleTs":1700000003}]}"#,
        )
        .unwrap();
        assert_eq!(load_feed_snapshots_from_file(&bundle_shape).unwrap().len(), 1);
    }

    #[test]
    fn liquidator_config_min_refund_sweep_units_bounds() {
        let default_cfg = load_liquidator_config(&EnvMap::new()).unwrap();
        assert_eq!(
            default_cfg.min_refund_sweep_units,
            DEFAULT_MIN_REFUND_SWEEP_UNITS
        );
        let mut env = EnvMap::new();
        env.insert(
            "LIQUIDATOR_MIN_REFUND_SWEEP_UNITS".to_string(),
            "42".to_string(),
        );
        assert_eq!(load_liquidator_config(&env).unwrap().min_refund_sweep_units, 42);
        env.insert(
            "LIQUIDATOR_MIN_REFUND_SWEEP_UNITS".to_string(),
            "0".to_string(),
        );
        assert!(load_liquidator_config(&env).is_err());
    }

    #[tokio::test]
    async fn build_daemon_from_env_enforces_local_denylist_kyt_on_live_candidates() {
        let dir = tempdir().unwrap();
        let (mut env, _hook, _feeds_path) = live_env_with_feeds(dir.path());
        let deny_owner = owner_raw(0);
        let denylist_path = dir.path().join("denylist.json");
        std::fs::write(
            &denylist_path,
            serde_json::json!({
                "entries": [{
                    "address": deny_owner,
                    "categories": ["sanctions"],
                    "riskLevel": "severe",
                    "reason": "vetted test denylist hit"
                }]
            })
            .to_string(),
        )
        .unwrap();
        env.insert("KYT_ENABLED".to_string(), "true".to_string());
        env.insert("KYT_PROVIDER".to_string(), "local_denylist".to_string());
        env.insert(
            "KYT_DENYLIST_PATH".to_string(),
            denylist_path.to_string_lossy().to_string(),
        );
        let cfg = load_liquidator_config(&env).unwrap();
        let http = Arc::new(MockHttpTransport::default());
        let deps = build_daemon_from_env(&cfg, &env, http.clone()).unwrap();
        let candidate = good_candidate(1_700_000_000, &deny_owner);
        let decision = PolicyDecision {
            allow: true,
            reasons: Vec::new(),
            net_profit_usd_wad: 1_000_000_000_000_000_000,
        };
        let err = deps
            .broadcaster
            .broadcast(&candidate, &decision)
            .await
            .unwrap_err();
        assert!(
            err.to_string().contains("KYT screening blocked"),
            "{err}"
        );
        assert!(deps.broadcaster.last_broadcast_error_pre_broadcast());
        assert!(
            http.requests.lock().unwrap().is_empty(),
            "KYT block must occur before any signer/RPC signing work"
        );
    }

    #[test]
    fn preflight_rejects_spread_above_delta_max_and_oracle_age_above_t_max_liq() {
        let now = 1_700_000_000u64;
        let feeds = liquidator_feeds(now);
        let pool = TonAddress::new(0, [0x11u8; 32]);
        let jw = TonAddress::new(0, [0x61u8; 32]);
        let broadcaster = LiveTonBroadcaster::new(
            Arc::new(RoutingTransport::new(feed_bundle_root(&feeds), now as u32)),
            Arc::new(RecordingSigner::new()),
            test_wallet_address(),
            vec![(0, pool)],
            vec![(0, jw)],
            Arc::new(StaticFeedProvider::new(feeds)),
            MIN_LIQUIDATOR_FORWARD_TON_NANO,
        )
        .unwrap()
        .with_kyt_gateway(disabled_kyt_gateway());
        let market = aegis_core::liquidation::market_config(0).unwrap();
        let mut c = good_candidate(now, &owner_raw(0));
        c.relative_spread_wad = market.delta_max_liq_wad + 1;
        let err = broadcaster.validate_candidate_preflight(&c).unwrap_err();
        assert!(err.to_string().contains("relative_spread_wad"), "{err}");

        let mut stale = good_candidate(now, &owner_raw(0));
        stale.oracle_age_sec = i64::from(market.t_max_liq) + 10;
        stale.max_oracle_age_sec = 600;
        let broad_with_high_limit = broadcaster.with_max_oracle_age_sec(600);
        let err = broad_with_high_limit
            .validate_candidate_preflight(&stale)
            .unwrap_err();
        assert!(err.to_string().contains("oracle_age_sec"), "{err}");
    }

    #[tokio::test]
    async fn provider_clamps_relative_spread_to_market_delta_max_liq() {
        let now = 1_700_000_000u64;
        let feeds = liquidator_feeds(now);
        let pool = TonAddress::new(0, [0x11u8; 32]);
        let pos = TonAddress::new(0, [0x21u8; 32]);
        let owner_hash = [0x31u8; 32];
        let mut transport = RoutingTransport::new(feed_bundle_root(&feeds), now as u32);
        transport.pools.insert(pool.to_raw_string(), 0);
        transport.positions.insert(
            pos.to_raw_string(),
            position_stack(&pool, owner_hash, 1_000_000_000_000, 900_000_000),
        );
        let transport = Arc::new(transport);
        let provider = MultiMarketScanningProvider::new(
            transport,
            vec![(0, pool)],
            DiscoveryConfig::default(),
            vec![PositionTarget {
                market_id: 0,
                owner: TonAddress::new(0, owner_hash).to_raw_string(),
                position_address: pos,
            }],
            Arc::new(StaticFeedProvider::new(feeds)),
            600,
            DEFAULT_MAX_RELATIVE_SPREAD_WAD,
            DEFAULT_GAS_COST_USD_WAD,
        )
        .unwrap();
        let market = aegis_core::liquidation::market_config(0).unwrap();
        let candidates = provider.list_candidates(now).await.unwrap();
        assert_eq!(candidates.len(), 1);
        assert_eq!(candidates[0].max_relative_spread_wad, market.delta_max_liq_wad);
        assert_eq!(candidates[0].max_oracle_age_sec, market.t_max_liq as u64);
    }

    #[test]
    fn reconcile_risk_params_uses_onchain_lltv_and_calls_current_rpc_shape() {
        let base = aegis_core::liquidation::market_config(0).unwrap();
        let onchain = aegis_core::decode_risk_params(&risk_params_stack_for_market(&base))
            .unwrap();
        let reconciled = reconcile_market_risk_params(&base, &onchain).unwrap();
        assert_eq!(reconciled, base);
        let mut bad_lltv = onchain.clone();
        bad_lltv.lltv_wad = 0;
        assert!(reconcile_market_risk_params(&base, &bad_lltv).is_err());
        let mut bad_decimals = onchain.clone();
        bad_decimals.loan_decimals = 0;
        assert!(reconcile_market_risk_params(&base, &bad_decimals).is_err());
        let mut lltv_one = onchain;
        lltv_one.lltv_wad = WAD;
        assert!(reconcile_market_risk_params(&base, &lltv_one).is_err());
    }

    async fn run_single_pool_scan(
        now: u64,
        feeds: Vec<FeedSnapshot>,
        pool_state: Option<Vec<StackValue>>,
        risk_params: Option<Vec<StackValue>>,
        irm_state: Option<Vec<StackValue>>,
        positions: Vec<(TonAddress, Vec<StackValue>, [u8; 32])>,
    ) -> CoreResult<Vec<LiquidationCandidate>> {
        let pool = TonAddress::new(0, [0x11u8; 32]);
        let root = feed_bundle_root(&feeds);
        let mut transport = RoutingTransport::new(root, now as u32);
        transport.pools.insert(pool.to_raw_string(), 0);
        if let Some(ps) = pool_state {
            transport.pool_states.insert(pool.to_raw_string(), ps);
        }
        if let Some(rp) = risk_params {
            transport.risk_params.insert(pool.to_raw_string(), rp);
        }
        if let Some(irm) = irm_state {
            transport.irm_states.insert(pool.to_raw_string(), irm);
        }
        let mut targets = Vec::new();
        for (pos_addr, stack, owner_hash) in positions {
            transport.positions.insert(pos_addr.to_raw_string(), stack);
            targets.push(PositionTarget {
                market_id: 0,
                owner: TonAddress::new(0, owner_hash).to_raw_string(),
                position_address: pos_addr,
            });
        }
        let provider = MultiMarketScanningProvider::new(
            Arc::new(transport),
            vec![(0, pool)],
            DiscoveryConfig::default(),
            targets,
            Arc::new(StaticFeedProvider::new(feeds)),
            600,
            DEFAULT_MAX_RELATIVE_SPREAD_WAD,
            DEFAULT_GAS_COST_USD_WAD,
        )?;
        provider.list_candidates(now).await
    }

    #[tokio::test]
    async fn onchain_lltv_reconciliation_changes_liquidation_eligibility() {
        let now = 1_700_000_000u64;
        let feeds = liquidator_feeds(now);
        let pool = TonAddress::new(0, [0x11u8; 32]);
        let pos = TonAddress::new(0, [0x21u8; 32]);
        let owner_hash = [0x31u8; 32];
        let stack = position_stack(&pool, owner_hash, 1_400_000_000_000, 1_000_000_000);
        // Base LLTV 0.77 => HF ~1.078 (healthy, no candidate).
        let healthy = run_single_pool_scan(
            now,
            feeds.clone(),
            None,
            None,
            None,
            vec![(pos, stack.clone(), owner_hash)],
        )
        .await
        .unwrap();
        assert!(healthy.is_empty(), "{healthy:?}");
        // On-chain getRiskParams reports LLTV 0.60 => HF ~0.84 (liquidatable).
        let mut lower_market = aegis_core::liquidation::market_config(0).unwrap();
        lower_market.lltv_wad = 600_000_000_000_000_000;
        let candidates = run_single_pool_scan(
            now,
            feeds,
            None,
            Some(risk_params_stack_for_market(&lower_market)),
            None,
            vec![(pos, stack, owner_hash)],
        )
        .await
        .unwrap();
        assert_eq!(candidates.len(), 1, "{candidates:?}");
        assert!(candidates[0].health_factor_wad < WAD as i128);
    }

    fn custom_pool_stack(
        market_id: u16,
        s_total: u128,
        s_shares: u128,
        b_total: u128,
        b_shares: u128,
        c_total: u128,
        c_shares: u128,
    ) -> Vec<StackValue> {
        vec![
            StackValue::int(market_id as u128),
            StackValue::bool(false), // paused
            StackValue::bool(false), // halted_insolvent
            StackValue::int(s_total),
            StackValue::int(s_shares),
            StackValue::int(b_total),
            StackValue::int(b_shares),
            StackValue::int(0), // r_reserve
            StackValue::int(0), // bad_debt_socialized
            StackValue::int(c_total),
            StackValue::int(c_shares),
            StackValue::int(0),
            StackValue::int(0),
        ]
    }

    #[tokio::test]
    async fn irm_accrual_pushes_borderline_position_under_hf_one_and_updates_repay() {
        let now = 1_700_000_000u64;
        let feeds = liquidator_feeds(now);
        let pool = TonAddress::new(0, [0x11u8; 32]);
        let borderline_pos = TonAddress::new(0, [0x21u8; 32]);
        let always_pos = TonAddress::new(0, [0x22u8; 32]);
        let borderline_owner_hash = [0x31u8; 32];
        let always_owner_hash = [0x32u8; 32];
        let pool_stack = custom_pool_stack(
            0,
            1_000_000_000_000_000_000,
            1_000_000_000_000_000_000,
            1_000_000_000_000_000_000,
            1_000_000_000_000_000_000,
            1_000_000_000_000_000_000,
            1_000_000_000_000_000_000,
        );
        let positions = vec![
            (
                borderline_pos,
                position_stack(
                    &pool,
                    borderline_owner_hash,
                    1_040_000_000_000,
                    800_000_000,
                ),
                borderline_owner_hash,
            ),
            (
                always_pos,
                position_stack(&pool, always_owner_hash, 1_000_000_000_000, 900_000_000),
                always_owner_hash,
            ),
        ];
        // Default mock IRM timestamp (u32::MAX) => no accrual: borderline is
        // healthy, always-liquidatable position is emitted at base repay.
        let no_accrual = run_single_pool_scan(
            now,
            feeds.clone(),
            Some(pool_stack.clone()),
            None,
            None,
            positions.clone(),
        )
        .await
        .unwrap();
        assert_eq!(no_accrual.len(), 1, "{no_accrual:?}");
        let always_owner = TonAddress::new(0, always_owner_hash).to_raw_string();
        let base_repay = no_accrual
            .iter()
            .find(|c| c.owner == always_owner)
            .unwrap()
            .repay_amount;

        let accrual_stack = vec![
            StackValue::int(u128::from(now - 3 * 86_400)),
            StackValue::int(800_000_000_000_000_000), // r_star_wad
            StackValue::int(100_000_000_000_000_000), // reserve_factor_wad
            StackValue::int(0),
        ];
        let accrued = run_single_pool_scan(
            now,
            feeds,
            Some(pool_stack),
            None,
            Some(accrual_stack),
            positions,
        )
        .await
        .unwrap();
        let borderline_owner = TonAddress::new(0, borderline_owner_hash).to_raw_string();
        let borderline = accrued
            .iter()
            .find(|c| c.owner == borderline_owner)
            .expect("IRM accrual must push borderline position under HF 1.0");
        assert!(borderline.health_factor_wad < WAD as i128);
        assert!(borderline.debt_amt > 800_000_000);
        let always_accrued = accrued
            .iter()
            .find(|c| c.owner == always_owner)
            .expect("always-liquidatable position remains present");
        assert!(
            always_accrued.repay_amount != base_repay,
            "repay_amount must change with accrued interest (base={base_repay}, accrued={})",
            always_accrued.repay_amount
        );
        assert!(always_accrued.debt_amt > 900_000_000);
    }

    async fn run_provider_scan_with_oracle(
        now: u64,
        feeds: Vec<FeedSnapshot>,
        oracle_root: U256,
        oracle_ts: u32,
        max_oracle_age_sec: u64,
    ) -> CoreResult<Vec<LiquidationCandidate>> {
        let pool = TonAddress::new(0, [0x11u8; 32]);
        let pos = TonAddress::new(0, [0x21u8; 32]);
        let owner_hash = [0x31u8; 32];
        let mut transport = RoutingTransport::new(oracle_root, oracle_ts);
        transport.pools.insert(pool.to_raw_string(), 0);
        transport.positions.insert(
            pos.to_raw_string(),
            position_stack(&pool, owner_hash, 1_000_000_000_000, 900_000_000),
        );
        let provider = MultiMarketScanningProvider::new(
            Arc::new(transport),
            vec![(0, pool)],
            DiscoveryConfig::default(),
            vec![PositionTarget {
                market_id: 0,
                owner: TonAddress::new(0, owner_hash).to_raw_string(),
                position_address: pos,
            }],
            Arc::new(StaticFeedProvider::new(feeds)),
            max_oracle_age_sec,
            DEFAULT_MAX_RELATIVE_SPREAD_WAD,
            DEFAULT_GAS_COST_USD_WAD,
        )?;
        provider.list_candidates(now).await
    }

    #[tokio::test]
    async fn oracle_root_future_skew_and_t_max_liq_clamp_enforced() {
        let now = 1_700_000_000u64;
        let feeds_now = liquidator_feeds(now);

        // Zero on-chain epoch root fails closed.
        let err = run_provider_scan_with_oracle(
            now,
            feeds_now.clone(),
            U256::ZERO,
            now as u32,
            600,
        )
        .await
        .unwrap_err();
        assert!(err.to_string().contains("zero"), "{err}");

        // Sample timestamp more than 30s in the future is rejected.
        let future_ts = now as u32 + 31;
        let feeds_future: Vec<FeedSnapshot> = liquidator_feeds(now)
            .into_iter()
            .map(|mut f| {
                f.sample_ts = future_ts;
                f
            })
            .collect();
        let future_root = feed_bundle_root(&feeds_future);
        let err = run_provider_scan_with_oracle(
            now,
            feeds_future,
            future_root,
            now as u32,
            600,
        )
        .await
        .unwrap_err();
        assert!(
            err.to_string().contains("more than 30s in the future"),
            "{err}"
        );

        // Sample timestamp beyond epoch_ts + 5 is rejected.
        let root = feed_bundle_root(&feeds_now);
        let err = run_provider_scan_with_oracle(
            now,
            feeds_now.clone(),
            root,
            (now - 10) as u32,
            600,
        )
        .await
        .unwrap_err();
        assert!(err.to_string().contains("exceeds epoch_ts + 5"), "{err}");

        // epoch_ts itself more than 30s in the future is rejected.
        let err = run_provider_scan_with_oracle(
            now,
            feeds_now.clone(),
            root,
            (now + 31) as u32,
            600,
        )
        .await
        .unwrap_err();
        assert!(err.to_string().contains("epoch_ts"), "{err}");

        // t_max_liq clamp: age 100s accepted with effective max 120s despite
        // operator MAX_ORACLE_AGE_SEC=600.
        let old_ts = (now - 100) as u32;
        let feeds_old: Vec<FeedSnapshot> = liquidator_feeds(now)
            .into_iter()
            .map(|mut f| {
                f.sample_ts = old_ts;
                f
            })
            .collect();
        let old_root = feed_bundle_root(&feeds_old);
        let candidates = run_provider_scan_with_oracle(
            now,
            feeds_old,
            old_root,
            old_ts,
            600,
        )
        .await
        .unwrap();
        assert_eq!(candidates.len(), 1, "{candidates:?}");
        let market = aegis_core::liquidation::market_config(0).unwrap();
        assert_eq!(candidates[0].max_oracle_age_sec, market.t_max_liq as u64);
        assert_eq!(candidates[0].oracle_age_sec, 100);

        // Age 130s exceeds t_max_liq 120s -> skipped even though operator max
        // is 600s.
        let stale_ts = (now - 130) as u32;
        let feeds_stale: Vec<FeedSnapshot> = liquidator_feeds(now)
            .into_iter()
            .map(|mut f| {
                f.sample_ts = stale_ts;
                f
            })
            .collect();
        let stale_root = feed_bundle_root(&feeds_stale);
        let candidates = run_provider_scan_with_oracle(
            now,
            feeds_stale,
            stale_root,
            stale_ts,
            600,
        )
        .await
        .unwrap();
        assert!(candidates.is_empty(), "{candidates:?}");
    }

    #[tokio::test]
    async fn live_broadcaster_rejects_zero_root_and_future_skew_before_signing() {
        let now = 1_700_000_000u64;
        let pool = TonAddress::new(0, [0x11u8; 32]);
        let jw = TonAddress::new(0, [0x61u8; 32]);
        let pos = TonAddress::new(0, [0x71u8; 32]);
        let owner_hash = {
            let mut h = [0u8; 32];
            h[31] = 1;
            h
        };
        let owner = owner_raw(0);
        let decision = PolicyDecision {
            allow: true,
            reasons: Vec::new(),
            net_profit_usd_wad: 1_000_000_000_000_000_000,
        };
        let mut candidate = good_candidate(now, &owner);
        candidate.pool_address = Some(pool);
        candidate.position_address = Some(pos);

        let feeds_now = liquidator_feeds(now);
        let mut t0 = RoutingTransport::new(U256::ZERO, now as u32);
        t0.pools.insert(pool.to_raw_string(), 0);
        t0.positions.insert(
            pos.to_raw_string(),
            position_stack(&pool, owner_hash, 1_000_000_000_000, 900_000_000),
        );
        let signer0 = Arc::new(RecordingSigner::new());
        let broadcaster0 = LiveTonBroadcaster::new(
            Arc::new(t0),
            signer0.clone(),
            test_wallet_address(),
            vec![(0, pool)],
            vec![(0, jw)],
            Arc::new(StaticFeedProvider::new(feeds_now.clone())),
            MIN_LIQUIDATOR_FORWARD_TON_NANO,
        )
        .unwrap()
        .with_kyt_gateway(disabled_kyt_gateway());
        let err = broadcaster0
            .broadcast(&candidate, &decision)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("zero"), "{err}");
        assert!(signer0.requests.lock().unwrap().is_empty());

        let future_ts = now as u32 + 31;
        let feeds_future: Vec<FeedSnapshot> = liquidator_feeds(now)
            .into_iter()
            .map(|mut f| {
                f.sample_ts = future_ts;
                f
            })
            .collect();
        let future_root = feed_bundle_root(&feeds_future);
        let mut t1 = RoutingTransport::new(future_root, now as u32);
        t1.pools.insert(pool.to_raw_string(), 0);
        t1.positions.insert(
            pos.to_raw_string(),
            position_stack(&pool, owner_hash, 1_000_000_000_000, 900_000_000),
        );
        let signer1 = Arc::new(RecordingSigner::new());
        let broadcaster1 = LiveTonBroadcaster::new(
            Arc::new(t1),
            signer1.clone(),
            test_wallet_address(),
            vec![(0, pool)],
            vec![(0, jw)],
            Arc::new(StaticFeedProvider::new(feeds_future)),
            MIN_LIQUIDATOR_FORWARD_TON_NANO,
        )
        .unwrap()
        .with_kyt_gateway(disabled_kyt_gateway());
        let err = broadcaster1
            .broadcast(&candidate, &decision)
            .await
            .unwrap_err();
        assert!(
            err.to_string().contains("more than 30s in the future"),
            "{err}"
        );
        assert!(signer1.requests.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn jetton_balance_and_owner_checks_fail_closed_before_signing() {
        let now = 1_700_000_000u64;
        let feeds = liquidator_feeds(now);
        let pool = TonAddress::new(0, [0x11u8; 32]);
        let jw = TonAddress::new(0, [0x61u8; 32]);
        let decision = PolicyDecision {
            allow: true,
            reasons: Vec::new(),
            net_profit_usd_wad: 1_000_000_000_000_000_000,
        };
        let mut candidate = good_candidate(now, &owner_raw(0));
        candidate.repay_amount = 900_000_000;
        candidate.max_debt_repay = 900_000_000;

        // Wrong owner in get_wallet_data fails closed.
        let mut t_owner = RoutingTransport::new(feed_bundle_root(&feeds), now as u32);
        t_owner.wallet_data.insert(
            jw.to_raw_string(),
            vec![
                StackValue::int(1_000_000_000_000_000_000),
                StackValue::Slice(address_slice_boc(&TonAddress::new(0, [0x99u8; 32]))),
            ],
        );
        let signer_owner = Arc::new(RecordingSigner::new());
        let broadcaster_owner = LiveTonBroadcaster::new(
            Arc::new(t_owner),
            signer_owner.clone(),
            test_wallet_address(),
            vec![(0, pool)],
            vec![(0, jw)],
            Arc::new(StaticFeedProvider::new(feeds.clone())),
            MIN_LIQUIDATOR_FORWARD_TON_NANO,
        )
        .unwrap()
        .with_kyt_gateway(disabled_kyt_gateway());
        let err = broadcaster_owner
            .broadcast(&candidate, &decision)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("owner mismatch"), "{err}");
        assert!(signer_owner.requests.lock().unwrap().is_empty());

        // Insufficient Jetton balance fails closed.
        let mut t_bal = RoutingTransport::new(feed_bundle_root(&feeds), now as u32);
        t_bal.wallet_data.insert(
            jw.to_raw_string(),
            vec![StackValue::int(100), StackValue::Null],
        );
        let signer_bal = Arc::new(RecordingSigner::new());
        let broadcaster_bal = LiveTonBroadcaster::new(
            Arc::new(t_bal),
            signer_bal.clone(),
            test_wallet_address(),
            vec![(0, pool)],
            vec![(0, jw)],
            Arc::new(StaticFeedProvider::new(feeds)),
            MIN_LIQUIDATOR_FORWARD_TON_NANO,
        )
        .unwrap()
        .with_kyt_gateway(disabled_kyt_gateway());
        let err = broadcaster_bal
            .broadcast(&candidate, &decision)
            .await
            .unwrap_err();
        assert!(
            err.to_string().contains("insufficient liquidator loan jetton balance"),
            "{err}"
        );
        assert!(signer_bal.requests.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn same_cycle_ton_jetton_and_refund_reservations_prevent_overcommit() {
        let now = 1_700_000_000u64;
        let feeds = liquidator_feeds(now);
        let pool = TonAddress::new(0, [0x11u8; 32]);
        let jw = TonAddress::new(0, [0x61u8; 32]);
        let decision = PolicyDecision {
            allow: true,
            reasons: Vec::new(),
            net_profit_usd_wad: 1_000_000_000_000_000_000,
        };
        let candidate_for = |owner: String| {
            let mut c = good_candidate(now, &owner);
            c.repay_amount = 900_000_000;
            c.max_debt_repay = 900_000_000;
            c
        };

        // TON reservation exhaustion across two liquidations in one window.
        let mut t_ton = RoutingTransport::new(feed_bundle_root(&feeds), now as u32);
        t_ton.address_balance = 500_000_000;
        let signer_ton = Arc::new(RecordingSigner::new());
        let broadcaster_ton = LiveTonBroadcaster::new(
            Arc::new(t_ton),
            signer_ton.clone(),
            test_wallet_address(),
            vec![(0, pool)],
            vec![(0, jw)],
            Arc::new(StaticFeedProvider::new(feeds.clone())),
            MIN_LIQUIDATOR_FORWARD_TON_NANO,
        )
        .unwrap()
        .with_kyt_gateway(disabled_kyt_gateway());
        let c1 = candidate_for(owner_raw(1));
        let mut c2 = candidate_for(owner_raw(2));
        broadcaster_ton.broadcast(&c1, &decision).await.unwrap();
        let err = broadcaster_ton
            .broadcast(&c2, &decision)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("underfunded"), "{err}");
        assert_eq!(signer_ton.requests.lock().unwrap().len(), 1);
        // Reservation TTL expiry releases the TON headroom.
        c2.now_ts = now + DEFAULT_RESERVATION_TTL_SEC + 1;
        broadcaster_ton.broadcast(&c2, &decision).await.unwrap();
        assert_eq!(signer_ton.requests.lock().unwrap().len(), 2);

        // Jetton reservation exhaustion across two liquidations in one window.
        let mut t_j = RoutingTransport::new(feed_bundle_root(&feeds), now as u32);
        t_j.address_balance = 5_000_000_000;
        t_j.wallet_data.insert(
            jw.to_raw_string(),
            vec![
                StackValue::int(1_000_000_000),
                StackValue::Null,
            ],
        );
        let signer_j = Arc::new(RecordingSigner::new());
        let broadcaster_j = LiveTonBroadcaster::new(
            Arc::new(t_j),
            signer_j.clone(),
            test_wallet_address(),
            vec![(0, pool)],
            vec![(0, jw)],
            Arc::new(StaticFeedProvider::new(feeds.clone())),
            MIN_LIQUIDATOR_FORWARD_TON_NANO,
        )
        .unwrap()
        .with_kyt_gateway(disabled_kyt_gateway());
        broadcaster_j.broadcast(&c1, &decision).await.unwrap();
        let err = broadcaster_j
            .broadcast(&candidate_for(owner_raw(3)), &decision)
            .await
            .unwrap_err();
        assert!(
            err.to_string().contains("insufficient liquidator loan jetton balance"),
            "{err}"
        );
        assert_eq!(signer_j.requests.lock().unwrap().len(), 1);

        // A same-window refund sweep subtracts already-committed TON (from the
        // liquidation) before signing/sending.
        let transport_refund = Arc::new(RefundSweepTransport::new(
            2_000_000,
            0,
            Some(450_000_000),
        ));
        let signer_refund = Arc::new(RefundRecordingSigner::new());
        let broadcaster_refund = LiveTonBroadcaster::new(
            transport_refund.clone(),
            signer_refund.clone(),
            test_wallet_address(),
            vec![(0, pool)],
            vec![(0, jw)],
            Arc::new(StaticFeedProvider::new(feeds)),
            MIN_LIQUIDATOR_FORWARD_TON_NANO,
        )
        .unwrap()
        .with_kyt_gateway(disabled_kyt_gateway())
        .with_min_refund_sweep_units(1);
        broadcaster_refund.broadcast(&c1, &decision).await.unwrap();
        assert_eq!(transport_refund.sends.lock().unwrap().len(), 1);
        assert_eq!(broadcaster_refund.sweep_refunds(now).await.unwrap(), 0);
        assert!(signer_refund.refunds.lock().unwrap().is_empty());
        assert_eq!(transport_refund.sends.lock().unwrap().len(), 1);
        assert_eq!(transport_refund.refund_queries.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn refund_sweep_skips_dust_below_min_units() {
        let now = 1_700_000_000u64;
        let pool = TonAddress::new(0, [0x11u8; 32]);
        let jw = TonAddress::new(0, [0x61u8; 32]);
        let transport = Arc::new(RefundSweepTransport::new(
            999_999,
            999_999,
            Some(5_000_000_000),
        ));
        let signer = Arc::new(RefundRecordingSigner::new());
        let broadcaster = LiveTonBroadcaster::new(
            transport.clone(),
            signer.clone(),
            test_wallet_address(),
            vec![(0, pool)],
            vec![(0, jw)],
            Arc::new(StaticFeedProvider::new(Vec::new())),
            MIN_LIQUIDATOR_FORWARD_TON_NANO,
        )
        .unwrap()
        .with_kyt_gateway(disabled_kyt_gateway());
        assert_eq!(broadcaster.sweep_refunds(now).await.unwrap(), 0);
        assert!(signer.refunds.lock().unwrap().is_empty());
        assert!(transport.sends.lock().unwrap().is_empty());
        // One side crossing the minimum threshold is swept while dust stays skipped.
        *transport.refund_c.lock().unwrap() = 1_000_000;
        assert_eq!(broadcaster.sweep_refunds(now).await.unwrap(), 1);
        let requests = signer.refunds.lock().unwrap();
        assert_eq!(requests.len(), 1);
        assert!(requests[0].is_col);
        assert_eq!(requests[0].amount, 1_000_000);
    }

    #[tokio::test]
    async fn refund_sweep_backoff_persists_across_daemon_restart() {
        let dir = tempdir().unwrap();
        let cfg = test_config(dir.path());
        let pool = TonAddress::new(0, [0x11u8; 32]);
        let jw = TonAddress::new(0, [0x61u8; 32]);
        let provider = Arc::new(MockProvider {
            candidates: Mutex::new(Vec::new()),
            snapshot: Mutex::new(None),
        });

        let transport1 = Arc::new(RefundSweepTransport::new(
            500_000,
            2_000_000,
            Some(5_000_000_000),
        ));
        transport1.fail_send.store(true, Ordering::SeqCst);
        let signer1 = Arc::new(RefundRecordingSigner::new());
        let broadcaster1 = Arc::new(
            LiveTonBroadcaster::new(
                transport1.clone(),
                signer1,
                test_wallet_address(),
                vec![(0, pool)],
                vec![(0, jw)],
                Arc::new(StaticFeedProvider::new(Vec::new())),
                MIN_LIQUIDATOR_FORWARD_TON_NANO,
            )
            .unwrap()
            .with_kyt_gateway(disabled_kyt_gateway())
            .with_min_refund_sweep_units(1)
            .with_refund_sweep_policy(10, 100),
        );
        let mut d1 = LiquidatorDaemon::new(cfg.clone(), provider.clone(), broadcaster1, None).unwrap();
        let cp1 = d1.run_cycle(Some(3_000)).await.unwrap();
        assert_eq!(cp1.refunds_swept, 0);
        let saved = CheckpointStore::<LiquidatorCheckpointV1>::new(&cfg.checkpoint_path)
            .load()
            .unwrap()
            .unwrap();
        let pool_key = pool.to_raw_string();
        let entry = saved
            .refund_sweep_state
            .get(&pool_key)
            .expect("failed sweep backoff must be persisted");
        assert_eq!(entry.failures, 1);
        assert_eq!(entry.next_allowed_ts, 3_010);

        // Restart with a new broadcaster/transport: restored backoff suppresses
        // sweeping inside the backoff window (no RPC query at all).
        let transport2 = Arc::new(RefundSweepTransport::new(
            500_000,
            2_000_000,
            Some(5_000_000_000),
        ));
        let signer2 = Arc::new(RefundRecordingSigner::new());
        let broadcaster2 = Arc::new(
            LiveTonBroadcaster::new(
                transport2.clone(),
                signer2,
                test_wallet_address(),
                vec![(0, pool)],
                vec![(0, jw)],
                Arc::new(StaticFeedProvider::new(Vec::new())),
                MIN_LIQUIDATOR_FORWARD_TON_NANO,
            )
            .unwrap()
            .with_kyt_gateway(disabled_kyt_gateway())
            .with_min_refund_sweep_units(1)
            .with_refund_sweep_policy(10, 100),
        );
        let mut d2 = LiquidatorDaemon::new(cfg.clone(), provider, broadcaster2, None).unwrap();
        let cp2 = d2.run_cycle(Some(3_005)).await.unwrap();
        assert_eq!(cp2.refunds_swept, 0);
        assert_eq!(transport2.refund_queries.load(Ordering::SeqCst), 0);
        let saved2 = CheckpointStore::<LiquidatorCheckpointV1>::new(&cfg.checkpoint_path)
            .load()
            .unwrap()
            .unwrap();
        assert!(saved2.refund_sweep_state.contains_key(&pool_key));
        // After backoff expiry the sweep executes and persists success state.
        let cp3 = d2.run_cycle(Some(3_010)).await.unwrap();
        assert_eq!(cp3.refunds_swept, 2);
        assert_eq!(transport2.refund_queries.load(Ordering::SeqCst), 1);
        let saved3 = CheckpointStore::<LiquidatorCheckpointV1>::new(&cfg.checkpoint_path)
            .load()
            .unwrap()
            .unwrap();
        let entry3 = saved3.refund_sweep_state.get(&pool_key).unwrap();
        assert_eq!(entry3.failures, 0);
        assert_eq!(entry3.next_allowed_ts, 3_020);
    }

    #[tokio::test]
    async fn daemon_pool_aware_keys_do_not_block_same_owner_across_pools() {
        let now = 1_700_000_000u64;
        let dir = tempdir().unwrap();
        let cfg = test_config(dir.path());
        let v1_pool = TonAddress::new(0, [0x11u8; 32]);
        let v2_pool = TonAddress::new(0, [0x12u8; 32]);
        let owner = owner_raw(0);
        let mut c1 = good_candidate(now, &owner);
        c1.pool_address = Some(v1_pool);
        let mut c2 = good_candidate(now, &owner);
        c2.pool_address = Some(v2_pool);
        let provider = Arc::new(MockProvider {
            candidates: Mutex::new(vec![c1, c2]),
            snapshot: Mutex::new(None),
        });
        let broadcaster = Arc::new(MockBroadcaster {
            calls: Mutex::new(Vec::new()),
            fail: AtomicUsize::new(0),
        });
        let mut daemon =
            LiquidatorDaemon::new(cfg.clone(), provider, broadcaster.clone(), None).unwrap();
        let cp = daemon.run_cycle(Some(now)).await.unwrap();
        assert_eq!(cp.broadcasts, 2);
        assert_eq!(broadcaster.calls.lock().unwrap().len(), 2);
        let saved = CheckpointStore::<LiquidatorCheckpointV1>::new(&cfg.checkpoint_path)
            .load()
            .unwrap()
            .unwrap();
        assert_eq!(saved.policy_state.in_flight_keys.len(), 2);
        assert!(saved
            .policy_state
            .in_flight_keys
            .contains_key(&format!("0:{}:{owner}", v1_pool.to_raw_string())));
        assert!(saved
            .policy_state
            .in_flight_keys
            .contains_key(&format!("0:{}:{owner}", v2_pool.to_raw_string())));
        assert!(saved.pending_broadcasts.is_empty());
    }
}
