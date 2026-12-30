//! Indexer state model, defaults and operational alert derivation.

use std::collections::{BTreeMap, VecDeque};

use aegis_core::address::TonAddress;
use aegis_core::alerts::{
    derive_operational_alerts, AlertEvent, GasAlertSnapshot, MarketAlertSnapshot,
    OperationalSnapshot,
};
use aegis_core::error::{CoreError, CoreResult};
use aegis_core::ton::discovery::DiscoveryState;
use aegis_core::ton::registry::RegistrySnapshot;
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MarketTelemetry {
    pub market_id: u16,
    pub name: String,
    pub col_symbol: String,
    pub loan_symbol: String,
    pub lltv_pct: f64,
    #[serde(default = "default_zero_string")]
    pub s_total: String,
    #[serde(default = "default_zero_string")]
    pub s_shares: String,
    pub b_total: String,
    #[serde(default = "default_zero_string")]
    pub b_shares: String,
    pub r_reserve: String,
    pub bad_debt_socialized: String,
    #[serde(default = "default_zero_string")]
    pub c_total: String,
    #[serde(default = "default_zero_string")]
    pub c_shares: String,
    pub utilization_pct: f64,
    pub ewma_outflow_wad: String,
    pub tvl_ref_ema_wad: String,
    pub cb_gamma_pct: f64,
    pub cb_utilization_pct: f64,
    pub quarantined_count: u64,
    pub quarantine_amount_loan: String,
    pub oracle_age_sec: u64,
    pub halted_insolvent: bool,
    pub paused: bool,
    #[serde(default = "default_zero_string")]
    pub max_supply_cap: String,
    #[serde(default = "default_zero_string")]
    pub max_col_cap: String,
    #[serde(default)]
    pub sunset_mode: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub registry_status: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub registry_version: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub successor_addr: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub code_hash: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub migration_deadline: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_price_jump_bps: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub anchor_col_price_wad: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub anchor_loan_price_wad: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_single_borrow: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_single_withdraw: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bad_debt_auto_pause_bps: Option<u16>,
    /// Nested SecurityGuards mirror (kept alongside top-level fields for
    /// backward compatibility; SIM-M2).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub security_guards: Option<SecurityGuardsTelemetry>,
    // Optional live jetton derivation metadata for TMA TON Connect routing
    // (SIM-C3). Present when configured/deployed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub loan_jetton_master: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub loan_jetton_wallet_code_boc_base64: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub loan_jetton_layout: Option<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub loan_jetton_has_silent_bounce_flag: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub col_jetton_master: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub col_jetton_wallet_code_boc_base64: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub col_jetton_layout: Option<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub col_jetton_has_silent_bounce_flag: Option<bool>,
    /// Optional live market enrichment fields emitted for `/api/v1/markets`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub oracle_price_usd: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pair_price: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub supply_apr_pct: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub borrow_apr_pct: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub guarded_tvl_cap_usd: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub network_id: Option<i32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub col_decimals: Option<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub loan_decimals: Option<u8>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SecurityGuardsTelemetry {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_price_jump_bps: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub anchor_col_price_wad: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub anchor_loan_price_wad: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_single_borrow: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_single_withdraw: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bad_debt_auto_pause_bps: Option<u16>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RegistryMarketTelemetry {
    pub market_id: u16,
    pub status: String,
    pub active_version: u16,
    pub active_pool_addr: String,
    pub active_status: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_successor_addr: Option<String>,
    pub active_code_hash: String,
    pub active_deployed_at: u32,
    pub sunset_version: u16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sunset_pool_addr: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sunset_status: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sunset_successor_addr: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sunset_code_hash: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sunset_deployed_at: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub successor_addr: Option<String>,
    pub code_hash: String,
    pub deployed_at: u32,
    pub migration_deadline: u32,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RegistryTelemetry {
    pub protocol_version: u32,
    pub min_client_version: u32,
    pub guardian_addr: String,
    pub oracle_addr: String,
    pub wton_master_addr: String,
    pub entry_count: u32,
    pub updated_at: u64,
    pub markets: Vec<RegistryMarketTelemetry>,
}

impl RegistryTelemetry {
    /// Compares all persisted registry fields except the poll timestamp
    /// `updated_at` so unchanged snapshots do not mark ticks dirty (R-H4).
    pub fn same_content(&self, other: &Self) -> bool {
        self.protocol_version == other.protocol_version
            && self.min_client_version == other.min_client_version
            && self.guardian_addr == other.guardian_addr
            && self.oracle_addr == other.oracle_addr
            && self.wton_master_addr == other.wton_master_addr
            && self.entry_count == other.entry_count
            && self.markets == other.markets
    }

    pub fn from_snapshot(snapshot: &RegistrySnapshot, updated_at: u64) -> Self {
        let markets = snapshot
            .markets
            .iter()
            .map(|m| {
                let active = &m.active;
                let sunset = m.sunset.as_ref();
                RegistryMarketTelemetry {
                    market_id: m.market_id,
                    status: active.status.as_str().to_string(),
                    active_version: active.version,
                    active_pool_addr: active.pool_addr.to_raw_string(),
                    active_status: active.status.as_str().to_string(),
                    active_successor_addr: active.successor_addr.map(|a| a.to_raw_string()),
                    active_code_hash: active.code_hash.to_hex_string(),
                    active_deployed_at: active.deployed_at,
                    sunset_version: m.latest.sunset_version,
                    sunset_pool_addr: sunset.map(|s| s.pool_addr.to_raw_string()),
                    sunset_status: sunset.map(|s| s.status.as_str().to_string()),
                    sunset_successor_addr: sunset.and_then(|s| s.successor_addr.map(|a| a.to_raw_string())),
                    sunset_code_hash: sunset.map(|s| s.code_hash.to_hex_string()),
                    sunset_deployed_at: sunset.map(|s| s.deployed_at),
                    successor_addr: active.successor_addr.map(|a| a.to_raw_string()),
                    code_hash: active.code_hash.to_hex_string(),
                    deployed_at: active.deployed_at,
                    migration_deadline: m.latest.migration_deadline,
                }
            })
            .collect();
        Self {
            protocol_version: snapshot.info.protocol_version,
            min_client_version: snapshot.info.min_client_version,
            guardian_addr: snapshot.info.guardian_addr.to_raw_string(),
            oracle_addr: snapshot.info.oracle_addr.to_raw_string(),
            wton_master_addr: snapshot.info.wton_master_addr.to_raw_string(),
            entry_count: snapshot.info.entry_count,
            updated_at,
            markets,
        }
    }
}

fn default_zero_string() -> String {
    "0".to_string()
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DeviceSlotTelemetry {
    pub slot: u8,
    pub next_leaf: u32,
    pub capacity: u32,
    pub remaining: u32,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UserPositionRecord {
    pub market_id: u16,
    pub market_name: String,
    pub col_amount: String,
    pub sup_amount: String,
    pub debt_amount: String,
    pub health_factor: f64,
    pub pending_wd_col: String,
    pub pending_wd_sup: String,
    #[serde(default = "default_zero_string")]
    pub health_factor_wad: String,
    #[serde(default = "default_zero_string")]
    pub effective_col_shares: String,
    #[serde(default = "default_zero_string")]
    pub col_shares: String,
    #[serde(default = "default_zero_string")]
    pub supply_shares: String,
    #[serde(default = "default_zero_string")]
    pub debt_shares: String,
    #[serde(default)]
    pub is_liquidatable: bool,
    #[serde(default)]
    pub position_address: String,
    #[serde(default)]
    pub pool_address: String,
    #[serde(default)]
    pub is_sunset: bool,
    #[serde(default = "default_zero_string")]
    pub refund_l: String,
    #[serde(default = "default_zero_string")]
    pub refund_c: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pq_initialized: Option<bool>,
}

/// Real PQ account metadata decoded from `getPqState(positionAddress)`
/// (AUD2-H3). Attached to live PositionTelemetry so `UserAccountRecord`
/// carries the on-chain XMSS root/height/backup hash/4-slot state.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PqAccountMetadata {
    pub xmss_height: u8,
    pub xmss_root_hex: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub network_id: Option<i32>,
    pub tep911_backup_hash: Option<String>,
    pub slots: Vec<DeviceSlotTelemetry>,
}

/// Live resolved position telemetry emitted by the RPC fetcher and merged
/// into `IndexerState::accounts` / served by the positions API.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PositionTelemetry {
    pub market_id: u16,
    pub owner: String,
    pub position_address: String,
    #[serde(default)]
    pub pool_address: String,
    #[serde(default)]
    pub is_sunset: bool,
    pub col_amount: String,
    pub sup_amount: String,
    pub debt_amount: String,
    pub health_factor: f64,
    pub health_factor_wad: String,
    pub effective_col_shares: String,
    pub pending_wd_col: String,
    pub pending_wd_sup: String,
    pub col_shares: String,
    pub supply_shares: String,
    pub debt_shares: String,
    pub is_liquidatable: bool,
    #[serde(default = "default_zero_string")]
    pub refund_l: String,
    #[serde(default = "default_zero_string")]
    pub refund_c: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pq: Option<PqAccountMetadata>,
    /// `Some(false)` when a transient `getRefundBalances` RPC error prevented
    /// observing refunds; upsert preserves previously stored refund values.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub refunds_known: Option<bool>,
    /// `Some(false)` when a transient `getPqState` RPC error prevented
    /// observing PQ metadata; upsert preserves previous `pqInitialized` state.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pq_state_known: Option<bool>,
}

impl PositionTelemetry {
    pub fn into_user_position_record(self, market_name: &str) -> UserPositionRecord {
        UserPositionRecord {
            market_id: self.market_id,
            market_name: market_name.to_string(),
            col_amount: self.col_amount,
            sup_amount: self.sup_amount,
            debt_amount: self.debt_amount,
            health_factor: self.health_factor,
            pending_wd_col: self.pending_wd_col,
            pending_wd_sup: self.pending_wd_sup,
            health_factor_wad: self.health_factor_wad,
            effective_col_shares: self.effective_col_shares,
            col_shares: self.col_shares,
            supply_shares: self.supply_shares,
            debt_shares: self.debt_shares,
            is_liquidatable: self.is_liquidatable,
            position_address: self.position_address,
            pool_address: self.pool_address,
            is_sunset: self.is_sunset,
            refund_l: self.refund_l,
            refund_c: self.refund_c,
            pq_initialized: None,
        }
    }
}

/// Live dual-Merkle proof payload served by `/api/v1/oracle/proof/:marketId`
/// (SIM-C2). `dualProofBocBase64` is a BOC of the exact dual proof cell built
/// with `pack_dual_oracle_proof_cell` (parity with `OracleMerkle.ts`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OracleProofTelemetry {
    pub market_id: u16,
    pub epoch_id: String,
    pub epoch_root_hex: String,
    pub col_feed_id: u16,
    pub loan_feed_id: u16,
    pub col_price_wad: String,
    pub loan_price_wad: String,
    pub sample_ts: u32,
    pub dual_proof_boc_base64: String,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UserAccountRecord {
    pub address: String,
    pub xmss_height: u8,
    pub xmss_root_hex: String,
    /// On-chain getPqState network id; omitted when no PQ metadata was resolved
    /// so a Testnet indexer never fabricates a Mainnet -239 value.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub network_id: Option<i32>,
    pub tep911_backup_hash: Option<String>,
    pub slots: Vec<DeviceSlotTelemetry>,
    pub positions: Vec<UserPositionRecord>,
}

/// Dynamic off-chain market ceiling: markets 0..=31 are supported.
pub const MAX_MARKET_COUNT: usize = 32;
/// Hard fail-closed per-account positions bound for checkpoint validation.
pub const MAX_POSITIONS_PER_ACCOUNT: usize = 1_024;
/// Hard fail-closed per-account device slots bound for checkpoint validation.
pub const MAX_SLOTS_PER_ACCOUNT: usize = 256;
/// Hard fail-closed discovery positions bound for checkpoint validation.
pub const MAX_DISCOVERY_POSITIONS: usize = 100_000;
/// Hard upper bound on persisted real poll snapshots per market (high-res ring).
pub const MAX_HISTORY_POINTS_PER_MARKET: usize = 2_048;
/// Ticks within this window update the latest snapshot in place so timestamps
/// remain strictly increasing; 2s ensures fast polls still add real points.
pub const HISTORY_DEDUP_WINDOW_SEC: u64 = 2;
/// Seconds per hourly retention bucket.
pub const HISTORY_HOUR_SEC: u64 = 3_600;
/// Up to 8760 hourly buckets per market = 365 days (1y lookback).
pub const MAX_HOURLY_HISTORY_POINTS_PER_MARKET: usize = 8_760;

/// One genuine poll-tick snapshot of a market (real on-chain state + oracle USD
/// price). Serialized camelCase to match TMA `parseMarketHistoryResponse`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MarketHistoryPoint {
    pub timestamp_sec: u64,
    pub tvl_usd: f64,
    pub supply_apr_pct: f64,
    pub borrow_apr_pct: f64,
    pub utilization_pct: f64,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct IndexerState {
    pub started_at_ms: u64,
    pub epoch_id: String,
    pub epoch_ts: u64,
    pub epoch_root_hex: String,
    pub markets: Vec<MarketTelemetry>,
    pub accounts: BTreeMap<String, UserAccountRecord>,
    #[serde(default)]
    pub discovery: DiscoveryState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub registry: Option<RegistryTelemetry>,
    /// Real snapshots observed on completed live poll ticks only (never
    /// synthesized/interpolated/backfilled). Missing in legacy checkpoints.
    #[serde(default)]
    pub market_history: BTreeMap<u16, VecDeque<MarketHistoryPoint>>,
    /// Real hourly rollups (latest genuine snapshot per hour, capped at 8760
    /// = 1 year) for 7d/30d/90d/1y queries. Missing in legacy checkpoints.
    #[serde(default)]
    pub market_history_hourly: BTreeMap<u16, VecDeque<MarketHistoryPoint>>,
    /// Timestamp of the last *appended* high-res point per market, anchoring
    /// the 2s dedup window so fast polls still append. Persisted as an optional
    /// checkpoint field for continuity across restarts; legacy checkpoints
    /// without it fall back to each ring's last timestamp.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    history_last_append_sec: BTreeMap<u16, u64>,
}

struct MarketIrmParams {
    u_star_pct: f64,
    k_d: f64,
    k_u: f64,
    reserve_factor_pct: f64,
    r_star_apr_pct: f64,
    r_min_apr_pct: f64,
    r_max_apr_pct: f64,
}

fn market_irm_params(market_id: u16) -> MarketIrmParams {
    // Exact parity with `services/src/tma/src/irmChart.ts`
    // (DEFAULT_MARKET_IRM_PARAMS + DEFAULT_MARKET_RSTAR_APR_PCT) and
    // `contracts/wrappers/MarketConfigs.ts`.
    match market_id {
        0 => MarketIrmParams {
            u_star_pct: 85.0,
            k_d: 4.0,
            k_u: 6.0,
            reserve_factor_pct: 10.0,
            r_star_apr_pct: 6.0,
            r_min_apr_pct: 0.1,
            r_max_apr_pct: 300.0,
        },
        1 => MarketIrmParams {
            u_star_pct: 88.0,
            k_d: 4.0,
            k_u: 6.0,
            reserve_factor_pct: 10.0,
            r_star_apr_pct: 5.5,
            r_min_apr_pct: 0.1,
            r_max_apr_pct: 300.0,
        },
        _ => MarketIrmParams {
            u_star_pct: 92.0,
            k_d: 4.0,
            k_u: 5.0,
            reserve_factor_pct: 5.0,
            r_star_apr_pct: 10.7,
            r_min_apr_pct: 0.1,
            r_max_apr_pct: 200.0,
        },
    }
}

/// Exact adaptive C1 IRM rates (%) mirroring `irmChart.ts::computeIrmRates`.
/// Returns `(supply_apr_pct, borrow_apr_pct)`.
pub fn compute_market_irm_aprs(market_id: u16, utilization_pct: f64) -> (f64, f64) {
    let params = market_irm_params(market_id);
    let util = if utilization_pct.is_finite() {
        utilization_pct
    } else {
        0.0
    };
    let u = (util / 100.0).clamp(0.0, 1.0);
    let u_star = (params.u_star_pct / 100.0).clamp(0.1, 0.99);
    let kd = if params.k_d > 1.0 { params.k_d } else { 4.0 };
    let ku = if params.k_u > 1.0 { params.k_u } else { 6.0 };
    let kd_term = 1.0 - 1.0 / kd;
    let multiplier = if u < u_star {
        let e = -(u_star - u) / u_star;
        1.0 - kd_term * (-e)
    } else {
        let e = (u - u_star) / (1.0 - u_star);
        let lambda =
            (1.0 - (kd_term / u_star) * ((1.0 - u_star) / (ku - 1.0))).max(0.0);
        1.0 + (ku - 1.0) * ((1.0 - lambda) * e + lambda * e * e)
    };
    let lo = params.r_min_apr_pct.min(params.r_max_apr_pct);
    let hi = params.r_min_apr_pct.max(params.r_max_apr_pct);
    let borrow_apr_pct = (params.r_star_apr_pct * multiplier).clamp(lo, hi);
    let supply_apr_pct = borrow_apr_pct * u * (1.0 - params.reserve_factor_pct / 100.0);
    (supply_apr_pct, borrow_apr_pct)
}

fn units_to_finite_number(units: u128, decimals: u32) -> f64 {
    let scale = 10u128.pow(decimals);
    let whole = (units / scale) as f64;
    let frac = (units % scale) as f64;
    let value = whole + frac / 10f64.powi(decimals as i32);
    if value.is_finite() {
        value
    } else {
        0.0
    }
}

impl IndexerState {
    /// Records one real poll-tick snapshot per market using genuine on-chain
    /// telemetry and oracle feed USD prices. Returns `true` when any stored
    /// point (high-res or hourly) changed. Skips cleanly when feed prices are
    /// missing/non-finite/non-positive (never invents or backfills fake points
    /// or timestamps). Deliberately has no oracle-age gate: Testnet manual
    /// epoch pushes may have `oracleAgeSec > 60` while still being real ticks.
    pub fn record_market_history_snapshot(
        &mut self,
        now_sec: u64,
        feed_prices_usd: Option<&BTreeMap<u16, f64>>,
    ) -> bool {
        if now_sec == 0 {
            return false;
        }
        let Some(prices) = feed_prices_usd else {
            return false;
        };
        let mut snapshots: Vec<(u16, MarketHistoryPoint)> = Vec::new();
        for market in &self.markets {
            let Some(cfg) = market_config_for_offchain(market.market_id) else {
                // No explicit risk/feed/decimals config (optional market >= 3):
                // never value TVL/history using Market 0's feeds.
                continue;
            };
            let Some(&loan_price_usd) = prices.get(&cfg.loan_feed_id) else {
                continue;
            };
            if !loan_price_usd.is_finite() || loan_price_usd <= 0.0 {
                continue;
            }
            let Ok(s_total) = market.s_total.trim().parse::<u128>() else {
                continue;
            };
            if !market.utilization_pct.is_finite() {
                continue;
            }
            let utilization_pct = market.utilization_pct.clamp(0.0, 100.0);
            let tvl_tokens = units_to_finite_number(s_total, cfg.loan_decimals);
            let tvl_usd = tvl_tokens * loan_price_usd;
            if !tvl_usd.is_finite() || tvl_usd < 0.0 {
                continue;
            }
            let (supply_apr_pct, borrow_apr_pct) =
                compute_market_irm_aprs(market.market_id, utilization_pct);
            if !supply_apr_pct.is_finite() || !borrow_apr_pct.is_finite() {
                continue;
            }
            snapshots.push((
                market.market_id,
                MarketHistoryPoint {
                    timestamp_sec: now_sec,
                    tvl_usd,
                    supply_apr_pct,
                    borrow_apr_pct,
                    utilization_pct,
                },
            ));
        }
        let mut changed = false;
        for (market_id, point) in snapshots {
            // High-resolution ring: in-place update within 2s of the last
            // appended point, otherwise append. The anchor is persisted in
            // `history_last_append_sec` (legacy checkpoints without it fall
            // back to the ring's last timestamp) so in-place timestamp sliding
            // cannot stall appends on fast polls and continuity survives
            // restarts.
            let existing_anchor = self.history_last_append_sec.get(&market_id).copied();
            let history = self.market_history.entry(market_id).or_default();
            let mut anchor = existing_anchor.unwrap_or_else(|| {
                history.back().map(|p| p.timestamp_sec).unwrap_or(now_sec)
            });
            let mut append_high_res = history.is_empty();
            if let Some(last) = history.back_mut() {
                let within_dedup = now_sec <= last.timestamp_sec
                    || now_sec.saturating_sub(anchor) <= HISTORY_DEDUP_WINDOW_SEC;
                if within_dedup {
                    let ts = last.timestamp_sec.max(now_sec);
                    let updated = MarketHistoryPoint {
                        timestamp_sec: ts,
                        ..point.clone()
                    };
                    if *last != updated {
                        *last = updated;
                        changed = true;
                    }
                } else {
                    append_high_res = true;
                }
            }
            if append_high_res {
                history.push_back(point.clone());
                while history.len() > MAX_HISTORY_POINTS_PER_MARKET {
                    history.pop_front();
                }
                anchor = point.timestamp_sec;
                changed = true;
            }
            self.history_last_append_sec.insert(market_id, anchor);
            // Hourly tier: update the current hour bucket in place with the
            // latest real snapshot, append a new bucket across hour boundaries.
            let hourly = self.market_history_hourly.entry(market_id).or_default();
            if update_hourly_history_bucket(hourly, &point) {
                changed = true;
            }
        }
        changed
    }
}

fn update_hourly_history_bucket(
    history: &mut VecDeque<MarketHistoryPoint>,
    point: &MarketHistoryPoint,
) -> bool {
    let now_sec = point.timestamp_sec;
    if let Some(last) = history.back_mut() {
        let last_hour = last.timestamp_sec / HISTORY_HOUR_SEC;
        let now_hour = now_sec / HISTORY_HOUR_SEC;
        if now_sec <= last.timestamp_sec || now_hour <= last_hour {
            // Same hour (or clock moved backwards): update in place while
            // keeping timestamps strictly increasing.
            let ts = last.timestamp_sec.max(now_sec);
            let updated = MarketHistoryPoint {
                timestamp_sec: ts,
                ..point.clone()
            };
            if *last != updated {
                *last = updated;
                return true;
            }
            return false;
        }
    }
    history.push_back(point.clone());
    while history.len() > MAX_HOURLY_HISTORY_POINTS_PER_MARKET {
        history.pop_front();
    }
    true
}

/// Explicit off-chain market config lookup supporting markets 0..=31.
///
/// Only canonical markets `0..=2` have an authoritative risk/feed/decimals
/// config in `aegis_core::liquidation::market_config`. Optional markets
/// `>= 3` MUST NOT inherit Market 0's TON/USD feed ids/decimals/LLTV/IRM by
/// cloning: when no explicit config exists they return `None`, which makes
/// callers fail closed (skip risk scoring, dual-proof generation, and TVL
/// valuation) while still allowing empty/placeholder telemetry (H2).
pub fn market_config_for_offchain(
    market_id: u16,
) -> Option<aegis_core::liquidation::MarketConfig> {
    if market_id as usize >= MAX_MARKET_COUNT {
        return None;
    }
    aegis_core::liquidation::market_config(market_id).ok()
}

/// Returns a zero-TVL live telemetry placeholder for `market_id` (0..=31).
pub fn create_empty_market_telemetry(market_id: u16) -> MarketTelemetry {
    let mut m = default_market_telemetry(market_id);
    m.s_total = "0".to_string();
    m.s_shares = "0".to_string();
    m.b_total = "0".to_string();
    m.b_shares = "0".to_string();
    m.r_reserve = "0".to_string();
    m.bad_debt_socialized = "0".to_string();
    m.c_total = "0".to_string();
    m.c_shares = "0".to_string();
    m.utilization_pct = 0.0;
    m.ewma_outflow_wad = "0".to_string();
    m.tvl_ref_ema_wad = "0".to_string();
    m.cb_gamma_pct = 0.0;
    m.cb_utilization_pct = 0.0;
    m.quarantined_count = 0;
    m.quarantine_amount_loan = "0".to_string();
    m.oracle_age_sec = 0;
    m.halted_insolvent = false;
    m.paused = false;
    m.max_supply_cap = "0".to_string();
    m.max_col_cap = "0".to_string();
    m.sunset_mode = false;
    m.registry_status = None;
    m.registry_version = None;
    m.successor_addr = None;
    m.code_hash = None;
    m.migration_deadline = None;
    m.max_price_jump_bps = None;
    m.anchor_col_price_wad = None;
    m.anchor_loan_price_wad = None;
    m.max_single_borrow = None;
    m.max_single_withdraw = None;
    m.bad_debt_auto_pause_bps = None;
    m.security_guards = None;
    m.oracle_price_usd = None;
    m.pair_price = None;
    m.supply_apr_pct = None;
    m.borrow_apr_pct = None;
    m.guarded_tvl_cap_usd = None;
    m.network_id = None;
    m.col_decimals = None;
    m.loan_decimals = None;
    m
}

fn default_market_telemetry(market_id: u16) -> MarketTelemetry {
    match market_id {
        0 => MarketTelemetry {
            market_id: 0,
            name: "GRAM / USDT".to_string(),
            col_symbol: "TON".to_string(),
            loan_symbol: "USDT".to_string(),
            lltv_pct: 77.0,
            s_total: "2450000000000".to_string(),
            s_shares: "2450000000000000000".to_string(),
            b_total: "1820000000000".to_string(),
            b_shares: "1820000000000000000".to_string(),
            r_reserve: "18500000000".to_string(),
            bad_debt_socialized: "0".to_string(),
            c_total: "2450000000000".to_string(),
            c_shares: "2450000000000000000".to_string(),
            utilization_pct: 74.29,
            ewma_outflow_wad: "120000000000000000".to_string(),
            tvl_ref_ema_wad: "1000000000000000000".to_string(),
            cb_gamma_pct: 15.0,
            cb_utilization_pct: 86.4,
            quarantined_count: 1,
            quarantine_amount_loan: "1250000000".to_string(),
            oracle_age_sec: 12,
            halted_insolvent: false,
            paused: false,
            max_supply_cap: "0".to_string(),
            max_col_cap: "0".to_string(),
            sunset_mode: false,
            registry_status: None,
            registry_version: None,
            successor_addr: None,
            code_hash: None,
            migration_deadline: None,
            max_price_jump_bps: None,
            anchor_col_price_wad: None,
            anchor_loan_price_wad: None,
            max_single_borrow: None,
            max_single_withdraw: None,
            bad_debt_auto_pause_bps: None,
            security_guards: None,
            loan_jetton_master: None,
            loan_jetton_wallet_code_boc_base64: None,
            loan_jetton_layout: None,
            loan_jetton_has_silent_bounce_flag: None,
            col_jetton_master: None,
            col_jetton_wallet_code_boc_base64: None,
            col_jetton_layout: None,
            col_jetton_has_silent_bounce_flag: None,
            oracle_price_usd: None,
            pair_price: None,
            supply_apr_pct: None,
            borrow_apr_pct: None,
            guarded_tvl_cap_usd: None,
            network_id: None,
            col_decimals: None,
            loan_decimals: None,
        },
        1 => MarketTelemetry {
            market_id: 1,
            name: "tsTON / USDT".to_string(),
            col_symbol: "tsTON".to_string(),
            loan_symbol: "USDT".to_string(),
            lltv_pct: 75.0,
            s_total: "980000000000".to_string(),
            s_shares: "980000000000000000".to_string(),
            b_total: "710000000000".to_string(),
            b_shares: "710000000000000000".to_string(),
            r_reserve: "7200000000".to_string(),
            bad_debt_socialized: "0".to_string(),
            c_total: "980000000000".to_string(),
            c_shares: "980000000000000000".to_string(),
            utilization_pct: 72.45,
            ewma_outflow_wad: "40000000000000000".to_string(),
            tvl_ref_ema_wad: "1000000000000000000".to_string(),
            cb_gamma_pct: 15.0,
            cb_utilization_pct: 26.7,
            quarantined_count: 0,
            quarantine_amount_loan: "0".to_string(),
            oracle_age_sec: 12,
            halted_insolvent: false,
            paused: false,
            max_supply_cap: "0".to_string(),
            max_col_cap: "0".to_string(),
            sunset_mode: false,
            registry_status: None,
            registry_version: None,
            successor_addr: None,
            code_hash: None,
            migration_deadline: None,
            max_price_jump_bps: None,
            anchor_col_price_wad: None,
            anchor_loan_price_wad: None,
            max_single_borrow: None,
            max_single_withdraw: None,
            bad_debt_auto_pause_bps: None,
            security_guards: None,
            loan_jetton_master: None,
            loan_jetton_wallet_code_boc_base64: None,
            loan_jetton_layout: None,
            loan_jetton_has_silent_bounce_flag: None,
            col_jetton_master: None,
            col_jetton_wallet_code_boc_base64: None,
            col_jetton_layout: None,
            col_jetton_has_silent_bounce_flag: None,
            oracle_price_usd: None,
            pair_price: None,
            supply_apr_pct: None,
            borrow_apr_pct: None,
            guarded_tvl_cap_usd: None,
            network_id: None,
            col_decimals: None,
            loan_decimals: None,
        },
        2 => MarketTelemetry {
            market_id: 2,
            name: "tsTON / GRAM".to_string(),
            col_symbol: "tsTON".to_string(),
            loan_symbol: "TON".to_string(),
            lltv_pct: 94.0,
            s_total: "520000000000000".to_string(),
            s_shares: "520000000000000000000".to_string(),
            b_total: "465000000000000".to_string(),
            b_shares: "465000000000000000000".to_string(),
            r_reserve: "2400000000000".to_string(),
            bad_debt_socialized: "0".to_string(),
            c_total: "520000000000000".to_string(),
            c_shares: "520000000000000000000".to_string(),
            utilization_pct: 89.42,
            ewma_outflow_wad: "60000000000000000".to_string(),
            tvl_ref_ema_wad: "1000000000000000000".to_string(),
            cb_gamma_pct: 20.0,
            cb_utilization_pct: 30.0,
            quarantined_count: 0,
            quarantine_amount_loan: "0".to_string(),
            oracle_age_sec: 12,
            halted_insolvent: false,
            paused: false,
            max_supply_cap: "0".to_string(),
            max_col_cap: "0".to_string(),
            sunset_mode: false,
            registry_status: None,
            registry_version: None,
            successor_addr: None,
            code_hash: None,
            migration_deadline: None,
            max_price_jump_bps: None,
            anchor_col_price_wad: None,
            anchor_loan_price_wad: None,
            max_single_borrow: None,
            max_single_withdraw: None,
            bad_debt_auto_pause_bps: None,
            security_guards: None,
            loan_jetton_master: None,
            loan_jetton_wallet_code_boc_base64: None,
            loan_jetton_layout: None,
            loan_jetton_has_silent_bounce_flag: None,
            col_jetton_master: None,
            col_jetton_wallet_code_boc_base64: None,
            col_jetton_layout: None,
            col_jetton_has_silent_bounce_flag: None,
            oracle_price_usd: None,
            pair_price: None,
            supply_apr_pct: None,
            borrow_apr_pct: None,
            guarded_tvl_cap_usd: None,
            network_id: None,
            col_decimals: None,
            loan_decimals: None,
        },
        _ => MarketTelemetry {
            market_id,
            name: format!("Market {market_id}"),
            col_symbol: "COL".to_string(),
            loan_symbol: "LOAN".to_string(),
            lltv_pct: 0.0,
            s_total: "0".to_string(),
            s_shares: "0".to_string(),
            b_total: "0".to_string(),
            b_shares: "0".to_string(),
            r_reserve: "0".to_string(),
            bad_debt_socialized: "0".to_string(),
            c_total: "0".to_string(),
            c_shares: "0".to_string(),
            utilization_pct: 0.0,
            ewma_outflow_wad: "0".to_string(),
            tvl_ref_ema_wad: "0".to_string(),
            cb_gamma_pct: 0.0,
            cb_utilization_pct: 0.0,
            quarantined_count: 0,
            quarantine_amount_loan: "0".to_string(),
            oracle_age_sec: 0,
            halted_insolvent: false,
            paused: false,
            max_supply_cap: "0".to_string(),
            max_col_cap: "0".to_string(),
            sunset_mode: false,
            registry_status: None,
            registry_version: None,
            successor_addr: None,
            code_hash: None,
            migration_deadline: None,
            max_price_jump_bps: None,
            anchor_col_price_wad: None,
            anchor_loan_price_wad: None,
            max_single_borrow: None,
            max_single_withdraw: None,
            bad_debt_auto_pause_bps: None,
            security_guards: None,
            loan_jetton_master: None,
            loan_jetton_wallet_code_boc_base64: None,
            loan_jetton_layout: None,
            loan_jetton_has_silent_bounce_flag: None,
            col_jetton_master: None,
            col_jetton_wallet_code_boc_base64: None,
            col_jetton_layout: None,
            col_jetton_has_silent_bounce_flag: None,
            oracle_price_usd: None,
            pair_price: None,
            supply_apr_pct: None,
            borrow_apr_pct: None,
            guarded_tvl_cap_usd: None,
            network_id: None,
            col_decimals: None,
            loan_decimals: None,
        },
    }
}

/// Clean live startup state: 3 zero-TVL markets, zero accounts, no demo
/// fixtures (SIM-H6). `INDEXER_DEMO_SEED=true` opts into the demo state instead.
impl IndexerState {
    /// Ensures telemetry entries exist for dynamically configured market ids
    /// (0..=31) while keeping existing entries untouched. Returns true when
    /// new entries were appended.
    pub fn ensure_markets_for_ids(&mut self, market_ids: &[u16]) -> bool {
        let mut changed = false;
        for &market_id in market_ids {
            if market_id as usize >= MAX_MARKET_COUNT {
                continue;
            }
            if !self.markets.iter().any(|m| m.market_id == market_id) {
                self.markets.push(create_empty_market_telemetry(market_id));
                changed = true;
            }
        }
        if changed {
            self.markets.sort_by_key(|m| m.market_id);
        }
        changed
    }
}

pub fn create_empty_live_indexer_state(now_ts: u64) -> IndexerState {
    let markets: Vec<MarketTelemetry> = (0u16..3)
        .map(create_empty_market_telemetry)
        .collect();
    IndexerState {
        started_at_ms: now_ts.saturating_mul(1000),
        epoch_id: "0".to_string(),
        epoch_ts: 0,
        // API-M-02: cold-start state must still satisfy the TMA 32-byte hex
        // schema; use 64 hex zeros instead of an empty string.
        epoch_root_hex: "0".repeat(64),
        markets,
        accounts: BTreeMap::new(),
        discovery: DiscoveryState::default(),
        registry: None,
        market_history: BTreeMap::new(),
        market_history_hourly: BTreeMap::new(),
        history_last_append_sec: BTreeMap::new(),
    }
}

pub fn create_default_indexer_state(now_ts: u64) -> IndexerState {
    let markets = (0u16..3).map(default_market_telemetry).collect();
    let zero = TonAddress::zero();
    let friendly = zero.to_friendly(false, false);
    let canonical = zero.to_raw_string();
    let mut accounts = BTreeMap::new();
    accounts.insert(
        canonical,
        UserAccountRecord {
            address: friendly,
            xmss_height: 12,
            xmss_root_hex: "996995601a9fdca32e4097bee79311f6a3d09093cb20041141ae4c86c7923d35"
                .to_string(),
            network_id: Some(-239),
            tep911_backup_hash: Some(
                "a3b9c8d7e6f50123456789abcdef0123456789abcdef0123456789abcdef0123".to_string(),
            ),
            slots: vec![
                DeviceSlotTelemetry {
                    slot: 0,
                    next_leaf: 14,
                    capacity: 1024,
                    remaining: 1010,
                },
                DeviceSlotTelemetry {
                    slot: 1,
                    next_leaf: 3,
                    capacity: 1024,
                    remaining: 1021,
                },
                DeviceSlotTelemetry {
                    slot: 2,
                    next_leaf: 0,
                    capacity: 1024,
                    remaining: 1024,
                },
                DeviceSlotTelemetry {
                    slot: 3,
                    next_leaf: 0,
                    capacity: 1024,
                    remaining: 1024,
                },
            ],
            positions: vec![
                UserPositionRecord {
                    market_id: 0,
                    market_name: "GRAM / USDT".to_string(),
                    col_amount: "1500.0".to_string(),
                    sup_amount: "250.0".to_string(),
                    debt_amount: "4200.0".to_string(),
                    health_factor: 1.375,
                    pending_wd_col: "0".to_string(),
                    pending_wd_sup: "0".to_string(),
                    health_factor_wad: "1375000000000000000".to_string(),
                    effective_col_shares: "1500000000000".to_string(),
                    col_shares: "1500000000000".to_string(),
                    supply_shares: "250000000000".to_string(),
                    debt_shares: "4200000000000".to_string(),
                    is_liquidatable: false,
                    position_address: "0:0000000000000000000000000000000000000000000000000000000000000001"
                        .to_string(),
                    pool_address: format!("0:{}", "b0".repeat(32)),
                    is_sunset: false,
                    refund_l: "0".to_string(),
                    refund_c: "0".to_string(),
                    pq_initialized: None,
                },
                UserPositionRecord {
                    market_id: 2,
                    market_name: "tsTON / GRAM".to_string(),
                    col_amount: "500.0".to_string(),
                    sup_amount: "0".to_string(),
                    debt_amount: "420.0".to_string(),
                    health_factor: 1.2085714285714286,
                    pending_wd_col: "0".to_string(),
                    pending_wd_sup: "0".to_string(),
                    health_factor_wad: "1208571428571428571".to_string(),
                    effective_col_shares: "500000000000".to_string(),
                    col_shares: "500000000000".to_string(),
                    supply_shares: "0".to_string(),
                    debt_shares: "420000000000".to_string(),
                    is_liquidatable: false,
                    position_address: "0:0000000000000000000000000000000000000000000000000000000000000002"
                        .to_string(),
                    pool_address: format!("0:{}", "b2".repeat(32)),
                    is_sunset: false,
                    refund_l: "0".to_string(),
                    refund_c: "0".to_string(),
                    pq_initialized: None,
                },
            ],
        },
    );
    IndexerState {
        started_at_ms: now_ts.saturating_mul(1000),
        epoch_id: "1042".to_string(),
        epoch_ts: now_ts.saturating_sub(12),
        epoch_root_hex: "cacda6a4c9f1814237d46cfe01f544a54f1639e218807468a389c690c459fa51"
            .to_string(),
        markets,
        accounts,
        discovery: DiscoveryState::default(),
        registry: None,
        market_history: BTreeMap::new(),
        market_history_hourly: BTreeMap::new(),
        history_last_append_sec: BTreeMap::new(),
    }
}

pub fn validate_indexer_state(state: &IndexerState) -> CoreResult<()> {
    /// Hard upper bound for accounts loaded from/checkpointed to disk.
    pub const MAX_ACCOUNTS_HARD_CAP: usize = 100_000;
    if state.accounts.len() > MAX_ACCOUNTS_HARD_CAP {
        return Err(CoreError::invalid(format!(
            "indexer accounts map exceeds hard cap {MAX_ACCOUNTS_HARD_CAP}"
        )));
    }
    if state.discovery.positions.len() > MAX_DISCOVERY_POSITIONS {
        return Err(CoreError::invalid(format!(
            "indexer discovery positions exceed hard cap {MAX_DISCOVERY_POSITIONS}"
        )));
    }
    for account in state.accounts.values() {
        if account.positions.len() > MAX_POSITIONS_PER_ACCOUNT {
            return Err(CoreError::invalid(format!(
                "indexer account positions exceed per-account cap {MAX_POSITIONS_PER_ACCOUNT}"
            )));
        }
        if account.slots.len() > MAX_SLOTS_PER_ACCOUNT {
            return Err(CoreError::invalid(format!(
                "indexer account slots exceed per-account cap {MAX_SLOTS_PER_ACCOUNT}"
            )));
        }
    }
    if state.markets.len() < 3 || state.markets.len() > MAX_MARKET_COUNT {
        return Err(CoreError::invalid(format!(
            "indexer state must contain 3..={MAX_MARKET_COUNT} markets, got {}",
            state.markets.len()
        )));
    }
    let mut seen_market_ids = std::collections::BTreeSet::new();
    for (i, m) in state.markets.iter().enumerate() {
        if m.market_id as usize >= MAX_MARKET_COUNT {
            return Err(CoreError::invalid(format!(
                "market entry {i} has unsupported marketId {}",
                m.market_id
            )));
        }
        if !seen_market_ids.insert(m.market_id) {
            return Err(CoreError::invalid(format!(
                "duplicate marketId {} in indexer state",
                m.market_id
            )));
        }
        if i > 0 && state.markets[i - 1].market_id >= m.market_id {
            return Err(CoreError::invalid(format!(
                "market entries must be sorted by marketId (entry {i} has {})",
                m.market_id
            )));
        }
        if !m.utilization_pct.is_finite()
            || !m.cb_utilization_pct.is_finite()
            || !m.cb_gamma_pct.is_finite()
            || !m.lltv_pct.is_finite()
        {
            return Err(CoreError::invalid(format!(
                "market {i} contains non-finite telemetry values"
            )));
        }
        parse_u128_field(&m.max_supply_cap, "maxSupplyCap")?;
        parse_u128_field(&m.max_col_cap, "maxColCap")?;
        for (field, value) in [
            ("sShares", &m.s_shares),
            ("bShares", &m.b_shares),
            ("cTotal", &m.c_total),
            ("cShares", &m.c_shares),
        ] {
            parse_u128_field(value, field)?;
        }
        for (field, value) in [
            ("anchorColPriceWad", &m.anchor_col_price_wad),
            ("anchorLoanPriceWad", &m.anchor_loan_price_wad),
            ("maxSingleBorrow", &m.max_single_borrow),
            ("maxSingleWithdraw", &m.max_single_withdraw),
        ] {
            if let Some(v) = value {
                parse_u128_field(v, field)?;
            }
        }
    }
    for required in 0u16..3 {
        if !seen_market_ids.contains(&required) {
            return Err(CoreError::invalid(format!(
                "indexer state missing required canonical market {required}"
            )));
        }
    }
    if state.epoch_root_hex.len() > 128 || state.epoch_id.len() > 32 {
        return Err(CoreError::invalid("indexer epoch metadata exceeds bounds"));
    }
    if state.market_history.len() > MAX_MARKET_COUNT {
        return Err(CoreError::invalid(format!(
            "indexer market history has unexpected market count {}",
            state.market_history.len()
        )));
    }
    if state.market_history_hourly.len() > MAX_MARKET_COUNT {
        return Err(CoreError::invalid(format!(
            "indexer hourly market history has unexpected market count {}",
            state.market_history_hourly.len()
        )));
    }
    if state
        .market_history
        .keys()
        .chain(state.market_history_hourly.keys())
        .any(|id| *id as usize >= MAX_MARKET_COUNT)
    {
        return Err(CoreError::invalid(
            "indexer market history contains unsupported marketId",
        ));
    }
    for (market_id, points) in &state.market_history {
        validate_history_points(
            *market_id,
            "history",
            points,
            MAX_HISTORY_POINTS_PER_MARKET,
        )?;
    }
    for (market_id, points) in &state.market_history_hourly {
        validate_history_points(
            *market_id,
            "hourly history",
            points,
            MAX_HOURLY_HISTORY_POINTS_PER_MARKET,
        )?;
    }
    if state.history_last_append_sec.len() > MAX_MARKET_COUNT
        || state.history_last_append_sec.len() > state.markets.len()
    {
        return Err(CoreError::invalid(format!(
            "indexer history append anchors exceed configured market bound ({} entries for {} markets)",
            state.history_last_append_sec.len(),
            state.markets.len()
        )));
    }
    for (&market_id, &anchor_sec) in &state.history_last_append_sec {
        if market_id as usize >= MAX_MARKET_COUNT || !seen_market_ids.contains(&market_id) {
            return Err(CoreError::invalid(format!(
                "indexer history append anchor has unsupported/unconfigured marketId {market_id}"
            )));
        }
        if anchor_sec == 0 {
            return Err(CoreError::invalid(format!(
                "market {market_id} history append anchor must be non-zero"
            )));
        }
        let Some(points) = state.market_history.get(&market_id) else {
            return Err(CoreError::invalid(format!(
                "market {market_id} history append anchor has no matching history ring"
            )));
        };
        let Some(last) = points.back() else {
            return Err(CoreError::invalid(format!(
                "market {market_id} history append anchor has empty history ring"
            )));
        };
        if anchor_sec > last.timestamp_sec
            || last.timestamp_sec.saturating_sub(anchor_sec) > HISTORY_DEDUP_WINDOW_SEC
        {
            return Err(CoreError::invalid(format!(
                "market {market_id} history append anchor {anchor_sec} is inconsistent with history ring tail {}",
                last.timestamp_sec
            )));
        }
    }
    Ok(())
}

fn validate_history_points(
    market_id: u16,
    label: &str,
    points: &VecDeque<MarketHistoryPoint>,
    cap: usize,
) -> CoreResult<()> {
    if points.len() > cap {
        return Err(CoreError::invalid(format!(
            "market {market_id} {label} exceeds cap {cap}"
        )));
    }
    let mut prev_ts: Option<u64> = None;
    for point in points {
        if point.timestamp_sec == 0
            || !point.tvl_usd.is_finite()
            || point.tvl_usd < 0.0
            || !point.supply_apr_pct.is_finite()
            || point.supply_apr_pct < 0.0
            || !point.borrow_apr_pct.is_finite()
            || point.borrow_apr_pct < 0.0
            || !point.utilization_pct.is_finite()
            || !(0.0..=100.0).contains(&point.utilization_pct)
        {
            return Err(CoreError::invalid(format!(
                "market {market_id} {label} contains invalid point values"
            )));
        }
        if let Some(prev) = prev_ts {
            if point.timestamp_sec <= prev {
                return Err(CoreError::invalid(format!(
                    "market {market_id} {label} timestamps must be strictly increasing"
                )));
            }
        }
        prev_ts = Some(point.timestamp_sec);
    }
    Ok(())
}

fn parse_u128_field(s: &str, field: &str) -> CoreResult<u128> {
    s.trim()
        .parse::<u128>()
        .map_err(|_| CoreError::invalid(format!("{field}: invalid u128 string")))
}

pub fn derive_indexer_alerts(
    state: &IndexerState,
    now_ts: u64,
    epoch_max_age_sec: u64,
    gas: &[GasAlertSnapshot],
) -> CoreResult<Vec<AlertEvent>> {
    let mut markets = Vec::with_capacity(state.markets.len());
    for m in &state.markets {
        let dynamic_age = if state.epoch_ts > 0 && now_ts >= state.epoch_ts {
            now_ts - state.epoch_ts
        } else {
            m.oracle_age_sec
        };
        let oracle_age = m.oracle_age_sec.max(dynamic_age);
        markets.push(MarketAlertSnapshot {
            market_id: m.market_id as u32,
            name: m.name.clone(),
            paused: m.paused,
            halted_insolvent: m.halted_insolvent,
            bad_debt_socialized: parse_u128_field(&m.bad_debt_socialized, "badDebtSocialized")?,
            cb_triggered: m.cb_utilization_pct >= 100.0,
            cb_utilization_pct: Some(m.cb_utilization_pct),
            quarantined_count: m.quarantined_count,
            quarantine_amount_loan: parse_u128_field(
                &m.quarantine_amount_loan,
                "quarantineAmountLoan",
            )?,
            oracle_age_sec: oracle_age.min(i64::MAX as u64) as i64,
            max_oracle_age_sec: epoch_max_age_sec,
        });
    }
    derive_operational_alerts(&OperationalSnapshot {
        now_ts,
        markets,
        gas: gas.to_vec(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use aegis_core::alerts::AlertKind;

    #[test]
    fn default_state_shape_and_validation() {
        use aegis_core::{compute_health_factor_wad, value_in_wad, WAD};

        let state = create_default_indexer_state(1_700_000_000);
        validate_indexer_state(&state).unwrap();
        assert_eq!(state.markets.len(), 3);
        assert_eq!(state.accounts.len(), 1);
        let (key, account) = state.accounts.iter().next().unwrap();
        assert_eq!(key, &format!("0:{}", "00".repeat(32)));
        assert!(account.address.starts_with("UQ"));
        assert_eq!(state.markets[0].name, "GRAM / USDT");
        assert_eq!(state.markets[0].col_symbol, "TON");
        assert_eq!(state.markets[1].name, "tsTON / USDT");
        assert_eq!(state.markets[2].name, "tsTON / GRAM");
        assert_eq!(state.markets[2].loan_symbol, "TON");
        assert_eq!(account.positions[0].market_name, "GRAM / USDT");
        assert_eq!(account.positions[1].market_name, "tsTON / GRAM");
        // Demo prices: market 0 TON $5 / USDT $1 (LLTV 77%); market 2 tsTON $5.4 / TON $5 (LLTV 94%).
        let p0_col = value_in_wad(1_500_000_000_000, 5 * WAD, 9).unwrap();
        let p0_debt = value_in_wad(4_200_000_000, WAD, 6).unwrap();
        let p0_hf = compute_health_factor_wad(p0_col, p0_debt, 770_000_000_000_000_000).unwrap();
        assert_eq!(account.positions[0].health_factor_wad, p0_hf.to_string());
        let p2_col = value_in_wad(500_000_000_000, 5_400_000_000_000_000_000, 9).unwrap();
        let p2_debt = value_in_wad(420_000_000_000, 5 * WAD, 9).unwrap();
        let p2_hf = compute_health_factor_wad(p2_col, p2_debt, 940_000_000_000_000_000).unwrap();
        assert_eq!(account.positions[1].health_factor_wad, p2_hf.to_string());
        assert_eq!(
            account.positions[1].health_factor,
            aegis_core::env::wad_to_f64(p2_hf)
        );
        let mut bad = state.clone();
        bad.markets.pop();
        assert!(validate_indexer_state(&bad).is_err());
        let mut bad2 = state.clone();
        bad2.markets[0].utilization_pct = f64::NAN;
        assert!(validate_indexer_state(&bad2).is_err());
    }

    #[test]
    fn empty_live_state_has_valid_cold_epoch_root_hex() {
        let state = create_empty_live_indexer_state(1_700_000_000);
        assert_eq!(state.epoch_id, "0");
        assert_eq!(state.epoch_root_hex, "0".repeat(64));
        assert_eq!(state.epoch_root_hex.len(), 64);
        assert!(state.epoch_root_hex.chars().all(|c| c == '0'));
        assert!(state.accounts.is_empty());
        validate_indexer_state(&state).unwrap();
    }

    #[test]
    fn missing_pq_network_id_is_omitted_not_defaulted_to_mainnet() {
        let state = create_default_indexer_state(1_700_000_000);
        let mut account = state.accounts.values().next().unwrap().clone();
        assert_eq!(account.network_id, Some(-239));
        account.network_id = None;
        let json = serde_json::to_value(&account).unwrap();
        assert!(json.get("networkId").is_none());
        let roundtrip: UserAccountRecord = serde_json::from_value(json).unwrap();
        assert_eq!(roundtrip.network_id, None);
    }

    #[test]
    fn derives_operational_alerts_from_state_and_gas() {
        let mut state = create_default_indexer_state(1_700_000_000);
        state.markets[0].cb_utilization_pct = 105.0;
        state.markets[0].bad_debt_socialized = "77".to_string();
        state.markets[0].paused = true;
        state.markets[0].halted_insolvent = true;
        state.markets[0].quarantined_count = 2;
        state.epoch_ts = 1_700_000_000 - 300;
        let gas = vec![GasAlertSnapshot {
            account: "pool-0".to_string(),
            gas_reserve_nano: 100_000_000,
            min_gas_reserve_nano: 500_000_000,
        }];
        let alerts = derive_indexer_alerts(&state, 1_700_000_000, 120, &gas).unwrap();
        let kinds: Vec<AlertKind> = alerts.iter().map(|a| a.kind).collect();
        assert!(kinds.contains(&AlertKind::CircuitBreakerTripped));
        assert!(kinds.contains(&AlertKind::BadDebtSocialized));
        assert!(kinds.contains(&AlertKind::MarketPaused));
        assert!(kinds.contains(&AlertKind::MarketHaltedInsolvent));
        assert!(kinds.contains(&AlertKind::QuarantineActive));
        assert!(kinds.contains(&AlertKind::OracleEpochStale));
        assert!(kinds.contains(&AlertKind::LowTonGasReserve));
        // Stale oracle key uses marketId 0..2.
        assert!(alerts.iter().any(|a| a.key == "oracle-stale:0"));
    }

    #[test]
    fn market_history_records_monotonic_dedup_caps_and_skips_without_prices() {
        let mut state = create_empty_live_indexer_state(1_700_000_000);
        state.markets[0].s_total = "2450000000000".to_string();
        state.markets[0].utilization_pct = 74.29;
        let mut prices = BTreeMap::new();
        prices.insert(0, 0.75);
        prices.insert(1, 1.0);
        prices.insert(2, 0.90);
        // No feed prices -> skip cleanly (never fabricate points/timestamps).
        assert!(!state.record_market_history_snapshot(100, None));
        let empty = BTreeMap::new();
        assert!(!state.record_market_history_snapshot(100, Some(&empty)));
        assert!(state.market_history.is_empty());
        assert!(state.market_history_hourly.is_empty());

        assert!(state.record_market_history_snapshot(1_700_000_000, Some(&prices)));
        let h = state.market_history.get(&0).unwrap();
        assert_eq!(h.len(), 1);
        assert_eq!(h[0].timestamp_sec, 1_700_000_000);
        let hh = state.market_history_hourly.get(&0).unwrap();
        assert_eq!(hh.len(), 1);
        assert_eq!(hh[0].timestamp_sec, 1_700_000_000);

        // Within 2s updates the latest point in place, advancing timestamp
        // monotonically and overwriting its values with the latest snapshot.
        state.markets[0].utilization_pct = 80.0;
        assert!(state.record_market_history_snapshot(1_700_000_002, Some(&prices)));
        let h = state.market_history.get(&0).unwrap();
        assert_eq!(h.len(), 1);
        assert_eq!(h[0].timestamp_sec, 1_700_000_002);
        assert_eq!(h[0].utilization_pct, 80.0);
        // Repeated identical tick at the same timestamp is idempotent.
        assert!(!state.record_market_history_snapshot(1_700_000_002, Some(&prices)));
        assert_eq!(state.market_history[&0][0].timestamp_sec, 1_700_000_002);
        // Earlier timestamp never moves history time backwards.
        assert!(!state.record_market_history_snapshot(1_700_000_001, Some(&prices)));
        assert_eq!(state.market_history[&0][0].timestamp_sec, 1_700_000_002);
        // Beyond 2s appends a real monotonic point.
        assert!(state.record_market_history_snapshot(1_700_000_005, Some(&prices)));
        let h = state.market_history.get(&0).unwrap();
        assert_eq!(h.len(), 2);
        assert!(h[1].timestamp_sec > h[0].timestamp_sec);

        // Bounded cap trims oldest real points while staying strictly monotonic.
        for i in 0..(MAX_HISTORY_POINTS_PER_MARKET + 10) {
            let ts = 1_700_001_000 + (i as u64) * 60;
            state.record_market_history_snapshot(ts, Some(&prices));
        }
        let h = state.market_history.get(&0).unwrap();
        assert_eq!(h.len(), MAX_HISTORY_POINTS_PER_MARKET);
        assert!(h
            .iter()
            .zip(h.iter().skip(1))
            .all(|(a, b)| a.timestamp_sec < b.timestamp_sec));
        assert!(state.market_history.contains_key(&1));
        assert!(state.market_history.contains_key(&2));
        assert!(state.market_history_hourly.contains_key(&1));
        assert!(state.market_history_hourly.contains_key(&2));
        validate_indexer_state(&state).unwrap();
        let mut bad = state.clone();
        bad.market_history
            .get_mut(&0)
            .unwrap()
            .make_contiguous()
            .reverse();
        assert!(validate_indexer_state(&bad).is_err());
        let mut bad_hourly = state.clone();
        bad_hourly
            .market_history_hourly
            .get_mut(&0)
            .unwrap()
            .make_contiguous()
            .reverse();
        assert!(validate_indexer_state(&bad_hourly).is_err());
    }

    #[test]
    fn history_dedup_2s_preserves_fast_poll_points_and_rolls_up_hourly_buckets() {
        let mut state = create_empty_live_indexer_state(1_700_000_000);
        state.markets[0].s_total = "2450000000000".to_string();
        state.markets[0].utilization_pct = 74.29;
        let mut prices = BTreeMap::new();
        prices.insert(0, 0.75);
        prices.insert(1, 1.0);
        prices.insert(2, 0.90);

        // 5s polls (> 2s dedup, previously collapsed by the 15s dedup window)
        // preserve a genuine point per tick.
        let base = 1_700_000_000u64;
        for i in 0..4u64 {
            state.markets[0].utilization_pct = 74.0 + i as f64;
            assert!(state.record_market_history_snapshot(base + i * 5, Some(&prices)));
        }
        let h = state.market_history.get(&0).unwrap();
        assert_eq!(h.len(), 4);
        assert_eq!(
            h.iter().map(|p| p.timestamp_sec).collect::<Vec<_>>(),
            vec![base, base + 5, base + 10, base + 15]
        );

        // Hourly rollup updates the current hour bucket in place and appends a
        // new bucket when crossing an hour boundary.
        let mut state = create_empty_live_indexer_state(1_700_000_000);
        state.markets[0].s_total = "2450000000000".to_string();
        state.markets[0].utilization_pct = 70.0;
        let hour_end = (base / HISTORY_HOUR_SEC + 1) * HISTORY_HOUR_SEC;
        let start = hour_end - 10;
        assert!(state.record_market_history_snapshot(start, Some(&prices)));
        state.markets[0].utilization_pct = 71.5;
        assert!(state.record_market_history_snapshot(start + 5, Some(&prices)));
        let hourly = state.market_history_hourly.get(&0).unwrap();
        assert_eq!(hourly.len(), 1);
        assert_eq!(hourly[0].timestamp_sec, start + 5);
        assert_eq!(hourly[0].utilization_pct, 71.5);
        // High-res ring also preserved both real points (5s apart > 2s).
        assert_eq!(state.market_history[&0].len(), 2);

        state.markets[0].utilization_pct = 73.0;
        assert!(state.record_market_history_snapshot(hour_end, Some(&prices)));
        let hourly = state.market_history_hourly.get(&0).unwrap();
        assert_eq!(hourly.len(), 2);
        assert_eq!(hourly[0].timestamp_sec, start + 5);
        assert_eq!(hourly[1].timestamp_sec, hour_end);
        assert_eq!(hourly[1].utilization_pct, 73.0);
        assert_eq!(state.market_history[&0].len(), 3);
        validate_indexer_state(&state).unwrap();
    }

    #[test]
    fn history_1s_polls_append_anchored_to_last_appended_point() {
        let mut state = create_empty_live_indexer_state(1_700_000_000);
        state.markets[0].s_total = "2450000000000".to_string();
        let mut prices = BTreeMap::new();
        prices.insert(0, 0.75);
        prices.insert(1, 1.0);
        prices.insert(2, 0.90);
        let base = 1_700_000_000u64;
        for i in 0..10u64 {
            state.markets[0].utilization_pct = 70.0 + i as f64;
            assert!(state.record_market_history_snapshot(base + i, Some(&prices)));
        }
        let high = state.market_history.get(&0).unwrap();
        assert_eq!(high.len(), 4, "1s polls must append every ~3s, not stall");
        assert_eq!(
            high.iter().map(|p| p.timestamp_sec).collect::<Vec<_>>(),
            vec![base + 2, base + 5, base + 8, base + 9]
        );
        assert!(high
            .iter()
            .zip(high.iter().skip(1))
            .all(|(a, b)| a.timestamp_sec < b.timestamp_sec));
        // Slide the latest point past the append anchor without appending so
        // persisted anchor and legacy fallback (ring tail) can diverge.
        assert!(state.record_market_history_snapshot(base + 10, Some(&prices)));
        assert_eq!(state.market_history[&0].len(), 4);
        assert_eq!(
            state.market_history[&0].back().unwrap().timestamp_sec,
            base + 10
        );
        assert_eq!(state.history_last_append_sec.get(&0), Some(&(base + 9)));

        // Anchor persists as an optional checkpoint field and round-trips.
        let json = serde_json::to_value(&state).unwrap();
        assert_eq!(
            json.get("historyLastAppendSec")
                .and_then(|v| v.get("0"))
                .and_then(|v| v.as_u64()),
            Some(base + 9)
        );
        let mut roundtrip: IndexerState = serde_json::from_value(json).unwrap();
        assert_eq!(roundtrip.history_last_append_sec.get(&0), Some(&(base + 9)));
        // 3s after the persisted anchor appends a new high-res point.
        assert!(roundtrip.record_market_history_snapshot(base + 12, Some(&prices)));
        assert_eq!(roundtrip.market_history[&0].len(), 5);
        validate_indexer_state(&roundtrip).unwrap();

        // Legacy checkpoints without `historyLastAppendSec` deserialize with
        // an empty anchor map and fall back to the ring's last timestamp.
        let mut legacy = serde_json::to_value(&state).unwrap();
        legacy
            .as_object_mut()
            .unwrap()
            .remove("historyLastAppendSec");
        let mut parsed: IndexerState = serde_json::from_value(legacy).unwrap();
        assert!(parsed.history_last_append_sec.is_empty());
        let last_ts = parsed.market_history[&0].back().unwrap().timestamp_sec;
        assert_eq!(last_ts, base + 10);
        // 2s after the fallback ring tail updates in place instead of appending.
        assert!(parsed.record_market_history_snapshot(base + 12, Some(&prices)));
        assert_eq!(parsed.market_history[&0].len(), 4);
        assert_eq!(
            parsed.market_history[&0].back().unwrap().timestamp_sec,
            base + 12
        );
        validate_indexer_state(&parsed).unwrap();
    }

    #[test]
    fn validate_indexer_state_enforces_account_and_discovery_collection_caps() {
        let state = create_default_indexer_state(1_700_000_000);
        validate_indexer_state(&state).unwrap();
        let key = state.accounts.keys().next().unwrap().clone();
        let base_account = state.accounts.get(&key).unwrap().clone();

        let mut too_many_positions = state.clone();
        too_many_positions
            .accounts
            .get_mut(&key)
            .unwrap()
            .positions = vec![
            base_account.positions[0].clone();
            MAX_POSITIONS_PER_ACCOUNT + 1
        ];
        assert!(validate_indexer_state(&too_many_positions).is_err());

        let mut too_many_slots = state.clone();
        too_many_slots.accounts.get_mut(&key).unwrap().slots =
            vec![base_account.slots[0].clone(); MAX_SLOTS_PER_ACCOUNT + 1];
        assert!(validate_indexer_state(&too_many_slots).is_err());

        let mut too_many_discovery = state.clone();
        too_many_discovery.discovery.positions = vec![
            aegis_core::ton::discovery::DiscoveredPosition {
                market_id: 0,
                position_address: format!("0:{}", "11".repeat(32)),
                pool_address: String::new(),
                owner: None,
                last_seen_lt: 0,
                first_seen_ts: 0,
                last_seen_ts: 0,
            };
            MAX_DISCOVERY_POSITIONS + 1
        ];
        assert!(validate_indexer_state(&too_many_discovery).is_err());
        too_many_discovery.discovery.positions.pop();
        validate_indexer_state(&too_many_discovery).unwrap();
    }

    #[test]
    fn hourly_history_retains_one_year_for_long_lookback_windows() {
        let mut state = create_empty_live_indexer_state(1_700_000_000);
        state.markets[0].s_total = "2450000000000".to_string();
        state.markets[0].utilization_pct = 74.29;
        let mut prices = BTreeMap::new();
        prices.insert(0, 0.75);
        prices.insert(1, 1.0);
        prices.insert(2, 0.90);
        let base = 1_700_000_000 - (1_700_000_000 % HISTORY_HOUR_SEC);
        let total_hours = MAX_HOURLY_HISTORY_POINTS_PER_MARKET + 48;
        for i in 0..total_hours as u64 {
            assert!(state.record_market_history_snapshot(
                base + i * HISTORY_HOUR_SEC,
                Some(&prices)
            ));
        }
        let hourly = state.market_history_hourly.get(&0).unwrap();
        assert_eq!(hourly.len(), MAX_HOURLY_HISTORY_POINTS_PER_MARKET);
        assert_eq!(hourly[0].timestamp_sec, base + 48 * HISTORY_HOUR_SEC);
        assert_eq!(
            hourly.back().unwrap().timestamp_sec,
            base + (total_hours as u64 - 1) * HISTORY_HOUR_SEC
        );
        assert!(hourly
            .iter()
            .zip(hourly.iter().skip(1))
            .all(|(a, b)| a.timestamp_sec < b.timestamp_sec));
        // High-res ring stays bounded and keeps the most recent points.
        let high = state.market_history.get(&0).unwrap();
        assert_eq!(high.len(), MAX_HISTORY_POINTS_PER_MARKET);
        assert_eq!(
            high.back().unwrap().timestamp_sec,
            hourly.back().unwrap().timestamp_sec
        );
        let last = hourly.back().unwrap().timestamp_sec;
        // 7d / 30d / 90d / 1y lookback all retain hourly coverage.
        for window in [7 * 86_400u64, 30 * 86_400, 90 * 86_400, 365 * 86_400] {
            assert!(
                hourly
                    .iter()
                    .any(|p| p.timestamp_sec <= last.saturating_sub(window) + HISTORY_HOUR_SEC),
                "window {window} coverage missing"
            );
        }
        validate_indexer_state(&state).unwrap();
    }

    #[test]
    fn testnet_history_records_when_oracle_age_gt_60_and_skips_bad_prices() {
        let mut state = create_empty_live_indexer_state(1_700_000_000);
        state.markets[0].s_total = "2450000000000".to_string();
        state.markets[0].utilization_pct = 74.29;
        // Manual Testnet epoch pushes can leave oracleAgeSec > 60; real poll
        // ticks must still be recorded.
        state.markets[0].oracle_age_sec = 3_600;
        let mut prices = BTreeMap::new();
        prices.insert(0, 0.75);
        prices.insert(1, 1.0);
        prices.insert(2, 0.90);
        assert!(state.record_market_history_snapshot(1_700_000_000, Some(&prices)));
        assert!(!state.market_history.is_empty());
        let len_before = state.market_history[&0].len();

        // Missing, zero, negative or non-finite prices are skipped only.
        let mut bad_prices = BTreeMap::new();
        bad_prices.insert(0, 0.0);
        bad_prices.insert(1, f64::NAN);
        bad_prices.insert(2, -1.0);
        assert!(!state.record_market_history_snapshot(1_700_000_100, Some(&bad_prices)));
        assert_eq!(state.market_history[&0].len(), len_before);
        let missing_prices = BTreeMap::new();
        assert!(!state.record_market_history_snapshot(1_700_000_200, Some(&missing_prices)));
        assert_eq!(state.market_history[&0].len(), len_before);
    }

    #[test]
    fn market_history_tvl_and_irm_match_tma_compute_market_metrics() {
        // Frontend irmChart.ts/computeMarketMetrics parity values.
        let (s0, b0) = compute_market_irm_aprs(0, 74.29);
        assert!((s0 - 3.63255813).abs() < 1e-6, "{s0}");
        assert!((b0 - 5.433).abs() < 1e-6, "{b0}");
        let (s1, b1) = compute_market_irm_aprs(1, 72.45);
        assert!((s1 - 3.1109916796875).abs() < 1e-6, "{s1}");
        assert!((b1 - 4.77109375).abs() < 1e-6, "{b1}");
        let (s2, b2) = compute_market_irm_aprs(2, 89.42);
        assert!((s2 - 8.898366198858692).abs() < 1e-6, "{s2}");
        assert!((b2 - 10.47495108695652).abs() < 1e-6, "{b2}");
        // Zero borrow: supplier yield is exactly 0.0%; borrow follows c(0)=1/kD.
        for (mid, r_star) in [(0u16, 6.0), (1, 5.5), (2, 10.7)] {
            let (supply, borrow) = compute_market_irm_aprs(mid, 0.0);
            assert_eq!(supply, 0.0);
            assert!((borrow - r_star / 4.0).abs() < 1e-9, "{mid} {borrow}");
        }

        let mut state = create_empty_live_indexer_state(1_700_000_000);
        state.markets[0].s_total = "2450000000000".to_string(); // 2,450,000 USDT (6 dec)
        state.markets[0].utilization_pct = 74.29;
        state.markets[1].s_total = "980000000000".to_string(); // 980,000 USDT (6 dec)
        state.markets[1].utilization_pct = 72.45;
        state.markets[2].s_total = "520000000000000".to_string(); // 520,000 TON (9 dec)
        state.markets[2].utilization_pct = 89.42;
        let mut prices = BTreeMap::new();
        prices.insert(0, 0.7516692655231698f64);
        prices.insert(1, 0.9995601935148535f64);
        prices.insert(2, 0.8975725340249885f64);
        assert!(state.record_market_history_snapshot(1_700_000_000, Some(&prices)));
        let p0 = &state.market_history[&0][0];
        assert!((p0.tvl_usd - 2_448_922.474111391).abs() < 1e-6, "{}", p0.tvl_usd);
        assert!((p0.supply_apr_pct - s0).abs() < 1e-9);
        assert!((p0.borrow_apr_pct - b0).abs() < 1e-9);
        assert_eq!(p0.utilization_pct, 74.29);
        let p1 = &state.market_history[&1][0];
        assert!((p1.tvl_usd - 979_568.9896445564).abs() < 1e-6, "{}", p1.tvl_usd);
        let p2 = &state.market_history[&2][0];
        assert!((p2.tvl_usd - 390_868.0180720483).abs() < 1e-6, "{}", p2.tvl_usd);
        // JSON keys match TMA parseMarketHistoryResponse schema exactly.
        let json = serde_json::to_value(p0).unwrap();
        for key in [
            "timestampSec",
            "tvlUsd",
            "supplyAprPct",
            "borrowAprPct",
            "utilizationPct",
        ] {
            assert!(json.get(key).is_some(), "missing {key}");
        }
    }

    #[test]
    fn market_id_three_is_supported_without_remapping_to_market_two() {
        let mut state = create_empty_live_indexer_state(1_700_000_000);
        assert!(state.ensure_markets_for_ids(&[3]));
        assert_eq!(state.markets.len(), 4);
        validate_indexer_state(&state).unwrap();
        let m3 = state.markets.iter().find(|m| m.market_id == 3).unwrap();
        assert_eq!(m3.market_id, 3);
        assert_eq!(m3.name, "Market 3");
        assert_ne!(m3.name, "tsTON / GRAM");
        // H2: optional market 3 has no explicit risk/feed/decimals config and
        // must fail closed instead of cloning Market 0's TON/USD feed ids.
        let cfg2 = market_config_for_offchain(2).expect("canonical market 2 config");
        assert_eq!(cfg2.market_id, 2);
        assert_eq!(cfg2.loan_feed_id, 0);
        assert!(market_config_for_offchain(3).is_none());
        assert!(market_config_for_offchain(32).is_none());

        // Empty/placeholder telemetry for market 3 remains safe, but history
        // valuation must NEVER use Market 0's feed ids (0/1) for market 3.
        {
            let m3 = state.markets.iter_mut().find(|m| m.market_id == 3).unwrap();
            m3.s_total = "1000000".to_string();
            m3.utilization_pct = 50.0;
        }
        let mut prices = BTreeMap::new();
        prices.insert(0, 1.0);
        prices.insert(1, 1.0);
        prices.insert(2, 1.0);
        assert!(state.record_market_history_snapshot(1_700_000_000, Some(&prices)));
        assert!(!state.market_history.contains_key(&3));
        assert!(!state.market_history_hourly.contains_key(&3));
        assert!(state.market_history.contains_key(&0));
        assert!(state.market_history.contains_key(&1));
        assert!(state.market_history.contains_key(&2));
        validate_indexer_state(&state).unwrap();

        // Duplicate/unsupported/non-canonical-missing states are rejected.
        let mut bad_dup = state.clone();
        bad_dup.markets.push(create_empty_market_telemetry(3));
        assert!(validate_indexer_state(&bad_dup).is_err());
        let mut bad_missing = create_empty_live_indexer_state(1_700_000_000);
        bad_missing.markets.pop();
        assert!(validate_indexer_state(&bad_missing).is_err());
        let mut bad_range = state.clone();
        bad_range.markets.push(create_empty_market_telemetry(32));
        assert!(validate_indexer_state(&bad_range).is_err());
    }

    #[test]
    fn market_id_three_without_explicit_config_is_never_scored_with_market_zero_feeds() {
        // H2 regression: market 3 picks up no risk/feed/decimals config from
        // market 0, so with only feed 0/1 prices available it must not be
        // scored or assigned a TVL/history point.
        let mut state = create_empty_live_indexer_state(1_700_000_000);
        assert!(state.ensure_markets_for_ids(&[3]));
        let m3 = state.markets.iter_mut().find(|m| m.market_id == 3).unwrap();
        m3.s_total = "1000000".to_string();
        m3.utilization_pct = 50.0;
        let mut prices = BTreeMap::new();
        prices.insert(0, 1.0);
        prices.insert(1, 1.0);
        assert!(state.record_market_history_snapshot(1_700_000_000, Some(&prices)));
        assert!(!state.market_history.contains_key(&3));
        assert!(!state.market_history_hourly.contains_key(&3));
        assert!(state.market_history.contains_key(&0));
        assert!(state.market_history.contains_key(&1));
        assert!(state.market_history.contains_key(&2));
        let m3 = state.markets.iter().find(|m| m.market_id == 3).unwrap();
        assert_eq!(m3.tvl_ref_ema_wad, "0");
        validate_indexer_state(&state).unwrap();
    }

    #[test]
    fn checkpoint_without_market_history_deserializes_backward_compatibly() {
        let state = create_empty_live_indexer_state(1_700_000_000);
        let mut value = serde_json::to_value(&state).unwrap();
        value.as_object_mut().unwrap().remove("marketHistory");
        value.as_object_mut().unwrap().remove("marketHistoryHourly");
        let parsed: IndexerState = serde_json::from_value(value).unwrap();
        assert!(parsed.market_history.is_empty());
        assert!(parsed.market_history_hourly.is_empty());
        validate_indexer_state(&parsed).unwrap();

        // Checkpoints predating the hourly tier still load the high-res ring.
        let mut legacy = serde_json::to_value(&state).unwrap();
        legacy.as_object_mut().unwrap().remove("marketHistoryHourly");
        let parsed: IndexerState = serde_json::from_value(legacy).unwrap();
        assert!(parsed.market_history_hourly.is_empty());
        validate_indexer_state(&parsed).unwrap();
    }

    #[test]
    fn validate_indexer_state_enforces_history_append_anchor_bounds() {
        let mut state = create_empty_live_indexer_state(1_700_000_000);
        state.markets[0].s_total = "2450000000000".to_string();
        state.markets[0].utilization_pct = 74.29;
        let mut prices = BTreeMap::new();
        prices.insert(0, 0.75);
        prices.insert(1, 1.0);
        prices.insert(2, 0.90);
        let base = 1_700_000_000u64;
        assert!(state.record_market_history_snapshot(base, Some(&prices)));
        assert!(state.record_market_history_snapshot(base + 2, Some(&prices)));
        assert_eq!(state.history_last_append_sec.get(&0), Some(&base));
        assert_eq!(state.market_history[&0].back().unwrap().timestamp_sec, base + 2);
        // A ring tail slid forward by the 2s dedup window is still valid.
        validate_indexer_state(&state).unwrap();

        let mut zero_anchor = state.clone();
        zero_anchor.history_last_append_sec.insert(0, 0);
        assert!(validate_indexer_state(&zero_anchor).is_err());

        let mut future_anchor = state.clone();
        future_anchor
            .history_last_append_sec
            .insert(0, base + 3);
        assert!(validate_indexer_state(&future_anchor).is_err());

        let mut stale_anchor = state.clone();
        stale_anchor
            .history_last_append_sec
            .insert(0, base.saturating_sub(1));
        assert!(validate_indexer_state(&stale_anchor).is_err());

        let mut orphan_anchor = state.clone();
        orphan_anchor.market_history.remove(&1);
        orphan_anchor
            .history_last_append_sec
            .insert(1, base + 2);
        assert!(validate_indexer_state(&orphan_anchor).is_err());

        let mut unconfigured_key = state.clone();
        unconfigured_key
            .history_last_append_sec
            .insert(3, base + 2);
        assert!(validate_indexer_state(&unconfigured_key).is_err());

        let mut too_many = state.clone();
        for market_id in 4u16..=MAX_MARKET_COUNT as u16 {
            too_many
                .history_last_append_sec
                .insert(market_id, base + 2);
        }
        assert!(validate_indexer_state(&too_many).is_err());

        // Empty anchor map from legacy checkpoints remains valid even without rings.
        let mut legacy = create_empty_live_indexer_state(1_700_000_000);
        legacy.market_history.clear();
        legacy.market_history_hourly.clear();
        validate_indexer_state(&legacy).unwrap();
    }
}
