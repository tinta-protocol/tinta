//! Indexer state model, defaults and operational alert derivation.

use std::collections::BTreeMap;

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
        },
        _ => MarketTelemetry {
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
        },
    }
}

/// Clean live startup state: 3 zero-TVL markets, zero accounts, no demo
/// fixtures (SIM-H6). `INDEXER_DEMO_SEED=true` opts into the demo state instead.
pub fn create_empty_live_indexer_state(now_ts: u64) -> IndexerState {
    let markets: Vec<MarketTelemetry> = (0u16..3)
        .map(|market_id| {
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
            m
        })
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
    if state.markets.len() != 3 {
        return Err(CoreError::invalid(format!(
            "indexer state must contain 3 markets, got {}",
            state.markets.len()
        )));
    }
    for (i, m) in state.markets.iter().enumerate() {
        if m.market_id as usize != i {
            return Err(CoreError::invalid(format!(
                "market entry {i} has unexpected marketId {}",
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
    if state.epoch_root_hex.len() > 128 || state.epoch_id.len() > 32 {
        return Err(CoreError::invalid("indexer epoch metadata exceeds bounds"));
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
}
