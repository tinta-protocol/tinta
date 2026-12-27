//! Atomic sentinel checkpoint and incident JSON models.

use std::collections::BTreeMap;

use aegis_core::checkpoint::u128_serde;
use serde::{Deserialize, Serialize};
use serde_json::Value;

pub const SENTINEL_CHECKPOINT_VERSION: u32 = 1;
pub const SENTINEL_INCIDENT_FORMAT: &str = "aegis-sentinel-incident";
pub const SENTINEL_INCIDENT_VERSION: u32 = 1;
pub const MAX_CHECKPOINT_INCIDENTS: usize = 256;
pub const MAX_INCIDENT_MARKERS: usize = 4096;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GovCursor {
    pub last_lt: u64,
    #[serde(default)]
    pub last_hash: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PoolPrevState {
    #[serde(with = "u128_serde")]
    pub s_total: u128,
    #[serde(default, with = "u128_serde")]
    pub s_shares: u128,
    #[serde(with = "u128_serde")]
    pub bad_debt_socialized: u128,
    pub last_epoch_id: u64,
    pub last_epoch_ts: u32,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FeedPrevState {
    pub epoch_id: u64,
    #[serde(with = "u128_serde")]
    pub price_wad: u128,
    pub sample_ts: u32,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct IncidentRef {
    pub incident_id: String,
    pub json_path: String,
    pub boc_path: String,
    pub created_at: u64,
    pub market_id: u16,
    pub target_pool: String,
    pub op_id: u64,
    pub payload_hash_hex: String,
    pub reason_key: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SentinelCheckpointV1 {
    pub version: u32,
    pub tick_count: u64,
    pub last_run_ts: u64,
    #[serde(default)]
    pub gov_cursor: Option<GovCursor>,
    #[serde(default)]
    pub pool_prev: BTreeMap<String, PoolPrevState>,
    #[serde(default)]
    pub feed_prev: BTreeMap<u16, FeedPrevState>,
    #[serde(default)]
    pub incident_markers: BTreeMap<String, u64>,
    #[serde(default)]
    pub incidents: Vec<IncidentRef>,
    #[serde(default)]
    pub alert_cooldowns: BTreeMap<String, u64>,
    #[serde(default = "default_next_pause_op_id")]
    pub next_pause_op_id: u64,
    #[serde(default)]
    pub retired_sunset_pools: Vec<String>,
    /// Persisted healthy tsTON/TON ratio used as the auto-depeg anchor.
    /// `0` means not yet bootstrapped.
    #[serde(default, with = "u128_serde")]
    pub bootstrapped_lst_anchor_wad: u128,
}

fn default_next_pause_op_id() -> u64 {
    1
}

impl Default for SentinelCheckpointV1 {
    fn default() -> Self {
        Self {
            version: SENTINEL_CHECKPOINT_VERSION,
            tick_count: 0,
            last_run_ts: 0,
            gov_cursor: None,
            pool_prev: BTreeMap::new(),
            feed_prev: BTreeMap::new(),
            incident_markers: BTreeMap::new(),
            incidents: Vec::new(),
            alert_cooldowns: BTreeMap::new(),
            next_pause_op_id: 1,
            retired_sunset_pools: Vec::new(),
            bootstrapped_lst_anchor_wad: 0,
        }
    }
}

impl SentinelCheckpointV1 {
    pub fn bound(&mut self) {
        while self.incident_markers.len() > MAX_INCIDENT_MARKERS {
            let oldest = self
                .incident_markers
                .iter()
                .min_by_key(|(_, ts)| **ts)
                .map(|(k, _)| k.clone());
            match oldest {
                Some(k) => {
                    self.incident_markers.remove(&k);
                }
                None => break,
            }
        }
        if self.incidents.len() > MAX_CHECKPOINT_INCIDENTS {
            let excess = self.incidents.len() - MAX_CHECKPOINT_INCIDENTS;
            self.incidents.drain(0..excess);
        }
        if self.retired_sunset_pools.len() > 128 {
            let excess = self.retired_sunset_pools.len() - 128;
            self.retired_sunset_pools.drain(0..excess);
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct IncidentReason {
    pub key: String,
    pub kind: String,
    pub severity: String,
    pub message: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub details: Option<BTreeMap<String, Value>>,
}

/// Incident JSON written atomically (0600) for offline Guardian PQ quorum
/// cosigning. Contains the exact `OP_GOV_INSTANT_PAUSE` payload hash and the
/// unsigned body BOC ready to be completed with quorum WOTS+C-256 signatures.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SentinelIncident {
    pub format: String,
    pub version: u32,
    pub incident_id: String,
    pub created_at: u64,
    pub severity: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub market_id: Option<u16>,
    pub target_pool: String,
    pub op: String,
    pub opcode: u32,
    pub opcode_hex: String,
    pub op_id: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub guardian_timelock: Option<String>,
    pub network_id: i32,
    pub payload_hash_hex: String,
    pub payload_preimage_hex: String,
    pub preimage_boc_base64: String,
    pub unsigned_boc_base64: String,
    pub unsigned_body_boc_base64: String,
    pub cli_sign_hint: String,
    pub reasons: Vec<IncidentReason>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn legacy_checkpoint_without_s_shares_and_bootstrapped_anchor_deserializes_to_zero() {
        let legacy = r#"{
            "version": 1,
            "tickCount": 7,
            "lastRunTs": 1700000000,
            "poolPrev": {
                "0:aaaaaaaa": {
                    "sTotal": "1000000",
                    "badDebtSocialized": "0",
                    "lastEpochId": 12,
                    "lastEpochTs": 1700000000
                }
            }
        }"#;
        let cp: SentinelCheckpointV1 = serde_json::from_str(legacy).unwrap();
        assert_eq!(cp.bootstrapped_lst_anchor_wad, 0);
        let prev = cp.pool_prev.get("0:aaaaaaaa").unwrap();
        assert_eq!(prev.s_total, 1_000_000);
        assert_eq!(prev.s_shares, 0);
        assert_eq!(prev.bad_debt_socialized, 0);
        // New fields serialize as decimal strings and round-trip.
        let json = serde_json::to_value(&cp).unwrap();
        assert_eq!(json["bootstrappedLstAnchorWad"], "0");
        assert_eq!(json["poolPrev"]["0:aaaaaaaa"]["sShares"], "0");
        let parsed: SentinelCheckpointV1 = serde_json::from_value(json).unwrap();
        assert_eq!(parsed, cp);

        // Explicit non-zero values persist and deserialize.
        let mut with_values = cp.clone();
        with_values.bootstrapped_lst_anchor_wad = 1_080_000_000_000_000_000;
        with_values.pool_prev.get_mut("0:aaaaaaaa").unwrap().s_shares = 1_234;
        let json2 = serde_json::to_value(&with_values).unwrap();
        assert_eq!(
            json2["bootstrappedLstAnchorWad"],
            "1080000000000000000"
        );
        let parsed2: SentinelCheckpointV1 = serde_json::from_value(json2).unwrap();
        assert_eq!(parsed2, with_values);
    }
}
