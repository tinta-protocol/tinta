//! Bounded Tether-style dry-run liquidation policy engine.
//!
//! H-8 hardening: `in_flight` and `last_attempt` maps are bounded by BOTH TTL
//! expiry and max-entry capacity (oldest entries evicted) so memory cannot grow
//! unbounded from attacker-chosen owner addresses. Owner keys are strict
//! Basechain (`wc = 0`) canonical addresses (T-08).

use std::collections::BTreeMap;

use aegis_core::address::{canonicalize_basechain, TonAddress};
use aegis_core::error::{CoreError, CoreResult};
use aegis_core::math::WAD;
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PolicyConfig {
    pub min_margin_usd_wad: u128,
    pub cooldown_sec: u64,
    pub max_global_tx_per_minute: usize,
    pub in_flight_ttl_sec: u64,
    pub last_attempt_ttl_sec: u64,
    pub max_entries: usize,
    /// Explicit operator opt-in for the zombie bad-debt cleanup path
    /// (repay_amount=1, seize_amt=0, min_seize=0, expected_profit=0).
    /// Normal liquidations keep strict profit/min-margin/non-zero-seize guards.
    pub allow_zombie_cleanup: bool,
}

impl Default for PolicyConfig {
    fn default() -> Self {
        Self {
            min_margin_usd_wad: 1_000_000_000_000_000_000, // $1.00
            cooldown_sec: 30,
            max_global_tx_per_minute: 20,
            in_flight_ttl_sec: 180,
            last_attempt_ttl_sec: 3600,
            max_entries: 4096,
            allow_zombie_cleanup: false,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LiquidationCandidate {
    pub market_id: u32,
    pub owner: String,
    pub health_factor_wad: i128,
    pub oracle_age_sec: i64,
    pub max_oracle_age_sec: u64,
    pub relative_spread_wad: u128,
    pub max_relative_spread_wad: u128,
    /// Total outstanding debt assets (loan units).
    pub debt_amt: u128,
    /// Exact loan amount to forward in the TEP-74 liquidation transfer.
    pub repay_amount: u128,
    /// Pre-flight hard cap: `repay_amount` must never exceed this value.
    pub max_debt_repay: u128,
    /// Pre-flight minimum collateral seizure guard encoded into SUBOP_LIQUIDATE.
    pub min_seize: u128,
    pub seize_amt: u128,
    /// H-8 scanner metadata re-checked by `LiveTonBroadcaster` preflight:
    /// `seize_shares <= actual_col_shares` (one-time on-chain seizure cap).
    pub seize_shares: Option<u128>,
    pub actual_col_shares: Option<u128>,
    pub expected_profit_usd_wad: u128,
    pub gas_cost_usd_wad: u128,
    pub market_halted_insolvent: bool,
    /// Explicit zombie 0-asset collateral bad-debt cleanup candidate
    /// (`repay_amount=1, seize_amt=0, min_seize=0, expected_profit=0`).
    pub is_zombie: bool,
    pub now_ts: u64,
    /// Concrete IsolatedPool address for this candidate (distinguishes active
    /// V2 from sunset V1 pools of the same market). `None` preserves legacy
    /// single-pool routing.
    pub pool_address: Option<TonAddress>,
    /// Concrete UserPosition contract address when known. When present, the
    /// live broadcaster re-reads fresh on-chain position/pool/oracle state and
    /// re-runs `scan_position` immediately before signing (AUD2-L8).
    pub position_address: Option<TonAddress>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PolicyDecision {
    pub allow: bool,
    pub reasons: Vec<String>,
    pub net_profit_usd_wad: i128,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyEngineSnapshot {
    #[serde(default)]
    pub last_attempt_by_key: BTreeMap<String, u64>,
    #[serde(default)]
    pub in_flight_keys: BTreeMap<String, u64>,
    #[serde(default)]
    pub recent_tx_timestamps: Vec<u64>,
}

#[derive(Clone, Debug)]
pub struct PolicyEngine {
    cfg: PolicyConfig,
    last_attempt_by_key: BTreeMap<String, u64>,
    in_flight_keys: BTreeMap<String, u64>,
    recent_tx_timestamps: Vec<u64>,
}

/// Strict shape check for the explicit zombie bad-debt cleanup path
/// (W1A F-05 / W1B A1). Never true for a normal liquidation.
pub fn is_valid_zombie_cleanup_candidate(candidate: &LiquidationCandidate) -> bool {
    candidate.is_zombie
        && candidate.debt_amt > 0
        && candidate.repay_amount == 1
        && candidate.max_debt_repay >= 1
        && candidate.min_seize == 0
        && candidate.seize_amt == 0
        && candidate.expected_profit_usd_wad == 0
}

fn sat_i128(v: u128) -> i128 {
    if v > i128::MAX as u128 {
        i128::MAX
    } else {
        v as i128
    }
}

/// Pool-aware canonical dedup key helper (see [`PolicyEngine::key_for`]).
pub fn key_for(
    market_id: u32,
    pool_address: Option<TonAddress>,
    owner: &str,
) -> CoreResult<String> {
    PolicyEngine::key_for(market_id, pool_address, owner)
}

impl PolicyEngine {
    pub fn new(cfg: PolicyConfig) -> CoreResult<Self> {
        if cfg.in_flight_ttl_sec == 0 {
            return Err(CoreError::invalid(
                "PolicyEngine inFlightTtlSec must be >= 1",
            ));
        }
        if cfg.max_global_tx_per_minute == 0 {
            return Err(CoreError::invalid(
                "PolicyEngine maxGlobalTxPerMinute must be >= 1",
            ));
        }
        if cfg.max_entries == 0 {
            return Err(CoreError::invalid("PolicyEngine maxEntries must be >= 1"));
        }
        if cfg.last_attempt_ttl_sec < cfg.cooldown_sec {
            return Err(CoreError::invalid(
                "PolicyEngine lastAttemptTtlSec must be >= cooldownSec",
            ));
        }
        Ok(Self {
            cfg,
            last_attempt_by_key: BTreeMap::new(),
            in_flight_keys: BTreeMap::new(),
            recent_tx_timestamps: Vec::new(),
        })
    }

    pub fn config(&self) -> &PolicyConfig {
        &self.cfg
    }

    pub fn key_for(
        market_id: u32,
        pool_address: Option<TonAddress>,
        owner: &str,
    ) -> CoreResult<String> {
        let canonical = canonicalize_basechain(owner)?;
        match pool_address {
            Some(pool) => Ok(format!(
                "{market_id}:{}:{canonical}",
                pool.to_raw_string()
            )),
            None => Ok(format!("{market_id}:{canonical}")),
        }
    }

    fn prune(&mut self, now: u64) {
        // TTL expiry.
        self.in_flight_keys
            .retain(|_, expires_at| *expires_at > now);
        let attempt_cutoff = self.cfg.last_attempt_ttl_sec;
        self.last_attempt_by_key
            .retain(|_, ts| now.saturating_sub(*ts) < attempt_cutoff);
        let rate_cutoff = now.saturating_sub(60);
        self.recent_tx_timestamps.retain(|ts| *ts > rate_cutoff);

        // Capacity bound: evict oldest entries first.
        while self.in_flight_keys.len() > self.cfg.max_entries {
            let oldest = self
                .in_flight_keys
                .iter()
                .min_by_key(|(_, expires)| **expires)
                .map(|(k, _)| k.clone());
            match oldest {
                Some(k) => {
                    self.in_flight_keys.remove(&k);
                }
                None => break,
            }
        }
        while self.last_attempt_by_key.len() > self.cfg.max_entries {
            let oldest = self
                .last_attempt_by_key
                .iter()
                .min_by_key(|(_, ts)| **ts)
                .map(|(k, _)| k.clone());
            match oldest {
                Some(k) => {
                    self.last_attempt_by_key.remove(&k);
                }
                None => break,
            }
        }
        let max_recent = self
            .cfg
            .max_global_tx_per_minute
            .min(self.cfg.max_entries)
            .max(1);
        if self.recent_tx_timestamps.len() > max_recent {
            let excess = self.recent_tx_timestamps.len() - max_recent;
            self.recent_tx_timestamps.drain(0..excess);
        }
    }

    pub fn evaluate(&mut self, candidate: &LiquidationCandidate, reserve: bool) -> PolicyDecision {
        let mut reasons: Vec<String> = Vec::new();
        let net_profit_usd_wad = if candidate.expected_profit_usd_wad >= candidate.gas_cost_usd_wad
        {
            sat_i128(candidate.expected_profit_usd_wad - candidate.gas_cost_usd_wad)
        } else {
            -sat_i128(candidate.gas_cost_usd_wad - candidate.expected_profit_usd_wad)
        };
        let key = match Self::key_for(
            candidate.market_id,
            candidate.pool_address,
            &candidate.owner,
        ) {
            Ok(k) => k,
            Err(_) => {
                return PolicyDecision {
                    allow: false,
                    reasons: vec!["ERR_INVALID_OWNER".to_string()],
                    net_profit_usd_wad,
                };
            }
        };
        let now = candidate.now_ts;
        self.prune(now);

        if candidate.market_halted_insolvent {
            reasons.push("ERR_MARKET_HALTED_INSOLVENT".to_string());
        }
        if candidate.debt_amt == 0 {
            reasons.push("ERR_ZERO_DEBT".to_string());
        }
        if candidate.health_factor_wad < 0 || candidate.health_factor_wad >= WAD as i128 {
            reasons.push("ERR_HEALTHY_POSITION".to_string());
        }
        if candidate.oracle_age_sec < 0
            || candidate.oracle_age_sec as u64 > candidate.max_oracle_age_sec
        {
            reasons.push("ERR_ORACLE_STALE".to_string());
        }
        if candidate.relative_spread_wad > candidate.max_relative_spread_wad {
            reasons.push("ERR_ORACLE_SPREAD_HIGH".to_string());
        }
        if candidate.repay_amount == 0
            || candidate.max_debt_repay == 0
            || candidate.repay_amount > candidate.max_debt_repay
        {
            reasons.push("ERR_INVALID_REPAY_AMOUNT".to_string());
        }
        if candidate.min_seize > candidate.seize_amt {
            reasons.push("ERR_MIN_SEIZE_EXCEEDS_SEIZE".to_string());
        }
        if candidate.is_zombie {
            if !self.cfg.allow_zombie_cleanup {
                reasons.push("ERR_ZOMBIE_CLEANUP_DISABLED".to_string());
            }
            if !is_valid_zombie_cleanup_candidate(candidate) {
                reasons.push("ERR_INVALID_ZOMBIE_CLEANUP".to_string());
            }
        } else {
            if candidate.seize_amt == 0 {
                reasons.push("ERR_ZERO_SEIZE_VALUE".to_string());
            }
            if candidate.expected_profit_usd_wad
                <= candidate
                    .gas_cost_usd_wad
                    .saturating_add(self.cfg.min_margin_usd_wad)
            {
                reasons.push("ERR_UNPROFITABLE".to_string());
            }
        }
        if self.in_flight_keys.contains_key(&key) {
            reasons.push("ERR_DUPLICATE_IN_FLIGHT".to_string());
        }
        if let Some(&last) = self.last_attempt_by_key.get(&key) {
            if now.saturating_sub(last) < self.cfg.cooldown_sec {
                reasons.push("ERR_COOLDOWN_ACTIVE".to_string());
            }
        }
        if self.recent_tx_timestamps.len() >= self.cfg.max_global_tx_per_minute {
            reasons.push("ERR_GLOBAL_RATE_LIMIT".to_string());
        }

        let allow = reasons.is_empty();
        if allow && reserve {
            let _ = self.record_broadcast_for_pool(
                candidate.market_id,
                candidate.pool_address,
                &candidate.owner,
                now,
            );
        }
        PolicyDecision {
            allow,
            reasons,
            net_profit_usd_wad,
        }
    }

    /// Write-ahead in-flight reservation persisted BEFORE `send_boc` (W1A F-06).
    /// Does not record cooldown/rate-limit slots yet; call `record_broadcast`
    /// once submission is confirmed, or `release_reservation` only on a
    /// definitive pre-broadcast failure.
    pub fn reserve_broadcast_for_pool(
        &mut self,
        market_id: u32,
        pool_address: Option<TonAddress>,
        owner: &str,
        now_ts: u64,
    ) -> CoreResult<()> {
        let key = Self::key_for(market_id, pool_address, owner)?;
        self.prune(now_ts);
        let expires = now_ts.saturating_add(self.cfg.in_flight_ttl_sec);
        self.in_flight_keys.insert(key, expires);
        self.prune(now_ts);
        Ok(())
    }

    pub fn reserve_broadcast(
        &mut self,
        market_id: u32,
        owner: &str,
        now_ts: u64,
    ) -> CoreResult<()> {
        self.reserve_broadcast_for_pool(market_id, None, owner, now_ts)
    }

    /// Releases a write-ahead in-flight reservation after a definitive
    /// pre-broadcast rejection (nothing was signed/sent).
    pub fn release_reservation_for_pool(
        &mut self,
        market_id: u32,
        pool_address: Option<TonAddress>,
        owner: &str,
    ) -> CoreResult<()> {
        let key = Self::key_for(market_id, pool_address, owner)?;
        self.in_flight_keys.remove(&key);
        Ok(())
    }

    pub fn release_reservation(&mut self, market_id: u32, owner: &str) -> CoreResult<()> {
        self.release_reservation_for_pool(market_id, None, owner)
    }

    pub fn record_broadcast_for_pool(
        &mut self,
        market_id: u32,
        pool_address: Option<TonAddress>,
        owner: &str,
        now_ts: u64,
    ) -> CoreResult<()> {
        let key = Self::key_for(market_id, pool_address, owner)?;
        self.prune(now_ts);
        let expires = now_ts.saturating_add(self.cfg.in_flight_ttl_sec);
        self.in_flight_keys.insert(key.clone(), expires);
        self.last_attempt_by_key.insert(key, now_ts);
        self.recent_tx_timestamps.push(now_ts);
        self.prune(now_ts);
        Ok(())
    }

    pub fn record_broadcast(&mut self, market_id: u32, owner: &str, now_ts: u64) -> CoreResult<()> {
        self.record_broadcast_for_pool(market_id, None, owner, now_ts)
    }

    pub fn mark_settled_for_pool(
        &mut self,
        market_id: u32,
        pool_address: Option<TonAddress>,
        owner: &str,
    ) -> CoreResult<()> {
        let key = Self::key_for(market_id, pool_address, owner)?;
        self.in_flight_keys.remove(&key);
        Ok(())
    }

    pub fn mark_settled(&mut self, market_id: u32, owner: &str) -> CoreResult<()> {
        self.mark_settled_for_pool(market_id, None, owner)
    }

    pub fn export_state(&self) -> PolicyEngineSnapshot {
        PolicyEngineSnapshot {
            last_attempt_by_key: self.last_attempt_by_key.clone(),
            in_flight_keys: self.in_flight_keys.clone(),
            recent_tx_timestamps: self.recent_tx_timestamps.clone(),
        }
    }

    pub fn restore_state(&mut self, snapshot: PolicyEngineSnapshot) -> CoreResult<()> {
        self.last_attempt_by_key = snapshot.last_attempt_by_key;
        self.in_flight_keys = snapshot.in_flight_keys;
        self.recent_tx_timestamps = snapshot.recent_tx_timestamps;
        // Bound restored maps by capacity: keep the newest entries.
        let max_entries = self.cfg.max_entries;
        if self.in_flight_keys.len() > max_entries {
            let mut entries: Vec<(String, u64)> = self
                .in_flight_keys
                .iter()
                .map(|(k, v)| (k.clone(), *v))
                .collect();
            entries.sort_by_key(|(_, v)| *v);
            let drop_count = entries.len() - max_entries;
            for (k, _) in entries.into_iter().take(drop_count) {
                self.in_flight_keys.remove(&k);
            }
        }
        if self.last_attempt_by_key.len() > max_entries {
            let mut entries: Vec<(String, u64)> = self
                .last_attempt_by_key
                .iter()
                .map(|(k, v)| (k.clone(), *v))
                .collect();
            entries.sort_by_key(|(_, v)| *v);
            let drop_count = entries.len() - max_entries;
            for (k, _) in entries.into_iter().take(drop_count) {
                self.last_attempt_by_key.remove(&k);
            }
        }
        let max_recent = self
            .cfg
            .max_global_tx_per_minute
            .min(self.cfg.max_entries)
            .max(1);
        if self.recent_tx_timestamps.len() > max_recent {
            let excess = self.recent_tx_timestamps.len() - max_recent;
            self.recent_tx_timestamps.drain(0..excess);
        }
        Ok(())
    }

    pub fn in_flight_len(&self) -> usize {
        self.in_flight_keys.len()
    }

    pub fn last_attempt_len(&self) -> usize {
        self.last_attempt_by_key.len()
    }

    pub fn recent_len(&self) -> usize {
        self.recent_tx_timestamps.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn owner(i: u32) -> String {
        format!("0:{:064x}", i + 1)
    }

    fn candidate(now: u64, owner_addr: &str) -> LiquidationCandidate {
        LiquidationCandidate {
            market_id: 0,
            owner: owner_addr.to_string(),
            health_factor_wad: 900_000_000_000_000_000,
            oracle_age_sec: 10,
            max_oracle_age_sec: 120,
            relative_spread_wad: 10_000_000_000_000_000,
            max_relative_spread_wad: 50_000_000_000_000_000,
            debt_amt: 1_000_000,
            repay_amount: 1_000_000,
            max_debt_repay: 1_000_000,
            min_seize: 0,
            seize_amt: 1_100_000,
            seize_shares: Some(1_090_000),
            actual_col_shares: Some(1_100_000),
            expected_profit_usd_wad: 5_000_000_000_000_000_000,
            gas_cost_usd_wad: 100_000_000_000_000_000,
            market_halted_insolvent: false,
            is_zombie: false,
            now_ts: now,
            pool_address: None,
            position_address: None,
        }
    }

    #[test]
    fn allows_profitable_liquidation_and_enforces_cooldown_and_in_flight() {
        let mut engine = PolicyEngine::new(PolicyConfig::default()).unwrap();
        let c = candidate(1000, &owner(0));
        let d = engine.evaluate(&c, false);
        assert!(d.allow, "{:?}", d.reasons);
        assert_eq!(d.net_profit_usd_wad, 4_900_000_000_000_000_000);
        // Reserve via evaluate(reserve=true)
        let d2 = engine.evaluate(&c, true);
        assert!(d2.allow);
        assert_eq!(engine.in_flight_len(), 1);
        assert_eq!(engine.last_attempt_len(), 1);
        // Same position is blocked both by in-flight and cooldown.
        let d3 = engine.evaluate(&candidate(1001, &owner(0)), false);
        assert!(!d3.allow);
        assert!(d3.reasons.contains(&"ERR_DUPLICATE_IN_FLIGHT".to_string()));
        assert!(d3.reasons.contains(&"ERR_COOLDOWN_ACTIVE".to_string()));
        // Settling removes in-flight but cooldown remains.
        engine.mark_settled(0, &owner(0)).unwrap();
        let d4 = engine.evaluate(&candidate(1010, &owner(0)), false);
        assert!(!d4.allow);
        assert!(d4.reasons.contains(&"ERR_COOLDOWN_ACTIVE".to_string()));
        assert!(!d4.reasons.contains(&"ERR_DUPLICATE_IN_FLIGHT".to_string()));
        // After cooldown allowed again.
        let d5 = engine.evaluate(&candidate(1030, &owner(0)), false);
        assert!(d5.allow, "{:?}", d5.reasons);
    }

    #[test]
    fn rejects_every_policy_failure_reason_and_invalid_owner_t08() {
        let mut engine = PolicyEngine::new(PolicyConfig::default()).unwrap();
        let mut c = candidate(1000, &owner(0));
        c.market_halted_insolvent = true;
        c.debt_amt = 0;
        c.health_factor_wad = 1_000_000_000_000_000_000;
        c.oracle_age_sec = -1;
        c.relative_spread_wad = 60_000_000_000_000_000;
        c.seize_amt = 0;
        c.expected_profit_usd_wad = 1_000_000_000_000_000_000; // == gas + minMargin
        let d = engine.evaluate(&c, false);
        assert!(!d.allow);
        for reason in [
            "ERR_MARKET_HALTED_INSOLVENT",
            "ERR_ZERO_DEBT",
            "ERR_HEALTHY_POSITION",
            "ERR_ORACLE_STALE",
            "ERR_ORACLE_SPREAD_HIGH",
            "ERR_ZERO_SEIZE_VALUE",
            "ERR_UNPROFITABLE",
        ] {
            assert!(d.reasons.contains(&reason.to_string()), "missing {reason}");
        }
        // Masterchain owner rejected (T-08), state untouched.
        let mut mc = candidate(1000, &format!("-1:{:064x}", 1));
        mc.health_factor_wad = 500_000_000_000_000_000;
        let d = engine.evaluate(&mc, true);
        assert!(!d.allow);
        assert_eq!(d.reasons, vec!["ERR_INVALID_OWNER".to_string()]);
        // Malformed owner rejected.
        let bad = candidate(1000, "not-an-address");
        assert_eq!(
            engine.evaluate(&bad, false).reasons,
            vec!["ERR_INVALID_OWNER".to_string()]
        );
        // Friendly form and raw form share the same dedup key.
        let addr = aegis_core::TonAddress::new(0, [0x42u8; 32]);
        let friendly = addr.to_friendly(true, false);
        let raw = addr.to_raw_string();
        let mut c1 = candidate(1000, &friendly);
        c1.health_factor_wad = 500_000_000_000_000_000;
        let mut c2 = c1.clone();
        c2.owner = raw;
        assert!(engine.evaluate(&c1, true).allow);
        let d = engine.evaluate(&c2, false);
        assert!(d.reasons.contains(&"ERR_DUPLICATE_IN_FLIGHT".to_string()));
    }

    #[test]
    fn ttl_expiry_evicts_in_flight_and_last_attempt_entries() {
        let cfg = PolicyConfig {
            cooldown_sec: 15,
            in_flight_ttl_sec: 10,
            last_attempt_ttl_sec: 20,
            max_entries: 100,
            ..PolicyConfig::default()
        };
        let mut engine = PolicyEngine::new(cfg).unwrap();
        let c = candidate(1000, &owner(0));
        let mut healthy = c.clone();
        healthy.health_factor_wad = 500_000_000_000_000_000;
        assert!(engine.evaluate(&healthy, true).allow);
        assert_eq!(engine.in_flight_len(), 1);
        // At t=1010 in-flight expired (expires_at=1010), but cooldown/attempt remains.
        let d = engine.evaluate(&candidate(1010, &owner(0)), false);
        assert!(!d.allow);
        assert!(d.reasons.contains(&"ERR_COOLDOWN_ACTIVE".to_string()));
        assert!(!d.reasons.contains(&"ERR_DUPLICATE_IN_FLIGHT".to_string()));
        // last_attempt_ttl=20: at t=1020 expired, entry pruned and allowed.
        let d = engine.evaluate(&candidate(1020, &owner(0)), false);
        assert!(d.allow, "{:?}", d.reasons);
        assert_eq!(engine.last_attempt_len(), 0); // pruned before evaluation
                                                  // Global rate window expires after 60s.
        let mut engine2 = PolicyEngine::new(PolicyConfig {
            max_global_tx_per_minute: 1,
            cooldown_sec: 0,
            last_attempt_ttl_sec: 0,
            in_flight_ttl_sec: 1,
            max_entries: 10,
            ..PolicyConfig::default()
        })
        .unwrap();
        assert!(engine2.evaluate(&candidate(2000, &owner(1)), true).allow);
        let mut c2 = candidate(2001, &owner(2));
        c2.health_factor_wad = 500_000_000_000_000_000;
        let d = engine2.evaluate(&c2, false);
        assert!(d.reasons.contains(&"ERR_GLOBAL_RATE_LIMIT".to_string()));
        // At 2060 the 2000 timestamp is pruned (ts > now-60 => 2000 > 2000 false).
        let d = engine2.evaluate(&candidate(2060, &owner(2)), false);
        assert!(d.allow, "{:?}", d.reasons);
    }

    #[test]
    fn capacity_evicts_oldest_entries_and_bounds_memory() {
        let cfg = PolicyConfig {
            cooldown_sec: 0,
            in_flight_ttl_sec: 100_000,
            last_attempt_ttl_sec: 100_000,
            max_global_tx_per_minute: 1000,
            max_entries: 3,
            ..PolicyConfig::default()
        };
        let mut engine = PolicyEngine::new(cfg).unwrap();
        for i in 0..20u32 {
            let now = 1000 + i as u64;
            let mut c = candidate(now, &owner(i));
            c.health_factor_wad = 500_000_000_000_000_000;
            let d = engine.evaluate(&c, true);
            assert!(d.allow, "{:?}", d.reasons);
            assert!(engine.in_flight_len() <= 3);
            assert!(engine.last_attempt_len() <= 3);
        }
        assert_eq!(engine.in_flight_len(), 3);
        assert_eq!(engine.last_attempt_len(), 3);
        let snapshot = engine.export_state();
        // Newest keys retained, oldest evicted.
        assert!(snapshot
            .in_flight_keys
            .contains_key(&format!("0:{}", owner(19))));
        assert!(!snapshot
            .in_flight_keys
            .contains_key(&format!("0:{}", owner(0))));
        // Restoring an oversized snapshot is also bounded.
        let mut big = PolicyEngineSnapshot::default();
        for i in 0..100u32 {
            let key = format!("0:{}", owner(i));
            big.in_flight_keys.insert(key.clone(), 1000 + i as u64);
            big.last_attempt_by_key.insert(key, 1000 + i as u64);
            big.recent_tx_timestamps.push(1000 + i as u64);
        }
        engine.restore_state(big).unwrap();
        assert!(engine.in_flight_len() <= 3);
        assert!(engine.last_attempt_len() <= 3);
        assert!(engine.recent_len() <= 3);
        assert!(engine
            .export_state()
            .last_attempt_by_key
            .contains_key(&format!("0:{}", owner(99))));
    }

    #[test]
    fn w1a_f05_zombie_cleanup_path_is_explicit_and_strictly_shaped() {
        let zombie = |now: u64, owner_addr: &str| {
            let mut c = candidate(now, owner_addr);
            c.is_zombie = true;
            c.health_factor_wad = 0;
            c.repay_amount = 1;
            c.max_debt_repay = 1_000_000;
            c.min_seize = 0;
            c.seize_amt = 0;
            c.seize_shares = Some(0);
            c.actual_col_shares = Some(0);
            c.expected_profit_usd_wad = 0;
            c
        };

        // Default flag disabled: explicit zombie cleanup is rejected.
        let mut default_engine = PolicyEngine::new(PolicyConfig::default()).unwrap();
        let d = default_engine.evaluate(&zombie(1000, &owner(0)), false);
        assert!(!d.allow);
        assert!(d
            .reasons
            .contains(&"ERR_ZOMBIE_CLEANUP_DISABLED".to_string()));

        // Opt-in flag allows exact zombie cleanup shape.
        let mut engine = PolicyEngine::new(PolicyConfig {
            allow_zombie_cleanup: true,
            ..PolicyConfig::default()
        })
        .unwrap();
        let d = engine.evaluate(&zombie(1000, &owner(0)), false);
        assert!(d.allow, "{:?}", d.reasons);

        // Non-conforming zombie shapes are rejected even with the flag.
        let mut bad_shape = zombie(1000, &owner(1));
        bad_shape.repay_amount = 2;
        assert!(!engine.evaluate(&bad_shape, false).allow);
        let mut bad_profit = zombie(1000, &owner(2));
        bad_profit.expected_profit_usd_wad = 1;
        assert!(!engine.evaluate(&bad_profit, false).allow);
        let mut bad_seize = zombie(1000, &owner(3));
        bad_seize.seize_amt = 1;
        assert!(!engine.evaluate(&bad_seize, false).allow);
        let mut bad_min_seize = zombie(1000, &owner(4));
        bad_min_seize.min_seize = 1;
        assert!(!engine.evaluate(&bad_min_seize, false).allow);

        // Normal unprofitable liquidation remains strictly rejected even when
        // zombie cleanup is enabled.
        let mut unprofitable = candidate(1000, &owner(5));
        unprofitable.expected_profit_usd_wad = unprofitable.gas_cost_usd_wad;
        let d = engine.evaluate(&unprofitable, false);
        assert!(!d.allow);
        assert!(d.reasons.contains(&"ERR_UNPROFITABLE".to_string()));
        let mut normal_zero_seize = candidate(1000, &owner(6));
        normal_zero_seize.seize_amt = 0;
        let d = engine.evaluate(&normal_zero_seize, false);
        assert!(!d.allow);
        assert!(d.reasons.contains(&"ERR_ZERO_SEIZE_VALUE".to_string()));
    }

    #[test]
    fn pool_aware_keys_isolate_v1_sunset_and_v2_active_pools() {
        let v1 = TonAddress::new(0, [0x11u8; 32]);
        let v2 = TonAddress::new(0, [0x12u8; 32]);
        let owner_addr = owner(0);
        assert_eq!(
            PolicyEngine::key_for(0, Some(v1), &owner_addr).unwrap(),
            format!("0:{}:{owner_addr}", v1.to_raw_string())
        );
        assert_eq!(
            PolicyEngine::key_for(0, None, &owner_addr).unwrap(),
            format!("0:{owner_addr}")
        );
        let mut engine = PolicyEngine::new(PolicyConfig::default()).unwrap();
        let mut c_v1 = candidate(1000, &owner_addr);
        c_v1.pool_address = Some(v1);
        let mut c_v2 = candidate(1000, &owner_addr);
        c_v2.pool_address = Some(v2);
        // Same (market, owner) on V1 and V2 pools are distinct keys: the V2
        // candidate is not blocked by the V1 in-flight reservation/cooldown.
        assert!(engine.evaluate(&c_v1, true).allow);
        let d_v2 = engine.evaluate(&c_v2, true);
        assert!(d_v2.allow, "{:?}", d_v2.reasons);
        assert_eq!(engine.in_flight_len(), 2);
        // Same V1 pool/owner remains in-flight and in cooldown.
        let d_v1 = engine.evaluate(&c_v1, false);
        assert!(d_v1
            .reasons
            .contains(&"ERR_DUPLICATE_IN_FLIGHT".to_string()));
        assert!(d_v1
            .reasons
            .contains(&"ERR_COOLDOWN_ACTIVE".to_string()));
        // Pool-specific settle/release only touch their own key.
        engine
            .mark_settled_for_pool(0, Some(v1), &owner_addr)
            .unwrap();
        assert_eq!(engine.in_flight_len(), 1);
        engine
            .release_reservation_for_pool(0, Some(v2), &owner_addr)
            .unwrap();
        assert_eq!(engine.in_flight_len(), 0);
        // Cooldown recorded for V1 does not leak to V2 (or legacy None key).
        engine
            .record_broadcast_for_pool(0, Some(v1), &owner_addr, 2000)
            .unwrap();
        let mut v2_later = candidate(2001, &owner_addr);
        v2_later.pool_address = Some(v2);
        assert!(engine.evaluate(&v2_later, false).allow);
        let mut v1_later = candidate(2001, &owner_addr);
        v1_later.pool_address = Some(v1);
        assert!(engine
            .evaluate(&v1_later, false)
            .reasons
            .contains(&"ERR_COOLDOWN_ACTIVE".to_string()));
        // Backwards-compatible 2/3-arg methods use the legacy None key.
        let mut legacy = candidate(3000, &owner_addr);
        legacy.pool_address = None;
        assert!(engine.evaluate(&legacy, true).allow);
        let check = engine.evaluate(&legacy, false);
        assert!(check
            .reasons
            .contains(&"ERR_DUPLICATE_IN_FLIGHT".to_string()));
    }

    #[test]
    fn invalid_config_is_rejected() {
        assert!(PolicyEngine::new(PolicyConfig {
            in_flight_ttl_sec: 0,
            ..PolicyConfig::default()
        })
        .is_err());
        assert!(PolicyEngine::new(PolicyConfig {
            max_entries: 0,
            ..PolicyConfig::default()
        })
        .is_err());
        assert!(PolicyEngine::new(PolicyConfig {
            cooldown_sec: 60,
            last_attempt_ttl_sec: 30,
            ..PolicyConfig::default()
        })
        .is_err());
    }
}
