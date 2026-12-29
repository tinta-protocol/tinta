//! Pure, deterministic sentinel invariant and anomaly evaluators. All alert
//! decisions are side-effect free and unit-testable offline.

use std::collections::{BTreeMap, HashMap};

use aegis_core::address::TonAddress;
use aegis_core::error::CoreResult;
use aegis_core::alerts::{AlertEvent, AlertKind, AlertSeverity};
use aegis_core::liquidation::FeedSnapshot;
use aegis_core::math::WAD;
use aegis_core::ton::registry::SecurityGuards;
use aegis_core::ton::stack::{PoolEscrowCounts, PoolOracleState, PoolState};
use aegis_core::u256::mul_div_floor_u128;
use serde_json::json;

use crate::config::{SentinelConfig, DEFAULT_MAX_ORACLE_AGE_SEC};
use crate::state::{FeedPrevState, PoolPrevState};

#[derive(Clone, Debug)]
pub struct PoolObservation {
    pub market_id: u16,
    pub pool_address: TonAddress,
    pub pool_state: PoolState,
    pub oracle_state: PoolOracleState,
    pub escrow: PoolEscrowCounts,
    pub security_guards: SecurityGuards,
    pub has_security_guards: bool,
}

#[derive(Clone, Debug)]
pub struct SentinelFinding {
    pub alert: AlertEvent,
    /// `Some(pool)` for market/pool-specific breaches; `None` for global
    /// breaches (wTON backing, depeg, price jump) that should pause every
    /// monitored pool.
    pub target_pool: Option<TonAddress>,
    pub pause_worthy: bool,
}

/// Degraded-monitoring alert for failed data-source checks (AUD2-M3/M11):
/// never pause-worthy, always Critical so monitoring blind spots page ops.
pub fn monitoring_degraded_finding(
    key_suffix: &str,
    message: String,
    timestamp: u64,
    market_id: Option<u16>,
    target_pool: Option<TonAddress>,
) -> SentinelFinding {
    let mut details = BTreeMap::new();
    details.insert("degraded".to_string(), json!(true));
    if let Some(pool) = &target_pool {
        details.insert("poolAddress".to_string(), json!(pool.to_raw_string()));
    }
    finding(
        format!("monitoring-degraded:{key_suffix}"),
        AlertKind::MonitoringDegraded,
        AlertSeverity::Critical,
        message,
        timestamp,
        market_id,
        details,
        target_pool,
        false,
    )
}

#[allow(clippy::too_many_arguments)]
fn finding(
    key: String,
    kind: AlertKind,
    severity: AlertSeverity,
    message: String,
    timestamp: u64,
    market_id: Option<u16>,
    details: BTreeMap<String, serde_json::Value>,
    target_pool: Option<TonAddress>,
    pause_worthy: bool,
) -> SentinelFinding {
    SentinelFinding {
        alert: AlertEvent {
            key,
            kind,
            severity,
            message,
            timestamp,
            market_id: market_id.map(|m| m as u32),
            details: Some(details),
        },
        target_pool,
        pause_worthy,
    }
}

fn deviation_bps(actual: u128, anchor: u128) -> CoreResult<u128> {
    if anchor == 0 {
        return Err(aegis_core::CoreError::math("anchor price is zero"));
    }
    let diff = actual.abs_diff(anchor);
    mul_div_floor_u128(diff, 10_000, anchor)
}

fn absolute_bps(previous: u128, current: u128) -> CoreResult<u128> {
    if previous == 0 {
        return Ok(0);
    }
    let diff = current.abs_diff(previous);
    mul_div_floor_u128(diff, 10_000, previous)
}

/// Effective bad-debt drop threshold: the stricter of the configured threshold
/// and the pool's on-chain `SecurityGuards.badDebtAutoPauseBps` (when present
/// and non-zero; zero/absent means disabled and falls back to config).
pub fn effective_s_total_drop_bps(cfg: &SentinelConfig, obs: &PoolObservation) -> u16 {
    if obs.has_security_guards && obs.security_guards.bad_debt_auto_pause_bps > 0 {
        obs.security_guards
            .bad_debt_auto_pause_bps
            .min(cfg.max_s_total_drop_bps)
    } else {
        cfg.max_s_total_drop_bps
    }
}

/// Effective price-jump threshold: the strictest non-zero on-chain
/// `SecurityGuards.maxPriceJumpBps` across monitored pools, capped by config.
pub fn effective_price_jump_bps(cfg: &SentinelConfig, observations: &[PoolObservation]) -> u16 {
    let guard = observations
        .iter()
        .filter(|o| o.has_security_guards && o.security_guards.max_price_jump_bps > 0)
        .map(|o| o.security_guards.max_price_jump_bps)
        .min();
    match guard {
        Some(g) => g.min(cfg.max_price_jump_bps),
        None => cfg.max_price_jump_bps,
    }
}

/// Accounting & solvency invariants:
/// `B_total <= S_total + R_reserve`, `utilization <= WAD`, quarantine == 0,
/// bounded stale escrows, `haltedInsolvent`, and sudden `S_total` drops /
/// bad-debt socialization spikes.
pub fn evaluate_pool_accounting(
    obs: &PoolObservation,
    prev: Option<&PoolPrevState>,
    cfg: &SentinelConfig,
    now_ts: u64,
) -> Vec<SentinelFinding> {
    let mut out = Vec::new();
    let pool_raw = obs.pool_address.to_raw_string();
    let market_id = Some(obs.market_id);
    let pool = &obs.pool_state;

    // B_total <= S_total + R_reserve (solvency).
    let coverage = pool.s_total.saturating_add(pool.r_reserve);
    if pool.b_total > coverage {
        let mut details = BTreeMap::new();
        details.insert("poolAddress".to_string(), json!(pool_raw));
        details.insert("bTotal".to_string(), json!(pool.b_total.to_string()));
        details.insert("sTotal".to_string(), json!(pool.s_total.to_string()));
        details.insert("rReserve".to_string(), json!(pool.r_reserve.to_string()));
        details.insert("shortfall".to_string(), json!(pool.b_total - coverage));
        out.push(finding(
            format!("solvency:{pool_raw}"),
            AlertKind::SolvencyBreach,
            AlertSeverity::Critical,
            format!(
                "Market {} insolvency invariant breached: B_total {} > S_total + R_reserve {}",
                obs.market_id,
                pool.b_total,
                coverage
            ),
            now_ts,
            market_id,
            details,
            Some(obs.pool_address),
            true,
        ));
    }

    // utilization = B_total / S_total <= 1 WAD (also catches S_total == 0 with debt).
    let utilization_breach = if pool.s_total == 0 {
        pool.b_total > 0
    } else {
        pool.b_total > pool.s_total
    };
    if utilization_breach {
        let utilization_wad = if pool.s_total == 0 {
            u128::MAX
        } else {
            mul_div_floor_u128(pool.b_total, WAD, pool.s_total).unwrap_or(u128::MAX)
        };
        let mut details = BTreeMap::new();
        details.insert("poolAddress".to_string(), json!(pool_raw));
        details.insert("bTotal".to_string(), json!(pool.b_total.to_string()));
        details.insert("sTotal".to_string(), json!(pool.s_total.to_string()));
        details.insert(
            "utilizationWad".to_string(),
            json!(utilization_wad.to_string()),
        );
        out.push(finding(
            format!("utilization:{pool_raw}"),
            AlertKind::UtilizationBreach,
            AlertSeverity::Critical,
            format!(
                "Market {} utilization exceeds WAD (B_total {} > S_total {})",
                obs.market_id, pool.b_total, pool.s_total
            ),
            now_ts,
            market_id,
            details,
            Some(obs.pool_address),
            true,
        ));
    }

    // quarantine_count == 0 invariant.
    if obs.escrow.quarantine > 0 {
        let mut details = BTreeMap::new();
        details.insert("poolAddress".to_string(), json!(pool_raw));
        details.insert("quarantineCount".to_string(), json!(obs.escrow.quarantine));
        out.push(finding(
            format!("quarantine:{pool_raw}"),
            AlertKind::QuarantineActive,
            AlertSeverity::Warning,
            format!(
                "Market {} has {} quarantined 2PC operation(s); expected quarantine_count == 0",
                obs.market_id, obs.escrow.quarantine
            ),
            now_ts,
            market_id,
            details,
            Some(obs.pool_address),
            false,
        ));
    }

    // Stale escrowIn / escrowOut thresholds.
    if obs.escrow.escrow_in > cfg.max_escrow_in {
        let mut details = BTreeMap::new();
        details.insert("poolAddress".to_string(), json!(pool_raw));
        details.insert("escrowIn".to_string(), json!(obs.escrow.escrow_in));
        details.insert("maxEscrowIn".to_string(), json!(cfg.max_escrow_in));
        out.push(finding(
            format!("escrow-in:{pool_raw}"),
            AlertKind::EscrowStale,
            AlertSeverity::Warning,
            format!(
                "Market {} stale escrowIn {} exceeds threshold {}",
                obs.market_id, obs.escrow.escrow_in, cfg.max_escrow_in
            ),
            now_ts,
            market_id,
            details,
            Some(obs.pool_address),
            false,
        ));
    }
    if obs.escrow.escrow_out > cfg.max_escrow_out {
        let mut details = BTreeMap::new();
        details.insert("poolAddress".to_string(), json!(pool_raw));
        details.insert("escrowOut".to_string(), json!(obs.escrow.escrow_out));
        details.insert("maxEscrowOut".to_string(), json!(cfg.max_escrow_out));
        out.push(finding(
            format!("escrow-out:{pool_raw}"),
            AlertKind::EscrowStale,
            AlertSeverity::Warning,
            format!(
                "Market {} stale escrowOut {} exceeds threshold {}",
                obs.market_id, obs.escrow.escrow_out, cfg.max_escrow_out
            ),
            now_ts,
            market_id,
            details,
            Some(obs.pool_address),
            false,
        ));
    }

    if pool.halted_insolvent {
        let mut details = BTreeMap::new();
        details.insert("poolAddress".to_string(), json!(pool_raw));
        details.insert(
            "badDebtSocialized".to_string(),
            json!(pool.bad_debt_socialized.to_string()),
        );
        out.push(finding(
            format!("halted-insolvent:{pool_raw}"),
            AlertKind::MarketHaltedInsolvent,
            AlertSeverity::Critical,
            format!("Market {} is halted insolvent", obs.market_id),
            now_ts,
            market_id,
            details,
            Some(obs.pool_address),
            true,
        ));
    }

    // Sudden supply share-price drop (bad debt socialization) vs previous
    // checkpoint tick. Share price is `S_total / S_shares`, so ordinary LP
    // withdrawals that burn shares proportionally do not trigger a false
    // positive. Legacy checkpoints without `s_shares` skip this check
    // (`bad_debt_socialized` still catches socialized bad debt).
    if let Some(prev) = prev {
        if prev.s_shares > 0 && pool.s_shares > 0 && prev.s_total > 0 {
            if let (Ok(prev_share_price), Ok(cur_share_price)) = (
                mul_div_floor_u128(prev.s_total, WAD, prev.s_shares),
                mul_div_floor_u128(pool.s_total, WAD, pool.s_shares),
            ) {
                if prev_share_price > 0 && cur_share_price < prev_share_price {
                    let drop_bps = mul_div_floor_u128(
                        prev_share_price - cur_share_price,
                        10_000,
                        prev_share_price,
                    )
                    .unwrap_or(u128::MAX);
                    let threshold = effective_s_total_drop_bps(cfg, obs) as u128;
                    if drop_bps > threshold {
                        let mut details = BTreeMap::new();
                        details.insert("poolAddress".to_string(), json!(pool_raw));
                        details.insert(
                            "previousSharePriceWad".to_string(),
                            json!(prev_share_price.to_string()),
                        );
                        details.insert(
                            "newSharePriceWad".to_string(),
                            json!(cur_share_price.to_string()),
                        );
                        details.insert(
                            "previousSTotal".to_string(),
                            json!(prev.s_total.to_string()),
                        );
                        details.insert("newSTotal".to_string(), json!(pool.s_total.to_string()));
                        details.insert(
                            "previousSShares".to_string(),
                            json!(prev.s_shares.to_string()),
                        );
                        details
                            .insert("newSShares".to_string(), json!(pool.s_shares.to_string()));
                        details.insert("dropBps".to_string(), json!(drop_bps.to_string()));
                        details
                            .insert("thresholdBps".to_string(), json!(threshold.to_string()));
                        out.push(finding(
                            format!("bad-debt-drop:{pool_raw}"),
                            AlertKind::BadDebtDrop,
                            AlertSeverity::Critical,
                            format!(
                                "Market {} sudden supply share-price drop: {} -> {} ({} bps > {} bps threshold; S_total {} -> {}, S_shares {} -> {})",
                                obs.market_id,
                                prev_share_price,
                                cur_share_price,
                                drop_bps,
                                threshold,
                                prev.s_total,
                                pool.s_total,
                                prev.s_shares,
                                pool.s_shares
                            ),
                            now_ts,
                            market_id,
                            details,
                            Some(obs.pool_address),
                            true,
                        ));
                    }
                }
            }
        }
        if pool.bad_debt_socialized > prev.bad_debt_socialized {
            let delta = pool.bad_debt_socialized - prev.bad_debt_socialized;
            let mut details = BTreeMap::new();
            details.insert("poolAddress".to_string(), json!(pool_raw));
            details.insert(
                "previousBadDebtSocialized".to_string(),
                json!(prev.bad_debt_socialized.to_string()),
            );
            details.insert(
                "badDebtSocialized".to_string(),
                json!(pool.bad_debt_socialized.to_string()),
            );
            details.insert("delta".to_string(), json!(delta.to_string()));
            out.push(finding(
                format!("bad-debt:{pool_raw}"),
                AlertKind::BadDebtSocialized,
                AlertSeverity::Critical,
                format!(
                    "Market {} bad debt socialized increased by {} (total {})",
                    obs.market_id, delta, pool.bad_debt_socialized
                ),
                now_ts,
                market_id,
                details,
                Some(obs.pool_address),
                true,
            ));
        }
    } else if pool.bad_debt_socialized > 0 {
        let mut details = BTreeMap::new();
        details.insert("poolAddress".to_string(), json!(pool_raw));
        details.insert(
            "badDebtSocialized".to_string(),
            json!(pool.bad_debt_socialized.to_string()),
        );
        out.push(finding(
            format!("bad-debt:{pool_raw}"),
            AlertKind::BadDebtSocialized,
            AlertSeverity::Critical,
            format!(
                "Market {} has bad debt socialized {}",
                obs.market_id, pool.bad_debt_socialized
            ),
            now_ts,
            market_id,
            details,
            Some(obs.pool_address),
            true,
        ));
    }

    out
}

/// Returns true when a pool is completely empty (zero supply and zero debt):
/// oracle staleness on an empty pool cannot hide user funds and must not page
/// as a Critical incident.
pub fn pool_is_empty(obs: &PoolObservation) -> bool {
    obs.pool_state.s_total == 0 && obs.pool_state.b_total == 0
}

/// True when the latest real on-chain oracle epoch is older than
/// `cfg.max_oracle_age_sec` (e.g. a manual testnet epoch that has not advanced
/// for days). In that frozen-epoch regime price-jump detection rolls on fresh
/// off-chain feed samples instead of comparing against a stale epoch baseline.
pub fn onchain_oracle_epoch_is_stale(
    observations: &[PoolObservation],
    cfg: &SentinelConfig,
    now_ts: u64,
) -> bool {
    let Some(max_epoch) = observations
        .iter()
        .map(|o| o.oracle_state.epoch_id)
        .filter(|id| *id > 0)
        .max()
    else {
        return false;
    };
    let Some(latest_ts) = observations
        .iter()
        .filter(|o| o.oracle_state.epoch_id == max_epoch)
        .map(|o| o.oracle_state.epoch_ts)
        .max()
    else {
        return false;
    };
    if latest_ts == 0 {
        return true;
    }
    now_ts.saturating_sub(latest_ts as u64) > cfg.max_oracle_age_sec
}

/// Oracle epoch staleness for each pool.
pub fn evaluate_oracle_staleness(
    observations: &[PoolObservation],
    cfg: &SentinelConfig,
    now_ts: u64,
) -> Vec<SentinelFinding> {
    let mut out = Vec::new();
    let max_age = cfg.oracle_stale_max_age_sec;
    for obs in observations {
        let pool_raw = obs.pool_address.to_raw_string();
        let oracle = &obs.oracle_state;
        let age_sec = if oracle.epoch_ts == 0 {
            max_age.saturating_add(1)
        } else {
            now_ts.saturating_sub(oracle.epoch_ts as u64)
        };
        let stale = oracle.epoch_ts == 0 || age_sec > max_age;
        if !stale {
            continue;
        }
        let empty_pool = pool_is_empty(obs);
        let downgraded = cfg.allow_stale_oracle || empty_pool;
        let severe = oracle.epoch_ts == 0 || age_sec > max_age.saturating_mul(2);
        let severity = if downgraded {
            AlertSeverity::Warning
        } else if severe {
            AlertSeverity::Critical
        } else {
            AlertSeverity::Warning
        };
        let mut details = BTreeMap::new();
        details.insert("poolAddress".to_string(), json!(pool_raw));
        details.insert("epochId".to_string(), json!(oracle.epoch_id.to_string()));
        details.insert("epochTs".to_string(), json!(oracle.epoch_ts));
        details.insert("oracleAgeSec".to_string(), json!(age_sec));
        details.insert("maxOracleAgeSec".to_string(), json!(max_age));
        details.insert(
            "allowStaleOracle".to_string(),
            json!(cfg.allow_stale_oracle),
        );
        details.insert("emptyPool".to_string(), json!(empty_pool));
        out.push(finding(
            format!("oracle-stale:{pool_raw}"),
            AlertKind::OracleEpochStale,
            severity,
            format!(
                "Market {} oracle epoch {} is stale (age {}s, max {}s){}",
                obs.market_id,
                oracle.epoch_id,
                age_sec,
                max_age,
                if downgraded {
                    " — downgraded (SENTINEL_ALLOW_STALE_ORACLE or empty pool)"
                } else {
                    ""
                }
            ),
            now_ts,
            Some(obs.market_id),
            details,
            Some(obs.pool_address),
            false,
        ));
    }
    out
}

/// Conservative sanity bounds for a healthy tsTON/TON LST exchange rate used
/// when auto-bootstrapping the depeg anchor. A ratio outside this range is
/// treated as already-depegged (rejected, never silently pinned).
pub const LST_ANCHOR_SANITY_MIN_WAD: u128 = 950_000_000_000_000_000; // 0.95
pub const LST_ANCHOR_SANITY_MAX_WAD: u128 = 1_250_000_000_000_000_000; // 1.25

/// Unbounded tsTON/TON ratio `tsTON * WAD / TON` when both canonical feeds
/// are present and non-zero.
pub fn compute_raw_lst_ratio(feeds: &[FeedSnapshot]) -> Option<u128> {
    let ton = feeds.iter().find(|f| f.feed_id == 0)?.price_wad;
    let tston = feeds.iter().find(|f| f.feed_id == 2)?.price_wad;
    if ton == 0 || tston == 0 {
        return None;
    }
    mul_div_floor_u128(tston, WAD, ton).ok()
}

/// Returns the tsTON/TON ratio `tsTON * WAD / TON` when both canonical feeds
/// are present and the ratio lies within the conservative bootstrap sanity
/// bounds `[0.95, 1.25]`.
pub fn compute_healthy_lst_ratio(feeds: &[FeedSnapshot]) -> Option<u128> {
    compute_raw_lst_ratio(feeds).filter(|r| {
        *r >= LST_ANCHOR_SANITY_MIN_WAD && *r <= LST_ANCHOR_SANITY_MAX_WAD
    })
}

/// One-time Info notice emitted when the auto LST anchor is successfully
/// bootstrapped from a healthy observed ratio.
pub fn lst_anchor_bootstrapped_finding(
    ratio_wad: u128,
    source: &str,
    now_ts: u64,
) -> SentinelFinding {
    let mut details = BTreeMap::new();
    details.insert("ratioWad".to_string(), json!(ratio_wad.to_string()));
    details.insert("source".to_string(), json!(source));
    details.insert(
        "sanityMinWad".to_string(),
        json!(LST_ANCHOR_SANITY_MIN_WAD.to_string()),
    );
    details.insert(
        "sanityMaxWad".to_string(),
        json!(LST_ANCHOR_SANITY_MAX_WAD.to_string()),
    );
    finding(
        "lst-anchor-bootstrapped".to_string(),
        AlertKind::MonitoringDegraded,
        AlertSeverity::Info,
        format!(
            "Auto tsTON/TON LST anchor bootstrapped from {} at ratio {} WAD (sanity bounds [{}, {}]); anchor is pinned until operator override",
            source, ratio_wad, LST_ANCHOR_SANITY_MIN_WAD, LST_ANCHOR_SANITY_MAX_WAD
        ),
        now_ts,
        None,
        details,
        None,
        false,
    )
}

/// Warning emitted when the initial auto LST anchor ratio lies outside the
/// conservative healthy bounds and is therefore rejected instead of pinned.
pub fn lst_anchor_bootstrap_rejected_finding(
    observed_ratio_wad: Option<u128>,
    message: String,
    now_ts: u64,
) -> SentinelFinding {
    let mut details = BTreeMap::new();
    if let Some(ratio) = observed_ratio_wad {
        details.insert("observedRatioWad".to_string(), json!(ratio.to_string()));
    }
    details.insert(
        "sanityMinWad".to_string(),
        json!(LST_ANCHOR_SANITY_MIN_WAD.to_string()),
    );
    details.insert(
        "sanityMaxWad".to_string(),
        json!(LST_ANCHOR_SANITY_MAX_WAD.to_string()),
    );
    finding(
        "lst-anchor-bootstrap-rejected".to_string(),
        AlertKind::MonitoringDegraded,
        AlertSeverity::Warning,
        message,
        now_ts,
        None,
        details,
        None,
        false,
    )
}

/// Raw Market 2 `SecurityGuards` anchor ratio
/// (`anchor_col_price_wad / anchor_loan_price_wad`) before sanity filtering,
/// when present and both prices are non-zero.
pub fn compute_guarded_lst_anchor_raw(observations: &[PoolObservation]) -> Option<u128> {
    observations
        .iter()
        .find(|o| {
            o.market_id == 2
                && o.has_security_guards
                && o.security_guards.anchor_col_price_wad > 0
                && o.security_guards.anchor_loan_price_wad > 0
        })
        .and_then(|o| {
            mul_div_floor_u128(
                o.security_guards.anchor_col_price_wad,
                WAD,
                o.security_guards.anchor_loan_price_wad,
            )
            .ok()
        })
}

/// Resolves the active Market 2 `SecurityGuards` anchor ratio
/// (`anchor_col_price_wad / anchor_loan_price_wad`) when present and valid.
pub fn resolve_guarded_lst_anchor(observations: &[PoolObservation]) -> Option<u128> {
    compute_guarded_lst_anchor_raw(observations).filter(|v| {
        *v >= LST_ANCHOR_SANITY_MIN_WAD && *v <= LST_ANCHOR_SANITY_MAX_WAD
    })
}

/// Shared feed freshness/skew predicate (W1A F-14 / W3A-D2): a feed sample is
/// usable only when its age is `<= max_oracle_age_sec` and it is not more than
/// 60s ahead of `now_ts`.
pub fn feed_sample_is_fresh(feed: &FeedSnapshot, max_oracle_age_sec: u64, now_ts: u64) -> bool {
    let sample_ts = feed.sample_ts as u64;
    let age = now_ts.saturating_sub(sample_ts);
    let future_skew = sample_ts > now_ts.saturating_add(60);
    age <= max_oracle_age_sec && !future_skew
}

/// Oracle depeg (tsTON/TON LST > max_lst_depeg_bps, USDT/USD > max_stable_depeg_bps)
/// and epoch-to-epoch sudden price-jump detection (Moonwell-class anomaly).
pub fn evaluate_price_anomalies(
    feeds: &[FeedSnapshot],
    prev_feeds: &BTreeMap<u16, FeedPrevState>,
    current_epoch_id: Option<u64>,
    cfg: &SentinelConfig,
    observations: &[PoolObservation],
    bootstrapped_lst_anchor_wad: u128,
    now_ts: u64,
) -> Vec<SentinelFinding> {
    let mut out = Vec::new();
    let mut by_id: HashMap<u16, &FeedSnapshot> = HashMap::new();
    // W1A F-14: enforce feed sample_ts freshness/skew before evaluating any
    // depeg or epoch price-jump anomaly; stale feeds emit a degraded alert and
    // are skipped rather than driving false/missed anomaly decisions.
    for f in feeds {
        let sample_ts = f.sample_ts as u64;
        let age = now_ts.saturating_sub(sample_ts);
        if !feed_sample_is_fresh(f, cfg.max_oracle_age_sec, now_ts) {
            out.push(monitoring_degraded_finding(
                &format!("price-feed-stale:{}", f.feed_id),
                format!(
                    "Feed {} sample timestamp {} is stale/skewed at now {} (age {}s > max {}s or futureSkew > 60s); price anomaly checks skipped",
                    f.feed_id, f.sample_ts, now_ts, age, cfg.max_oracle_age_sec
                ),
                now_ts,
                None,
                None,
            ));
        } else {
            by_id.insert(f.feed_id, f);
        }
    }

    // SENT-11: zero/missing canonical feed prices must never be turned into
    // fake 10,000 bps LST/stable depegs or pause-all incidents. Emit a single
    // critical monitoring-degraded finding instead.
    let ton_feed = by_id.get(&0).copied();
    let tston_feed = by_id.get(&2).copied();
    let usdt_feed = by_id.get(&1).copied();
    let mut feed_issues: Vec<String> = Vec::new();
    if ton_feed.map(|f| f.price_wad == 0).unwrap_or(true) {
        feed_issues.push("TON/USD feed 0 is missing or zero".to_string());
    }
    if tston_feed.map(|f| f.price_wad == 0).unwrap_or(true) {
        feed_issues.push("tsTON/USD feed 2 is missing or zero".to_string());
    }
    if usdt_feed.map(|f| f.price_wad == 0).unwrap_or(true) {
        feed_issues.push("USDT/USD feed 1 is missing or zero".to_string());
    }
    if !feed_issues.is_empty() {
        let mut details = BTreeMap::new();
        details.insert("issues".to_string(), json!(feed_issues));
        details.insert("tonPresent".to_string(), json!(ton_feed.is_some()));
        details.insert("usdtPresent".to_string(), json!(usdt_feed.is_some()));
        details.insert("tstonPresent".to_string(), json!(tston_feed.is_some()));
        details.insert(
            "tonPriceWad".to_string(),
            json!(ton_feed.map(|f| f.price_wad.to_string())),
        );
        details.insert(
            "usdtPriceWad".to_string(),
            json!(usdt_feed.map(|f| f.price_wad.to_string())),
        );
        details.insert(
            "tstonPriceWad".to_string(),
            json!(tston_feed.map(|f| f.price_wad.to_string())),
        );
        out.push(finding(
            "monitoring-degraded:price-feed".to_string(),
            AlertKind::MonitoringDegraded,
            AlertSeverity::Critical,
            format!(
                "Price feed anomaly checks degraded: {}; skipping affected depeg/anomaly calculations",
                feed_issues.join("; ")
            ),
            now_ts,
            None,
            details,
            None,
            false,
        ));
    }

    // Stable depeg: USDT/USD (feed 1) vs anchor (default 1.0 WAD).
    if let Some(usdt) = usdt_feed.filter(|f| f.price_wad > 0) {
        if let Ok(dev_bps) = deviation_bps(usdt.price_wad, cfg.stable_anchor_wad) {
            if dev_bps > cfg.max_stable_depeg_bps as u128 {
                let mut details = BTreeMap::new();
                details.insert("feedId".to_string(), json!(1));
                details.insert("priceWad".to_string(), json!(usdt.price_wad.to_string()));
                details.insert(
                    "anchorWad".to_string(),
                    json!(cfg.stable_anchor_wad.to_string()),
                );
                details.insert("deviationBps".to_string(), json!(dev_bps.to_string()));
                details.insert(
                    "thresholdBps".to_string(),
                    json!(cfg.max_stable_depeg_bps),
                );
                out.push(finding(
                    "stable-depeg:usdt-usd".to_string(),
                    AlertKind::StableDepeg,
                    AlertSeverity::Critical,
                    format!(
                        "USDT/USD stable depeg: deviation {} bps > {} bps threshold",
                        dev_bps, cfg.max_stable_depeg_bps
                    ),
                    now_ts,
                    None,
                    details,
                    None,
                    true,
                ));
            }
        }
    }

    // LST depeg: tsTON/TON ratio (feed 2 / feed 0) vs anchor.
    // Priority:
    // 1. Explicit operator TSTON_TON_ANCHOR (!cfg.lst_anchor_auto) — never overridden
    //    by sliding on-chain SecurityGuards anchors (F-13).
    // 2. Auto mode: already-pinned bootstrapped_lst_anchor_wad within [0.90, 1.50]
    //    (immutable across ticks so creeping depegs accumulate against it).
    // 3. Initial bootstrap only (when persisted anchor is 0 / out of sanity bounds):
    //    Market 2 SecurityGuards anchor ratio > current healthy feed ratio > fallback.
    let sanity_min = LST_ANCHOR_SANITY_MIN_WAD;
    let sanity_max = LST_ANCHOR_SANITY_MAX_WAD;
    let lst_anchor = if !cfg.lst_anchor_auto {
        cfg.lst_anchor_ratio_wad
    } else {
        let ratio_from = |ton: u128, tston: u128| -> Option<u128> {
            if ton == 0 || tston == 0 {
                return None;
            }
            mul_div_floor_u128(tston, WAD, ton)
                .ok()
                .filter(|r| *r >= sanity_min && *r <= sanity_max)
        };
        let from_persisted =
            if bootstrapped_lst_anchor_wad >= sanity_min && bootstrapped_lst_anchor_wad <= sanity_max
            {
                Some(bootstrapped_lst_anchor_wad)
            } else {
                None
            };
        let guarded_anchor = resolve_guarded_lst_anchor(observations);
        let from_current = match (by_id.get(&0), by_id.get(&2)) {
            (Some(ton), Some(tston)) => ratio_from(ton.price_wad, tston.price_wad),
            _ => None,
        };
        from_persisted
            .or(guarded_anchor)
            .or(from_current)
            .unwrap_or(cfg.lst_anchor_ratio_wad)
    };
    if let (Some(ton), Some(tston)) = (
        ton_feed.filter(|f| f.price_wad > 0),
        tston_feed.filter(|f| f.price_wad > 0),
    ) {
        if let Ok(ratio) = mul_div_floor_u128(tston.price_wad, WAD, ton.price_wad) {
            if let Ok(dev_bps) = deviation_bps(ratio, lst_anchor) {
                if dev_bps > cfg.max_lst_depeg_bps as u128 {
                    let mut details = BTreeMap::new();
                    details.insert("tonPriceWad".to_string(), json!(ton.price_wad.to_string()));
                    details.insert(
                        "tstonPriceWad".to_string(),
                        json!(tston.price_wad.to_string()),
                    );
                    details.insert("ratioWad".to_string(), json!(ratio.to_string()));
                    details.insert(
                        "anchorRatioWad".to_string(),
                        json!(lst_anchor.to_string()),
                    );
                    details.insert("deviationBps".to_string(), json!(dev_bps.to_string()));
                    details.insert("thresholdBps".to_string(), json!(cfg.max_lst_depeg_bps));
                    out.push(finding(
                        "lst-depeg:tston-ton".to_string(),
                        AlertKind::LstDepeg,
                        AlertSeverity::Critical,
                        format!(
                            "tsTON/TON LST depeg: ratio {} deviates {} bps from anchor {} (> {} bps)",
                            ratio, dev_bps, lst_anchor, cfg.max_lst_depeg_bps
                        ),
                        now_ts,
                        None,
                        details,
                        None,
                        true,
                    ));
                }
            }
        }
    }

    // Sudden epoch-to-epoch price jumps across all feeds.
    // SENT-04: when the on-chain epoch itself is stale for longer than
    // max_oracle_age_sec (manual testnet epochs), do NOT anchor jumps to a
    // days-old epoch baseline; roll on fresh off-chain sample timestamps.
    let jump_threshold = effective_price_jump_bps(cfg, observations) as u128;
    let stale_onchain_epoch = onchain_oracle_epoch_is_stale(observations, cfg, now_ts);
    let real_epoch = current_epoch_id
        .filter(|e| *e > 0)
        .filter(|_| !stale_onchain_epoch);
    let mut ordered: Vec<&FeedSnapshot> = by_id.values().copied().collect();
    ordered.sort_by_key(|f| f.feed_id);
    for feed in ordered {
        let Some(prev) = prev_feeds.get(&feed.feed_id) else {
            continue;
        };
        if prev.price_wad == 0 || feed.price_wad == 0 {
            continue;
        }
        // W3A-D1: keep real on-chain epoch markers and fallback sample_ts
        // markers in separate domains. Only compare prices when both sides are
        // in the same domain and the marker strictly advances; a fallback ->
        // real transition must never emit a false jump, and a frozen/older
        // real baseline must not emit repeated jumps.
        let (current_marker, current_is_real) = match real_epoch {
            Some(epoch) => (epoch, true),
            None => (feed.sample_ts as u64, false),
        };
        let prev_is_real = prev.is_real_epoch_marker();
        let epoch_advanced = match (prev_is_real, current_is_real) {
            (true, true) | (false, false) => current_marker > prev.epoch_id,
            _ => false,
        };
        if !epoch_advanced {
            continue;
        }
        let Ok(jump_bps) = absolute_bps(prev.price_wad, feed.price_wad) else {
            continue;
        };
        if jump_bps > jump_threshold {
            let mut details = BTreeMap::new();
            details.insert("feedId".to_string(), json!(feed.feed_id));
            details.insert(
                "previousPriceWad".to_string(),
                json!(prev.price_wad.to_string()),
            );
            details.insert("priceWad".to_string(), json!(feed.price_wad.to_string()));
            details.insert("jumpBps".to_string(), json!(jump_bps.to_string()));
            details.insert("thresholdBps".to_string(), json!(jump_threshold.to_string()));
            details.insert(
                "currentEpochId".to_string(),
                json!(current_epoch_id.map(|e| e.to_string())),
            );
            details.insert("previousEpochId".to_string(), json!(prev.epoch_id.to_string()));
            out.push(finding(
                format!("price-jump:feed-{}", feed.feed_id),
                AlertKind::PriceJump,
                AlertSeverity::Critical,
                format!(
                    "Feed {} sudden epoch price jump: {} -> {} ({} bps > {} bps threshold)",
                    feed.feed_id, prev.price_wad, feed.price_wad, jump_bps, jump_threshold
                ),
                now_ts,
                None,
                details,
                None,
                true,
            ));
        }
    }

    out
}

/// 1:1 wTON backing: `get_address_balance(wton_master) >= totalSupply + min_wton_reserve`.
pub fn evaluate_wton_backing(
    master: &TonAddress,
    total_supply: u128,
    backing_balance: u128,
    min_wton_reserve: u128,
    now_ts: u64,
) -> Option<SentinelFinding> {
    // SENT-12: an initialized but empty wTON jetton (total_supply == 0) with
    // zero backing balance is healthy, not a Critical reserve deficit.
    if total_supply == 0 && backing_balance == 0 {
        return None;
    }
    let required = total_supply.saturating_add(min_wton_reserve);
    if backing_balance >= required {
        return None;
    }
    let mut details = BTreeMap::new();
    details.insert("wtonMaster".to_string(), json!(master.to_raw_string()));
    details.insert("totalSupply".to_string(), json!(total_supply.to_string()));
    details.insert(
        "minWtonReserve".to_string(),
        json!(min_wton_reserve.to_string()),
    );
    details.insert(
        "backingBalance".to_string(),
        json!(backing_balance.to_string()),
    );
    details.insert("requiredBacking".to_string(), json!(required.to_string()));
    details.insert(
        "deficit".to_string(),
        json!(required.saturating_sub(backing_balance).to_string()),
    );
    Some(finding(
        format!("wton-backing:{}", master.to_raw_string()),
        AlertKind::WtonBackingDeficit,
        AlertSeverity::Critical,
        format!(
            "wTON 1:1 backing deficit: balance {} < totalSupply {} + minReserve {} (required {})",
            backing_balance, total_supply, min_wton_reserve, required
        ),
        now_ts,
        None,
        details,
        None,
        true,
    ))
}

/// Updates feed price history in place, keyed by feed id, preserving the
/// previous epoch price for the next epoch-to-epoch comparison.
///
/// Backwards-compatible wrapper using the default freshness threshold; daemons
/// should call [`update_feed_prev_with_max_age`] with their configured
/// `max_oracle_age_sec` (W3A-D2).
pub fn update_feed_prev(
    prev_feeds: &mut BTreeMap<u16, FeedPrevState>,
    feeds: &[FeedSnapshot],
    current_epoch_id: Option<u64>,
    now_ts: u64,
) {
    update_feed_prev_with_max_age(
        prev_feeds,
        feeds,
        current_epoch_id,
        DEFAULT_MAX_ORACLE_AGE_SEC,
        now_ts,
    );
}

/// Updates feed baseline state only for fresh, non-future-skewed feeds
/// (W3A-D2) while keeping real on-chain epoch markers and fallback sample
/// timestamps in strictly separate domains (W3A-D1).
pub fn update_feed_prev_with_max_age(
    prev_feeds: &mut BTreeMap<u16, FeedPrevState>,
    feeds: &[FeedSnapshot],
    current_epoch_id: Option<u64>,
    max_oracle_age_sec: u64,
    now_ts: u64,
) {
    update_feed_prev_with_epoch_policy(
        prev_feeds,
        feeds,
        current_epoch_id,
        max_oracle_age_sec,
        now_ts,
        false,
    );
}

/// Like [`update_feed_prev_with_max_age`], but when `rolling_offchain_baseline`
/// is true (stale/frozen on-chain epoch, SENT-04) it stores/advances the
/// baseline in the fresh off-chain `sample_ts` domain every tick, replacing
/// any prior real-epoch marker so no days-old price is ever compared against
/// the next epoch.
pub fn update_feed_prev_with_epoch_policy(
    prev_feeds: &mut BTreeMap<u16, FeedPrevState>,
    feeds: &[FeedSnapshot],
    current_epoch_id: Option<u64>,
    max_oracle_age_sec: u64,
    now_ts: u64,
    rolling_offchain_baseline: bool,
) {
    let real_epoch = current_epoch_id
        .filter(|e| *e > 0)
        .filter(|_| !rolling_offchain_baseline);
    for feed in feeds {
        // W3A-D2: stale/future-skewed feeds must never poison the persisted
        // baseline/marker; reuse the exact anomaly freshness predicate.
        if !feed_sample_is_fresh(feed, max_oracle_age_sec, now_ts) {
            continue;
        }
        let (epoch_marker, epoch_is_real) = match real_epoch {
            Some(epoch) => (epoch, true),
            None => (feed.sample_ts as u64, false),
        };
        // W1A F-04 / W3A-D1: only advance the persisted baseline when the
        // marker actually advances within its own domain; a real on-chain
        // epoch cleanly replaces any fallback/legacy timestamp baseline even
        // when its numeric id is smaller, and same-epoch (or older) ticks must
        // never overwrite the prior-epoch price baseline.
        if let Some(prev) = prev_feeds.get(&feed.feed_id) {
            let prev_is_real = prev.is_real_epoch_marker();
            if rolling_offchain_baseline {
                // Rolling baseline: replace real/legacy markers and advance on
                // strictly newer off-chain samples.
                if !prev_is_real && epoch_marker <= prev.epoch_id {
                    continue;
                }
                if prev_is_real && prev.sample_ts == feed.sample_ts {
                    continue;
                }
            } else {
                match (prev_is_real, epoch_is_real) {
                    (true, true) if epoch_marker <= prev.epoch_id => continue,
                    (false, true) => {}
                    (true, false) => continue,
                    (false, false) if epoch_marker <= prev.epoch_id => continue,
                    _ => {}
                }
            }
        }
        prev_feeds.insert(
            feed.feed_id,
            FeedPrevState {
                epoch_id: epoch_marker,
                epoch_is_real,
                price_wad: feed.price_wad,
                sample_ts: feed.sample_ts,
            },
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{default_test_config, DEFAULT_PRICE_JUMP_BPS};
    use aegis_core::u256::U256;
    use tempfile::tempdir;

    fn addr(byte: u8) -> TonAddress {
        TonAddress::new(0, [byte; 32])
    }

    fn base_pool() -> PoolState {
        PoolState {
            market_id: 0,
            paused: false,
            halted_insolvent: false,
            s_total: 1_000_000,
            s_shares: 1_000_000,
            b_total: 500_000,
            b_shares: 500_000,
            r_reserve: 100_000,
            bad_debt_socialized: 0,
            c_total: 2_000_000,
            c_shares: 2_000_000,
            accounted_l_extra: 0,
            accounted_c_extra: 0,
        }
    }

    fn obs(market_id: u16, byte: u8) -> PoolObservation {
        PoolObservation {
            market_id,
            pool_address: addr(byte),
            pool_state: PoolState {
                market_id,
                ..base_pool()
            },
            oracle_state: PoolOracleState {
                epoch_id: 100,
                epoch_ts: 1_700_000_000,
                epoch_price_root: U256::from_u64(1),
            },
            escrow: PoolEscrowCounts {
                escrow_in: 0,
                escrow_out: 0,
                escrow_liq: 0,
                quarantine: 0,
                processed: 0,
            },
            security_guards: SecurityGuards::default(),
            has_security_guards: false,
        }
    }

    fn feed(id: u16, price: u128, ts: u32) -> FeedSnapshot {
        FeedSnapshot {
            feed_id: id,
            price_wad: price,
            sigma0_wad: 0,
            sample_ts: ts,
        }
    }

    #[test]
    fn solvency_breach_and_bad_debt_drop_trigger_critical_pause_worthy_findings() {
        let dir = tempdir().unwrap();
        let cfg = default_test_config(dir.path());
        let now = 1_700_000_100u64;

        // Healthy pool: no findings.
        let healthy = obs(0, 0x11);
        assert!(evaluate_pool_accounting(&healthy, None, &cfg, now).is_empty());

        // B_total > S_total + R_reserve.
        let mut breached = obs(0, 0x11);
        breached.pool_state.b_total = 1_200_000; // > 1_000_000 + 100_000
        let found = evaluate_pool_accounting(&breached, None, &cfg, now);
        assert!(found.iter().any(|f| f.alert.kind == AlertKind::SolvencyBreach
            && f.alert.severity == AlertSeverity::Critical
            && f.pause_worthy
            && f.target_pool == Some(addr(0x11))));
        assert!(found.iter().any(|f| f.alert.kind == AlertKind::UtilizationBreach));

        // Utilization > WAD even when reserve covers debt: B 1.05M, S 1M, R 100k.
        let mut high_util = obs(0, 0x11);
        high_util.pool_state.b_total = 1_050_000;
        let found = evaluate_pool_accounting(&high_util, None, &cfg, now);
        assert!(found.iter().all(|f| f.alert.kind != AlertKind::SolvencyBreach));
        assert!(found.iter().any(|f| f.alert.kind == AlertKind::UtilizationBreach));

        // Sudden share-price drop > 5% (bad debt socialization).
        let prev = PoolPrevState {
            s_total: 1_000_000,
            s_shares: 1_000_000,
            bad_debt_socialized: 0,
            last_epoch_id: 100,
            last_epoch_ts: 1_700_000_000,
        };
        let mut dropped = obs(0, 0x11);
        dropped.pool_state.s_total = 800_000;
        dropped.pool_state.b_total = 500_000;
        let found = evaluate_pool_accounting(&dropped, Some(&prev), &cfg, now);
        assert!(found.iter().any(|f| f.alert.kind == AlertKind::BadDebtDrop
            && f.alert.severity == AlertSeverity::Critical
            && f.pause_worthy));
        // Small drop below threshold does not trigger.
        let mut small = obs(0, 0x11);
        small.pool_state.s_total = 990_000;
        let found = evaluate_pool_accounting(&small, Some(&prev), &cfg, now);
        assert!(found.iter().all(|f| f.alert.kind != AlertKind::BadDebtDrop));

        // Quarantine + stale escrows are warnings, not pause-worthy.
        let mut warn = obs(1, 0x12);
        warn.escrow.quarantine = 1;
        warn.escrow.escrow_in = cfg.max_escrow_in + 1;
        warn.escrow.escrow_out = cfg.max_escrow_out + 1;
        let found = evaluate_pool_accounting(&warn, None, &cfg, now);
        assert_eq!(found.len(), 3);
        assert!(found.iter().all(|f| f.alert.severity == AlertSeverity::Warning && !f.pause_worthy));
    }

    #[test]
    fn wton_backing_requires_balance_ge_supply_plus_reserve() {
        let master = addr(0x77);
        let now = 1_700_000_000;
        // SENT-12: initialized empty wTON (zero supply, zero backing) is healthy.
        assert!(evaluate_wton_backing(&master, 0, 0, 50_000, now).is_none());
        assert!(evaluate_wton_backing(&master, 1_000_000, 1_050_000, 50_000, now).is_none());
        let f = evaluate_wton_backing(&master, 1_000_000, 1_049_999, 50_000, now).unwrap();
        assert_eq!(f.alert.kind, AlertKind::WtonBackingDeficit);
        assert_eq!(f.alert.severity, AlertSeverity::Critical);
        assert!(f.pause_worthy);
        assert_eq!(f.target_pool, None);
    }

    #[test]
    fn lst_depeg_and_usdt_depeg_breaches_trigger_with_default_thresholds() {
        let dir = tempdir().unwrap();
        // Explicit legacy anchor for deterministic depeg thresholds; auto mode
        // is covered by sim_m3_auto_anchor_bootstraps_healthy_ratio_and_prefers_guards.
        let mut cfg = default_test_config(dir.path());
        cfg.lst_anchor_auto = false;
        cfg.lst_anchor_ratio_wad = WAD;
        let now = 1_700_000_100u64;
        let observations = vec![obs(0, 0x11), obs(1, 0x12), obs(2, 0x13)];
        let prev = BTreeMap::new();
        let healthy = vec![
            feed(0, WAD, 1_700_000_000),
            feed(1, WAD, 1_700_000_000),
            feed(2, WAD, 1_700_000_000),
        ];
        assert!(evaluate_price_anomalies(&healthy, &prev, Some(100), &cfg, &observations, 0, now).is_empty());

        // USDT/USD 1% depeg: 1.011 => 110 bps > 100 bps.
        let stable = vec![
            feed(0, WAD, 1_700_000_000),
            feed(1, 1_011_000_000_000_000_000, 1_700_000_000),
            feed(2, WAD, 1_700_000_000),
        ];
        let found = evaluate_price_anomalies(&stable, &prev, Some(100), &cfg, &observations, 0, now);
        assert!(found.iter().any(|f| f.alert.kind == AlertKind::StableDepeg && f.pause_worthy));
        // 0.9% depeg below threshold: no finding.
        let stable_ok = vec![
            feed(0, WAD, 1_700_000_000),
            feed(1, 1_009_000_000_000_000_000, 1_700_000_000),
            feed(2, WAD, 1_700_000_000),
        ];
        let found = evaluate_price_anomalies(&stable_ok, &prev, Some(100), &cfg, &observations, 0, now);
        assert!(found.iter().all(|f| f.alert.kind != AlertKind::StableDepeg));

        // tsTON/TON LST depeg: ratio 1.03 vs anchor 1.0 => 300 bps > 200 bps.
        let lst = vec![
            feed(0, WAD, 1_700_000_000),
            feed(1, WAD, 1_700_000_000),
            feed(2, 1_030_000_000_000_000_000, 1_700_000_000),
        ];
        let found = evaluate_price_anomalies(&lst, &prev, Some(100), &cfg, &observations, 0, now);
        assert!(found.iter().any(|f| f.alert.kind == AlertKind::LstDepeg && f.pause_worthy));
        // ratio 1.015 => 150 bps <= 200 bps: no finding.
        let lst_ok = vec![
            feed(0, WAD, 1_700_000_000),
            feed(1, WAD, 1_700_000_000),
            feed(2, 1_015_000_000_000_000_000, 1_700_000_000),
        ];
        let found = evaluate_price_anomalies(&lst_ok, &prev, Some(100), &cfg, &observations, 0, now);
        assert!(found.iter().all(|f| f.alert.kind != AlertKind::LstDepeg));
    }

    #[test]
    fn sim_m3_auto_anchor_bootstraps_healthy_ratio_and_prefers_guards() {
        let dir = tempdir().unwrap();
        let mut cfg = default_test_config(dir.path());
        cfg.lst_anchor_auto = true;
        cfg.lst_anchor_ratio_wad = WAD;
        let now = 1_700_000_100u64;
        let observations = vec![obs(0, 0x11), obs(1, 0x12), obs(2, 0x13)];
        let prev = BTreeMap::new();
        // Canonical healthy 1.08 tsTON/TON ratio must NOT trigger a false depeg.
        let healthy = vec![
            feed(0, WAD, 1_700_000_000),
            feed(1, WAD, 1_700_000_000),
            feed(2, 1_080_000_000_000_000_000, 1_700_000_000),
        ];
        let found =
            evaluate_price_anomalies(&healthy, &prev, Some(100), &cfg, &observations, 0, now);
        assert!(found.iter().all(|f| f.alert.kind != AlertKind::LstDepeg));
        // The daemon pins this healthy ratio once, then passes it on later ticks.
        let pinned = compute_healthy_lst_ratio(&healthy).unwrap();
        assert_eq!(pinned, 1_080_000_000_000_000_000);
        // Subsequent sharp ratio move triggers against the bootstrapped anchor.
        let crashed = vec![
            feed(0, WAD, 1_700_000_030),
            feed(1, WAD, 1_700_000_030),
            feed(2, 1_300_000_000_000_000_000, 1_700_000_030),
        ];
        let mut prev_feeds = BTreeMap::new();
        update_feed_prev(&mut prev_feeds, &healthy, Some(100), now);
        let found_crash = evaluate_price_anomalies(
            &crashed,
            &prev_feeds,
            Some(101),
            &cfg,
            &observations,
            pinned,
            now,
        );
        assert!(found_crash
            .iter()
            .any(|f| f.alert.kind == AlertKind::LstDepeg));
        // Market 2 SecurityGuards anchors take precedence over raw feeds during
        // initial bootstrap (when bootstrapped_lst_anchor_wad == 0).
        let mut guarded_m2 = obs(2, 0x13);
        guarded_m2.has_security_guards = true;
        guarded_m2.security_guards.anchor_col_price_wad = 5_400_000_000_000_000_000;
        guarded_m2.security_guards.anchor_loan_price_wad = 5_000_000_000_000_000_000;
        let obs_with_guard = vec![obs(0, 0x11), obs(1, 0x12), guarded_m2];
        let off_guard = vec![
            feed(0, WAD, 1_700_000_000),
            feed(1, WAD, 1_700_000_000),
            feed(2, 1_150_000_000_000_000_000, 1_700_000_000),
        ];
        let found_guard = evaluate_price_anomalies(
            &off_guard,
            &prev,
            Some(100),
            &cfg,
            &obs_with_guard,
            0,
            now,
        );
        assert!(found_guard
            .iter()
            .any(|f| f.alert.kind == AlertKind::LstDepeg));
    }

    #[test]
    fn f13_sliding_security_guards_do_not_override_pinned_or_explicit_lst_anchor() {
        let dir = tempdir().unwrap();
        let now = 1_700_000_100u64;
        let prev = BTreeMap::new();
        let mut sliding_m2 = obs(2, 0x13);
        sliding_m2.has_security_guards = true;
        sliding_m2.security_guards.anchor_col_price_wad = 5_239_000_000_000_000_000; // 1.0478 * 5
        sliding_m2.security_guards.anchor_loan_price_wad = 5_000_000_000_000_000_000;
        let obs_sliding = vec![obs(0, 0x11), obs(1, 0x12), sliding_m2];
        let slipped_feeds = vec![
            feed(0, WAD, 1_700_000_000),
            feed(1, WAD, 1_700_000_000),
            feed(2, 1_047_800_000_000_000_000, 1_700_000_000),
        ];

        // Auto mode with pinned bootstrapped_lst_anchor_wad (1.08): sliding
        // Market 2 guard anchor (1.0478) must NOT mask the ~298 bps depeg.
        let mut auto_cfg = default_test_config(dir.path());
        auto_cfg.lst_anchor_auto = true;
        let found_auto = evaluate_price_anomalies(
            &slipped_feeds,
            &prev,
            Some(101),
            &auto_cfg,
            &obs_sliding,
            1_080_000_000_000_000_000,
            now,
        );
        assert!(
            found_auto.iter().any(|f| f.alert.kind == AlertKind::LstDepeg),
            "{found_auto:?}"
        );

        // Explicit TSTON_TON_ANCHOR (!cfg.lst_anchor_auto, 1.08): sliding
        // Market 2 guard anchor (1.04) must NOT override operator config.
        let mut explicit_cfg = default_test_config(dir.path());
        explicit_cfg.lst_anchor_auto = false;
        explicit_cfg.lst_anchor_ratio_wad = 1_080_000_000_000_000_000;
        let mut explicit_sliding_m2 = obs(2, 0x13);
        explicit_sliding_m2.has_security_guards = true;
        explicit_sliding_m2.security_guards.anchor_col_price_wad = 5_200_000_000_000_000_000; // 1.04 * 5
        explicit_sliding_m2.security_guards.anchor_loan_price_wad = 5_000_000_000_000_000_000;
        let obs_explicit = vec![obs(0, 0x11), obs(1, 0x12), explicit_sliding_m2];
        let explicit_feeds = vec![
            feed(0, WAD, 1_700_000_000),
            feed(1, WAD, 1_700_000_000),
            feed(2, 1_040_000_000_000_000_000, 1_700_000_000),
        ];
        let found_explicit = evaluate_price_anomalies(
            &explicit_feeds,
            &prev,
            Some(101),
            &explicit_cfg,
            &obs_explicit,
            0,
            now,
        );
        assert!(
            found_explicit
                .iter()
                .any(|f| f.alert.kind == AlertKind::LstDepeg),
            "{found_explicit:?}"
        );
    }

    #[test]
    fn normal_lp_withdrawal_keeps_share_price_and_legacy_checkpoint_skips_drop_check() {
        let dir = tempdir().unwrap();
        let cfg = default_test_config(dir.path());
        let now = 1_700_000_100u64;
        let prev = PoolPrevState {
            s_total: 1_000_000,
            s_shares: 1_000_000,
            bad_debt_socialized: 0,
            last_epoch_id: 100,
            last_epoch_ts: 1_700_000_000,
        };
        // 50% of LP supply withdraws: S_total and S_shares both halve, so
        // share price stays 1.0 WAD and no BadDebtDrop is emitted.
        let mut withdrawn = obs(0, 0x11);
        withdrawn.pool_state.s_total = 500_000;
        withdrawn.pool_state.s_shares = 500_000;
        let found = evaluate_pool_accounting(&withdrawn, Some(&prev), &cfg, now);
        assert!(
            found.iter().all(|f| f.alert.kind != AlertKind::BadDebtDrop),
            "{found:?}"
        );
        // Real bad-debt share-price drop: S_total falls 20% while shares are
        // unchanged (share price 1.0 -> 0.8, 2000 bps > 500 bps threshold).
        let mut bad_debt = obs(0, 0x11);
        bad_debt.pool_state.s_total = 800_000;
        bad_debt.pool_state.s_shares = 1_000_000;
        let found = evaluate_pool_accounting(&bad_debt, Some(&prev), &cfg, now);
        let finding = found
            .iter()
            .find(|f| f.alert.kind == AlertKind::BadDebtDrop)
            .expect("share-price BadDebtDrop finding");
        assert_eq!(finding.alert.severity, AlertSeverity::Critical);
        assert!(finding.pause_worthy);
        let details = finding.alert.details.as_ref().unwrap();
        assert_eq!(details["previousSharePriceWad"], json!("1000000000000000000"));
        assert_eq!(details["newSharePriceWad"], json!("800000000000000000"));
        assert_eq!(details["previousSTotal"], json!("1000000"));
        assert_eq!(details["newSTotal"], json!("800000"));
        assert_eq!(details["previousSShares"], json!("1000000"));
        assert_eq!(details["newSShares"], json!("1000000"));
        assert_eq!(details["dropBps"], json!("2000"));
        assert_eq!(details["thresholdBps"], json!("500"));
        // Legacy checkpoint (s_shares == 0) skips the raw S_total drop check.
        let legacy_prev = PoolPrevState {
            s_total: 1_000_000,
            s_shares: 0,
            bad_debt_socialized: 0,
            last_epoch_id: 100,
            last_epoch_ts: 1_700_000_000,
        };
        let mut legacy_small_drop = obs(0, 0x11);
        legacy_small_drop.pool_state.s_total = 800_000;
        legacy_small_drop.pool_state.s_shares = 1_000_000;
        let found = evaluate_pool_accounting(&legacy_small_drop, Some(&legacy_prev), &cfg, now);
        assert!(found.iter().all(|f| f.alert.kind != AlertKind::BadDebtDrop));
    }

    #[test]
    fn creeping_tston_depeg_triggers_against_pinned_anchor_without_overwriting() {
        let dir = tempdir().unwrap();
        let mut cfg = default_test_config(dir.path());
        cfg.lst_anchor_auto = true;
        cfg.lst_anchor_ratio_wad = WAD;
        let now = 1_700_000_100u64;
        let observations = vec![obs(0, 0x11), obs(1, 0x12), obs(2, 0x13)];
        let pinned_anchor = 1_080_000_000_000_000_000u128;
        // Each tick tsTON/TON falls ~1.5% from the prior tick (150 bps, below
        // the 200 bps per-tick threshold). The anchor stays pinned at 1.08.
        let r1 = pinned_anchor * 985 / 1000;
        let tick1 = vec![
            feed(0, WAD, 1_700_000_000),
            feed(1, WAD, 1_700_000_000),
            feed(2, r1, 1_700_000_000),
        ];
        let found1 = evaluate_price_anomalies(
            &tick1,
            &BTreeMap::new(),
            Some(101),
            &cfg,
            &observations,
            pinned_anchor,
            now,
        );
        assert!(
            found1.iter().all(|f| f.alert.kind != AlertKind::LstDepeg),
            "{found1:?}"
        );
        let r2 = r1 * 985 / 1000;
        let tick2 = vec![
            feed(0, WAD, 1_700_000_030),
            feed(1, WAD, 1_700_000_030),
            feed(2, r2, 1_700_000_030),
        ];
        let mut prev_feeds = BTreeMap::new();
        update_feed_prev(&mut prev_feeds, &tick1, Some(101), now);
        let found2 = evaluate_price_anomalies(
            &tick2,
            &prev_feeds,
            Some(102),
            &cfg,
            &observations,
            pinned_anchor,
            now,
        );
        assert!(
            found2.iter().any(|f| f.alert.kind == AlertKind::LstDepeg),
            "{found2:?}"
        );
        // If the anchor had been overwritten each tick with the previous price
        // (r1), tick2's deviation would be only ~150 bps and would not fire.
        let found_if_overwritten = evaluate_price_anomalies(
            &tick2,
            &prev_feeds,
            Some(102),
            &cfg,
            &observations,
            r1,
            now,
        );
        assert!(found_if_overwritten
            .iter()
            .all(|f| f.alert.kind != AlertKind::LstDepeg));
        // Out-of-sanity persisted anchors are ignored in favour of current ratio.
        let healthy = vec![
            feed(0, WAD, 1_700_000_000),
            feed(1, WAD, 1_700_000_000),
            feed(2, 1_080_000_000_000_000_000, 1_700_000_000),
        ];
        let found_bad_anchor = evaluate_price_anomalies(
            &healthy,
            &BTreeMap::new(),
            Some(100),
            &cfg,
            &observations,
            3_000_000_000_000_000_000,
            now,
        );
        assert!(found_bad_anchor
            .iter()
            .all(|f| f.alert.kind != AlertKind::LstDepeg));
    }

    #[test]
    fn compute_healthy_lst_ratio_requires_both_feeds_and_sanity_bounds() {
        assert_eq!(
            compute_healthy_lst_ratio(&[
                feed(0, 2 * WAD, 1),
                feed(2, 2_160_000_000_000_000_000, 1)
            ]),
            Some(1_080_000_000_000_000_000)
        );
        assert_eq!(compute_healthy_lst_ratio(&[feed(0, 2 * WAD, 1)]), None);
        assert_eq!(compute_healthy_lst_ratio(&[feed(0, 0, 1), feed(2, WAD, 1)]), None);
        assert_eq!(
            compute_healthy_lst_ratio(&[feed(0, WAD, 1), feed(2, 500_000_000_000_000_000, 1)]),
            None
        );
        assert_eq!(
            compute_healthy_lst_ratio(&[feed(0, WAD, 1), feed(2, 2 * WAD, 1)]),
            None
        );
    }

    #[test]
    fn moonwell_style_sudden_price_jump_breaches_and_security_guard_overrides_threshold() {
        let dir = tempdir().unwrap();
        let mut cfg = default_test_config(dir.path());
        cfg.max_price_jump_bps = DEFAULT_PRICE_JUMP_BPS;
        let now = 1_700_000_100u64;
        let observations = vec![obs(0, 0x11)];
        let mut prev = BTreeMap::new();
        update_feed_prev(
            &mut prev,
            &[
                feed(0, WAD, 1_700_000_000),
                feed(1, WAD, 1_700_000_000),
                feed(2, WAD, 1_700_000_000),
            ],
            Some(100),
            now,
        );
        // 20% jump in new epoch 101 on feed 0 => 2000 bps > 1500 bps.
        let jumped = vec![
            feed(0, 1_200_000_000_000_000_000, 1_700_000_020),
            feed(1, WAD, 1_700_000_020),
            feed(2, WAD, 1_700_000_020),
        ];
        let found = evaluate_price_anomalies(&jumped, &prev, Some(101), &cfg, &observations, 0, now);
        let jump = found
            .iter()
            .find(|f| f.alert.kind == AlertKind::PriceJump)
            .expect("price jump finding");
        assert!(jump.pause_worthy);
        assert_eq!(jump.target_pool, None);
        // Same epoch (no new epoch) does not trigger epoch-to-epoch jump.
        let found_same = evaluate_price_anomalies(&jumped, &prev, Some(100), &cfg, &observations, 0, now);
        assert!(found_same.iter().all(|f| f.alert.kind != AlertKind::PriceJump));
        // 10% jump below 1500 bps threshold no alert.
        let mild = vec![
            feed(0, 1_100_000_000_000_000_000, 1_700_000_020),
            feed(1, WAD, 1_700_000_020),
            feed(2, WAD, 1_700_000_020),
        ];
        let found_mild = evaluate_price_anomalies(&mild, &prev, Some(101), &cfg, &observations, 0, now);
        assert!(found_mild.iter().all(|f| f.alert.kind != AlertKind::PriceJump));
        // On-chain securityGuards maxPriceJumpBps tightens threshold to 500 bps.
        let mut guarded = obs(0, 0x11);
        guarded.has_security_guards = true;
        guarded.security_guards.max_price_jump_bps = 500;
        let found_guard = evaluate_price_anomalies(
            &mild,
            &prev,
            Some(101),
            &cfg,
            &[guarded],
            0,
            now,
        );
        assert!(found_guard.iter().any(|f| f.alert.kind == AlertKind::PriceJump));
    }

    #[test]
    fn stale_oracle_epoch_warns_and_severe_staleness_is_critical() {
        let dir = tempdir().unwrap();
        let cfg = default_test_config(dir.path());
        let mut o = obs(0, 0x11);
        o.oracle_state.epoch_ts = 1_700_000_000;
        assert!(evaluate_oracle_staleness(&[o.clone()], &cfg, 1_700_000_050).is_empty());
        let warn = evaluate_oracle_staleness(&[o.clone()], &cfg, 1_700_000_200);
        assert_eq!(warn.len(), 1);
        assert_eq!(warn[0].alert.severity, AlertSeverity::Warning);
        assert!(!warn[0].pause_worthy);
        let crit = evaluate_oracle_staleness(&[o.clone()], &cfg, 1_700_000_400);
        assert_eq!(crit[0].alert.severity, AlertSeverity::Critical);
        // epoch_ts == 0 is critical stale.
        o.oracle_state.epoch_ts = 0;
        let zero = evaluate_oracle_staleness(&[o], &cfg, 1_700_000_000);
        assert_eq!(zero[0].alert.severity, AlertSeverity::Critical);
    }

    #[test]
    fn w1a_f04_feed_prev_baseline_only_advances_on_new_epoch() {
        let mut prev = BTreeMap::new();
        let now = 1_700_000_100u64;
        let base = vec![
            feed(0, 2 * WAD, 1_700_000_000),
            feed(1, WAD, 1_700_000_000),
            feed(2, 2 * WAD, 1_700_000_000),
        ];
        update_feed_prev(&mut prev, &base, Some(100), now);
        assert_eq!(prev[&0].epoch_id, 100);
        assert_eq!(prev[&0].price_wad, 2 * WAD);
        // Same-epoch tick with a different price must NOT overwrite the
        // prior-epoch baseline.
        let same_epoch = vec![
            feed(0, 2_100_000_000_000_000_000, 1_700_000_030),
            feed(1, WAD, 1_700_000_030),
            feed(2, 2 * WAD, 1_700_000_030),
        ];
        update_feed_prev(&mut prev, &same_epoch, Some(100), now);
        assert_eq!(prev[&0].epoch_id, 100);
        assert_eq!(prev[&0].price_wad, 2 * WAD);
        assert_eq!(prev[&0].sample_ts, 1_700_000_000);
        // An actually advancing epoch updates the baseline.
        update_feed_prev(&mut prev, &same_epoch, Some(101), now);
        assert_eq!(prev[&0].epoch_id, 101);
        assert_eq!(prev[&0].price_wad, 2_100_000_000_000_000_000);
    }

    #[test]
    fn w1a_f14_stale_or_future_skewed_feed_emits_degraded_and_skips_anomalies() {
        let dir = tempdir().unwrap();
        let cfg = default_test_config(dir.path());
        let now = 1_700_000_100u64;
        let observations = vec![obs(0, 0x11)];
        // Feed 0 stale by max_oracle_age + 1, feed 1 future-skewed > 60s.
        let stale = vec![
            feed(
                0,
                3 * WAD,
                (now - cfg.max_oracle_age_sec - 1) as u32,
            ),
            feed(1, WAD, (now + 61) as u32),
            feed(2, 2 * WAD, (now - 1) as u32),
        ];
        let mut prev = BTreeMap::new();
        update_feed_prev(&mut prev, &stale, Some(100), now);
        let found = evaluate_price_anomalies(
            &stale,
            &prev,
            Some(101),
            &cfg,
            &observations,
            0,
            now,
        );
        assert!(found.iter().any(|f| {
            f.alert.kind == AlertKind::MonitoringDegraded
                && f.alert.severity == AlertSeverity::Critical
                && f.alert.key == "monitoring-degraded:price-feed-stale:0"
        }));
        assert!(found.iter().any(|f| {
            f.alert.kind == AlertKind::MonitoringDegraded
                && f.alert.severity == AlertSeverity::Critical
                && f.alert.key == "monitoring-degraded:price-feed-stale:1"
        }));
        // No price-jump/depeg anomalies derived from stale feeds.
        assert!(found
            .iter()
            .all(|f| f.alert.kind != AlertKind::PriceJump
                && f.alert.kind != AlertKind::StableDepeg
                && f.alert.kind != AlertKind::LstDepeg));
    }

    #[test]
    fn w3a_d1_fallback_timestamp_baseline_switches_cleanly_to_real_epochs() {
        let dir = tempdir().unwrap();
        let mut cfg = default_test_config(dir.path());
        cfg.max_price_jump_bps = DEFAULT_PRICE_JUMP_BPS;
        let now = 1_700_000_100u64;
        let observations = vec![obs(0, 0x11)];
        let mut prev = BTreeMap::new();

        // Tick 1: no real on-chain epoch (None) -> fallback sample_ts ~1.7e9.
        let tick1 = vec![
            feed(0, WAD, 1_700_000_000),
            feed(1, WAD, 1_700_000_000),
            feed(2, WAD, 1_700_000_000),
        ];
        let found1 = evaluate_price_anomalies(&tick1, &prev, None, &cfg, &observations, 0, now);
        assert!(found1.iter().all(|f| f.alert.kind != AlertKind::PriceJump));
        update_feed_prev(&mut prev, &tick1, None, now);
        assert_eq!(prev[&0].epoch_id, 1_700_000_000);
        assert!(!prev[&0].epoch_is_real);
        assert!(!prev[&0].is_real_epoch_marker());

        // Tick 2: real epoch 100 arrives; it must cleanly replace the fallback
        // baseline without firing a false fallback -> real transition jump.
        let tick2 = vec![
            feed(0, 3 * WAD, 1_700_000_020),
            feed(1, WAD, 1_700_000_020),
            feed(2, WAD, 1_700_000_020),
        ];
        let found2 =
            evaluate_price_anomalies(&tick2, &prev, Some(100), &cfg, &observations, 0, now);
        assert!(found2.iter().all(|f| f.alert.kind != AlertKind::PriceJump));
        update_feed_prev(&mut prev, &tick2, Some(100), now);
        assert_eq!(prev[&0].epoch_id, 100);
        assert!(prev[&0].epoch_is_real);
        assert_eq!(prev[&0].price_wad, 3 * WAD);

        // Tick 3: same real epoch 100 with a huge price move must neither
        // trigger nor overwrite the epoch-100 baseline.
        let tick3 = vec![
            feed(0, WAD / 2, 1_700_000_040),
            feed(1, WAD, 1_700_000_040),
            feed(2, WAD, 1_700_000_040),
        ];
        let found3 =
            evaluate_price_anomalies(&tick3, &prev, Some(100), &cfg, &observations, 0, now);
        assert!(found3.iter().all(|f| f.alert.kind != AlertKind::PriceJump));
        update_feed_prev(&mut prev, &tick3, Some(100), now);
        assert_eq!(prev[&0].epoch_id, 100);
        assert_eq!(prev[&0].price_wad, 3 * WAD);

        // Tick 4: real epoch 101 advances; compare against the preserved 3 WAD
        // epoch-100 baseline and detect the genuine ~16.7% jump.
        let tick4 = vec![
            feed(0, 2_500_000_000_000_000_000, 1_700_000_060),
            feed(1, WAD, 1_700_000_060),
            feed(2, WAD, 1_700_000_060),
        ];
        let found4 =
            evaluate_price_anomalies(&tick4, &prev, Some(101), &cfg, &observations, 0, now);
        let jump = found4
            .iter()
            .find(|f| f.alert.kind == AlertKind::PriceJump)
            .expect("real epoch jump finding");
        let details = jump.alert.details.as_ref().unwrap();
        assert_eq!(details["previousPriceWad"], json!("3000000000000000000"));
        assert_eq!(details["priceWad"], json!("2500000000000000000"));
        assert_eq!(details["previousEpochId"], json!("100"));
        update_feed_prev(&mut prev, &tick4, Some(101), now);
        assert_eq!(prev[&0].epoch_id, 101);
        assert_eq!(prev[&0].price_wad, 2_500_000_000_000_000_000);

        // Tick 5: frozen baseline at epoch 101 must not emit repeated jumps
        // from a same/older marker even when the price differs dramatically.
        let tick5 = vec![
            feed(0, 100_000_000_000_000_000, 1_700_000_080),
            feed(1, WAD, 1_700_000_080),
            feed(2, WAD, 1_700_000_080),
        ];
        let found5 =
            evaluate_price_anomalies(&tick5, &prev, Some(101), &cfg, &observations, 0, now);
        assert!(found5.iter().all(|f| f.alert.kind != AlertKind::PriceJump));
        let found_older =
            evaluate_price_anomalies(&tick5, &prev, Some(100), &cfg, &observations, 0, now);
        assert!(found_older
            .iter()
            .all(|f| f.alert.kind != AlertKind::PriceJump));
        update_feed_prev(&mut prev, &tick5, Some(101), now);
        assert_eq!(prev[&0].epoch_id, 101);
        assert_eq!(prev[&0].price_wad, 2_500_000_000_000_000_000);
    }

    #[test]
    fn w3a_d2_stale_and_future_skewed_feeds_do_not_mutate_feed_prev() {
        let dir = tempdir().unwrap();
        let cfg = default_test_config(dir.path());
        let now = 1_700_000_100u64;
        let mut prev = BTreeMap::new();
        let base = vec![
            feed(0, 2 * WAD, 1_700_000_000),
            feed(1, WAD, 1_700_000_000),
            feed(2, 2 * WAD, 1_700_000_000),
        ];
        update_feed_prev(&mut prev, &base, Some(100), now);
        let snapshot = prev.clone();
        let stale = vec![
            feed(0, 9 * WAD, (now - cfg.max_oracle_age_sec - 1) as u32),
            feed(1, 5 * WAD, 1_700_000_090),
            feed(2, 4 * WAD, (now + 120) as u32),
        ];
        update_feed_prev_with_max_age(&mut prev, &stale, Some(101), cfg.max_oracle_age_sec, now);
        assert_eq!(prev[&0], snapshot[&0], "stale feed must not mutate feed_prev");
        assert_eq!(
            prev[&2], snapshot[&2],
            "future-skewed feed must not mutate feed_prev"
        );
        assert_eq!(prev[&1].epoch_id, 101);
        assert_eq!(prev[&1].price_wad, 5 * WAD);
        // The backwards-compatible wrapper enforces the same default
        // freshness + >60s future-skew predicate.
        let mut default_prev = snapshot.clone();
        update_feed_prev(&mut default_prev, &stale, Some(101), now);
        assert_eq!(default_prev[&0], snapshot[&0]);
        assert_eq!(default_prev[&2], snapshot[&2]);
        assert_eq!(default_prev[&1].epoch_id, 101);
        assert_eq!(default_prev[&1].price_wad, 5 * WAD);
    }

    #[test]
    fn sa7_guarded_anchor_sanity_bounds_and_out_of_range_persisted_ignored() {
        let mut m2 = obs(2, 0x13);
        m2.has_security_guards = true;
        // 10 / 5 = 2.0 WAD is outside [0.90, 1.50] and must be rejected.
        m2.security_guards.anchor_col_price_wad = 10_000_000_000_000_000_000;
        m2.security_guards.anchor_loan_price_wad = 5_000_000_000_000_000_000;
        let observations = vec![obs(0, 0x11), obs(1, 0x12), m2.clone()];
        assert!(resolve_guarded_lst_anchor(&observations).is_none());
        // 1.08 WAD inside bounds is accepted.
        m2.security_guards.anchor_col_price_wad = 5_400_000_000_000_000_000;
        let valid_observations = vec![obs(0, 0x11), obs(1, 0x12), m2];
        assert_eq!(
            resolve_guarded_lst_anchor(&valid_observations),
            Some(1_080_000_000_000_000_000)
        );

        // Out-of-range persisted anchor is ignored; healthy current feeds are used.
        let dir = tempdir().unwrap();
        let mut cfg = default_test_config(dir.path());
        cfg.lst_anchor_auto = true;
        let now = 1_700_000_100u64;
        let healthy = vec![
            feed(0, WAD, 1_700_000_000),
            feed(1, WAD, 1_700_000_000),
            feed(2, 1_080_000_000_000_000_000, 1_700_000_000),
        ];
        let found = evaluate_price_anomalies(
            &healthy,
            &BTreeMap::new(),
            Some(100),
            &cfg,
            &[obs(0, 0x11), obs(1, 0x12), obs(2, 0x13)],
            2_000_000_000_000_000_000,
            now,
        );
        assert!(
            found.iter().all(|f| f.alert.kind != AlertKind::LstDepeg),
            "{found:?}"
        );
    }

    #[test]
    fn sent02_bootstrap_bounds_conservative_and_raw_ratio_preserved() {
        let feeds_out = vec![
            feed(0, WAD, 1),
            feed(2, 1_400_000_000_000_000_000, 1),
        ];
        assert_eq!(
            compute_raw_lst_ratio(&feeds_out),
            Some(1_400_000_000_000_000_000)
        );
        assert_eq!(compute_healthy_lst_ratio(&feeds_out), None);
        let feeds_ok = vec![
            feed(0, WAD, 1),
            feed(2, 1_150_000_000_000_000_000, 1),
        ];
        assert_eq!(
            compute_healthy_lst_ratio(&feeds_ok),
            Some(1_150_000_000_000_000_000)
        );
        let feeds_low = vec![
            feed(0, WAD, 1),
            feed(2, 800_000_000_000_000_000, 1),
        ];
        assert_eq!(compute_healthy_lst_ratio(&feeds_low), None);
        let rejected = lst_anchor_bootstrap_rejected_finding(
            Some(800_000_000_000_000_000),
            "outside bounds".to_string(),
            1_700_000_000,
        );
        assert_eq!(rejected.alert.key, "lst-anchor-bootstrap-rejected");
        assert_eq!(rejected.alert.severity, AlertSeverity::Warning);
        assert!(!rejected.pause_worthy);
        let notice =
            lst_anchor_bootstrapped_finding(1_080_000_000_000_000_000, "canonical-feeds", 1);
        assert_eq!(notice.alert.key, "lst-anchor-bootstrapped");
        assert_eq!(notice.alert.severity, AlertSeverity::Info);
        assert!(!notice.pause_worthy);
    }

    #[test]
    fn sent03_04_stale_oracle_downgrades_empty_pool_and_allow_flag() {
        let dir = tempdir().unwrap();
        let mut cfg = default_test_config(dir.path());
        let mut o = obs(0, 0x11);
        o.oracle_state.epoch_ts = 1_700_000_000;
        let now = 1_700_000_000u64 + 3 * 86_400;

        // Configurable stale max age up to 7 days avoids false stale alerts.
        cfg.oracle_stale_max_age_sec = 604_800;
        assert!(evaluate_oracle_staleness(&[o.clone()], &cfg, now).is_empty());
        cfg.oracle_stale_max_age_sec = 120;
        let crit = evaluate_oracle_staleness(&[o.clone()], &cfg, now);
        assert_eq!(crit.len(), 1);
        assert_eq!(crit[0].alert.severity, AlertSeverity::Critical);
        assert!(!crit[0].pause_worthy);

        // SENTINEL_ALLOW_STALE_ORACLE=true downgrades to Warning and never pauses.
        cfg.allow_stale_oracle = true;
        let allowed = evaluate_oracle_staleness(&[o.clone()], &cfg, now);
        assert_eq!(allowed.len(), 1);
        assert_eq!(allowed[0].alert.severity, AlertSeverity::Warning);
        assert!(!allowed[0].pause_worthy);
        assert_eq!(
            allowed[0].alert.details.as_ref().unwrap()["allowStaleOracle"],
            json!(true)
        );

        // Completely empty pool (zero supply & zero debt) downgrades too.
        cfg.allow_stale_oracle = false;
        let mut empty = o.clone();
        empty.pool_state.s_total = 0;
        empty.pool_state.b_total = 0;
        let empty_f = evaluate_oracle_staleness(&[empty], &cfg, now);
        assert_eq!(empty_f.len(), 1);
        assert_eq!(empty_f[0].alert.severity, AlertSeverity::Warning);
        assert_eq!(
            empty_f[0].alert.details.as_ref().unwrap()["emptyPool"],
            json!(true)
        );
        assert!(!empty_f[0].pause_worthy);

        // Frozen on-chain epoch predicate (SENT-04).
        assert!(onchain_oracle_epoch_is_stale(&[o.clone()], &cfg, 1_700_000_500));
        assert!(!onchain_oracle_epoch_is_stale(&[o], &cfg, 1_700_000_100));
    }

    #[test]
    fn sent04_rolling_offchain_price_baseline_when_epoch_is_stale() {
        let dir = tempdir().unwrap();
        let mut cfg = default_test_config(dir.path());
        cfg.lst_anchor_auto = false;
        cfg.lst_anchor_ratio_wad = WAD;
        let observations = vec![obs(0, 0x11)];
        let mut prev = BTreeMap::new();
        let now1 = 1_700_000_500u64;
        let tick1 = vec![
            feed(0, WAD, (now1 - 1) as u32),
            feed(1, WAD, (now1 - 1) as u32),
            feed(2, WAD, (now1 - 1) as u32),
        ];
        update_feed_prev_with_epoch_policy(&mut prev, &tick1, Some(100), 120, now1, true);
        assert_eq!(prev[&0].epoch_id, now1 - 1);
        assert!(!prev[&0].is_real_epoch_marker());
        assert_eq!(prev[&0].price_wad, WAD);

        // Off-chain price jumps 20% while on-chain epoch remains frozen: the
        // rolling baseline detects it once (relative to the prior tick).
        let now2 = now1 + 30;
        let tick2 = vec![
            feed(0, 1_200_000_000_000_000_000, (now2 - 1) as u32),
            feed(1, WAD, (now2 - 1) as u32),
            feed(2, WAD, (now2 - 1) as u32),
        ];
        let found = evaluate_price_anomalies(
            &tick2,
            &prev,
            Some(100),
            &cfg,
            &observations,
            0,
            now2,
        );
        assert!(found.iter().any(|f| f.alert.kind == AlertKind::PriceJump));
        update_feed_prev_with_epoch_policy(&mut prev, &tick2, Some(100), 120, now2, true);
        assert_eq!(prev[&0].price_wad, 1_200_000_000_000_000_000);
        assert!(!prev[&0].is_real_epoch_marker());

        // Next fresh tick at the same price does not repeat the alert.
        let now3 = now2 + 30;
        let tick3 = vec![
            feed(0, 1_200_000_000_000_000_000, (now3 - 1) as u32),
            feed(1, WAD, (now3 - 1) as u32),
            feed(2, WAD, (now3 - 1) as u32),
        ];
        let found3 = evaluate_price_anomalies(
            &tick3,
            &prev,
            Some(100),
            &cfg,
            &observations,
            0,
            now3,
        );
        assert!(found3.iter().all(|f| f.alert.kind != AlertKind::PriceJump));

        // When the real epoch finally advances, the fallback->real domain
        // switch emits no false PriceJump against the old baseline.
        let now4 = now3 + 30;
        let mut fresh_obs = obs(0, 0x11);
        fresh_obs.oracle_state.epoch_id = 101;
        fresh_obs.oracle_state.epoch_ts = now4 as u32;
        let tick4 = vec![
            feed(0, 1_200_000_000_000_000_000, (now4 - 1) as u32),
            feed(1, WAD, (now4 - 1) as u32),
            feed(2, WAD, (now4 - 1) as u32),
        ];
        let found4 = evaluate_price_anomalies(
            &tick4,
            &prev,
            Some(101),
            &cfg,
            &[fresh_obs],
            0,
            now4,
        );
        assert!(found4.iter().all(|f| f.alert.kind != AlertKind::PriceJump));
        update_feed_prev_with_epoch_policy(&mut prev, &tick4, Some(101), 120, now4, false);
        assert_eq!(prev[&0].epoch_id, 101);
        assert!(prev[&0].is_real_epoch_marker());
        assert_eq!(prev[&0].price_wad, 1_200_000_000_000_000_000);
    }

    #[test]
    fn sent11_zero_or_missing_canonical_feed_emits_degraded_not_depeg() {
        let dir = tempdir().unwrap();
        let mut cfg = default_test_config(dir.path());
        cfg.lst_anchor_auto = false;
        cfg.lst_anchor_ratio_wad = WAD;
        let observations = vec![obs(0, 0x11)];
        let now = 1_700_000_100u64;
        let prev = BTreeMap::new();
        let cases: Vec<Vec<FeedSnapshot>> = vec![
            vec![
                feed(0, WAD, 1_700_000_000),
                feed(1, WAD, 1_700_000_000),
                feed(2, 0, 1_700_000_000),
            ],
            vec![
                feed(0, 0, 1_700_000_000),
                feed(1, WAD, 1_700_000_000),
                feed(2, WAD, 1_700_000_000),
            ],
            vec![feed(0, WAD, 1_700_000_000), feed(1, WAD, 1_700_000_000)],
        ];
        for feeds in cases {
            let found = evaluate_price_anomalies(
                &feeds,
                &prev,
                Some(100),
                &cfg,
                &observations,
                0,
                now,
            );
            assert!(found
                .iter()
                .any(|f| f.alert.key == "monitoring-degraded:price-feed"
                    && f.alert.kind == AlertKind::MonitoringDegraded));
            assert!(found.iter().all(|f| f.alert.kind != AlertKind::LstDepeg));
            assert!(found.iter().all(|f| !f.pause_worthy));
        }
    }
}
