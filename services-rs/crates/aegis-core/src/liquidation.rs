//! H-8 / C1 exact on-chain parity liquidation math.
//!
//! Mirrors `user_position.tolk` `OP_LIQ_EXEC` exactly:
//! - HF/LIF computed on `effectiveColShares = colShares + pendingWdCol`
//! - Seizure strictly capped at actual `colShares` (never pending withdrawal)
//! - Zombie 0-asset collateral debt branch (`pendingWdCol == 0 && colAmt == 0 && minSeize == 0`)
//! - Bad debt socialization only when remaining collateral and pendingWdCol are both zero

use crate::error::{CoreError, CoreResult};
use crate::math::{
    compute_conservative_oracle_band, compute_dynamic_lif_wad, compute_exact_to_target_repay,
    compute_health_factor_wad, compute_lif_cap_wad, min_int, pow10, to_assets_ceil,
    to_assets_floor, to_shares_ceil, to_shares_floor, value_in_wad, WAD,
};
use crate::u256::mul_div_floor_u128;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MarketConfig {
    pub market_id: u16,
    pub name: String,
    pub col_symbol: String,
    pub loan_symbol: String,
    pub col_decimals: u32,
    pub loan_decimals: u32,
    pub col_feed_id: u16,
    pub loan_feed_id: u16,
    pub lltv_wad: u128,
    pub hf_target_wad: u128,
    pub hf_crit_wad: u128,
    pub lif_min_wad: u128,
    pub lif_max_wad: u128,
    pub epsilon_wad: u128,
    pub phi_liq_wad: u128,
    pub reserve_factor_wad: u128,
    pub u_star_wad: u128,
    pub alpha_bw_wad: u128,
    pub alpha_liq_wad: u128,
    pub gamma_oracle_wad: u128,
    pub t_max_bw: u32,
    pub t_max_liq: u32,
    pub delta_max_liq_wad: u128,
    pub cb_gamma_wad: u128,
    pub cb_window_sec: u32,
    pub cb_beta_in_wad: u128,
    pub t_lock_sec: u32,
    pub dust_loan_units: u128,
}

const WAD18: u128 = WAD;

pub fn default_markets() -> Vec<MarketConfig> {
    vec![
        MarketConfig {
            market_id: 0,
            name: "TON / USDT".to_string(),
            col_symbol: "TON".to_string(),
            loan_symbol: "USDT".to_string(),
            col_decimals: 9,
            loan_decimals: 6,
            col_feed_id: 0,
            loan_feed_id: 1,
            lltv_wad: 770_000_000_000_000_000,
            hf_target_wad: 1_050_000_000_000_000_000,
            hf_crit_wad: 940_000_000_000_000_000,
            lif_min_wad: 1_030_000_000_000_000_000,
            lif_max_wad: 1_100_000_000_000_000_000,
            epsilon_wad: 20_000_000_000_000_000,
            phi_liq_wad: 100_000_000_000_000_000,
            reserve_factor_wad: 100_000_000_000_000_000,
            u_star_wad: 850_000_000_000_000_000,
            alpha_bw_wad: 2_000_000_000_000_000_000,
            alpha_liq_wad: 1_000_000_000_000_000_000,
            gamma_oracle_wad: 250_000_000_000_000,
            t_max_bw: 60,
            t_max_liq: 120,
            delta_max_liq_wad: 20_000_000_000_000_000,
            cb_gamma_wad: 150_000_000_000_000_000,
            cb_window_sec: 3600,
            cb_beta_in_wad: 500_000_000_000_000_000,
            t_lock_sec: 120,
            dust_loan_units: 50_000_000,
        },
        MarketConfig {
            market_id: 1,
            name: "tsTON / USDT".to_string(),
            col_symbol: "tsTON".to_string(),
            loan_symbol: "USDT".to_string(),
            col_decimals: 9,
            loan_decimals: 6,
            col_feed_id: 2,
            loan_feed_id: 1,
            lltv_wad: 750_000_000_000_000_000,
            hf_target_wad: 1_050_000_000_000_000_000,
            hf_crit_wad: 940_000_000_000_000_000,
            lif_min_wad: 1_030_000_000_000_000_000,
            lif_max_wad: 1_100_000_000_000_000_000,
            epsilon_wad: 20_000_000_000_000_000,
            phi_liq_wad: 100_000_000_000_000_000,
            reserve_factor_wad: 100_000_000_000_000_000,
            u_star_wad: 880_000_000_000_000_000,
            alpha_bw_wad: 2_000_000_000_000_000_000,
            alpha_liq_wad: 1_000_000_000_000_000_000,
            gamma_oracle_wad: 250_000_000_000_000,
            t_max_bw: 60,
            t_max_liq: 120,
            delta_max_liq_wad: 15_000_000_000_000_000,
            cb_gamma_wad: 150_000_000_000_000_000,
            cb_window_sec: 3600,
            cb_beta_in_wad: 500_000_000_000_000_000,
            t_lock_sec: 120,
            dust_loan_units: 50_000_000,
        },
        MarketConfig {
            market_id: 2,
            name: "tsTON / TON".to_string(),
            col_symbol: "tsTON".to_string(),
            loan_symbol: "TON".to_string(),
            col_decimals: 9,
            loan_decimals: 9,
            col_feed_id: 2,
            loan_feed_id: 0,
            lltv_wad: 940_000_000_000_000_000,
            hf_target_wad: 1_030_000_000_000_000_000,
            hf_crit_wad: 970_000_000_000_000_000,
            lif_min_wad: 1_010_000_000_000_000_000,
            lif_max_wad: 1_040_000_000_000_000_000,
            epsilon_wad: 20_000_000_000_000_000,
            phi_liq_wad: 100_000_000_000_000_000,
            reserve_factor_wad: 50_000_000_000_000_000,
            u_star_wad: 920_000_000_000_000_000,
            alpha_bw_wad: 2_000_000_000_000_000_000,
            alpha_liq_wad: 1_000_000_000_000_000_000,
            gamma_oracle_wad: 250_000_000_000_000,
            t_max_bw: 60,
            t_max_liq: 120,
            delta_max_liq_wad: 10_000_000_000_000_000,
            cb_gamma_wad: 200_000_000_000_000_000,
            cb_window_sec: 3600,
            cb_beta_in_wad: 500_000_000_000_000_000,
            t_lock_sec: 120,
            dust_loan_units: 10_000_000_000,
        },
    ]
}

pub fn market_config(market_id: u16) -> CoreResult<MarketConfig> {
    default_markets()
        .into_iter()
        .find(|m| m.market_id == market_id)
        .ok_or_else(|| CoreError::NotFound(format!("Unknown marketId: {market_id}")))
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PositionSnapshot {
    pub market_id: u16,
    pub owner: String,
    pub col_shares: u128,
    pub sup_shares: u128,
    pub debt_shares: u128,
    pub pending_wd_col: u128,
    pub pending_wd_sup: u128,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PoolStateSnapshot {
    pub market_id: u16,
    pub c_total: u128,
    pub c_shares: u128,
    pub b_total: u128,
    pub b_shares: u128,
    pub s_total: u128,
    pub s_shares: u128,
    pub r_reserve: u128,
    pub bad_debt_socialized: u128,
    pub halted_insolvent: bool,
    pub paused: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FeedSnapshot {
    pub feed_id: u16,
    pub price_wad: u128,
    pub sigma0_wad: u128,
    pub sample_ts: u32,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LiquidationSimulation {
    pub effective_col_shares: u128,
    pub actual_col_shares: u128,
    pub col_amount: u128,
    pub actual_col_amount: u128,
    pub debt_amount: u128,
    pub col_value_usd_wad: u128,
    pub debt_value_usd_wad: u128,
    pub p_col_low_wad: u128,
    pub p_loan_high_wad: u128,
    pub oracle_age_sec: u64,
    pub relative_spread_wad: u128,
    pub health_factor_wad: u128,
    pub lif_cap_wad: u128,
    pub lif_wad: u128,
    pub is_liquidatable: bool,
    pub is_zombie: bool,
    pub is_full_liquidation: bool,
    pub target_repay_value_wad: u128,
    pub repay_value_wad: u128,
    pub dsb: u128,
    pub actual_repay: u128,
    pub seize_cs: u128,
    pub seize_amt: u128,
    pub refund_amt: u128,
    pub bad_debt_shares: u128,
    pub fee_col: u128,
    pub expected_profit_usd_wad: u128,
}

/// Simulates `user_position.tolk` `OP_LIQ_EXEC` bit-for-bit for the given
/// `pay_amount` and `min_seize`.
#[allow(clippy::too_many_arguments)]
pub fn simulate_liquidation(
    market: &MarketConfig,
    pool: &PoolStateSnapshot,
    pos: &PositionSnapshot,
    col_feed: &FeedSnapshot,
    loan_feed: &FeedSnapshot,
    now_ts: u64,
    pay_amount: u128,
    min_seize: u128,
) -> CoreResult<LiquidationSimulation> {
    if pos.market_id != market.market_id || pool.market_id != market.market_id {
        return Err(CoreError::invalid(format!(
            "Market {}: state mismatch (position market {} / pool market {})",
            market.market_id, pos.market_id, pool.market_id
        )));
    }
    if col_feed.feed_id != market.col_feed_id || loan_feed.feed_id != market.loan_feed_id {
        return Err(CoreError::invalid(format!(
            "Market {}: feedId mismatch (got {}/{})",
            market.market_id, col_feed.feed_id, loan_feed.feed_id
        )));
    }
    if col_feed.price_wad == 0 || loan_feed.price_wad == 0 {
        return Err(CoreError::invalid(format!(
            "Market {}: oracle prices must be positive",
            market.market_id
        )));
    }
    // Future sample timestamps saturate to age 0, matching isolated_pool.tolk
    // (`colSampleAge = nowTs > sampleTs ? nowTs - sampleTs : 0`, idem loan).
    // The on-chain oracle verifier separately rejects sampleTs > nowTs + 30
    // (and > epochTs + 5); these snapshots carry already-verified timestamps.
    let col_age = now_ts.saturating_sub(u64::from(col_feed.sample_ts));
    let loan_age = now_ts.saturating_sub(u64::from(loan_feed.sample_ts));
    let oracle_age_sec = col_age.max(loan_age);
    // Clamp to i64::MAX before casting: a u64 age > i64::MAX must saturate to
    // maximum pessimism, never wrap negative and look like age 0.
    let col_age_i64 = col_age.min(i64::MAX as u64) as i64;
    let loan_age_i64 = loan_age.min(i64::MAX as u64) as i64;
    let col_band = compute_conservative_oracle_band(
        col_feed.price_wad,
        col_feed.sigma0_wad,
        col_age_i64,
        market.gamma_oracle_wad,
        market.alpha_liq_wad,
    )?;
    let loan_band = compute_conservative_oracle_band(
        loan_feed.price_wad,
        loan_feed.sigma0_wad,
        loan_age_i64,
        market.gamma_oracle_wad,
        market.alpha_liq_wad,
    )?;
    let relative_spread = col_band.rel_sigma_wad.max(loan_band.rel_sigma_wad);

    let actual_col_shares = pos.col_shares;
    let effective_col_shares = actual_col_shares
        .checked_add(pos.pending_wd_col)
        .ok_or_else(|| CoreError::overflow("effectiveColShares overflow"))?;
    let col_amt = to_assets_floor(effective_col_shares, pool.c_total, pool.c_shares)?;
    let actual_col_amt = to_assets_floor(actual_col_shares, pool.c_total, pool.c_shares)?;
    let debt_amt = if pos.debt_shares > 0 {
        to_assets_ceil(pos.debt_shares, pool.b_total, pool.b_shares)?
    } else {
        0
    };
    let col_val = value_in_wad(col_amt, col_band.p_low_wad, market.col_decimals)?;
    let debt_val = value_in_wad(debt_amt, loan_band.p_high_wad, market.loan_decimals)?;
    let hf = compute_health_factor_wad(col_val, debt_val, market.lltv_wad)?;
    let lif_cap = compute_lif_cap_wad(market.lltv_wad, market.lif_max_wad, market.epsilon_wad)?;
    let lif = compute_dynamic_lif_wad(
        hf,
        market.lltv_wad,
        market.hf_crit_wad,
        market.lif_min_wad,
        market.lif_max_wad,
        market.epsilon_wad,
    )?;

    let mut sim = LiquidationSimulation {
        effective_col_shares,
        actual_col_shares,
        col_amount: col_amt,
        actual_col_amount: actual_col_amt,
        debt_amount: debt_amt,
        col_value_usd_wad: col_val,
        debt_value_usd_wad: debt_val,
        p_col_low_wad: col_band.p_low_wad,
        p_loan_high_wad: loan_band.p_high_wad,
        oracle_age_sec,
        relative_spread_wad: relative_spread,
        health_factor_wad: hf,
        lif_cap_wad: lif_cap,
        lif_wad: lif,
        is_liquidatable: false,
        is_zombie: false,
        is_full_liquidation: false,
        target_repay_value_wad: 0,
        repay_value_wad: 0,
        dsb: 0,
        actual_repay: 0,
        seize_cs: 0,
        seize_amt: 0,
        refund_amt: 0,
        bad_debt_shares: 0,
        fee_col: 0,
        expected_profit_usd_wad: 0,
    };

    if pos.debt_shares == 0 || pay_amount == 0 || hf >= WAD18 {
        return Ok(sim);
    }
    sim.is_liquidatable = true;

    // Zombie 0-asset collateral debt branch.
    if pos.pending_wd_col == 0 && col_amt == 0 && min_seize == 0 {
        sim.is_zombie = true;
        sim.is_full_liquidation = true;
        sim.seize_cs = actual_col_shares;
        sim.seize_amt = col_amt;
        sim.refund_amt = pay_amount;
        sim.bad_debt_shares = pos.debt_shares;
        return Ok(sim);
    }

    let loan_scale = pow10(market.loan_decimals)?;
    let col_scale = pow10(market.col_decimals)?;
    let dust_val = value_in_wad(
        market.dust_loan_units,
        loan_band.p_high_wad,
        market.loan_decimals,
    )?;
    let exact = compute_exact_to_target_repay(
        col_val,
        debt_val,
        hf,
        market.lltv_wad,
        market.hf_target_wad,
        market.hf_crit_wad,
        market.lif_min_wad,
        market.lif_max_wad,
        market.epsilon_wad,
        dust_val,
    )?;
    sim.target_repay_value_wad = exact.target_repay_value_wad;
    sim.lif_wad = exact.lif_wad;
    let lif_wad = exact.lif_wad;

    let target_repay_amt = crate::u256::mul_div_ceil_u128(
        exact.target_repay_value_wad,
        loan_scale,
        loan_band.p_high_wad,
    )?;
    let mut cand_repay = min_int(min_int(debt_amt, pay_amount), target_repay_amt);
    let max_debt_paid_by_col = crate::u256::mul_div_ceil_u128(
        mul_div_floor_u128(col_val, WAD18, lif_wad)?,
        loan_scale,
        loan_band.p_high_wad,
    )?;
    let actual_col_val = value_in_wad(actual_col_amt, col_band.p_low_wad, market.col_decimals)?;
    let max_debt_paid_by_actual_col = crate::u256::mul_div_ceil_u128(
        mul_div_floor_u128(actual_col_val, WAD18, lif_wad)?,
        loan_scale,
        loan_band.p_high_wad,
    )?;
    if cand_repay > max_debt_paid_by_actual_col {
        cand_repay = max_debt_paid_by_actual_col;
    }
    let repay_val0 = value_in_wad(cand_repay, loan_band.p_high_wad, market.loan_decimals)?;
    let seize_val0 = mul_div_floor_u128(repay_val0, lif_wad, WAD18)?;
    let mut cand_seize_amt = mul_div_floor_u128(seize_val0, col_scale, col_band.p_low_wad)?;
    let mut cand_seize_cs = to_shares_ceil(cand_seize_amt, pool.c_total, pool.c_shares)?;

    // Insolvency dust fix: cap actual seizure strictly at bal.colShares.
    if cand_seize_amt >= col_amt
        || cand_seize_cs >= effective_col_shares
        || cand_seize_cs > actual_col_shares
    {
        cand_seize_cs = actual_col_shares;
        cand_seize_amt = actual_col_amt;
        if cand_repay > max_debt_paid_by_col {
            cand_repay = max_debt_paid_by_col;
        }
        if cand_repay > max_debt_paid_by_actual_col {
            cand_repay = max_debt_paid_by_actual_col;
        }
    }

    sim.refund_amt = pay_amount;
    if cand_seize_amt >= min_seize && cand_repay > 0 {
        let actual_repay = cand_repay;
        let seize_amt = cand_seize_amt;
        let seize_cs = cand_seize_cs;
        let dsb = if exact.is_full_close && actual_repay >= debt_amt {
            pos.debt_shares
        } else {
            min_int(
                pos.debt_shares,
                to_shares_floor(actual_repay, pool.b_total, pool.b_shares)?,
            )
        };
        let repay_val = value_in_wad(actual_repay, loan_band.p_high_wad, market.loan_decimals)?;
        let repay_in_col = mul_div_floor_u128(repay_val, col_scale, col_band.p_low_wad)?;
        let bonus_col = if seize_amt > repay_in_col {
            seize_amt - repay_in_col
        } else {
            0
        };
        let fee_col = mul_div_floor_u128(bonus_col, market.phi_liq_wad, WAD18)?;
        let remaining_col_shares = actual_col_shares
            .checked_sub(seize_cs)
            .ok_or_else(|| CoreError::overflow("seizeCs exceeds actual colShares"))?;
        let remaining_debt_shares = pos
            .debt_shares
            .checked_sub(dsb)
            .ok_or_else(|| CoreError::overflow("dsb exceeds debtShares"))?;
        let mut bad_debt_shares = 0u128;
        if remaining_col_shares == 0 && pos.pending_wd_col == 0 && remaining_debt_shares > 0 {
            bad_debt_shares = remaining_debt_shares;
        }
        let seized_net = seize_amt.saturating_sub(fee_col);
        let seized_net_usd = value_in_wad(seized_net, col_band.p_low_wad, market.col_decimals)?;
        let expected_profit = if seized_net_usd > repay_val {
            seized_net_usd - repay_val
        } else {
            0
        };
        sim.is_full_liquidation = exact.is_full_close && actual_repay >= debt_amt;
        sim.repay_value_wad = repay_val;
        sim.dsb = dsb;
        sim.actual_repay = actual_repay;
        sim.seize_cs = seize_cs;
        sim.seize_amt = seize_amt;
        sim.refund_amt = pay_amount - actual_repay;
        sim.bad_debt_shares = bad_debt_shares;
        sim.fee_col = fee_col;
        sim.expected_profit_usd_wad = expected_profit;
    }
    Ok(sim)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScannedOpportunity {
    pub market_id: u16,
    pub market_name: String,
    pub owner: String,
    pub effective_col_shares: u128,
    pub actual_col_shares: u128,
    pub col_amount: u128,
    pub actual_col_amount: u128,
    pub debt_amount: u128,
    pub col_value_usd_wad: u128,
    pub debt_value_usd_wad: u128,
    pub p_col_low_wad: u128,
    pub p_loan_high_wad: u128,
    pub oracle_age_sec: u64,
    pub relative_spread_wad: u128,
    pub health_factor_wad: u128,
    pub lif_cap_wad: u128,
    pub lif_wad: u128,
    pub is_liquidatable: bool,
    pub is_zombie: bool,
    pub is_full_liquidation: bool,
    pub repay_value_usd_wad: u128,
    pub repay_amount_loan_units: u128,
    pub seize_amount_col_units: u128,
    pub seize_shares: u128,
    pub protocol_fee_col_units: u128,
    pub bad_debt_shares: u128,
    pub refund_amount: u128,
    pub expected_profit_usd_wad: u128,
    pub min_seize_recommended: u128,
}

/// Default slippage tolerance (basis points) for the recommended `minSeize`
/// liquidation guard. Non-zombie liquidations protect the liquidator against
/// collateral seizure slippage while still allowing 1.5% price movement.
pub const DEFAULT_MIN_SEIZE_SLIPPAGE_BPS: u32 = 150;

/// Computes the recommended `minSeize` guard for a liquidation:
/// - zombie liquidations MUST send `minSeize == 0` to hit the contract's
///   zero-asset collateral debt branch;
/// - non-zombie liquidations use `expected_seize * (10_000 - slippage_bps) /
///   10_000` (floor division), with a minimum of `1` whenever `expected_seize > 0`.
pub fn recommended_min_seize(
    expected_seize: u128,
    is_zombie: bool,
    slippage_bps: u32,
) -> u128 {
    if is_zombie || expected_seize == 0 {
        return 0;
    }
    let bps = u128::from(slippage_bps.min(10_000));
    let factor = 10_000u128.saturating_sub(bps);
    let reduced = (expected_seize / 10_000)
        .saturating_mul(factor)
        .saturating_add(((expected_seize % 10_000).saturating_mul(factor)) / 10_000);
    reduced.max(1)
}

/// H-8 corrected scanner using effective collateral shares, zombie debt branch
/// and actual-collateral seizure caps.
pub fn scan_position(
    market: &MarketConfig,
    pool: &PoolStateSnapshot,
    pos: &PositionSnapshot,
    col_feed: &FeedSnapshot,
    loan_feed: &FeedSnapshot,
    now_ts: u64,
) -> CoreResult<ScannedOpportunity> {
    if pos.market_id != market.market_id || pool.market_id != market.market_id {
        return Err(CoreError::invalid(format!(
            "Market {}: state mismatch (position market {} / pool market {})",
            market.market_id, pos.market_id, pool.market_id
        )));
    }
    if col_feed.feed_id != market.col_feed_id || loan_feed.feed_id != market.loan_feed_id {
        return Err(CoreError::invalid(format!(
            "Market {}: feedId mismatch (got {}/{})",
            market.market_id, col_feed.feed_id, loan_feed.feed_id
        )));
    }
    if col_feed.price_wad == 0 || loan_feed.price_wad == 0 {
        return Err(CoreError::invalid(format!(
            "Market {}: oracle prices must be positive",
            market.market_id
        )));
    }
    let debt_amount = if pos.debt_shares > 0 {
        to_assets_ceil(pos.debt_shares, pool.b_total, pool.b_shares)?
    } else {
        0
    };
    let sim = simulate_liquidation(
        market,
        pool,
        pos,
        col_feed,
        loan_feed,
        now_ts,
        debt_amount,
        0,
    )?;
    let min_seize_recommended = recommended_min_seize(
        sim.seize_amt,
        sim.is_zombie,
        DEFAULT_MIN_SEIZE_SLIPPAGE_BPS,
    );
    Ok(ScannedOpportunity {
        market_id: market.market_id,
        market_name: market.name.clone(),
        owner: pos.owner.clone(),
        effective_col_shares: sim.effective_col_shares,
        actual_col_shares: sim.actual_col_shares,
        col_amount: sim.col_amount,
        actual_col_amount: sim.actual_col_amount,
        debt_amount: sim.debt_amount,
        col_value_usd_wad: sim.col_value_usd_wad,
        debt_value_usd_wad: sim.debt_value_usd_wad,
        p_col_low_wad: sim.p_col_low_wad,
        p_loan_high_wad: sim.p_loan_high_wad,
        oracle_age_sec: sim.oracle_age_sec,
        relative_spread_wad: sim.relative_spread_wad,
        health_factor_wad: sim.health_factor_wad,
        lif_cap_wad: sim.lif_cap_wad,
        lif_wad: sim.lif_wad,
        is_liquidatable: sim.is_liquidatable,
        is_zombie: sim.is_zombie,
        is_full_liquidation: sim.is_full_liquidation,
        repay_value_usd_wad: sim.repay_value_wad,
        repay_amount_loan_units: sim.actual_repay,
        seize_amount_col_units: sim.seize_amt,
        seize_shares: sim.seize_cs,
        protocol_fee_col_units: sim.fee_col,
        bad_debt_shares: sim.bad_debt_shares,
        refund_amount: sim.refund_amt,
        expected_profit_usd_wad: sim.expected_profit_usd_wad,
        min_seize_recommended,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_market() -> MarketConfig {
        MarketConfig {
            market_id: 0,
            name: "TEST".to_string(),
            col_symbol: "COL".to_string(),
            loan_symbol: "LOAN".to_string(),
            col_decimals: 0,
            loan_decimals: 0,
            col_feed_id: 0,
            loan_feed_id: 1,
            lltv_wad: 800_000_000_000_000_000,
            hf_target_wad: 1_050_000_000_000_000_000,
            hf_crit_wad: 940_000_000_000_000_000,
            lif_min_wad: 1_030_000_000_000_000_000,
            lif_max_wad: 1_100_000_000_000_000_000,
            epsilon_wad: 20_000_000_000_000_000,
            phi_liq_wad: 100_000_000_000_000_000,
            reserve_factor_wad: 100_000_000_000_000_000,
            u_star_wad: 850_000_000_000_000_000,
            alpha_bw_wad: 2_000_000_000_000_000_000,
            alpha_liq_wad: 1_000_000_000_000_000_000,
            gamma_oracle_wad: 0,
            t_max_bw: 60,
            t_max_liq: 120,
            delta_max_liq_wad: 20_000_000_000_000_000,
            cb_gamma_wad: 150_000_000_000_000_000,
            cb_window_sec: 3600,
            cb_beta_in_wad: 500_000_000_000_000_000,
            t_lock_sec: 120,
            dust_loan_units: 0,
        }
    }

    fn test_pool(
        c_total: u128,
        c_shares: u128,
        b_total: u128,
        b_shares: u128,
    ) -> PoolStateSnapshot {
        PoolStateSnapshot {
            market_id: 0,
            c_total,
            c_shares,
            b_total,
            b_shares,
            s_total: 1_000_000_000,
            s_shares: 1_000_000_000,
            r_reserve: 0,
            bad_debt_socialized: 0,
            halted_insolvent: false,
            paused: false,
        }
    }

    fn feed(id: u16, price: u128) -> FeedSnapshot {
        FeedSnapshot {
            feed_id: id,
            price_wad: price,
            sigma0_wad: 0,
            sample_ts: 1_700_000_000,
        }
    }

    fn c1_position() -> PositionSnapshot {
        PositionSnapshot {
            market_id: 0,
            owner: "0:01".to_string(),
            col_shares: 1000,
            sup_shares: 0,
            debt_shares: 900,
            pending_wd_col: 500,
            pending_wd_sup: 0,
        }
    }

    #[test]
    fn market_configs_match_ts_markets() {
        let markets = default_markets();
        assert_eq!(markets.len(), 3);
        assert_eq!(markets[0].lltv_wad, 770_000_000_000_000_000);
        assert_eq!(markets[1].col_feed_id, 2);
        assert_eq!(markets[1].loan_feed_id, 1);
        assert_eq!(markets[2].lltv_wad, 940_000_000_000_000_000);
        assert_eq!(markets[2].dust_loan_units, 10_000_000_000);
        assert!(markets
            .iter()
            .all(|m| m.gamma_oracle_wad == 250_000_000_000_000));
        assert_eq!(
            crate::oracle::aggregator::AggregatorOptions::default().gamma_oracle_wad,
            250_000_000_000_000
        );
        assert!(market_config(3).is_err());
    }

    #[test]
    fn c1_effective_col_shares_prevents_liquidation_and_caps_seizure() {
        let market = test_market();
        let pool = test_pool(1_000_000_000, 1_000_000_000, 1_000_000_000, 1_000_000_000);
        let pos = c1_position();
        let col = feed(0, WAD);
        let loan = feed(1, WAD);
        let now = 1_700_000_000u64;
        // effectiveColShares = 1500 -> HF ~1.33 >= 1 => NOT liquidatable
        let scan = scan_position(&market, &pool, &pos, &col, &loan, now).unwrap();
        assert_eq!(scan.effective_col_shares, 1500);
        assert_eq!(scan.actual_col_shares, 1000);
        assert!(scan.health_factor_wad >= WAD);
        assert!(!scan.is_liquidatable);
        assert_eq!(scan.repay_amount_loan_units, 0);
        assert_eq!(scan.seize_shares, 0);
        // With lltv=0.1 liquidation proceeds, seizure is capped at actual colShares (1000),
        // and pendingWdCol=500 blocks bad-debt socialization.
        let mut market_low = market.clone();
        market_low.lltv_wad = 100_000_000_000_000_000;
        let sim =
            simulate_liquidation(&market_low, &pool, &pos, &col, &loan, now, 1000, 1).unwrap();
        assert!(sim.is_liquidatable);
        assert!(sim.health_factor_wad < WAD);
        assert!(sim.seize_cs <= 1000);
        assert!(sim.seize_cs > 0);
        assert!(sim.actual_repay > 0);
        assert!(sim.dsb > 0);
        assert_eq!(sim.bad_debt_shares, 0);
        assert_eq!(sim.refund_amt, 1000 - sim.actual_repay);
        assert!(sim.seize_amt > 0);
        assert!(sim.seize_cs <= 1000); // strictly capped at actual colShares, never effective 1500
                                       // Removing pendingWdCol makes HF liquidatable even at lltv=0.8 and allows
                                       // bad debt socialization once all collateral is seized.
        let mut pos_no_pending = pos.clone();
        pos_no_pending.pending_wd_col = 0;
        let sim2 = simulate_liquidation(
            &market_low,
            &pool,
            &pos_no_pending,
            &col,
            &loan,
            now,
            1000,
            1,
        )
        .unwrap();
        assert!(sim2.is_liquidatable);
        assert!(sim2.seize_cs <= 1000);
    }

    #[test]
    fn m4_zombie_zero_asset_collateral_debt_branch() {
        let mut market = test_market();
        market.dust_loan_units = 0;
        let pool = test_pool(1, 1_000_000, 1_000_000, 1_000_000);
        let pos = PositionSnapshot {
            market_id: 0,
            owner: "0:02".to_string(),
            col_shares: 1,
            sup_shares: 0,
            debt_shares: 1,
            pending_wd_col: 0,
            pending_wd_sup: 0,
        };
        let col = feed(0, WAD);
        let loan = feed(1, WAD);
        let now = 1_700_000_000u64;
        let sim = simulate_liquidation(&market, &pool, &pos, &col, &loan, now, 1000, 0).unwrap();
        assert!(sim.is_liquidatable);
        assert!(sim.is_zombie);
        assert_eq!(sim.effective_col_shares, 1);
        assert_eq!(sim.col_amount, 0);
        assert_eq!(sim.actual_col_amount, 0);
        assert_eq!(sim.debt_amount, 1);
        assert_eq!(sim.seize_cs, 1);
        assert_eq!(sim.seize_amt, 0);
        assert_eq!(sim.refund_amt, 1000);
        assert_eq!(sim.bad_debt_shares, 1);
        assert_eq!(sim.actual_repay, 0);
        assert_eq!(sim.dsb, 0);
        assert_eq!(sim.fee_col, 0);
        // With minSeize > 0 the zombie branch is disabled and no repayment occurs
        // because seizure is below minSeize.
        let sim2 = simulate_liquidation(&market, &pool, &pos, &col, &loan, now, 1000, 1).unwrap();
        assert!(sim2.is_liquidatable);
        assert!(!sim2.is_zombie);
        assert_eq!(sim2.seize_cs, 0);
        assert_eq!(sim2.bad_debt_shares, 0);
        assert_eq!(sim2.actual_repay, 0);
        assert_eq!(sim2.refund_amt, 1000);
    }

    #[test]
    fn scanner_reports_zombie_and_bad_debt_for_scan_policy() {
        let market = test_market();
        let pool = test_pool(1, 1_000_000, 1_000_000, 1_000_000);
        let pos = PositionSnapshot {
            market_id: 0,
            owner: "0:03".to_string(),
            col_shares: 1,
            sup_shares: 0,
            debt_shares: 1,
            pending_wd_col: 0,
            pending_wd_sup: 0,
        };
        let scan = scan_position(
            &market,
            &pool,
            &pos,
            &feed(0, WAD),
            &feed(1, WAD),
            1_700_000_000,
        )
        .unwrap();
        assert!(scan.is_liquidatable);
        assert!(scan.is_zombie);
        assert_eq!(scan.bad_debt_shares, 1);
        assert_eq!(scan.seize_shares, 1);
        assert_eq!(scan.seize_amount_col_units, 0);
        assert_eq!(scan.repay_amount_loan_units, 0);
        assert_eq!(scan.min_seize_recommended, 0);
    }

    #[test]
    fn full_close_and_fee_math_on_healthy_price_boundaries() {
        let mut market = test_market();
        market.lltv_wad = 500_000_000_000_000_000;
        market.phi_liq_wad = 100_000_000_000_000_000;
        let pool = test_pool(1_000_000_000, 1_000_000_000, 1_000_000_000, 1_000_000_000);
        let pos = PositionSnapshot {
            market_id: 0,
            owner: "0:04".to_string(),
            col_shares: 1_000,
            sup_shares: 0,
            debt_shares: 900,
            pending_wd_col: 0,
            pending_wd_sup: 0,
        };
        let col = feed(0, WAD);
        let loan = feed(1, WAD);
        let sim = simulate_liquidation(&market, &pool, &pos, &col, &loan, 1_700_000_000, 1_000, 0)
            .unwrap();
        assert!(sim.is_liquidatable);
        assert!(sim.actual_repay > 0);
        assert!(sim.seize_cs > 0);
        assert!(sim.seize_cs <= 1_000);
        assert!(sim.seize_amt > 0);
        assert!(sim.expected_profit_usd_wad > 0);
        assert!(sim.expected_profit_usd_wad < sim.repay_value_wad);
        // Verify fee is exactly phi * bonus.
        let repay_in_col = mul_div_floor_u128(sim.repay_value_wad, 1, WAD).unwrap();
        let bonus = sim.seize_amt.saturating_sub(repay_in_col);
        assert_eq!(bonus, sim.seize_amt.saturating_sub(sim.actual_repay));
        assert_eq!(
            sim.fee_col,
            mul_div_floor_u128(bonus, market.phi_liq_wad, WAD).unwrap()
        );
        // Feed mismatch rejected.
        assert!(simulate_liquidation(
            &market,
            &pool,
            &pos,
            &feed(9, WAD),
            &loan,
            1_700_000_000,
            1_000,
            0
        )
        .is_err());
        assert!(scan_position(&market, &pool, &pos, &feed(0, 0), &loan, 1_700_000_000).is_err());
    }

    #[test]
    fn recommended_min_seize_scales_with_expected_seize_and_keeps_zombie_zero() {
        // Zombie liquidations must send minSeize == 0 and are never recommended > 0.
        assert_eq!(recommended_min_seize(0, true, 150), 0);
        assert_eq!(recommended_min_seize(1_000_000, true, 150), 0);
        // Non-zombie uses (10_000 - bps) / 10_000 floor, minimum 1.
        assert_eq!(recommended_min_seize(1_000_000, false, 150), 985_000);
        assert_eq!(recommended_min_seize(1_000_000, false, 100), 990_000);
        assert_eq!(recommended_min_seize(1_000_000, false, 200), 980_000);
        assert_eq!(recommended_min_seize(1, false, 200), 1);
        assert_eq!(recommended_min_seize(100, false, 10_000), 1);
        assert_eq!(recommended_min_seize(0, false, 150), 0);
        // Extreme u128 values do not overflow.
        assert_eq!(
            recommended_min_seize(u128::MAX, false, 0),
            u128::MAX
        );
    }

    #[test]
    fn scanner_recommends_positive_min_seize_for_non_zombie() {
        let market = test_market();
        let pool = test_pool(1_000_000_000, 1_000_000_000, 1_000_000_000, 1_000_000_000);
        let pos = PositionSnapshot {
            market_id: 0,
            owner: "0:05".to_string(),
            col_shares: 1_000,
            sup_shares: 0,
            debt_shares: 900,
            pending_wd_col: 0,
            pending_wd_sup: 0,
        };
        let scan = scan_position(
            &market,
            &pool,
            &pos,
            &feed(0, WAD),
            &feed(1, WAD),
            1_700_000_000,
        )
        .unwrap();
        assert!(scan.is_liquidatable);
        assert!(!scan.is_zombie);
        assert!(scan.seize_amount_col_units > 0);
        assert!(scan.min_seize_recommended > 0);
        assert!(scan.min_seize_recommended < scan.seize_amount_col_units);
        assert_eq!(
            scan.min_seize_recommended,
            recommended_min_seize(
                scan.seize_amount_col_units,
                false,
                DEFAULT_MIN_SEIZE_SLIPPAGE_BPS
            )
        );
    }

    #[test]
    fn liquidation_age_clamps_at_i64_max_and_future_sample_ts_is_zero_age() {
        let market = &default_markets()[0];
        let pool = PoolStateSnapshot {
            market_id: 0,
            c_total: 1_000_000_000,
            c_shares: 1_000_000_000,
            b_total: 1_000_000_000,
            b_shares: 1_000_000_000,
            s_total: 1_000_000_000,
            s_shares: 1_000_000_000,
            r_reserve: 0,
            bad_debt_socialized: 0,
            halted_insolvent: false,
            paused: false,
        };
        let pos = PositionSnapshot {
            market_id: 0,
            owner: "0:probe".to_string(),
            col_shares: 1_000_000_000,
            sup_shares: 0,
            debt_shares: 1_000_000_000,
            pending_wd_col: 0,
            pending_wd_sup: 0,
        };
        let col = FeedSnapshot {
            feed_id: 0,
            price_wad: WAD,
            sigma0_wad: WAD / 100,
            sample_ts: 0,
        };
        let loan = FeedSnapshot {
            feed_id: 1,
            price_wad: WAD,
            sigma0_wad: WAD / 100,
            sample_ts: 0,
        };
        let now_edge = i64::MAX as u64;
        let now_wrap = now_edge + 1;
        let s_edge =
            simulate_liquidation(market, &pool, &pos, &col, &loan, now_edge, WAD, 0).unwrap();
        let s_wrap =
            simulate_liquidation(market, &pool, &pos, &col, &loan, now_wrap, WAD, 0).unwrap();
        assert_eq!(s_edge.oracle_age_sec, now_edge);
        assert_eq!(s_wrap.oracle_age_sec, now_wrap);
        assert!(s_wrap.health_factor_wad <= s_edge.health_factor_wad);
        assert_eq!(s_wrap.p_col_low_wad, s_edge.p_col_low_wad);
        assert_eq!(s_wrap.p_loan_high_wad, s_edge.p_loan_high_wad);
        assert_eq!(s_wrap.health_factor_wad, s_edge.health_factor_wad);

        // Future sampleTs saturates to age 0, matching isolated_pool.tolk:
        // `colSampleAge = nowTs > sampleTs ? nowTs - sampleTs : 0`.
        let now = 1_700_000_000u64;
        let fresh_col = FeedSnapshot {
            sample_ts: now as u32,
            ..col
        };
        let fresh_loan = FeedSnapshot {
            sample_ts: now as u32,
            ..loan
        };
        let future_col = FeedSnapshot {
            sample_ts: (now + 30) as u32,
            ..col
        };
        let future_loan = FeedSnapshot {
            sample_ts: (now + 30) as u32,
            ..loan
        };
        let fresh = simulate_liquidation(
            market,
            &pool,
            &pos,
            &fresh_col,
            &fresh_loan,
            now,
            WAD,
            0,
        )
        .unwrap();
        let future = simulate_liquidation(
            market,
            &pool,
            &pos,
            &future_col,
            &future_loan,
            now,
            WAD,
            0,
        )
        .unwrap();
        assert_eq!(fresh.oracle_age_sec, 0);
        assert_eq!(future.oracle_age_sec, 0);
        assert_eq!(future.p_col_low_wad, fresh.p_col_low_wad);
        assert_eq!(future.p_loan_high_wad, fresh.p_loan_high_wad);
        assert_eq!(future.health_factor_wad, fresh.health_factor_wad);
    }

    #[test]
    fn liquidation_rejects_mismatched_market_ids_at_entry() {
        let market = test_market();
        let pool = test_pool(1_000_000_000, 1_000_000_000, 1_000_000_000, 1_000_000_000);
        let pos = c1_position();
        let col = feed(0, WAD);
        let loan = feed(1, WAD);
        let now = 1_700_000_000u64;

        let mut bad_pos = pos.clone();
        bad_pos.market_id = 1;
        let err = simulate_liquidation(&market, &pool, &bad_pos, &col, &loan, now, 1_000, 0)
            .unwrap_err();
        assert!(
            matches!(err, CoreError::InvalidInput(ref msg) if msg.contains("state mismatch")),
            "unexpected error: {err:?}"
        );
        assert!(matches!(
            scan_position(&market, &pool, &bad_pos, &col, &loan, now),
            Err(CoreError::InvalidInput(_))
        ));

        let mut bad_pool = pool.clone();
        bad_pool.market_id = 2;
        let err =
            simulate_liquidation(&market, &bad_pool, &pos, &col, &loan, now, 1_000, 0).unwrap_err();
        assert!(
            matches!(err, CoreError::InvalidInput(ref msg) if msg.contains("state mismatch")),
            "unexpected error: {err:?}"
        );
        assert!(matches!(
            scan_position(&market, &bad_pool, &pos, &col, &loan, now),
            Err(CoreError::InvalidInput(_))
        ));
    }
}
