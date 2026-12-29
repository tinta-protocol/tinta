//! Exact fixed-point math matching `contracts/contracts/common/math.tolk`
//! bit-for-bit using checked `u128` / `i128` / 256-bit intermediates.

use crate::error::{CoreError, CoreResult};
use crate::u256::{
    mul3_div_floor_u128, mul_div_ceil_u128, mul_div_floor_u128, mul_div_floor_wide, U256,
};

pub const WAD: u128 = 1_000_000_000_000_000_000; // 10^18
pub const RAY: u128 = 1_000_000_000_000_000_000_000_000_000; // 10^27
pub const SECONDS_PER_YEAR: u128 = 31_557_600; // 365.25 * 86400
pub const VIRTUAL_SHARES: u128 = 1_000_000; // 10^6
pub const VIRTUAL_ASSETS: u128 = 1;
pub const RAY_PER_WAD: u128 = 1_000_000_000; // 10^9
pub const MAX_EXP_INPUT_RAY: u128 = 4_000_000_000_000_000_000_000_000_000; // 4 * RAY
pub const STEP_4_RAY: u128 = 54_598_150_033_273_397_717_982_283_319; // exact pade33_m6(MAX_EXP_INPUT_RAY)
pub const MAX_UINT128: u128 = u128::MAX;
pub const HF_INFINITE_WAD: u128 = 1_000_000_000_000_000_000_000_000_000_000; // 10^30

#[inline]
pub fn clamp_uint128_i128(x: i128) -> u128 {
    if x <= 0 {
        0
    } else if (x as u128) > MAX_UINT128 {
        MAX_UINT128
    } else {
        x as u128
    }
}

#[inline]
pub fn clamp_int(x: u128, lo: u128, hi: u128) -> u128 {
    if x < lo {
        lo
    } else if x > hi {
        hi
    } else {
        x
    }
}

#[inline]
pub fn min_int(a: u128, b: u128) -> u128 {
    if a < b {
        a
    } else {
        b
    }
}

#[inline]
pub fn max_int(a: u128, b: u128) -> u128 {
    if a > b {
        a
    } else {
        b
    }
}

pub fn pow10(dec: u32) -> CoreResult<u128> {
    match dec {
        6 => Ok(1_000_000),
        8 => Ok(100_000_000),
        9 => Ok(1_000_000_000),
        _ => {
            let mut res: u128 = 1;
            for _ in 0..dec {
                res = res
                    .checked_mul(10)
                    .ok_or_else(|| CoreError::overflow("pow10 overflow"))?;
            }
            Ok(res)
        }
    }
}

pub fn validate_irm_params(u_star_wad: u128, kd_wad: u128, ku_wad: u128) -> CoreResult<()> {
    if !(u_star_wad > 0 && u_star_wad < WAD && kd_wad > WAD && ku_wad > WAD) {
        return Err(CoreError::invalid(
            "ERR_INVALID_PARAM: invalid IRM parameters",
        ));
    }
    Ok(())
}

// ============================================================================
// 1. Virtual shares / assets and directed rounding
// ============================================================================

pub fn to_shares_floor(assets: u128, total_assets: u128, total_shares: u128) -> CoreResult<u128> {
    if assets == 0 {
        return Ok(0);
    }
    let den = total_assets
        .checked_add(VIRTUAL_ASSETS)
        .ok_or_else(|| CoreError::overflow("to_shares_floor total_assets overflow"))?;
    let num = total_shares
        .checked_add(VIRTUAL_SHARES)
        .ok_or_else(|| CoreError::overflow("to_shares_floor total_shares overflow"))?;
    mul_div_floor_u128(assets, num, den)
}

pub fn to_shares_ceil(assets: u128, total_assets: u128, total_shares: u128) -> CoreResult<u128> {
    if assets == 0 {
        return Ok(0);
    }
    let den = total_assets
        .checked_add(VIRTUAL_ASSETS)
        .ok_or_else(|| CoreError::overflow("to_shares_ceil total_assets overflow"))?;
    let num = total_shares
        .checked_add(VIRTUAL_SHARES)
        .ok_or_else(|| CoreError::overflow("to_shares_ceil total_shares overflow"))?;
    mul_div_ceil_u128(assets, num, den)
}

pub fn to_assets_floor(shares: u128, total_assets: u128, total_shares: u128) -> CoreResult<u128> {
    if shares == 0 {
        return Ok(0);
    }
    let num = total_assets
        .checked_add(VIRTUAL_ASSETS)
        .ok_or_else(|| CoreError::overflow("to_assets_floor total_assets overflow"))?;
    let den = total_shares
        .checked_add(VIRTUAL_SHARES)
        .ok_or_else(|| CoreError::overflow("to_assets_floor total_shares overflow"))?;
    mul_div_floor_u128(shares, num, den)
}

pub fn to_assets_ceil(shares: u128, total_assets: u128, total_shares: u128) -> CoreResult<u128> {
    if shares == 0 {
        return Ok(0);
    }
    let num = total_assets
        .checked_add(VIRTUAL_ASSETS)
        .ok_or_else(|| CoreError::overflow("to_assets_ceil total_assets overflow"))?;
    let den = total_shares
        .checked_add(VIRTUAL_SHARES)
        .ok_or_else(|| CoreError::overflow("to_assets_ceil total_shares overflow"))?;
    mul_div_ceil_u128(shares, num, den)
}

// ============================================================================
// 2. Pade33_m6(x_ray)
// ============================================================================

/// Branchless Pade[3/3] approximation of `exp(x)` for `0 <= x <= 4 * RAY`
/// with 6 squarings and guard `max(r, RAY + x)`. Matches `pade33M6` in Tolk
/// and TS exactly.
pub fn pade33_m6(x_ray: u128) -> CoreResult<u128> {
    if x_ray == 0 {
        return Ok(RAY);
    }
    let x = if x_ray > MAX_EXP_INPUT_RAY {
        MAX_EXP_INPUT_RAY
    } else {
        x_ray
    };
    let y = x >> 6;
    let y2 = mul_div_floor_u128(y, y, RAY)?;
    let y3 = mul_div_floor_u128(y2, y, RAY)?;
    let c120 = 120u128
        .checked_mul(RAY)
        .ok_or_else(|| CoreError::overflow("pade33 c120 overflow"))?;
    let c60y = 60u128
        .checked_mul(y)
        .ok_or_else(|| CoreError::overflow("pade33 c60y overflow"))?;
    let c12y2 = 12u128
        .checked_mul(y2)
        .ok_or_else(|| CoreError::overflow("pade33 c12y2 overflow"))?;
    let num = c120
        .checked_add(c60y)
        .and_then(|v| v.checked_add(c12y2))
        .and_then(|v| v.checked_add(y3))
        .ok_or_else(|| CoreError::overflow("pade33 numerator overflow"))?;
    let den = c120
        .checked_sub(c60y)
        .and_then(|v| v.checked_add(c12y2))
        .and_then(|v| v.checked_sub(y3))
        .ok_or_else(|| CoreError::math("pade33 denominator underflow"))?;
    if den == 0 {
        return Err(CoreError::math("pade33 denominator is zero"));
    }
    let mut r = mul_div_floor_u128(num, RAY, den)?;
    // 6 squarings: ^2, ^4, ^8, ^16, ^32, ^64
    for _ in 0..6 {
        r = mul_div_floor_u128(r, r, RAY)?;
    }
    let lb = RAY
        .checked_add(x)
        .ok_or_else(|| CoreError::overflow("pade33 lower bound overflow"))?;
    Ok(if r < lb { lb } else { r })
}

/// `exp(-x_ray) = floor(RAY^2 / Pade33_m6(x_ray))`, chunked above `4 * RAY`.
pub fn exp_neg_ray(x_ray: u128) -> CoreResult<u128> {
    if x_ray == 0 {
        return Ok(RAY);
    }
    let cap = 40u128
        .checked_mul(RAY)
        .ok_or_else(|| CoreError::overflow("expNegRay cap overflow"))?;
    if x_ray >= cap {
        return Ok(0);
    }
    let mut remaining = x_ray;
    let mut res = RAY;
    while remaining > MAX_EXP_INPUT_RAY {
        res = mul_div_floor_u128(res, RAY, STEP_4_RAY)?;
        remaining -= MAX_EXP_INPUT_RAY;
    }
    let pos = pade33_m6(remaining)?;
    mul_div_floor_u128(res, RAY, pos)
}

/// Exact `floor(a * b / c)` using a 512-bit intermediate product, returning U256.
/// Mirrors TVM `mulDivFloor`, whose intermediate is 513-bit.
fn mul_div_floor_wide_u256(a: U256, b: U256, c: U256) -> CoreResult<U256> {
    if c.is_zero() {
        return Err(CoreError::math("wide mul_div_floor division by zero"));
    }
    // 256 x 256 -> 512-bit product in 8 little-endian 64-bit limbs.
    let mut prod = [0u64; 8];
    for i in 0..4 {
        let ai = a.0[i] as u128;
        if ai == 0 {
            continue;
        }
        let mut carry: u128 = 0;
        for j in 0..4 {
            let t = ai * (b.0[j] as u128) + (prod[i + j] as u128) + carry;
            prod[i + j] = t as u64;
            carry = t >> 64;
        }
        let mut k = i + 4;
        while carry != 0 {
            if k >= 8 {
                return Err(CoreError::overflow("wide mul_div_floor product overflow"));
            }
            let t = (prod[k] as u128) + carry;
            prod[k] = t as u64;
            carry = t >> 64;
            k += 1;
        }
    }
    // Exact binary long division of the 512-bit product by the 256-bit divisor.
    let mut q = [0u64; 4];
    let mut r = U256::ZERO;
    for bit in (0..512).rev() {
        let next_bit = (prod[bit / 64] >> (bit % 64)) & 1;
        let overflow = (r.0[3] >> 63) != 0;
        let mut nr = [0u64; 4];
        let mut carry = next_bit;
        for limb in 0..4 {
            nr[limb] = (r.0[limb] << 1) | carry;
            carry = r.0[limb] >> 63;
        }
        r = U256(nr);
        if overflow || r >= c {
            let mut borrow: u128 = 0;
            let mut out = [0u64; 4];
            for limb in 0..4 {
                let ai = r.0[limb] as u128;
                let bi = c.0[limb] as u128 + borrow;
                if ai >= bi {
                    out[limb] = (ai - bi) as u64;
                    borrow = 0;
                } else {
                    out[limb] = ((1u128 << 64) + ai - bi) as u64;
                    borrow = 1;
                }
            }
            r = U256(out);
            if bit >= 256 {
                return Err(CoreError::overflow("wide mul_div_floor quotient overflow"));
            }
            q[bit / 64] |= 1u64 << (bit % 64);
        }
    }
    Ok(U256(q))
}

/// Saturating variant of `mul_div_floor_wide_u256`: returns `U256::MAX` when
/// the exact quotient exceeds 256 bits. Used for IRM intermediates that are
/// immediately compared against clamp bounds.
fn mul_div_floor_wide_u256_saturating(a: U256, b: U256, c: U256) -> CoreResult<U256> {
    match mul_div_floor_wide_u256(a, b, c) {
        Ok(v) => Ok(v),
        Err(CoreError::Overflow(_)) => Ok(U256::MAX),
        Err(err) => Err(err),
    }
}

/// RAY-scaled exponentiation via binary exponentiation, matching Tolk `powRay`.
fn pow_ray_u256(base_ray: u128, exp: u32) -> CoreResult<U256> {
    let ray = U256::from_u128(RAY);
    let mut result = ray;
    let mut base = U256::from_u128(base_ray);
    let mut e = exp;
    while e > 0 {
        if (e & 1) != 0 {
            result = mul_div_floor_wide_u256(result, base, ray)?;
        }
        e >>= 1;
        if e > 0 {
            base = mul_div_floor_wide_u256(base, base, ray)?;
        }
    }
    Ok(result)
}

// ============================================================================
// 3. Bounded C^1 adaptive curve IRM (direct compounding)
// ============================================================================

pub fn compute_utilization_wad(total_borrow: u128, total_supply: u128) -> CoreResult<u128> {
    if total_supply == 0 {
        return Ok(0);
    }
    if total_borrow >= total_supply {
        return Ok(WAD);
    }
    mul_div_floor_u128(total_borrow, WAD, total_supply)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IrmAccrual {
    pub new_r_star_wad: u128,
    pub avg_rate_wad: u128,
    pub inst_rate_wad: u128,
    pub delta_borrow: u128,
    pub delta_reserve: u128,
}

#[allow(clippy::too_many_arguments)]
pub fn compute_irm_accrual(
    total_supply: u128,
    total_borrow: u128,
    r_star_wad: u128,
    dt_sec: u128,
    u_star_wad: u128,
    kd_wad: u128,
    ku_wad: u128,
    kp_wad: u128,
    dz_max_wad: u128,
    r_star_min_wad: u128,
    r_star_max_wad: u128,
    r_min_wad: u128,
    r_max_wad: u128,
    reserve_factor_wad: u128,
) -> CoreResult<IrmAccrual> {
    validate_irm_params(u_star_wad, kd_wad, ku_wad)?;
    let u = compute_utilization_wad(total_borrow, total_supply)?;

    // Normalized error e(u) in [-WAD, WAD].
    let e_wad: i128 = if u >= u_star_wad {
        let v = mul_div_floor_u128(u - u_star_wad, WAD, WAD - u_star_wad)?;
        v as i128
    } else {
        let v = mul_div_floor_u128(u_star_wad - u, WAD, u_star_wad)?;
        -(v as i128)
    };

    // Curve multiplier c(u) with C^1 smoothness at u*.
    let kd_term = WAD
        .checked_sub(mul_div_floor_u128(WAD, WAD, kd_wad)?)
        .ok_or_else(|| CoreError::overflow("IRM kd_term underflow"))?;
    let c_wad: U256 = if e_wad < 0 {
        let abs_e = (-e_wad) as u128;
        let sub = mul_div_floor_u128(kd_term, abs_e, WAD)?;
        let c = WAD
            .checked_sub(sub)
            .ok_or_else(|| CoreError::overflow("IRM c_wad underflow"))?;
        U256::from_u128(c)
    } else if e_wad > 0 {
        // Compute pre-clamp intermediates in U256: extreme valid params can
        // exceed u128 before the `sub >= WAD` clamp makes lambda zero.
        let slope_below = U256::from_u128(kd_term).mul_div_floor(
            U256::from_u128(WAD),
            U256::from_u128(u_star_wad),
        )?;
        let ratio_above = U256::from_u128(WAD - u_star_wad).mul_div_floor(
            U256::from_u128(WAD),
            U256::from_u128(ku_wad - WAD),
        )?;
        let sub = slope_below.mul_div_floor(ratio_above, U256::from_u128(WAD))?;
        let lambda_wad = if sub >= U256::from_u128(WAD) {
            0
        } else {
            WAD - sub.to_u128()?
        };
        let e = e_wad as u128;
        let e2 = mul_div_floor_u128(e, e, WAD)?;
        let inner_a = mul_div_floor_u128(WAD - lambda_wad, e, WAD)?;
        let inner_b = mul_div_floor_u128(lambda_wad, e2, WAD)?;
        let inner = inner_a
            .checked_add(inner_b)
            .ok_or_else(|| CoreError::overflow("IRM inner overflow"))?;
        let term = U256::from_u128(ku_wad - WAD)
            .mul_div_floor(U256::from_u128(inner), U256::from_u128(WAD))?;
        U256::from_u128(WAD)
            .checked_add(term)
            .map_err(|_| CoreError::overflow("IRM c_wad overflow"))?
    } else {
        U256::from_u128(WAD)
    };

    // Clamp dz = k_p * e(u) * dt / SECONDS_PER_YEAR into [-dzMax, +dzMax].
    let clamped_old = clamp_int(r_star_wad, r_star_min_wad, r_star_max_wad);
    let mut new_r_star = clamped_old;
    if dt_sec > 0 && e_wad != 0 {
        let abs_e = e_wad.unsigned_abs();
        let step = mul_div_floor_u128(kp_wad, abs_e, WAD)?;
        let raw_dz_wad = U256::from_u128(step).mul_div_floor(
            U256::from_u128(dt_sec),
            U256::from_u128(SECONDS_PER_YEAR),
        )?;
        let abs_dz_wad = if raw_dz_wad >= U256::from_u128(dz_max_wad) {
            dz_max_wad
        } else {
            raw_dz_wad.to_u128()?
        };
        let abs_dz_ray = U256::from_u128(abs_dz_wad)
            .checked_mul(U256::from_u128(RAY_PER_WAD))
            .map_err(|_| CoreError::overflow("IRM abs_dz_ray overflow"))?;
        let updated: Option<u128> = if e_wad > 0 {
            let x = if abs_dz_ray > U256::from_u128(MAX_EXP_INPUT_RAY) {
                MAX_EXP_INPUT_RAY
            } else {
                abs_dz_ray.to_u128()?
            };
            let exp_factor = pade33_m6(x)?;
            mul_div_floor_wide(
                new_r_star,
                U256::from_u128(exp_factor),
                U256::from_u128(RAY),
            )?
        } else {
            let exp_neg = if abs_dz_ray >= U256::from_u128(40 * RAY) {
                0
            } else {
                exp_neg_ray(abs_dz_ray.to_u128()?)?
            };
            mul_div_floor_wide(new_r_star, U256::from_u128(exp_neg), U256::from_u128(RAY))?
        };
        new_r_star = match updated {
            Some(v) => v,
            None => r_star_max_wad,
        };
        new_r_star = clamp_int(new_r_star, r_star_min_wad, r_star_max_wad);
    }

    let avg_r_star = U256::from_u128(clamped_old)
        .checked_add(U256::from_u128(new_r_star))
        .map_err(|_| CoreError::overflow("IRM avg_r_star overflow"))?
        .shr1()
        .to_u128()?;
    let avg_rate_raw = mul_div_floor_wide(avg_r_star, c_wad, U256::from_u128(WAD))?;
    let avg_rate = clamp_int(avg_rate_raw.unwrap_or(r_max_wad), r_min_wad, r_max_wad);
    let inst_rate_raw = mul_div_floor_wide(new_r_star, c_wad, U256::from_u128(WAD))?;
    let inst_rate = clamp_int(inst_rate_raw.unwrap_or(r_max_wad), r_min_wad, r_max_wad);

    let mut delta_borrow: u128 = 0;
    let mut delta_reserve: u128 = 0;
    if dt_sec > 0 && total_borrow > 0 {
        // Tolk: avgRate * RAY_PER_WAD is an exact integer product, then
        // mulDivFloor(..., dtSec, SECONDS_PER_YEAR). Compute the pre-clamp
        // quotient in U256 and saturate when the quotient exceeds 256 bits
        // (it is immediately checked against the k>=23 saturation bound).
        let scaled_rate = U256::from_u128(avg_rate)
            .checked_mul(U256::from_u128(RAY_PER_WAD))
            .map_err(|_| CoreError::overflow("IRM xRay overflow"))?;
        let x_ray = mul_div_floor_wide_u256_saturating(
            scaled_rate,
            U256::from_u128(dt_sec),
            U256::from_u128(SECONDS_PER_YEAR),
        )?;
        let max_step = U256::from_u128(MAX_EXP_INPUT_RAY);
        if x_ray <= max_step {
            let factor_ray = pade33_m6(x_ray.to_u128()?)?;
            let factor_minus_ray = factor_ray
                .checked_sub(RAY)
                .ok_or_else(|| CoreError::overflow("IRM factor below RAY"))?;
            let raw_delta = U256::from_u128(total_borrow)
                .mul_div_floor(U256::from_u128(factor_minus_ray), U256::from_u128(RAY))?;
            delta_borrow = if raw_delta >= U256::from_u128(u128::MAX) {
                u128::MAX
            } else {
                raw_delta.to_u128()?
            };
            delta_reserve = mul_div_floor_u128(delta_borrow, reserve_factor_wad, WAD)?;
        } else {
            let (k, rem) = x_ray.div_rem(max_step)?;
            if k >= U256::from_u64(23) {
                delta_borrow = MAX_UINT128;
                delta_reserve = mul_div_floor_u128(delta_borrow, reserve_factor_wad, WAD)?;
            } else {
                let factor_ray = pow_ray_u256(STEP_4_RAY, k.to_u64()? as u32)?;
                let total_b = U256::from_u128(total_borrow);
                let ray = U256::from_u128(RAY);
                let acc0 = mul_div_floor_wide_u256(total_b, factor_ray, ray)?;
                let delta0 = acc0.checked_sub(total_b)?;
                if delta0 >= U256::from_u128(MAX_UINT128) {
                    delta_borrow = MAX_UINT128;
                    delta_reserve =
                        mul_div_floor_u128(delta_borrow, reserve_factor_wad, WAD)?;
                } else {
                    let mut acc = acc0;
                    if !rem.is_zero() {
                        let last_step = pade33_m6(rem.to_u128()?)?;
                        acc = acc.mul_div_floor(U256::from_u128(last_step), ray)?;
                    }
                    let delta = acc.checked_sub(total_b)?;
                    delta_borrow = if delta >= U256::from_u128(MAX_UINT128) {
                        MAX_UINT128
                    } else {
                        delta.to_u128()?
                    };
                    delta_reserve =
                        mul_div_floor_u128(delta_borrow, reserve_factor_wad, WAD)?;
                }
            }
        }
    }

    Ok(IrmAccrual {
        new_r_star_wad: new_r_star,
        avg_rate_wad: avg_rate,
        inst_rate_wad: inst_rate,
        delta_borrow,
        delta_reserve,
    })
}

// ============================================================================
// 4. Pessimistic health factor, dynamic LIF & exact-to-target-HF
// ============================================================================

pub fn value_in_wad(amount: u128, price_wad: u128, decimals: u32) -> CoreResult<u128> {
    if amount == 0 {
        return Ok(0);
    }
    let scale = pow10(decimals)?;
    mul_div_floor_u128(amount, price_wad, scale)
}

pub fn compute_health_factor_wad(
    col_value_wad: u128,
    debt_value_wad: u128,
    lltv_wad: u128,
) -> CoreResult<u128> {
    if debt_value_wad == 0 {
        return Ok(HF_INFINITE_WAD);
    }
    let weighted = mul_div_floor_u128(col_value_wad, lltv_wad, WAD)?;
    mul_div_floor_u128(weighted, WAD, debt_value_wad)
}

pub fn compute_lif_cap_wad(
    lltv_wad: u128,
    lif_max_wad: u128,
    epsilon_wad: u128,
) -> CoreResult<u128> {
    let solvency_cap = mul_div_floor_u128(
        WAD.checked_sub(epsilon_wad)
            .ok_or_else(|| CoreError::overflow("LIF epsilon exceeds WAD"))?,
        WAD,
        lltv_wad,
    )?;
    Ok(min_int(lif_max_wad, solvency_cap))
}

pub fn compute_dynamic_lif_wad(
    hf_wad: u128,
    lltv_wad: u128,
    hf_crit_wad: u128,
    lif_min_wad: u128,
    lif_max_wad: u128,
    epsilon_wad: u128,
) -> CoreResult<u128> {
    let lif_cap = compute_lif_cap_wad(lltv_wad, lif_max_wad, epsilon_wad)?;
    if lif_cap <= lif_min_wad {
        return Ok(lif_min_wad);
    }
    if hf_wad >= WAD {
        return Ok(lif_min_wad);
    }
    let denom = WAD
        .checked_sub(hf_crit_wad)
        .ok_or_else(|| CoreError::overflow("LIF hfCrit exceeds WAD"))?;
    if denom == 0 {
        return Ok(lif_cap);
    }
    let raw_t = mul_div_floor_u128(WAD - hf_wad, WAD, denom)?;
    let t = clamp_int(raw_t, 0, WAD);
    let extra = mul_div_floor_u128(
        lif_cap
            .checked_sub(lif_min_wad)
            .ok_or_else(|| CoreError::overflow("LIF cap below min"))?,
        t,
        WAD,
    )?;
    lif_min_wad
        .checked_add(extra)
        .ok_or_else(|| CoreError::overflow("LIF addition overflow"))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExactToTargetRepay {
    pub target_repay_value_wad: u128,
    pub is_full_close: bool,
    pub lif_wad: u128,
}

#[allow(clippy::too_many_arguments)]
pub fn compute_exact_to_target_repay(
    col_value_wad: u128,
    debt_value_wad: u128,
    hf_wad: u128,
    lltv_wad: u128,
    hf_target_wad: u128,
    hf_crit_wad: u128,
    lif_min_wad: u128,
    lif_max_wad: u128,
    epsilon_wad: u128,
    dust_value_wad: u128,
) -> CoreResult<ExactToTargetRepay> {
    let lif_wad = compute_dynamic_lif_wad(
        hf_wad,
        lltv_wad,
        hf_crit_wad,
        lif_min_wad,
        lif_max_wad,
        epsilon_wad,
    )?;
    let lif_lltv = mul_div_floor_u128(lif_wad, lltv_wad, WAD)?;
    if hf_wad <= lif_lltv {
        return Ok(ExactToTargetRepay {
            target_repay_value_wad: debt_value_wad,
            is_full_close: true,
            lif_wad,
        });
    }
    let den = hf_target_wad
        .checked_sub(lif_lltv)
        .ok_or_else(|| CoreError::overflow("ERR_OVERFLOW_GUARD: hfTarget <= lif*lltv"))?;
    if den == 0 {
        return Err(CoreError::overflow(
            "ERR_OVERFLOW_GUARD: hfTarget - lif*lltv == 0",
        ));
    }
    let num = hf_target_wad
        .checked_sub(hf_wad)
        .ok_or_else(|| CoreError::overflow("exact repay hf exceeds target"))?;
    let repay_val = mul_div_ceil_u128(debt_value_wad, num, den)?;
    if repay_val >= debt_value_wad {
        return Ok(ExactToTargetRepay {
            target_repay_value_wad: debt_value_wad,
            is_full_close: true,
            lif_wad,
        });
    }
    let remaining = debt_value_wad - repay_val;
    if remaining < dust_value_wad {
        return Ok(ExactToTargetRepay {
            target_repay_value_wad: debt_value_wad,
            is_full_close: true,
            lif_wad,
        });
    }
    // `col_value_wad` is part of the signature for parity/documentation; the
    // closed form only needs debt/hf/target values.
    let _ = col_value_wad;
    Ok(ExactToTargetRepay {
        target_repay_value_wad: repay_val,
        is_full_close: false,
        lif_wad,
    })
}

// ============================================================================
// 5. Pessimistic oracle confidence expansion
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OracleBand {
    pub p_low_wad: u128,
    pub p_high_wad: u128,
    pub rel_sigma_wad: u128,
}

pub fn compute_conservative_oracle_band(
    price_wad: u128,
    sigma0_wad: u128,
    age_sec: i64,
    gamma_per_sec_wad: u128,
    alpha_wad: u128,
) -> CoreResult<OracleBand> {
    if price_wad == 0 {
        return Err(CoreError::invalid(
            "ERR_ORACLE_PROOF_INVALID: price must be positive",
        ));
    }
    if age_sec <= 0 {
        let rel_sigma = mul_div_floor_u128(sigma0_wad, WAD, price_wad)?;
        let haircut_floor = mul_div_floor_u128(alpha_wad, sigma0_wad, WAD)?;
        let haircut_ceil = mul_div_ceil_u128(alpha_wad, sigma0_wad, WAD)?;
        let p_low = if price_wad > haircut_floor {
            price_wad - haircut_floor
        } else {
            1
        };
        let p_high = price_wad
            .checked_add(haircut_ceil)
            .ok_or_else(|| CoreError::overflow("oracle pHigh overflow"))?;
        return Ok(OracleBand {
            p_low_wad: p_low,
            p_high_wad: p_high,
            rel_sigma_wad: rel_sigma,
        });
    }
    let age = age_sec as u128;
    let x_product = U256::from_u128(gamma_per_sec_wad)
        .checked_mul(U256::from_u128(RAY_PER_WAD))
        .ok()
        .and_then(|v| v.checked_mul(U256::from_u128(age)).ok());
    let x_ray = match x_product {
        Some(p) if p <= U256::from_u128(MAX_EXP_INPUT_RAY) => p.to_u128()?,
        _ => MAX_EXP_INPUT_RAY,
    };
    let mult = pade33_m6(x_ray)?;
    let sigma_eff = mul_div_floor_u128(sigma0_wad, mult, RAY)?;
    let rel_sigma = mul_div_floor_u128(sigma_eff, WAD, price_wad)?;
    let haircut_floor = mul_div_floor_u128(alpha_wad, sigma_eff, WAD)?;
    let haircut_ceil = mul_div_ceil_u128(alpha_wad, sigma_eff, WAD)?;
    let p_low = if price_wad > haircut_floor {
        price_wad - haircut_floor
    } else {
        1
    };
    let p_high = price_wad
        .checked_add(haircut_ceil)
        .ok_or_else(|| CoreError::overflow("oracle pHigh overflow"))?;
    Ok(OracleBand {
        p_low_wad: p_low,
        p_high_wad: p_high,
        rel_sigma_wad: rel_sigma,
    })
}

// ============================================================================
// 6. EWMA outflow circuit breaker
// ============================================================================

pub fn compute_ewma_outflow(
    prev_outflow: u128,
    dt_sec: u128,
    window_sec: u128,
    out_amt: u128,
    in_amt: u128,
    beta_in_wad: u128,
) -> CoreResult<u128> {
    let mut decayed = prev_outflow;
    if dt_sec > 0 && window_sec > 0 && prev_outflow > 0 {
        let x_ray = mul_div_floor_u128(dt_sec, RAY, window_sec)?;
        let decay_ray = exp_neg_ray(x_ray)?;
        decayed = mul_div_floor_u128(prev_outflow, decay_ray, RAY)?;
    }
    let in_credit = mul_div_floor_u128(in_amt, beta_in_wad, WAD)?;
    let pos = U256::from_u128(decayed)
        .checked_add(U256::from_u128(out_amt))
        .map_err(|_| CoreError::overflow("EWMA outflow overflow"))?;
    let credit = U256::from_u128(in_credit);
    if pos > credit {
        pos.checked_sub(credit)
            .map_err(|_| CoreError::overflow("EWMA subtraction underflow"))?
            .to_u128()
    } else {
        Ok(0)
    }
}

/// Expose `mul3_div_floor_u128` re-export for callers that need triple products.
pub fn mul3_div_floor(a: u128, b: u128, c: u128, d: u128) -> CoreResult<u128> {
    mul3_div_floor_u128(a, b, c, d)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pade33_m6_matches_known_values() {
        assert_eq!(pade33_m6(0).unwrap(), RAY);
        // Golden values verified against services/src/oracle-relayer/aggregator.ts.
        assert_eq!(
            pade33_m6(RAY).unwrap(),
            2_718_281_828_459_045_627_786_698_969
        );
        assert_eq!(
            pade33_m6(RAY / 1000).unwrap(),
            1_001_000_500_166_708_341_668_055_660
        );
        assert_eq!(
            pade33_m6(4 * RAY).unwrap(),
            54_598_150_033_273_397_717_982_283_319
        );
        assert_eq!(
            pade33_m6(5 * RAY).unwrap(),
            54_598_150_033_273_397_717_982_283_319
        );
        // Guard max(r, RAY + x) holds for small x.
        let small_x = RAY / 1000;
        let small = pade33_m6(small_x).unwrap();
        assert!(small >= RAY + small_x);
        // For small positive x the pade approximation is close to exp(x).
        assert!(small > RAY + small_x);
        assert!(small < RAY + 2 * small_x);
        // Clamping above 4*RAY matches pade33_m6(4*RAY).
        assert_eq!(
            pade33_m6(5 * RAY).unwrap(),
            pade33_m6(MAX_EXP_INPUT_RAY).unwrap()
        );
        assert!(pade33_m6(MAX_EXP_INPUT_RAY).unwrap() > 54 * RAY);
    }

    #[test]
    fn exp_neg_ray_matches_chunking() {
        assert_eq!(exp_neg_ray(0).unwrap(), RAY);
        assert_eq!(exp_neg_ray(40 * RAY).unwrap(), 0);
        let v = exp_neg_ray(RAY).unwrap();
        assert!(v > 367_879_441_000_000_000_000_000_000);
        assert!(v < 367_879_442_000_000_000_000_000_000);
        // Chunked x > 4*RAY should equal product of chunks.
        let x = 5 * RAY;
        let chunked = exp_neg_ray(x).unwrap();
        let pos1 = pade33_m6(MAX_EXP_INPUT_RAY).unwrap();
        assert_eq!(pos1, STEP_4_RAY);
        let pos2 = pade33_m6(RAY).unwrap();
        let manual =
            mul_div_floor_u128(mul_div_floor_u128(RAY, RAY, STEP_4_RAY).unwrap(), RAY, pos2)
                .unwrap();
        assert_eq!(chunked, manual);
    }

    #[test]
    fn step_4_ray_matches_pade33_m6_max_and_saturates_at_k23() {
        assert_eq!(STEP_4_RAY, pade33_m6(MAX_EXP_INPUT_RAY).unwrap());
        assert_eq!(STEP_4_RAY, 54_598_150_033_273_397_717_982_283_319);
        // STEP_4_RAY^23 / RAY^22 > 2^128 => k >= 23 always saturates.
        let factor23 = pow_ray_u256(STEP_4_RAY, 23).unwrap();
        let acc = mul_div_floor_wide_u256(U256::ONE, factor23, U256::from_u128(RAY)).unwrap();
        assert!(acc > U256::from_u128(MAX_UINT128));
    }

    #[test]
    fn irm_accrual_chunked_pow_matches_reference_and_saturates() {
        let reserve_factor = WAD / 10;
        let call = |total_supply: u128, total_borrow: u128, dt_sec: u128| {
            compute_irm_accrual(
                total_supply,
                total_borrow,
                WAD,                      // rStar
                dt_sec,
                WAD / 2,                  // uStar = 50%
                2 * WAD,
                3 * WAD,
                2 * WAD,
                WAD / 5,
                0,
                10 * WAD,
                0,
                10 * WAD,
                reserve_factor,
            )
            .unwrap()
        };
        let ray = U256::from_u128(RAY);
        let max_u128 = U256::from_u128(MAX_UINT128);
        for k in 1u32..=22 {
            // totalSupply = 2 * totalBorrow with totalBorrow = 1 => u == uStar, e == 0,
            // so avgRate == WAD and xRay == floor(RAY * dt / SECONDS_PER_YEAR).
            let dt_exact = (k as u128) * 4 * SECONDS_PER_YEAR;
            let r0 = call(2, 1, dt_exact);
            let factor = pow_ray_u256(STEP_4_RAY, k).unwrap();
            let acc0 = mul_div_floor_wide_u256(U256::ONE, factor, ray).unwrap();
            let delta0 = acc0.checked_sub(U256::ONE).unwrap();
            let expected0 = if delta0 >= max_u128 {
                MAX_UINT128
            } else {
                delta0.to_u128().unwrap()
            };
            assert_eq!(r0.delta_borrow, expected0, "k={k}");
            assert_eq!(
                r0.delta_reserve,
                mul_div_floor_u128(expected0, reserve_factor, WAD).unwrap(),
                "k={k} reserve"
            );

            // Add exactly one 4*RAY step remainder (rem == RAY > 0).
            let dt_rem = dt_exact + SECONDS_PER_YEAR;
            let r1 = call(2, 1, dt_rem);
            let last_step = pade33_m6(RAY).unwrap();
            let acc1 = acc0
                .mul_div_floor(U256::from_u128(last_step), ray)
                .unwrap();
            let delta1 = acc1.checked_sub(U256::ONE).unwrap();
            let expected1 = if delta1 >= max_u128 {
                MAX_UINT128
            } else {
                delta1.to_u128().unwrap()
            };
            assert_eq!(r1.delta_borrow, expected1, "k={k} rem");
            assert_eq!(
                r1.delta_reserve,
                mul_div_floor_u128(expected1, reserve_factor, WAD).unwrap(),
                "k={k} rem reserve"
            );
        }

        // Golden values cross-checked against the Tolk contract implementation.
        let g1 = call(2, 1, 4 * SECONDS_PER_YEAR);
        assert_eq!(g1.delta_borrow, 53);
        assert_eq!(g1.delta_reserve, 5);
        let g22 = call(2, 1, 22 * 4 * SECONDS_PER_YEAR);
        assert_eq!(
            g22.delta_borrow,
            165_163_625_507_995_912_746_796_853_097_512_233_403
        );
        assert_eq!(
            g22.delta_reserve,
            16_516_362_550_799_591_274_679_685_309_751_223_340
        );
        let g22_rem = call(2, 1, 22 * 4 * SECONDS_PER_YEAR + SECONDS_PER_YEAR / 2);
        assert_eq!(
            g22_rem.delta_borrow,
            272_308_782_520_983_119_779_548_806_095_862_238_006
        );
        assert_eq!(
            g22_rem.delta_reserve,
            27_230_878_252_098_311_977_954_880_609_586_223_800
        );
        let g10_rem = call(2, 1, 10 * 4 * SECONDS_PER_YEAR + SECONDS_PER_YEAR);
        assert_eq!(g10_rem.delta_borrow, 639_843_493_545_191_324);
        assert_eq!(g10_rem.delta_reserve, 63_984_349_354_519_132);

        // k == 23 saturates immediately.
        let r23 = call(2, 1, 23 * 4 * SECONDS_PER_YEAR);
        assert_eq!(r23.delta_borrow, MAX_UINT128);
        assert_eq!(
            r23.delta_reserve,
            mul_div_floor_u128(MAX_UINT128, reserve_factor, WAD).unwrap()
        );

        // Huge totalBorrow with k <= 22 saturates even before applying remainder.
        let r_big = call(MAX_UINT128, MAX_UINT128, 4 * SECONDS_PER_YEAR);
        assert_eq!(r_big.delta_borrow, MAX_UINT128);
        assert_eq!(
            r_big.delta_reserve,
            mul_div_floor_u128(MAX_UINT128, reserve_factor, WAD).unwrap()
        );

        // Huge dt (u64::MAX) saturates without looping per chunk.
        let r_huge_dt = call(2, 1, u64::MAX as u128);
        assert_eq!(r_huge_dt.delta_borrow, MAX_UINT128);
        assert_eq!(
            r_huge_dt.delta_reserve,
            mul_div_floor_u128(MAX_UINT128, reserve_factor, WAD).unwrap()
        );
    }

    #[test]
    fn irm_accrual_non_chunked_saturates_large_total_borrow() {
        let reserve_factor = WAD / 10;
        let r = compute_irm_accrual(
            MAX_UINT128,
            MAX_UINT128,
            WAD,
            SECONDS_PER_YEAR,
            WAD / 2,
            2 * WAD,
            3 * WAD,
            2 * WAD,
            WAD / 5,
            0,
            10 * WAD,
            0,
            10 * WAD,
            reserve_factor,
        )
        .unwrap();
        // With dt == SECONDS_PER_YEAR, xRay == avgRate * RAY_PER_WAD; ensure this
        // vector exercises the non-chunked `xRay <= 4*RAY` branch.
        let x_ray = r.avg_rate_wad * RAY_PER_WAD;
        assert!(x_ray <= MAX_EXP_INPUT_RAY);
        assert_eq!(r.delta_borrow, MAX_UINT128);
        assert_eq!(
            r.delta_reserve,
            mul_div_floor_u128(MAX_UINT128, reserve_factor, WAD).unwrap()
        );
    }

    #[test]
    fn irm_extreme_valid_params_clamp_instead_of_overflowing() {
        let reserve_factor = WAD / 10;

        // (1) `sub` pre-clamp exceeds u128: lambda clamps to 0 rather than
        // returning a spurious overflow error.
        let r_sub = compute_irm_accrual(
            100, // total supply
            100, // total borrow => u = WAD, e = WAD
            WAD, // rStar
            0,   // dt
            1,   // uStar minimal
            2 * WAD,
            WAD + 1, // ku just above WAD => huge ratio_above
            WAD,
            WAD / 2,
            0,
            10 * WAD,
            0,
            10 * WAD,
            reserve_factor,
        )
        .unwrap();
        assert_eq!(r_sub.new_r_star_wad, WAD);
        assert_eq!(r_sub.avg_rate_wad, WAD + 1);
        assert_eq!(r_sub.inst_rate_wad, WAD + 1);
        assert_eq!(r_sub.delta_borrow, 0);

        // (2) raw abs_dz = step * dt / SECONDS_PER_YEAR exceeds u128: clamp to
        // dz_max instead of overflowing.
        let dt_abs = SECONDS_PER_YEAR + 1;
        let r_dz = compute_irm_accrual(
            100,
            100,
            WAD,
            dt_abs,
            WAD / 2,
            2 * WAD,
            3 * WAD,
            u128::MAX, // kp
            WAD / 2,   // dzMax
            0,
            2 * WAD,
            0,
            10 * WAD,
            reserve_factor,
        )
        .unwrap();
        let expected_new = mul_div_floor_u128(
            WAD,
            pade33_m6((WAD / 2) * RAY_PER_WAD).unwrap(),
            RAY,
        )
        .unwrap();
        assert_eq!(r_dz.new_r_star_wad, expected_new);
        assert!(r_dz.new_r_star_wad > WAD && r_dz.new_r_star_wad <= 2 * WAD);

        // (3) xRay = avgRate * RAY_PER_WAD * dt / SECONDS_PER_YEAR has a
        // >256-bit quotient: saturate into the k>=23 delta branch instead of
        // returning a spurious overflow error.
        let r_xray = compute_irm_accrual(
            100,
            50, // u == uStar => e = 0, c = WAD
            u128::MAX,
            u128::MAX,
            WAD / 2,
            2 * WAD,
            3 * WAD,
            2 * WAD,
            WAD / 5,
            0,
            u128::MAX,
            0,
            u128::MAX,
            reserve_factor,
        )
        .unwrap();
        assert_eq!(r_xray.new_r_star_wad, u128::MAX);
        assert_eq!(r_xray.avg_rate_wad, u128::MAX);
        assert_eq!(r_xray.inst_rate_wad, u128::MAX);
        assert_eq!(r_xray.delta_borrow, MAX_UINT128);
        assert_eq!(
            r_xray.delta_reserve,
            mul_div_floor_u128(MAX_UINT128, reserve_factor, WAD).unwrap()
        );
    }

    #[test]
    fn virtual_share_directed_rounding() {
        // 1 asset into empty pool => 1 * (0 + 1e6) / (0 + 1) = 1e6 shares floor
        assert_eq!(to_shares_floor(1, 0, 0).unwrap(), 1_000_000);
        assert_eq!(to_shares_ceil(1, 0, 0).unwrap(), 1_000_000);
        assert_eq!(to_assets_floor(1_000_000, 0, 0).unwrap(), 1);
        assert_eq!(to_assets_ceil(1_000_000, 0, 0).unwrap(), 1);
        // Non-divisible directed rounding: assets=1, totalAssets=3, totalShares=7
        // floor(1 * 1_000_007 / 4) = 250001; ceil = 250002
        assert_eq!(to_shares_floor(1, 3, 7).unwrap(), 250_001);
        assert_eq!(to_shares_ceil(1, 3, 7).unwrap(), 250_002);
        // shares=1, totalAssets=3, totalShares=7 => floor(1*4/1_000_007)=0, ceil=1
        assert_eq!(to_assets_floor(1, 3, 7).unwrap(), 0);
        assert_eq!(to_assets_ceil(1, 3, 7).unwrap(), 1);
        assert_eq!(to_shares_floor(0, 100, 100).unwrap(), 0);
        assert_eq!(to_assets_ceil(0, 100, 100).unwrap(), 0);
    }

    #[test]
    fn utilization_is_capped_at_wad() {
        assert_eq!(compute_utilization_wad(0, 0).unwrap(), 0);
        assert_eq!(compute_utilization_wad(10, 0).unwrap(), 0);
        assert_eq!(compute_utilization_wad(50, 100).unwrap(), WAD / 2);
        assert_eq!(compute_utilization_wad(100, 100).unwrap(), WAD);
        assert_eq!(compute_utilization_wad(150, 100).unwrap(), WAD);
    }

    #[test]
    fn conservative_band_matches_tolk_edge_cases() {
        let price = 2 * WAD;
        let sigma0 = WAD / 100;
        let alpha = 2 * WAD;
        let gamma = WAD / 50;
        // age 0: floor/ceil haircuts
        let b0 = compute_conservative_oracle_band(price, sigma0, 0, gamma, alpha).unwrap();
        assert_eq!(b0.rel_sigma_wad, WAD / 200); // sigma0 / price = 1% / 2 = 0.5%
        assert_eq!(b0.p_low_wad, price - 2 * sigma0);
        assert_eq!(b0.p_high_wad, price + 2 * sigma0);
        // negative age behaves like 0
        let bneg = compute_conservative_oracle_band(price, sigma0, -5, gamma, alpha).unwrap();
        assert_eq!(b0, bneg);
        // Positive age expands sigma via pade33_m6.
        let b1 = compute_conservative_oracle_band(price, sigma0, 10, gamma, alpha).unwrap();
        // Golden values verified against services TS computeConservativeBand.
        assert_eq!(b1.p_low_wad, 1_975_571_944_836_796_604);
        assert_eq!(b1.p_high_wad, 2_024_428_055_163_203_396);
        assert_eq!(b1.rel_sigma_wad, 6_107_013_790_800_849);
        let expected_mult =
            pade33_m6(mul_div_floor_u128(gamma, RAY_PER_WAD, 1).unwrap() * 10).unwrap();
        let expected_sigma = mul_div_floor_u128(sigma0, expected_mult, RAY).unwrap();
        assert_eq!(
            b1.p_high_wad,
            price + mul_div_ceil_u128(alpha, expected_sigma, WAD).unwrap()
        );
        // price low floor is 1 when haircut >= price
        let b_low = compute_conservative_oracle_band(1, 10 * WAD, 0, gamma, alpha).unwrap();
        assert_eq!(b_low.p_low_wad, 1);
        assert!(compute_conservative_oracle_band(0, sigma0, 0, gamma, alpha).is_err());
    }

    #[test]
    fn irm_accrual_is_deterministic_and_bounded() {
        let p = (
            100_000_000_000_000_000_000_000u128, // total supply
            85_000_000_000_000_000_000_000u128,  // total borrow at u* = 85%
            WAD / 20,                            // rStar 5%
            31_557_600u128,                      // 1 year
        );
        let r = compute_irm_accrual(
            p.0,
            p.1,
            p.2,
            p.3,
            850_000_000_000_000_000,
            2_000_000_000_000_000_000,
            3_000_000_000_000_000_000,
            2_000_000_000_000_000_000,
            200_000_000_000_000_000,
            10_000_000_000_000_000,
            500_000_000_000_000_000,
            10_000_000_000_000_000,
            500_000_000_000_000_000,
            100_000_000_000_000_000,
        )
        .unwrap();
        assert_eq!(r.new_r_star_wad, p.2); // at u* error is zero, rate unchanged
        assert_eq!(r.avg_rate_wad, p.2);
        assert_eq!(r.inst_rate_wad, p.2);
        // deltaBorrow = totalBorrow * (pade33_m6(avgRate*1e9*dt/year) - RAY) / RAY
        let x_ray = mul_div_floor_u128(p.2 * RAY_PER_WAD, p.3, SECONDS_PER_YEAR).unwrap();
        let factor = pade33_m6(x_ray).unwrap();
        let expected_delta = mul_div_floor_u128(p.1, factor - RAY, RAY).unwrap();
        assert_eq!(r.delta_borrow, expected_delta);
        assert_eq!(
            r.delta_reserve,
            mul_div_floor_u128(expected_delta, 100_000_000_000_000_000, WAD).unwrap()
        );
        // Above u*: rStar increases but stays clamped in [min,max].
        let r_high = compute_irm_accrual(
            p.0,
            90_000_000_000_000_000_000_000,
            p.2,
            31_557_600,
            850_000_000_000_000_000,
            2_000_000_000_000_000_000,
            3_000_000_000_000_000_000,
            2_000_000_000_000_000_000,
            200_000_000_000_000_000,
            10_000_000_000_000_000,
            500_000_000_000_000_000,
            10_000_000_000_000_000,
            500_000_000_000_000_000,
            100_000_000_000_000_000,
        )
        .unwrap();
        assert!(r_high.new_r_star_wad > p.2);
        assert!(r_high.new_r_star_wad <= 500_000_000_000_000_000);
        assert!(r_high.inst_rate_wad >= r_high.avg_rate_wad);
        assert!(r_high.delta_borrow > 0);
        // Invalid params rejected.
        assert!(compute_irm_accrual(
            p.0,
            p.1,
            p.2,
            p.3,
            0,
            2 * WAD,
            3 * WAD,
            2 * WAD,
            WAD / 5,
            WAD / 100,
            50 * WAD,
            WAD / 100,
            50 * WAD,
            WAD / 10
        )
        .is_err());
    }

    #[test]
    fn health_factor_dynamic_lif_and_exact_repay() {
        assert_eq!(
            compute_health_factor_wad(100, 0, WAD * 8 / 10).unwrap(),
            HF_INFINITE_WAD
        );
        // col 150, debt 100, lltv 0.8 => hf = 1.2
        let hf = compute_health_factor_wad(150 * WAD, 100 * WAD, 800_000_000_000_000_000).unwrap();
        assert_eq!(hf, 1_200_000_000_000_000_000);
        let lif = compute_dynamic_lif_wad(
            hf,
            800_000_000_000_000_000,
            940_000_000_000_000_000,
            1_030_000_000_000_000_000,
            1_100_000_000_000_000_000,
            20_000_000_000_000_000,
        )
        .unwrap();
        assert_eq!(lif, 1_030_000_000_000_000_000); // healthy => lifMin
        let hf_liq = 900_000_000_000_000_000u128;
        let lif_liq = compute_dynamic_lif_wad(
            hf_liq,
            800_000_000_000_000_000,
            940_000_000_000_000_000,
            1_030_000_000_000_000_000,
            1_100_000_000_000_000_000,
            20_000_000_000_000_000,
        )
        .unwrap();
        // t = (1 - 0.9)/(1 - 0.94) = 0.1/0.06 = 1.666 -> clamped to WAD => lifCap
        let lif_cap = compute_lif_cap_wad(
            800_000_000_000_000_000,
            1_100_000_000_000_000_000,
            20_000_000_000_000_000,
        )
        .unwrap();
        assert_eq!(lif_liq, lif_cap);
        assert_eq!(lif_cap, 1_100_000_000_000_000_000);
        // Exact-to-target: col 150, debt 100, hf=0.9, target 1.05, lif=1.1, lltv=.8
        // lifLltv = 0.88; repayVal = ceil(100 * (1.05 - 0.9) / (1.05 - 0.88)) = ceil(1500/17)=89
        let repay = compute_exact_to_target_repay(
            150 * WAD,
            100 * WAD,
            hf_liq,
            800_000_000_000_000_000,
            1_050_000_000_000_000_000,
            940_000_000_000_000_000,
            1_030_000_000_000_000_000,
            1_100_000_000_000_000_000,
            20_000_000_000_000_000,
            0,
        )
        .unwrap();
        assert!(!repay.is_full_close);
        assert_eq!(repay.lif_wad, lif_cap);
        let expected = mul_div_ceil_u128(
            100 * WAD,
            1_050_000_000_000_000_000 - hf_liq,
            1_050_000_000_000_000_000
                - mul_div_floor_u128(lif_cap, 800_000_000_000_000_000, WAD).unwrap(),
        )
        .unwrap();
        assert_eq!(repay.target_repay_value_wad, expected);
        // Insolvent / below lif*lltv => full close
        let full = compute_exact_to_target_repay(
            10 * WAD,
            100 * WAD,
            50_000_000_000_000_000,
            800_000_000_000_000_000,
            1_050_000_000_000_000_000,
            940_000_000_000_000_000,
            1_030_000_000_000_000_000,
            1_100_000_000_000_000_000,
            20_000_000_000_000_000,
            0,
        )
        .unwrap();
        assert!(full.is_full_close);
        assert_eq!(full.target_repay_value_wad, 100 * WAD);
        // Dust => full close
        let dust = compute_exact_to_target_repay(
            150 * WAD,
            100 * WAD,
            hf_liq,
            800_000_000_000_000_000,
            1_050_000_000_000_000_000,
            940_000_000_000_000_000,
            1_030_000_000_000_000_000,
            1_100_000_000_000_000_000,
            20_000_000_000_000_000,
            100 * WAD,
        )
        .unwrap();
        assert!(dust.is_full_close);
    }

    #[test]
    fn ewma_outflow_decays_and_credits_inflow() {
        assert_eq!(
            compute_ewma_outflow(0, 10, 3600, 100, 0, WAD / 2).unwrap(),
            100
        );
        assert_eq!(
            compute_ewma_outflow(1000, 0, 3600, 0, 0, WAD / 2).unwrap(),
            1000
        );
        assert_eq!(
            compute_ewma_outflow(1000, 0, 3600, 0, 1000, WAD / 2).unwrap(),
            500
        );
        assert_eq!(
            compute_ewma_outflow(1000, 0, 3600, 0, 10_000, WAD / 2).unwrap(),
            0
        );
        let decayed = compute_ewma_outflow(1000, 1800, 3600, 0, 0, WAD / 2).unwrap();
        assert!(decayed > 600 && decayed < 610); // 1000 * exp(-0.5) ~ 606
    }
}
