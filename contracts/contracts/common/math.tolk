tolk 1.5

import "opcodes"

// ============================================================
// Aegis TON-PQ: Exact Fixed-Point Math, Virtual Shares,
// Bounded C^1 Adaptive IRM, Pade33_m6, Exact-to-Target-HF
// Liquidation, Dynamic LIF & EWMA Circuit Breaker
// ============================================================

const WAD: int              = 1000000000000000000;          // 10^18
const RAY: int              = 1000000000000000000000000000; // 10^27
const SECONDS_PER_YEAR: int = 31557600;                     // 365.25 * 86400
const VIRTUAL_SHARES: int   = 1000000;                      // 10^6
const VIRTUAL_ASSETS: int   = 1;
const RAY_PER_WAD: int      = 1000000000;                   // 10^9
const MAX_EXP_INPUT_RAY: int = 4000000000000000000000000000; // 4 * RAY
const STEP_4_RAY: int        = 54598150033273397717982283319; // exact pade33M6(MAX_EXP_INPUT_RAY)
const MAX_UINT128: int       = 340282366920938463463374607431768211455; // 2^128 - 1

@inline
fun clampUint128(x: int): uint128 {
    if (x <= 0) { return 0; }
    if (x > MAX_UINT128) { return MAX_UINT128 as uint128; }
    return x as uint128;
}

@inline
fun validateIrmParams(uStarWad: int, kDWad: int, kUWad: int) {
    // Guards against division-by-zero / inverted-curve configurations at use sites.
    assert(uStarWad > 0 && uStarWad < WAD && kDWad > WAD && kUWad > WAD) throw ERR_INVALID_PARAM;
}

@inline
fun minInt(a: int, b: int): int {
    return a < b ? a : b;
}

@inline
fun maxInt(a: int, b: int): int {
    return a > b ? a : b;
}

@inline
fun clampInt(x: int, lo: int, hi: int): int {
    if (x < lo) { return lo; }
    if (x > hi) { return hi; }
    return x;
}

@inline
fun pow10(dec: int): int {
    if (dec == 6) { return 1000000; }
    if (dec == 9) { return 1000000000; }
    if (dec == 8) { return 100000000; }
    var res = 1;
    var i = 0;
    while (i < dec) {
        res *= 10;
        i += 1;
    }
    return res;
}

// ============================================================
// 1. Virtual Shares / Assets & Directed Rounding
//    Supply/DepositCol: floor | WithdrawByShares: floor
//    WithdrawByAssets:  ceil  | Borrow: ceil
//    RepayByAssets:     floor | RepayByShares: ceil
// ============================================================

@inline
fun toSharesFloor(assets: int, totalAssets: int, totalShares: int): int {
    if (assets <= 0) { return 0; }
    return mulDivFloor(assets, totalShares + VIRTUAL_SHARES, totalAssets + VIRTUAL_ASSETS);
}

@inline
fun toSharesCeil(assets: int, totalAssets: int, totalShares: int): int {
    if (assets <= 0) { return 0; }
    return mulDivCeil(assets, totalShares + VIRTUAL_SHARES, totalAssets + VIRTUAL_ASSETS);
}

@inline
fun toAssetsFloor(shares: int, totalAssets: int, totalShares: int): int {
    if (shares <= 0) { return 0; }
    return mulDivFloor(shares, totalAssets + VIRTUAL_ASSETS, totalShares + VIRTUAL_SHARES);
}

@inline
fun toAssetsCeil(shares: int, totalAssets: int, totalShares: int): int {
    if (shares <= 0) { return 0; }
    return mulDivCeil(shares, totalAssets + VIRTUAL_ASSETS, totalShares + VIRTUAL_SHARES);
}

// ============================================================
// 2. Pade33_m6(x_ray): Branchless exp(x) for 0 <= x <= 4 * RAY
//    y = x >> 6; Pade[3/3](y); 6 squarings; guard max(r, RAY + x)
//    Relative error <= 2.4e-12 across [0, 4.0]; 0 monotonicity dips
// ============================================================

fun pade33M6(xRay: int): int {
    if (xRay <= 0) { return RAY; }
    val x = xRay > MAX_EXP_INPUT_RAY ? MAX_EXP_INPUT_RAY : xRay;
    val y = x >> 6;
    val y2 = mulDivFloor(y, y, RAY);
    val y3 = mulDivFloor(y2, y, RAY);
    val c120 = 120 * RAY;
    val c60y = 60 * y;
    val c12y2 = 12 * y2;
    val num = c120 + c60y + c12y2 + y3;
    val den = c120 - c60y + c12y2 - y3;
    var r = mulDivFloor(num, RAY, den);
    r = mulDivFloor(r, r, RAY); // ^2
    r = mulDivFloor(r, r, RAY); // ^4
    r = mulDivFloor(r, r, RAY); // ^8
    r = mulDivFloor(r, r, RAY); // ^16
    r = mulDivFloor(r, r, RAY); // ^32
    r = mulDivFloor(r, r, RAY); // ^64
    val lb = RAY + x;
    return r < lb ? lb : r;
}

// exp(-x_ray) = floor(RAY^2 / Pade33_m6(x_ray)), returns 0 for very large x
fun expNegRay(xRay: int): int {
    if (xRay <= 0) { return RAY; }
    if (xRay >= 40 * RAY) { return 0; }
    // Handle x > 4*RAY by chunking in steps of 4*RAY
    var remaining = xRay;
    var res = RAY;
    while (remaining > MAX_EXP_INPUT_RAY) {
        res = mulDivFloor(res, RAY, STEP_4_RAY);
        remaining -= MAX_EXP_INPUT_RAY;
    }
    val pos = pade33M6(remaining);
    return mulDivFloor(res, RAY, pos);
}

// RAY-scaled exponentiation: floor(baseRay^exp / RAY^(exp-1)) via binary exponentiation.
// Quotients stay <= STEP_4_RAY^22 / RAY^21 < 2^217; mulDivFloor uses a 513-bit intermediate.
@inline
fun powRay(baseRay: int, exp: int): int {
    var result = RAY;
    var base = baseRay;
    var e = exp;
    while (e > 0) {
        if ((e & 1) != 0) {
            result = mulDivFloor(result, base, RAY);
        }
        e = e >> 1;
        if (e > 0) {
            base = mulDivFloor(base, base, RAY);
        }
    }
    return result;
}

// ============================================================
// 3. Bounded C^1 Adaptive Curve IRM (Direct Compounding)
// ============================================================

@inline
fun computeUtilizationWad(totalBorrow: int, totalSupply: int): int {
    if (totalSupply <= 0) { return 0; }
    if (totalBorrow >= totalSupply) { return WAD; }
    return mulDivFloor(totalBorrow, WAD, totalSupply);
}

// Returns (newRStarWad, avgRateWad, instRateWad, deltaBorrow, deltaReserve)
fun computeIrmAccrual(
    totalSupply: int,
    totalBorrow: int,
    rStarWad: int,
    dtSec: int,
    uStarWad: int,
    kDWad: int,
    kUWad: int,
    kPWad: int,
    dzMaxWad: int,
    rStarMinWad: int,
    rStarMaxWad: int,
    rMinWad: int,
    rMaxWad: int,
    reserveFactorWad: int
): (int, int, int, int, int) {
    validateIrmParams(uStarWad, kDWad, kUWad);
    val u = computeUtilizationWad(totalBorrow, totalSupply);

    // Normalized error e(u) in [-WAD, WAD]
    var eWad = 0;
    if (u >= uStarWad) {
        eWad = mulDivFloor(u - uStarWad, WAD, WAD - uStarWad);
    } else {
        eWad = -mulDivFloor(uStarWad - u, WAD, uStarWad);
    }

    // Curve multiplier c(u) with C^1 smoothness at u*
    // kD_inv_term = WAD - WAD^2 / kD
    val kDTerm = WAD - mulDivFloor(WAD, WAD, kDWad);
    var cWad = WAD;
    if (eWad < 0) {
        cWad = WAD - mulDivFloor(kDTerm, -eWad, WAD);
    } else if (eWad > 0) {
        // lambda = 1 - (kDTerm / u*) * ((1 - u*) / (kU - 1))
        val slopeBelow = mulDivFloor(kDTerm, WAD, uStarWad);
        val ratioAbove = mulDivFloor(WAD - uStarWad, WAD, kUWad - WAD);
        val sub = mulDivFloor(slopeBelow, ratioAbove, WAD);
        val lambdaWad = sub >= WAD ? 0 : (WAD - sub);
        val e2 = mulDivFloor(eWad, eWad, WAD);
        val inner = mulDivFloor(WAD - lambdaWad, eWad, WAD) + mulDivFloor(lambdaWad, e2, WAD);
        cWad = WAD + mulDivFloor(kUWad - WAD, inner, WAD);
    }

    // Clamp dz = k_p * e(u) * dt / SECONDS_PER_YEAR into [-dzMax, +dzMax]
    var newRStar = clampInt(rStarWad, rStarMinWad, rStarMaxWad);
    if (dtSec > 0 && eWad != 0) {
        val absE = eWad < 0 ? -eWad : eWad;
        val absDzWad = minInt(dzMaxWad, mulDivFloor(mulDivFloor(kPWad, absE, WAD), dtSec, SECONDS_PER_YEAR));
        val absDzRay = absDzWad * RAY_PER_WAD;
        if (eWad > 0) {
            val expFactor = pade33M6(absDzRay);
            newRStar = mulDivFloor(newRStar, expFactor, RAY);
        } else {
            val expNeg = expNegRay(absDzRay);
            newRStar = mulDivFloor(newRStar, expNeg, RAY);
        }
        newRStar = clampInt(newRStar, rStarMinWad, rStarMaxWad);
    }

    val avgRStar = (clampInt(rStarWad, rStarMinWad, rStarMaxWad) + newRStar) >> 1;
    val avgRate = clampInt(mulDivFloor(avgRStar, cWad, WAD), rMinWad, rMaxWad);
    val instRate = clampInt(mulDivFloor(newRStar, cWad, WAD), rMinWad, rMaxWad);

    var deltaBorrow = 0;
    var deltaReserve = 0;
    if (dtSec > 0 && totalBorrow > 0) {
        val xRay = mulDivFloor(avgRate * RAY_PER_WAD, dtSec, SECONDS_PER_YEAR);
        // Cap single-step compounding chunk to <= 4*RAY to stay strictly inside Pade33_m6 domain
        if (xRay <= MAX_EXP_INPUT_RAY) {
            val factorRay = pade33M6(xRay);
            deltaBorrow = minInt(mulDivFloor(totalBorrow, factorRay - RAY, RAY), MAX_UINT128);
            deltaReserve = mulDivFloor(deltaBorrow, reserveFactorWad, WAD);
        } else {
            val k = xRay / MAX_EXP_INPUT_RAY;
            val rem = xRay - k * MAX_EXP_INPUT_RAY;
            // STEP_4_RAY^23 / RAY^22 > e^92 > 2^128, so any k >= 23 saturates for totalBorrow >= 1.
            if (k >= 23) {
                deltaBorrow = MAX_UINT128;
                deltaReserve = mulDivFloor(deltaBorrow, reserveFactorWad, WAD);
                return (newRStar, avgRate, instRate, deltaBorrow, deltaReserve);
            }
            val factorRay = powRay(STEP_4_RAY, k);
            val acc0 = mulDivFloor(totalBorrow, factorRay, RAY);
            val delta0 = acc0 - totalBorrow;
            if (delta0 >= MAX_UINT128) {
                deltaBorrow = MAX_UINT128;
                deltaReserve = mulDivFloor(deltaBorrow, reserveFactorWad, WAD);
                return (newRStar, avgRate, instRate, deltaBorrow, deltaReserve);
            }
            var acc = acc0;
            if (rem > 0) {
                acc = mulDivFloor(acc, pade33M6(rem), RAY);
            }
            deltaBorrow = minInt(acc - totalBorrow, MAX_UINT128);
            deltaReserve = mulDivFloor(deltaBorrow, reserveFactorWad, WAD);
            return (newRStar, avgRate, instRate, deltaBorrow, deltaReserve);
        }
    }

    return (newRStar, avgRate, instRate, deltaBorrow, deltaReserve);
}

// ============================================================
// 4. Pessimistic Health Factor, Dynamic LIF & Exact-to-Target-HF
// ============================================================

@inline
fun valueInWad(amount: int, priceWad: int, decimals: int): int {
    if (amount <= 0) { return 0; }
    return mulDivFloor(amount, priceWad, pow10(decimals));
}

// Returns HF in WAD. If debtValueWad == 0 returns 10^30 (sentinel "infinite HF").
@inline
fun computeHealthFactorWad(colValueWad: int, debtValueWad: int, lltvWad: int): int {
    if (debtValueWad <= 0) { return 1000000000000000000000000000000; }
    return mulDivFloor(mulDivFloor(colValueWad, lltvWad, WAD), WAD, debtValueWad);
}

@inline
fun computeDynamicLifWad(
    hfWad: int,
    lltvWad: int,
    hfCritWad: int,
    lifMinWad: int,
    lifMaxWad: int,
    epsilonWad: int
): int {
    val lifSolvencyCap = mulDivFloor(WAD - epsilonWad, WAD, lltvWad);
    val lifCap = minInt(lifMaxWad, lifSolvencyCap);
    if (lifCap <= lifMinWad) { return lifMinWad; }
    if (hfWad >= WAD) { return lifMinWad; }
    val denom = WAD - hfCritWad;
    if (denom <= 0) { return lifCap; }
    val t = clampInt(mulDivFloor(WAD - hfWad, WAD, denom), 0, WAD);
    return lifMinWad + mulDivFloor(lifCap - lifMinWad, t, WAD);
}

// Closed-form exact-to-target-HF repayment value in WAD.
// Returns (targetRepayValueWad, isFullClose, lifWad)
fun computeExactToTargetRepay(
    colValueWad: int,
    debtValueWad: int,
    hfWad: int,
    lltvWad: int,
    hfTargetWad: int,
    hfCritWad: int,
    lifMinWad: int,
    lifMaxWad: int,
    epsilonWad: int,
    dustValueWad: int
): (int, bool, int) {
    val lifWad = computeDynamicLifWad(hfWad, lltvWad, hfCritWad, lifMinWad, lifMaxWad, epsilonWad);
    val lifLltv = mulDivFloor(lifWad, lltvWad, WAD);
    // Insolvency or below critical ratio => 100% close
    if (hfWad <= lifLltv) {
        return (debtValueWad, true, lifWad);
    }
    val den = hfTargetWad - lifLltv;
    assert(den > 0) throw ERR_OVERFLOW_GUARD;
    val repayVal = mulDivCeil(debtValueWad, hfTargetWad - hfWad, den);
    if (repayVal >= debtValueWad || (debtValueWad - repayVal) < dustValueWad) {
        return (debtValueWad, true, lifWad);
    }
    return (repayVal, false, lifWad);
}

// ============================================================
// 5. Pessimistic Oracle Confidence Expansion
// ============================================================

// Returns (pLowWad, pHighWad, relSigmaWad)
fun computeConservativeOracleBand(
    priceWad: int,
    sigma0Wad: int,
    ageSec: int,
    gammaPerSecWad: int,
    alphaWad: int
): (int, int, int) {
    assert(priceWad > 0) throw ERR_ORACLE_PROOF_INVALID;
    if (ageSec <= 0) {
        val relSigma0 = mulDivFloor(sigma0Wad, WAD, priceWad);
        val haircutFloor0 = mulDivFloor(alphaWad, sigma0Wad, WAD);
        val haircutCeil0 = mulDivCeil(alphaWad, sigma0Wad, WAD);
        val pLow0 = priceWad > haircutFloor0 ? (priceWad - haircutFloor0) : 1;
        val pHigh0 = priceWad + haircutCeil0;
        return (pLow0, pHigh0, relSigma0);
    }
    val age = ageSec < 0 ? 0 : ageSec;
    val xRay = mulDivFloor(gammaPerSecWad * RAY_PER_WAD, age, 1);
    val mult = pade33M6(xRay);
    val sigmaEff = mulDivFloor(sigma0Wad, mult, RAY);
    val relSigma = mulDivFloor(sigmaEff, WAD, priceWad);
    val haircutFloor = mulDivFloor(alphaWad, sigmaEff, WAD);
    val haircutCeil = mulDivCeil(alphaWad, sigmaEff, WAD);
    val pLow = priceWad > haircutFloor ? (priceWad - haircutFloor) : 1;
    val pHigh = priceWad + haircutCeil;
    return (pLow, pHigh, relSigma);
}

// ============================================================
// 6. EWMA Outflow Circuit Breaker
// ============================================================

fun computeEwmaOutflow(
    prevOutflow: int,
    dtSec: int,
    windowSec: int,
    outAmt: int,
    inAmt: int,
    betaInWad: int
): int {
    var decayed = prevOutflow;
    if (dtSec > 0 && windowSec > 0 && prevOutflow > 0) {
        val xRay = mulDivFloor(dtSec, RAY, windowSec);
        val decayRay = expNegRay(xRay);
        decayed = mulDivFloor(prevOutflow, decayRay, RAY);
    }
    val inCredit = mulDivFloor(inAmt, betaInWad, WAD);
    val net = decayed + outAmt - inCredit;
    return net > 0 ? net : 0;
}
