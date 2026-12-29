import {
  MarketConfig,
  VIRTUAL_ASSETS,
  VIRTUAL_SHARES,
  WAD,
} from '../config/markets';
import { computeConservativeBand, muldiv, muldivC } from '../oracle-relayer/aggregator';

export interface PositionSnapshot {
  marketId: number;
  owner: string;
  colShares: bigint;
  supShares: bigint;
  debtShares: bigint;
  pendingWdCol: bigint;
  pendingWdSup: bigint;
}

export interface PoolStateSnapshot {
  marketId: number;
  cTotal: bigint;
  cShares: bigint;
  bTotal: bigint;
  bShares: bigint;
  sTotal: bigint;
  sShares: bigint;
  rReserve: bigint;
  badDebtSocialized: bigint;
  haltedInsolvent: boolean;
  paused: boolean;
}

export interface FeedSnapshot {
  feedId: number;
  priceWad: bigint;
  sigma0Wad: bigint;
  sampleTs: number;
}

export interface ScannedOpportunity {
  marketId: number;
  marketName: string;
  owner: string;
  /** Actual collateral assets from `pos.colShares` (excludes `pendingWdCol`). */
  colFreeAmt: bigint;
  /** On-chain C1 effective collateral `toAssetsFloor(colShares + pendingWdCol)`. */
  effectiveColAmt: bigint;
  debtAmt: bigint;
  colValueUsdWad: bigint;
  debtValueUsdWad: bigint;
  pColLowWad: bigint;
  pLoanHighWad: bigint;
  oracleAgeSec: number;
  relativeSpreadWad: bigint;
  healthFactorWad: bigint;
  lifCapWad: bigint;
  lifWad: bigint;
  isLiquidatable: boolean;
  isFullLiquidation: boolean;
  /** Zombie 0-asset collateral debt branch (`pendingWdCol == 0 && colAmt == 0`). */
  isZombieLiquidation: boolean;
  /** Explicit bad-debt cleanup flag matching PolicyEngine zombie branch. */
  isZombie: boolean;
  repayValueUsdWad: bigint;
  repayAmountLoanUnits: bigint;
  /** Shares seized, hard-capped at `pos.colShares` (never touches pendingWdCol). */
  seizeShares: bigint;
  seizeAmountColUnits: bigint;
  protocolFeeColUnits: bigint;
  /** Debt shares socialized if the position is left with 0 collateral and 0 pending. */
  badDebtShares: bigint;
  expectedProfitUsdWad: bigint;
}

function pow10(decimals: number): bigint {
  return 10n ** BigInt(decimals);
}

// ============================================================
// Directed rounding matching contracts/common/math.tolk
// ============================================================

export function toAssetsFloor(shares: bigint, totalAssets: bigint, totalShares: bigint): bigint {
  if (shares <= 0n) return 0n;
  return muldiv(shares, totalAssets + VIRTUAL_ASSETS, totalShares + VIRTUAL_SHARES);
}

export function toAssetsCeil(shares: bigint, totalAssets: bigint, totalShares: bigint): bigint {
  if (shares <= 0n) return 0n;
  return muldivC(shares, totalAssets + VIRTUAL_ASSETS, totalShares + VIRTUAL_SHARES);
}

export function toSharesFloor(assets: bigint, totalAssets: bigint, totalShares: bigint): bigint {
  if (assets <= 0n) return 0n;
  return muldiv(assets, totalShares + VIRTUAL_SHARES, totalAssets + VIRTUAL_ASSETS);
}

export function toSharesCeil(assets: bigint, totalAssets: bigint, totalShares: bigint): bigint {
  if (assets <= 0n) return 0n;
  return muldivC(assets, totalShares + VIRTUAL_SHARES, totalAssets + VIRTUAL_ASSETS);
}

export function valueInWad(amount: bigint, priceWad: bigint, decimals: number): bigint {
  if (amount <= 0n) return 0n;
  return muldiv(amount, priceWad, pow10(decimals));
}

/**
 * Dynamic LIF matching spec/03 §3.2 and on-chain `computeDynamicLifWad`:
 *   LIF_cap = min(LIF_max, floor((WAD - epsilon) * WAD / LLTV))
 *   LIF(HF) = LIF_min + muldiv(LIF_cap - LIF_min, clamp((WAD - HF)/(WAD - HF_crit), 0, WAD), WAD)
 */
export function computeDynamicLif(market: MarketConfig, hfWad: bigint): {
  lifCapWad: bigint;
  lifWad: bigint;
} {
  const solvencyCap = muldiv(WAD - market.epsilonWad, WAD, market.lltvWad);
  const lifCapWad = solvencyCap < market.lifMaxWad ? solvencyCap : market.lifMaxWad;
  if (lifCapWad <= market.lifMinWad) return { lifCapWad, lifWad: market.lifMinWad };
  if (hfWad >= WAD) return { lifCapWad, lifWad: market.lifMinWad };
  const denom = WAD - market.hfCritWad;
  if (denom <= 0n) return { lifCapWad, lifWad: lifCapWad };
  const rawT = muldiv(WAD - hfWad, WAD, denom);
  const t = rawT > WAD ? WAD : rawT;
  const lifWad = market.lifMinWad + muldiv(lifCapWad - market.lifMinWad, t, WAD);
  return { lifCapWad, lifWad };
}

/**
 * Computes pessimistic Health Factor, Dynamic LIF, and Exact-to-Target-HF repayment
 * across any of the 3 Aegis TON-PQ isolated markets.
 *
 * Mirrors on-chain `UserPosition` `OP_LIQ_EXEC`:
 *   - `effectiveColShares = colShares + pendingWdCol` (C1) drives HF/LIF and
 *     the max repayment/bonus computation.
 *   - Actual seizure is hard-capped at `colShares` (shares) / its asset value;
 *     pending withdrawal collateral is never seized.
 *   - Directed rounding matches `math.tolk`: `toAssetsCeil` for debt,
 *     `toAssetsFloor` for collateral/HF, `toSharesCeil` for sealed shares.
 *   - Zombie 0-asset collateral debt branch: `pendingWdCol == 0 && colAmt == 0`.
 */
export function scanPosition(
  market: MarketConfig,
  pool: PoolStateSnapshot,
  pos: PositionSnapshot,
  colFeed: FeedSnapshot,
  loanFeed: FeedSnapshot,
  nowTs: number
): ScannedOpportunity {
  if (colFeed.feedId !== market.colFeedId || loanFeed.feedId !== market.loanFeedId) {
    throw new Error(
      `Market ${market.marketId}: feedId mismatch (got ${colFeed.feedId}/${loanFeed.feedId})`
    );
  }
  if (colFeed.priceWad <= 0n || loanFeed.priceWad <= 0n) {
    throw new Error(`Market ${market.marketId}: oracle prices must be positive`);
  }
  if (
    !Number.isFinite(nowTs) ||
    !Number.isFinite(colFeed.sampleTs) ||
    !Number.isFinite(loanFeed.sampleTs)
  ) {
    throw new Error(`Market ${market.marketId}: timestamps must be finite`);
  }

  const actualColShares = pos.colShares > 0n ? pos.colShares : 0n;
  const pendingWdCol = pos.pendingWdCol > 0n ? pos.pendingWdCol : 0n;
  const effectiveColShares = actualColShares + pendingWdCol;
  const debtShares = pos.debtShares > 0n ? pos.debtShares : 0n;

  // On-chain: colAmt = toAssetsFloor(effectiveColShares); actualColAmt = toAssetsFloor(colShares).
  const colFreeAmt = toAssetsFloor(actualColShares, pool.cTotal, pool.cShares);
  const effectiveColAmt = toAssetsFloor(effectiveColShares, pool.cTotal, pool.cShares);
  // On-chain: debtAmt = toAssetsCeil(debtShares, ...).
  const debtAmt = toAssetsCeil(debtShares, pool.bTotal, pool.bShares);

  const colAgeSec = Math.max(0, nowTs - colFeed.sampleTs);
  const loanAgeSec = Math.max(0, nowTs - loanFeed.sampleTs);
  const oracleAgeSec = Math.max(colAgeSec, loanAgeSec);

  const colBand = computeConservativeBand(
    colFeed.priceWad,
    colFeed.sigma0Wad,
    colAgeSec,
    market.gammaOracleWad,
    market.alphaLiqWad
  );
  const loanBand = computeConservativeBand(
    loanFeed.priceWad,
    loanFeed.sigma0Wad,
    loanAgeSec,
    market.gammaOracleWad,
    market.alphaLiqWad
  );

  const relativeSpreadWad =
    colBand.relativeSpreadWad > loanBand.relativeSpreadWad
      ? colBand.relativeSpreadWad
      : loanBand.relativeSpreadWad;

  const colScale = pow10(market.colDecimals);
  const loanScale = pow10(market.loanDecimals);

  // HF uses effectiveColShares (includes pendingWdCol) per on-chain C1 fix.
  const colValueUsdWad = valueInWad(effectiveColAmt, colBand.pColLowWad, market.colDecimals);
  const debtValueUsdWad = valueInWad(debtAmt, loanBand.pDebtHighWad, market.loanDecimals);

  const healthFactorWad =
    debtValueUsdWad > 0n
      ? muldiv(muldiv(colValueUsdWad, market.lltvWad, WAD), WAD, debtValueUsdWad)
      : 10n ** 30n;

  const { lifCapWad, lifWad } = computeDynamicLif(market, healthFactorWad);
  const isLiquidatable = debtAmt > 0n && healthFactorWad < WAD;

  const common = {
    marketId: market.marketId,
    marketName: market.name,
    owner: pos.owner,
    colFreeAmt,
    effectiveColAmt,
    debtAmt,
    colValueUsdWad,
    debtValueUsdWad,
    pColLowWad: colBand.pColLowWad,
    pLoanHighWad: loanBand.pDebtHighWad,
    oracleAgeSec,
    relativeSpreadWad,
    healthFactorWad,
    lifCapWad,
    lifWad,
  };

  if (!isLiquidatable) {
    return {
      ...common,
      isLiquidatable: false,
      isFullLiquidation: false,
      isZombieLiquidation: false,
      isZombie: false,
      repayValueUsdWad: 0n,
      repayAmountLoanUnits: 0n,
      seizeShares: 0n,
      seizeAmountColUnits: 0n,
      protocolFeeColUnits: 0n,
      badDebtShares: 0n,
      expectedProfitUsdWad: 0n,
    };
  }

  // Zombie 0-asset collateral debt branch (mirrors on-chain OP_LIQ_EXEC with minSeize = 0).
  if (pendingWdCol === 0n && effectiveColAmt === 0n) {
    return {
      ...common,
      isLiquidatable: true,
      isFullLiquidation: true,
      isZombieLiquidation: true,
      isZombie: true,
      repayValueUsdWad: 0n,
      repayAmountLoanUnits: 0n,
      seizeShares: actualColShares,
      seizeAmountColUnits: 0n,
      protocolFeeColUnits: 0n,
      badDebtShares: debtShares,
      expectedProfitUsdWad: 0n,
    };
  }

  // Exact-to-Target-HF (mirrors math.tolk computeExactToTargetRepay).
  const lifLltv = muldiv(lifWad, market.lltvWad, WAD);
  const dustValueUsdWad = valueInWad(
    market.dustLoanUnits,
    loanBand.pDebtHighWad,
    market.loanDecimals
  );
  let isFullLiquidation = false;
  let targetRepayValueUsdWad = debtValueUsdWad;
  if (healthFactorWad <= lifLltv) {
    isFullLiquidation = true;
    targetRepayValueUsdWad = debtValueUsdWad;
  } else {
    const den = market.hfTargetWad - lifLltv;
    const exactRepay =
      den > 0n
        ? muldivC(debtValueUsdWad, market.hfTargetWad - healthFactorWad, den)
        : debtValueUsdWad;
    if (exactRepay >= debtValueUsdWad || debtValueUsdWad - exactRepay < dustValueUsdWad) {
      isFullLiquidation = true;
      targetRepayValueUsdWad = debtValueUsdWad;
    } else {
      targetRepayValueUsdWad = exactRepay;
    }
  }

  const targetRepayAmt = muldivC(
    targetRepayValueUsdWad,
    loanScale,
    loanBand.pDebtHighWad
  );
  let repayAmountLoanUnits = debtAmt < targetRepayAmt ? debtAmt : targetRepayAmt;

  const maxDebtPaidByCol = muldivC(
    muldiv(colValueUsdWad, WAD, lifWad),
    loanScale,
    loanBand.pDebtHighWad
  );
  const actualColValueUsdWad = valueInWad(
    colFreeAmt,
    colBand.pColLowWad,
    market.colDecimals
  );
  const maxDebtPaidByActualCol = muldivC(
    muldiv(actualColValueUsdWad, WAD, lifWad),
    loanScale,
    loanBand.pDebtHighWad
  );
  if (repayAmountLoanUnits > maxDebtPaidByActualCol) {
    repayAmountLoanUnits = maxDebtPaidByActualCol;
  }

  const repayValueUsdWad0 = valueInWad(
    repayAmountLoanUnits,
    loanBand.pDebtHighWad,
    market.loanDecimals
  );
  const seizeValueWad0 = muldiv(repayValueUsdWad0, lifWad, WAD);
  let seizeAmountColUnits = muldiv(seizeValueWad0, colScale, colBand.pColLowWad);
  let seizeShares = toSharesCeil(seizeAmountColUnits, pool.cTotal, pool.cShares);

  // Insolvency / pending-withdrawal cap: mirror on-chain condition and hard-cap
  // seized shares at actualColShares (never pendingWdCol).
  if (
    seizeAmountColUnits >= effectiveColAmt ||
    seizeShares >= effectiveColShares ||
    seizeShares > actualColShares
  ) {
    seizeShares = actualColShares;
    seizeAmountColUnits = colFreeAmt;
    if (repayAmountLoanUnits > maxDebtPaidByCol) {
      repayAmountLoanUnits = maxDebtPaidByCol;
    }
    if (repayAmountLoanUnits > maxDebtPaidByActualCol) {
      repayAmountLoanUnits = maxDebtPaidByActualCol;
    }
  }
  if (seizeShares > actualColShares) {
    seizeShares = actualColShares;
  }

  const repayValueUsdWad = valueInWad(
    repayAmountLoanUnits,
    loanBand.pDebtHighWad,
    market.loanDecimals
  );
  const repayValueInColUnits = muldiv(repayValueUsdWad, colScale, colBand.pColLowWad);
  const bonusColUnits =
    seizeAmountColUnits > repayValueInColUnits
      ? seizeAmountColUnits - repayValueInColUnits
      : 0n;
  const protocolFeeColUnits = muldiv(bonusColUnits, market.phiLiqWad, WAD);

  const seizedNetUsdWad = muldiv(
    seizeAmountColUnits - protocolFeeColUnits,
    colBand.pColLowWad,
    colScale
  );
  const expectedProfitUsdWad =
    seizedNetUsdWad > repayValueUsdWad ? seizedNetUsdWad - repayValueUsdWad : 0n;

  // Bad debt socialization: only when 0 collateral shares remain and no pending withdrawal.
  const dsb = isFullLiquidation && repayAmountLoanUnits >= debtAmt
    ? debtShares
    : (() => {
        const floorShares = toSharesFloor(repayAmountLoanUnits, pool.bTotal, pool.bShares);
        return floorShares < debtShares ? floorShares : debtShares;
      })();
  const remainingColShares = actualColShares - seizeShares;
  const remainingDebtShares = debtShares - dsb;
  const badDebtShares =
    remainingColShares === 0n && pendingWdCol === 0n && remainingDebtShares > 0n
      ? remainingDebtShares
      : 0n;

  return {
    ...common,
    isLiquidatable: true,
    isFullLiquidation,
    isZombieLiquidation: false,
    isZombie: false,
    repayValueUsdWad,
    repayAmountLoanUnits,
    seizeShares,
    seizeAmountColUnits,
    protocolFeeColUnits,
    badDebtShares,
    expectedProfitUsdWad,
  };
}
