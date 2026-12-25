/**
 * Post-deposit Quick Yield projection.
 *
 * A deposit increases supplied liquidity, so utilization after the deposit is
 * u_new = borrowed / (supplied + deposit). The adaptive C1 IRM curve is
 * evaluated at u_new to show the realistic diluted supply APR instead of
 * extrapolating the pre-deposit APR over an arbitrary amount.
 */

import { resolveMarketLoanDecimals, type MarketMetrics, type MarketTelemetry } from './apiClient';
import {
  computeIrmRates,
  deriveRStarAprPct,
  resolveMarketIrmParams,
  resolveMarketKinkPct,
  type IrmMarketMetadata,
} from './irmChart';
import { unitsToNumber } from './app/format';

export const DILUTED_APR_NOTE = 'Diluted APR at post-deposit utilization';
export const DILUTION_SHIFT_THRESHOLD_PCT = 0.5;

export interface QuickYieldProjection {
  supplyAprPct: number;
  borrowAprPct: number;
  liveAprPct: number;
  liveUtilizationPct: number;
  postDepositUtilizationPct: number;
  diluted: boolean;
  depositTokens: number;
  suppliedTokens: number;
  borrowedTokens: number;
  yearlyTokens: number;
  yearlyUsd: number;
}

function finitePositive(value: number): number {
  return Number.isFinite(value) && value > 0 ? value : 0;
}

export function projectQuickYield(
  market: MarketTelemetry,
  metrics: MarketMetrics,
  depositTokens: number
): QuickYieldProjection {
  const loanDecimals = resolveMarketLoanDecimals(market);
  const suppliedTokens = finitePositive(unitsToNumber(metrics.tvlLoanUnits, loanDecimals));
  const borrowedTokens = finitePositive(unitsToNumber(metrics.borrowedLoanUnits, loanDecimals));
  const deposit = finitePositive(depositTokens);
  const liveUtilizationPct = Math.max(0, Math.min(100, metrics.utilizationPct));
  const liveAprPct = metrics.supplyAprPct;

  if (deposit <= 0) {
    return {
      supplyAprPct: liveAprPct,
      borrowAprPct: metrics.borrowAprPct,
      liveAprPct,
      liveUtilizationPct,
      postDepositUtilizationPct: liveUtilizationPct,
      diluted: false,
      depositTokens: 0,
      suppliedTokens,
      borrowedTokens,
      yearlyTokens: 0,
      yearlyUsd: 0,
    };
  }

  const totalSupplied = suppliedTokens + deposit;
  const postDepositUtilizationPct =
    totalSupplied > 0
      ? Math.max(0, Math.min(100, (borrowedTokens / totalSupplied) * 100))
      : 0;

  const irmParams = resolveMarketIrmParams(market.marketId);
  const kinkPct = resolveMarketKinkPct(
    market.marketId,
    market as unknown as IrmMarketMetadata
  );
  const rStarAprPct = deriveRStarAprPct(
    market.utilizationPct,
    metrics.borrowAprPct,
    kinkPct,
    irmParams.kD,
    irmParams.kU,
    irmParams.rStarMinAprPct,
    irmParams.rStarMaxAprPct
  );
  const rates = computeIrmRates(
    postDepositUtilizationPct,
    kinkPct,
    irmParams.reserveFactorPct,
    rStarAprPct,
    irmParams.kD,
    irmParams.kU,
    irmParams.rMinAprPct,
    irmParams.rMaxAprPct
  );

  const diluted =
    Math.abs(postDepositUtilizationPct - liveUtilizationPct) >=
    DILUTION_SHIFT_THRESHOLD_PCT;
  const yearlyTokens = deposit * (rates.supplyAprPct / 100);
  const yearlyUsd = yearlyTokens * metrics.oracleLoanPriceUsd;

  return {
    supplyAprPct: rates.supplyAprPct,
    borrowAprPct: rates.borrowAprPct,
    liveAprPct,
    liveUtilizationPct,
    postDepositUtilizationPct,
    diluted,
    depositTokens: deposit,
    suppliedTokens,
    borrowedTokens,
    yearlyTokens,
    yearlyUsd,
  };
}
