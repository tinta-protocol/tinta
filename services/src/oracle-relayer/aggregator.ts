import { FEED_SYMBOLS, RAY, WAD } from '../config/markets';

export interface PriceQuote {
  sourceId: string;
  priceWad: bigint;
  sigmaWad: bigint;
  sampleTs: number;
}

export interface AggregatorOptions {
  nowTs: number;
  maxAgeSec?: number;
  futureSkewSec?: number;
  sigmaFloorWad?: bigint; // e.g., 10 bps = 1_000_000_000_000_000n
  outlierK?: bigint; // MAD multiplier threshold (default 3)
  gammaOracleWad?: bigint; // per-second expansion rate
  alphaWad?: bigint; // band multiplier (2.0 for bw, 1.0 for liq)
  minSources?: number;
}

export interface AggregatedFeed {
  feedId: number;
  symbol: string;
  medianPriceWad: bigint;
  sigmaMadWad: bigint;
  sigma0Wad: bigint;
  sampleTs: number;
  usedSources: number;
  rejectedSources: string[];
  pColLowWad: bigint;
  pDebtHighWad: bigint;
  relativeSpreadWad: bigint;
}

export function muldiv(x: bigint, y: bigint, z: bigint): bigint {
  return (x * y) / z;
}

export function muldivC(x: bigint, y: bigint, z: bigint): bigint {
  if (x === 0n || y === 0n) return 0n;
  return (x * y + (z - 1n)) / z;
}

export function bigintMedian(values: bigint[]): bigint {
  if (values.length === 0) throw new Error('Cannot take median of empty array');
  const sorted = [...values].sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
  const mid = sorted.length >> 1;
  if ((sorted.length & 1) === 1) return sorted[mid];
  return (sorted[mid - 1] + sorted[mid]) / 2n;
}

function bigintAbs(x: bigint): bigint {
  return x < 0n ? -x : x;
}

function bigintMax(...xs: bigint[]): bigint {
  let m = xs[0];
  for (let i = 1; i < xs.length; i++) {
    if (xs[i] > m) m = xs[i];
  }
  return m;
}

/**
 * Spec 03 §2.4 `Pade33_m6(x_ray)` for 0 <= x_ray <= 4 * RAY.
 */
export function pade33M6Ray(xRay: bigint): bigint {
  if (xRay <= 0n) return RAY;
  const clamped = xRay > 4n * RAY ? 4n * RAY : xRay;
  const y = clamped >> 6n;
  const y2 = muldiv(y, y, RAY);
  const y3 = muldiv(y2, y, RAY);
  const num = 120n * RAY + 60n * y + 12n * y2 + y3;
  const den = 120n * RAY - 60n * y + 12n * y2 - y3;
  let r = muldiv(num, RAY, den);
  for (let i = 0; i < 6; i++) {
    r = muldiv(r, r, RAY);
  }
  const lower = RAY + clamped;
  return r > lower ? r : lower;
}

/**
 * Computes conservative oracle valuation band matching spec/03 §4.2:
 *   sigma(dt) = muldiv(sigma0, Pade33_m6(gamma_o * dt * RAY), RAY)
 *   p_col_low = max(1, m - floor(alpha * sigma(dt)))
 *   p_debt_high = m + ceil(alpha * sigma(dt))
 */
export function computeConservativeBand(
  priceWad: bigint,
  sigma0Wad: bigint,
  ageSec: number,
  gammaOracleWad: bigint,
  alphaWad: bigint
): {
  sigmaExpandedWad: bigint;
  pColLowWad: bigint;
  pDebtHighWad: bigint;
  relativeSpreadWad: bigint;
} {
  if (priceWad <= 0n || sigma0Wad < 0n || gammaOracleWad < 0n || alphaWad < 0n) {
    throw new Error('Invalid band parameters: price must be > 0 and spreads/rates >= 0');
  }
  if (!Number.isFinite(ageSec)) {
    throw new Error('Invalid ageSec: must be finite');
  }
  const dt = BigInt(Math.max(0, Math.floor(ageSec)));
  // gammaOracleWad is in WAD (10^18); multiply by 10^9 to scale to RAY (10^27)
  const xRay = gammaOracleWad * dt * 1_000_000_000n;
  const multRay = pade33M6Ray(xRay);
  const sigmaExpandedWad = muldiv(sigma0Wad, multRay, RAY);
  const bandFloor = muldiv(alphaWad, sigmaExpandedWad, WAD);
  const bandCeil = muldivC(alphaWad, sigmaExpandedWad, WAD);
  const pColLowWad = priceWad > bandFloor ? priceWad - bandFloor : 1n;
  const pDebtHighWad = priceWad + bandCeil;
  const relativeSpreadWad = priceWad > 0n ? muldiv(sigmaExpandedWad, WAD, priceWad) : WAD;
  return { sigmaExpandedWad, pColLowWad, pDebtHighWad, relativeSpreadWad };
}

/**
 * Multi-source price feed aggregator using Median + MAD (`1.4826 * median(|p_i - m|)`),
 * staleness filtering, Byzantine outlier rejection, and `sigma_floor`.
 */
export function aggregateFeed(
  feedId: number,
  quotes: PriceQuote[],
  opts: AggregatorOptions
): AggregatedFeed {
  if (!Number.isFinite(opts.nowTs) || opts.nowTs < 0) {
    throw new Error(`Feed ${feedId}: invalid nowTs`);
  }
  const maxAgeSec = opts.maxAgeSec ?? 60;
  const futureSkewSec = opts.futureSkewSec ?? 5;
  const sigmaFloorWad = opts.sigmaFloorWad ?? 1_000_000_000_000_000n; // 10 bps
  const outlierK = opts.outlierK ?? 3n;
  const gammaOracleWad = opts.gammaOracleWad ?? 20_000_000_000_000_000n;
  const alphaWad = opts.alphaWad ?? 1_000_000_000_000_000_000n;
  // H-8: require at least 3 independent sources by default (quorum hardening).
  const minSources = opts.minSources ?? 3;
  if (!Number.isFinite(maxAgeSec) || maxAgeSec < 0 || !Number.isFinite(futureSkewSec) || futureSkewSec < 0) {
    throw new Error(`Feed ${feedId}: invalid age/skew limits`);
  }
  if (
    sigmaFloorWad < 0n ||
    outlierK < 0n ||
    gammaOracleWad < 0n ||
    alphaWad < 0n ||
    !Number.isInteger(minSources) ||
    minSources < 1
  ) {
    throw new Error(`Feed ${feedId}: invalid aggregator bounds`);
  }

  const rejectedSources: string[] = [];
  const seenSources = new Set<string>();
  const fresh: PriceQuote[] = [];

  for (const q of quotes) {
    if (!q || typeof q !== 'object') {
      rejectedSources.push('<malformed>');
      continue;
    }
    const normSource = typeof q.sourceId === 'string' ? q.sourceId.trim().toLowerCase() : '';
    const isInvalidSource = normSource.length === 0 || seenSources.has(normSource);
    const isInvalidPrice =
      typeof q.priceWad !== 'bigint' ||
      typeof q.sigmaWad !== 'bigint' ||
      q.priceWad <= 0n ||
      q.sigmaWad < 0n;
    const isInvalidTs =
      typeof q.sampleTs !== 'number' ||
      !Number.isFinite(q.sampleTs) ||
      !Number.isInteger(q.sampleTs) ||
      q.sampleTs < 0;
    const isStale = isInvalidTs || opts.nowTs - q.sampleTs > maxAgeSec;
    const isFuture = isInvalidTs || q.sampleTs > opts.nowTs + futureSkewSec;
    if (isInvalidSource || isInvalidPrice || isStale || isFuture) {
      rejectedSources.push(typeof q.sourceId === 'string' ? q.sourceId : '<malformed>');
    } else {
      seenSources.add(normSource);
      fresh.push(q);
    }
  }

  if (fresh.length < minSources) {
    throw new Error(
      `Feed ${feedId}: insufficient fresh quotes (${fresh.length} < ${minSources})`
    );
  }

  const rawMedian = bigintMedian(fresh.map((q) => q.priceWad));
  const absDevs = fresh.map((q) => bigintAbs(q.priceWad - rawMedian));
  const madRaw = bigintMedian(absDevs);
  // 1.4826 * MAD in exact integer math
  const sigmaMadWad = (14826n * madRaw) / 10000n;
  const sigmaFloorAbs = muldiv(rawMedian, sigmaFloorWad, WAD);
  // H-8: MAD over exactly 2 quotes is self-referential and can never reject a
  // divergence, so 2-source setups fall back to the configured sigma floor and
  // reject any pair whose spread exceeds the outlier band. The outlier gate is
  // enforced regardless of `fresh.length` (never skipped for 2 sources).
  const outlierScale =
    fresh.length === 2 ? sigmaFloorAbs : bigintMax(sigmaMadWad, sigmaFloorAbs);
  const outlierThreshold = outlierK * outlierScale;

  const inliers: PriceQuote[] = [];
  for (const q of fresh) {
    if (bigintAbs(q.priceWad - rawMedian) > outlierThreshold) {
      rejectedSources.push(q.sourceId);
    } else {
      inliers.push(q);
    }
  }

  if (fresh.length === 2 && inliers.length < 2) {
    throw new Error(
      `Feed ${feedId}: 2-source price divergence exceeds max spread (${inliers.length} inliers)`
    );
  }

  if (inliers.length < minSources) {
    throw new Error(
      `Feed ${feedId}: insufficient inlier quotes after outlier filtering (${inliers.length} < ${minSources})`
    );
  }
  const active = inliers;
  const medianPriceWad = bigintMedian(active.map((q) => q.priceWad));
  const inlierMadRaw = bigintMedian(active.map((q) => bigintAbs(q.priceWad - medianPriceWad)));
  const inlierSigmaMadWad = (14826n * inlierMadRaw) / 10000n;
  const medianReportedSigma = bigintMedian(active.map((q) => q.sigmaWad));
  const activeFloorAbs = muldiv(medianPriceWad, sigmaFloorWad, WAD);
  const sigma0Wad = bigintMax(medianReportedSigma, inlierSigmaMadWad, activeFloorAbs);

  // Conservative epoch timestamp: oldest inlier quote used
  const sampleTs = active.reduce((min, q) => Math.min(min, q.sampleTs), active[0].sampleTs);
  const ageSec = Math.max(0, opts.nowTs - sampleTs);
  const band = computeConservativeBand(
    medianPriceWad,
    sigma0Wad,
    ageSec,
    gammaOracleWad,
    alphaWad
  );

  return {
    feedId,
    symbol: FEED_SYMBOLS[feedId] ?? `FEED-${feedId}`,
    medianPriceWad,
    sigmaMadWad,
    sigma0Wad,
    sampleTs,
    usedSources: active.length,
    rejectedSources,
    pColLowWad: band.pColLowWad,
    pDebtHighWad: band.pDebtHighWad,
    relativeSpreadWad: band.relativeSpreadWad,
  };
}
