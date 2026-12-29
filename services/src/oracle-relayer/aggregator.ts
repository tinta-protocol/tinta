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
  /** Optional minimum surviving inliers after outlier filtering
   * (defaults to minSources). Allows e.g. 3 fresh quotes with 2 agreeing
   * inliers after rejecting one Byzantine outlier. */
  minInlierSources?: number;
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

export const DEFAULT_SIGMA_FLOOR_WAD = 1_000_000_000_000_000n; // 10 bps
export const DEFAULT_OUTLIER_K = 3n;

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
  if (feedId === 0xffff) {
    throw new Error(
      `Feed ${feedId}: reserved padding feedId 0xffff is not allowed`
    );
  }
  if (!Number.isFinite(opts.nowTs) || opts.nowTs < 0) {
    throw new Error(`Feed ${feedId}: invalid nowTs`);
  }
  const maxAgeSec = opts.maxAgeSec ?? 60;
  const futureSkewSec = opts.futureSkewSec ?? 5;
  const sigmaFloorWad = opts.sigmaFloorWad ?? DEFAULT_SIGMA_FLOOR_WAD;
  const outlierK = opts.outlierK ?? DEFAULT_OUTLIER_K;
  const gammaOracleWad = opts.gammaOracleWad ?? 250_000_000_000_000n;
  const alphaWad = opts.alphaWad ?? 1_000_000_000_000_000_000n;
  // H-8: require at least 3 independent sources by default (quorum hardening).
  const minSources = opts.minSources ?? 3;
  if (
    !Number.isFinite(maxAgeSec) ||
    maxAgeSec < 0 ||
    maxAgeSec > 365 * 86_400
  ) {
    throw new Error(
      `Feed ${feedId}: invalid age limit (maxAgeSec must be in 0..=${365 * 86_400})`
    );
  }
  if (
    !Number.isFinite(futureSkewSec) ||
    futureSkewSec < 0 ||
    futureSkewSec > 86_400
  ) {
    throw new Error(
      `Feed ${feedId}: invalid future skew limit (futureSkewSec must be in 0..=86400)`
    );
  }
  if (
    sigmaFloorWad < 0n ||
    gammaOracleWad < 0n ||
    alphaWad < 0n ||
    !Number.isInteger(minSources) ||
    minSources < 1 ||
    minSources > 32
  ) {
    throw new Error(
      `Feed ${feedId}: invalid aggregator bounds (minSources must be in 1..=32)`
    );
  }
  if (outlierK <= 0n) {
    throw new Error(`Feed ${feedId}: outlierK must be > 0`);
  }
  const minInlierSources = opts.minInlierSources ?? minSources;
  if (
    !Number.isInteger(minInlierSources) ||
    minInlierSources < minSources ||
    minInlierSources < 1 ||
    minInlierSources > 32
  ) {
    throw new Error(
      `Feed ${feedId}: minInlierSources must be in ${minSources}..=32`
    );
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
  // H-8/R2-M1: MAD over exactly 2 quotes is self-referential and can never
  // reject a divergence, so 2-source setups use only the configured sigma
  // floor and reject any pair whose spread exceeds outlierK * pairFloorAbs.
  // Reported sigmas are deliberately NOT consulted: an inflated/adversarial
  // sigmaWad (e.g. >= price) must never widen the accepted pair spread.
  const inliers: PriceQuote[] = [];
  if (fresh.length === 2) {
    const [p0, p1] = fresh;
    const diff = bigintAbs(p0.priceWad - p1.priceWad);
    const pairMedian = bigintMedian([p0.priceWad, p1.priceWad]);
    const pairFloorAbs = muldiv(pairMedian, sigmaFloorWad, WAD);
    if (diff > outlierK * pairFloorAbs) {
      rejectedSources.push(p0.sourceId);
      rejectedSources.push(p1.sourceId);
    } else {
      inliers.push(p0, p1);
    }
    if (inliers.length < 2) {
      throw new Error(
        `Feed ${feedId}: 2-source price divergence exceeds max spread (${inliers.length} inliers)`
      );
    }
  } else {
    const outlierScale = bigintMax(sigmaMadWad, sigmaFloorAbs);
    const outlierThreshold = outlierK * outlierScale;
    for (const q of fresh) {
      if (bigintAbs(q.priceWad - rawMedian) > outlierThreshold) {
        rejectedSources.push(q.sourceId);
      } else {
        inliers.push(q);
      }
    }
  }

  // When MAD outlier rejection leaves exactly 2 inliers out of >= 3 fresh
  // quotes (permitted only when minInlierSources <= 2), re-run the strict
  // 2-source pair-divergence gate on those survivors, using the sigma floor
  // only (never unbounded reported sigmas).
  if (fresh.length >= 3 && inliers.length === 2) {
    const [p0, p1] = inliers;
    const diff = bigintAbs(p0.priceWad - p1.priceWad);
    const pairMedian = bigintMedian([p0.priceWad, p1.priceWad]);
    const pairFloorAbs = muldiv(pairMedian, sigmaFloorWad, WAD);
    const threshold = outlierK * pairFloorAbs;
    if (diff > threshold) {
      rejectedSources.push(p0.sourceId);
      rejectedSources.push(p1.sourceId);
      inliers.length = 0;
    }
  }

  if (inliers.length < minInlierSources) {
    throw new Error(
      `Feed ${feedId}: insufficient inlier quotes after outlier filtering (${inliers.length} < ${minInlierSources})`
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
