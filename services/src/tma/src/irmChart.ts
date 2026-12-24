/**
 * Aegis TON-PQ — Bayer 4x4 dithered adaptive C1 IRM curve (Canvas2D).
 *
 * The adaptive curve mirrors `contracts/contracts/common/math.tolk`
 * (`computeIrmAccrual`) 1:1:
 *
 *   e(u) = -(u* - u) / u*               for u <  u*   (e in [-1, 0))
 *   e(u) =  (u - u*) / (1 - u*)         for u >= u*   (e in [0, 1])
 *
 *   kD_term = 1 - 1 / kD
 *   c(u) = 1 - kD_term * (-e)           for u <  u*
 *   c(u) = 1 + (kU - 1) * ((1 - lambda) * e + lambda * e^2)
 *        where lambda = max(0, 1 - (kD_term / u*) * ((1 - u*) / (kU - 1)))
 *
 *   borrowApr(u) = clamp(rStar * c(u), rMin, rMax)
 *   supplyApr(u) = borrowApr(u) * u * (1 - reserveFactor)
 *
 * Both branches meet at c(u*) = 1 with identical first derivative kD_term/u*,
 * so the curve is C1-continuous at the kink u*. `rStar` is derived from the
 * selected market's observed (utilization, borrow APR) anchor so the drawn
 * curve passes through the real live point.
 *
 * Verified against `contracts/wrappers/MarketConfigs.ts`:
 *   market 0 (TON/USDT):   u* 85%, kD 4, kU 6, reserve 10%, rStar [0.5%, 80%], r [0.1%, 300%]
 *   market 1 (tsTON/USDT): u* 88%, kD 4, kU 6, reserve 10%, rStar [0.5%, 80%], r [0.1%, 300%]
 *   market 2 (tsTON/TON):  u* 92%, kD 4, kU 5, reserve 5%,  rStar [0.5%, 50%], r [0.1%, 200%]
 * Market 2 differs from the generic defaults in kU, reserve factor, rStarMax
 * and rMax; see DEFAULT_MARKET_IRM_PARAMS / resolveMarketIrmParams. Generic
 * helpers keep the contract defaults (kD = 4, kU = 6) unless kD/kU or an
 * explicit marketId is supplied so every call site stays self-consistent.
 */

export const BAYER_4X4: readonly (readonly number[])[] = Object.freeze([
  Object.freeze([0 / 16, 8 / 16, 2 / 16, 10 / 16]),
  Object.freeze([12 / 16, 4 / 16, 14 / 16, 6 / 16]),
  Object.freeze([3 / 16, 11 / 16, 1 / 16, 9 / 16]),
  Object.freeze([15 / 16, 7 / 16, 13 / 16, 5 / 16]),
]);

/** Default u* kink utilization % per isolated market (matches TX_MARKETS.uStarWad). */
export const DEFAULT_MARKET_KINKS: Readonly<Record<number, number>> = Object.freeze({
  0: 85,
  1: 88,
  2: 92,
});

export interface IrmMarketParams {
  marketId: number;
  uStarPct: number;
  kD: number;
  kU: number;
  reserveFactorPct: number;
  rStarMinAprPct: number;
  rStarMaxAprPct: number;
  rMinAprPct: number;
  rMaxAprPct: number;
}

/** Exact per-market IRM constants from `contracts/wrappers/MarketConfigs.ts`. */
export const DEFAULT_MARKET_IRM_PARAMS: Readonly<Record<number, IrmMarketParams>> = Object.freeze({
  0: Object.freeze({
    marketId: 0,
    uStarPct: 85,
    kD: 4,
    kU: 6,
    reserveFactorPct: 10,
    rStarMinAprPct: 0.5,
    rStarMaxAprPct: 80,
    rMinAprPct: 0.1,
    rMaxAprPct: 300,
  }),
  1: Object.freeze({
    marketId: 1,
    uStarPct: 88,
    kD: 4,
    kU: 6,
    reserveFactorPct: 10,
    rStarMinAprPct: 0.5,
    rStarMaxAprPct: 80,
    rMinAprPct: 0.1,
    rMaxAprPct: 300,
  }),
  2: Object.freeze({
    marketId: 2,
    uStarPct: 92,
    kD: 4,
    kU: 5,
    reserveFactorPct: 5,
    rStarMinAprPct: 0.5,
    rStarMaxAprPct: 50,
    rMinAprPct: 0.1,
    rMaxAprPct: 200,
  }),
});

export interface IrmMarketMetadata {
  kinkPct?: unknown;
  irmKinkPct?: unknown;
  optimalUtilizationPct?: unknown;
  uStarPct?: unknown;
}

export interface IrmRates {
  utilPct: number;
  kinkPct: number;
  borrowAprPct: number;
  supplyAprPct: number;
  /** Adaptive base rate r* (APR %) before the curve multiplier c(u). */
  rStarAprPct?: number;
}

export interface IrmDrawOptions {
  width: number;
  height: number;
  utilPct: number;
  /** Kink utilization %; falls back to `marketParams?.uStarPct ?? 85` when omitted/NaN. */
  kinkPct?: number;
  reserveFactorPct?: number;
  /** Optional localized legend/kink labels (defaults: Borrow / Supply / Kink). */
  labels?: { borrow?: string; supply?: string; kink?: string };
  /** Explicit adaptive base rate r* (APR %); ignored when anchor pair is given. */
  rStarAprPct?: number;
  /** Live market utilization (%), paired with `anchorBorrowAprPct` to derive r*. */
  anchorUtilPct?: number;
  /** Live market borrow APR (%), paired with `anchorUtilPct` to derive r*. */
  anchorBorrowAprPct?: number;
  /** Optional live utilization (%) when the user drags the slider away from it. */
  currentUtilPct?: number;
  kD?: number;
  kU?: number;
  /** Optional market id selecting exact MarketConfigs.ts kD/kU/reserve defaults. */
  marketId?: number;
}

export interface IrmDrawResult extends IrmRates {
  rStarAprPct: number;
  maxAprPct: number;
}

function clamp(n: number, lo: number, hi: number): number {
  return n <= lo ? lo : n >= hi ? hi : n;
}

function finiteOr(value: unknown, fallback: number): number {
  return typeof value === 'number' && Number.isFinite(value) ? value : fallback;
}

function parseKinkCandidate(raw: unknown): number | null {
  const n = typeof raw === 'number' ? raw : typeof raw === 'string' && raw.trim() !== '' ? Number(raw) : NaN;
  if (!Number.isFinite(n)) return null;
  if (n <= 1 || n >= 100) return null;
  return Math.round(n * 100) / 100;
}

export function resolveMarketKinkPct(marketId: number, metadata?: IrmMarketMetadata | null): number {
  if (metadata) {
    for (const candidate of [
      metadata.kinkPct,
      metadata.irmKinkPct,
      metadata.optimalUtilizationPct,
      metadata.uStarPct,
    ]) {
      const parsed = parseKinkCandidate(candidate);
      if (parsed !== null) return parsed;
    }
  }
  return DEFAULT_MARKET_KINKS[marketId] ?? 85;
}

export function resolveMarketIrmParams(marketId: number): IrmMarketParams {
  const id = Number.isFinite(marketId) ? Math.trunc(marketId) : 0;
  return DEFAULT_MARKET_IRM_PARAMS[id] ?? DEFAULT_MARKET_IRM_PARAMS[0];
}

/**
 * Exact on-chain adaptive curve multiplier c(u) from `math.tolk`:
 *   c(0) = 1 - (1 - 1/kD) = 1/kD            (= 0.25 for kD = 4)
 *   c(u*) = 1, C1-continuous at the kink
 *   c(1) = kU                                (= 6 for kU = 6)
 */
export function irmCurveMultiplier(
  utilPct: number,
  kinkPct: number,
  kD = 4,
  kU = 6
): number {
  const u = clamp(finiteOr(utilPct, 0) / 100, 0, 1);
  const uStar = clamp(finiteOr(kinkPct, 85) / 100, 0.1, 0.99);
  const kd = finiteOr(kD, 4) > 1 ? finiteOr(kD, 4) : 4;
  const ku = finiteOr(kU, 6) > 1 ? finiteOr(kU, 6) : 6;
  const kDTerm = 1 - 1 / kd;

  if (u < uStar) {
    // eWad = -mulDivFloor(uStarWad - u, WAD, uStarWad)
    const e = -(uStar - u) / uStar;
    return 1 - kDTerm * -e;
  }

  // eWad = mulDivFloor(u - uStar, WAD, WAD - uStar)
  const e = (u - uStar) / (1 - uStar);
  const lambda = Math.max(
    0,
    1 - (kDTerm / uStar) * ((1 - uStar) / (ku - 1))
  );
  return 1 + (ku - 1) * ((1 - lambda) * e + lambda * e * e);
}

/**
 * Solve r* from an observed market anchor (utilization, borrow APR) so that
 * computeIrmRates(anchorUtilPct, kinkPct, ..., rStar).borrowAprPct matches the
 * observed borrow APR.
 */
export function deriveRStarAprPct(
  anchorUtilPct: number,
  anchorBorrowAprPct: number,
  kinkPct: number,
  kD = 4,
  kU = 6,
  rStarMin = 0.5,
  rStarMax = 80
): number {
  const minCap = finiteOr(rStarMin, 0.5);
  const maxCap = finiteOr(rStarMax, 80);
  const lo = Math.min(minCap, maxCap);
  const hi = Math.max(minCap, maxCap);
  if (!Number.isFinite(anchorUtilPct) || !Number.isFinite(anchorBorrowAprPct)) {
    return clamp(10.5, lo, hi);
  }
  const mult = irmCurveMultiplier(anchorUtilPct, kinkPct, kD, kU);
  return clamp(anchorBorrowAprPct / Math.max(1e-9, mult), lo, hi);
}

/**
 * Exact on-chain adaptive C1 IRM rates:
 *   borrowApr = clamp(rStar * c(u), 0.1%, 300%)
 *   supplyApr = borrowApr * u * (1 - reserveFactor)
 */
export function computeIrmRates(
  utilPct: number,
  kinkPct: number,
  reserveFactorPct = 10,
  rStarAprPct = 10.5,
  kD = 4,
  kU = 6,
  rMinAprPct = 0.1,
  rMaxAprPct = 300
): IrmRates {
  const u = clamp(finiteOr(utilPct, 0), 0, 100);
  const k = clamp(finiteOr(kinkPct, 85), 10, 99);
  const reserve = clamp(finiteOr(reserveFactorPct, 10), 0, 100);
  const rStar = finiteOr(rStarAprPct, 10.5);
  const rMin = finiteOr(rMinAprPct, 0.1);
  const rMax = finiteOr(rMaxAprPct, 300);
  const lo = Math.min(rMin, rMax);
  const hi = Math.max(rMin, rMax);
  const borrowAprPct = clamp(
    rStar * irmCurveMultiplier(u, k, kD, kU),
    lo,
    hi
  );
  const supplyAprPct = borrowAprPct * (u / 100) * (1 - reserve / 100);
  return { utilPct: u, kinkPct: k, borrowAprPct, supplyAprPct, rStarAprPct: rStar };
}

function formatKinkLabel(kinkPct: number): string {
  return Number.isInteger(kinkPct) ? String(kinkPct) : kinkPct.toFixed(2);
}

function formatAprTick(pct: number): string {
  if (!Number.isFinite(pct)) return '0%';
  const rounded = Math.round(pct * 10) / 10;
  return `${Number.isInteger(rounded) ? rounded.toFixed(0) : rounded.toFixed(1)}%`;
}

const AXIS_APR_STEPS: readonly number[] = Object.freeze([
  1, 2.5, 5, 10, 15, 20, 25, 30, 35, 40, 50, 60, 75, 100, 125, 150,
]);

/** Pick a clean chart ceiling (twice the mid tick) at/above the peak APR. */
function chooseAprAxis(peakApr: number): { maxApr: number; midApr: number } {
  const peak = Number.isFinite(peakApr) && peakApr > 0 ? peakApr : 1;
  for (const mid of AXIS_APR_STEPS) {
    if (peak <= mid * 2 + 1e-9) return { maxApr: mid * 2, midApr: mid };
  }
  const maxApr = Math.ceil(peak / 20) * 20;
  return { maxApr, midApr: maxApr / 2 };
}

export function drawIrmChart(
  ctx: CanvasRenderingContext2D,
  options: IrmDrawOptions
): IrmDrawResult {
  const w = Math.max(1, finiteOr(options.width, 1));
  const h = Math.max(1, finiteOr(options.height, 1));

  const marketParams =
    options.marketId !== undefined && Number.isFinite(options.marketId)
      ? resolveMarketIrmParams(options.marketId)
      : null;
  const kinkRaw = finiteOr(options.kinkPct, NaN);
  const kinkPct = clamp(
    Number.isFinite(kinkRaw) ? kinkRaw : (marketParams?.uStarPct ?? 85),
    10,
    99
  );
  const utilPct = clamp(finiteOr(options.utilPct, 0), 0, 100);

  const kD = finiteOr(options.kD, marketParams?.kD ?? 4);
  const kU = finiteOr(options.kU, marketParams?.kU ?? 6);
  const reserve = clamp(
    options.reserveFactorPct !== undefined && Number.isFinite(options.reserveFactorPct)
      ? options.reserveFactorPct
      : marketParams?.reserveFactorPct ?? 10,
    0,
    100
  );
  const rStarMin = marketParams?.rStarMinAprPct ?? 0.5;
  const rStarMax = marketParams?.rStarMaxAprPct ?? 80;
  const rStarLo = Math.min(rStarMin, rStarMax);
  const rStarHi = Math.max(rStarMin, rStarMax);
  const rMinApr = marketParams?.rMinAprPct ?? 0.1;
  const rMaxApr = marketParams?.rMaxAprPct ?? 300;

  const anchorUtilRaw = finiteOr(options.anchorUtilPct, NaN);
  const anchorBorrowRaw = finiteOr(options.anchorBorrowAprPct, NaN);
  let rStarAprPct: number;
  if (
    Number.isFinite(anchorUtilRaw) &&
    anchorUtilRaw >= 0 &&
    Number.isFinite(anchorBorrowRaw) &&
    anchorBorrowRaw > 0
  ) {
    rStarAprPct = deriveRStarAprPct(
      anchorUtilRaw,
      anchorBorrowRaw,
      kinkPct,
      kD,
      kU,
      rStarLo,
      rStarHi
    );
  } else {
    const explicitRStar = finiteOr(options.rStarAprPct, NaN);
    rStarAprPct =
      Number.isFinite(explicitRStar) && explicitRStar > 0
        ? clamp(explicitRStar, rStarLo, rStarHi)
        : clamp(10.5, rStarLo, rStarHi);
  }

  const rates = computeIrmRates(
    utilPct,
    kinkPct,
    reserve,
    rStarAprPct,
    kD,
    kU,
    rMinApr,
    rMaxApr
  );
  const peakApr = computeIrmRates(
    100,
    kinkPct,
    reserve,
    rStarAprPct,
    kD,
    kU,
    rMinApr,
    rMaxApr
  ).borrowAprPct;
  const { maxApr, midApr } = chooseAprAxis(peakApr);

  // Clean plot padding so axis labels, legend, markers and kink label never clip.
  const padLeft = 38;
  const padTop = 18;
  const padRight = 10;
  const padBottom = 20;
  const plotLeft = padLeft;
  const plotTop = padTop;
  const plotRight = Math.max(padLeft + 1, w - padRight);
  const plotBottom = Math.max(padTop + 1, h - padBottom);
  const plotW = Math.max(1, plotRight - plotLeft);
  const plotH = Math.max(1, plotBottom - plotTop);

  const xFor = (pct: number): number =>
    plotLeft + (clamp(pct, 0, 100) / 100) * plotW;
  const yFor = (apr: number): number =>
    plotBottom - (clamp(apr, 0, maxApr) / maxApr) * plotH;

  ctx.clearRect(0, 0, w, h);
  ctx.save();

  // Subtle horizontal grid aligned with numeric APR ticks (0%, mid, top).
  const crispY = (y: number): number => Math.round(y) + 0.5;
  for (const tick of [midApr, maxApr]) {
    const gy = crispY(yFor(tick));
    ctx.strokeStyle = 'rgba(255,255,255,0.06)';
    ctx.lineWidth = 1;
    ctx.beginPath();
    ctx.moveTo(plotLeft, gy);
    ctx.lineTo(plotRight, gy);
    ctx.stroke();
  }
  // Baseline guide.
  ctx.strokeStyle = 'rgba(255,255,255,0.10)';
  ctx.lineWidth = 1;
  ctx.beginPath();
  ctx.moveTo(plotLeft, crispY(plotBottom));
  ctx.lineTo(plotRight, crispY(plotBottom));
  ctx.stroke();

  // Bayer 4x4 dithered area under the Borrow APR curve (monochrome).
  const fillStep = 3;
  const curX = xFor(utilPct);
  for (let x = plotLeft; x < plotRight; x += fillStep) {
    const util = clamp(((x + fillStep / 2 - plotLeft) / plotW) * 100, 0, 100);
    const apr = computeIrmRates(
      util,
      kinkPct,
      reserve,
      rStarAprPct,
      kD,
      kU,
      rMinApr,
      rMaxApr
    ).borrowAprPct;
    const cy = yFor(apr);
    const active = x + fillStep / 2 <= curX + 0.001;
    const fadeSpan = Math.max(1, plotBottom - cy + 1);
    const startY = Math.max(plotTop, Math.floor(cy));
    for (let y = startY; y < plotBottom; y += fillStep) {
      const fade = Math.max(0, 1 - (y - cy) / fadeSpan);
      const threshold =
        BAYER_4X4[Math.floor(y / fillStep) & 3][Math.floor(x / fillStep) & 3];
      if (fade * 0.92 > threshold) {
        ctx.fillStyle = active
          ? 'rgba(244,245,247,0.68)'
          : 'rgba(244,245,247,0.20)';
        ctx.fillRect(x, y, fillStep - 1, fillStep - 1);
      }
    }
  }

  // Optimal kink marker — subtle dashed vertical guide.
  const kinkX = xFor(kinkPct);
  const kinkLineX = Math.round(kinkX) + 0.5;
  ctx.save();
  ctx.setLineDash([3, 4]);
  ctx.strokeStyle = 'rgba(255,255,255,0.28)';
  ctx.lineWidth = 1;
  ctx.beginPath();
  ctx.moveTo(kinkLineX, plotTop);
  ctx.lineTo(kinkLineX, plotBottom);
  ctx.stroke();
  ctx.restore();

  // Curves clipped cleanly to the plot rect.
  const samples = Math.max(24, Math.min(160, Math.round(plotW / 4)));
  ctx.save();
  ctx.beginPath();
  ctx.rect(plotLeft, plotTop, plotW, plotH);
  ctx.clip();

  // Secondary Supply APY curve (emerald, 1.5px).
  ctx.beginPath();
  for (let i = 0; i <= samples; i++) {
    const util = (i / samples) * 100;
    const r = computeIrmRates(
      util,
      kinkPct,
      reserve,
      rStarAprPct,
      kD,
      kU,
      rMinApr,
      rMaxApr
    );
    const x = xFor(util);
    const y = yFor(r.supplyAprPct);
    if (i === 0) ctx.moveTo(x, y);
    else ctx.lineTo(x, y);
  }
  ctx.strokeStyle = 'rgba(110, 231, 183, 0.78)';
  ctx.lineWidth = 1.5;
  ctx.lineJoin = 'round';
  ctx.lineCap = 'round';
  ctx.stroke();

  // Primary Borrow APR curve (white, 2px).
  ctx.beginPath();
  for (let i = 0; i <= samples; i++) {
    const util = (i / samples) * 100;
    const r = computeIrmRates(
      util,
      kinkPct,
      reserve,
      rStarAprPct,
      kD,
      kU,
      rMinApr,
      rMaxApr
    );
    const x = xFor(util);
    const y = yFor(r.borrowAprPct);
    if (i === 0) ctx.moveTo(x, y);
    else ctx.lineTo(x, y);
  }
  ctx.strokeStyle = '#f4f5f7';
  ctx.lineWidth = 2;
  ctx.stroke();
  ctx.restore();

  // Subtle tick + ring at live market utilization when the user dragged away.
  const currentUtilRaw = finiteOr(options.currentUtilPct, NaN);
  if (Number.isFinite(currentUtilRaw) && Math.abs(currentUtilRaw - utilPct) > 0.01) {
    const curUtil = clamp(currentUtilRaw, 0, 100);
    const liveX = xFor(curUtil);
    const liveRate = computeIrmRates(
      curUtil,
      kinkPct,
      reserve,
      rStarAprPct,
      kD,
      kU,
      rMinApr,
      rMaxApr
    ).borrowAprPct;
    const liveY = yFor(liveRate);
    ctx.strokeStyle = 'rgba(244,245,247,0.26)';
    ctx.lineWidth = 1;
    ctx.beginPath();
    ctx.moveTo(liveX, plotBottom);
    ctx.lineTo(liveX, Math.min(plotBottom + 4, h - 1));
    ctx.stroke();
    ctx.beginPath();
    ctx.arc(liveX, liveY, 4.5, 0, Math.PI * 2);
    ctx.stroke();
  }

  // Supply marker dot (emerald) on the secondary curve.
  const markerX = xFor(utilPct);
  const supplyY = yFor(rates.supplyAprPct);
  ctx.fillStyle = 'rgba(110, 231, 183, 0.16)';
  ctx.beginPath();
  ctx.arc(markerX, supplyY, 6, 0, Math.PI * 2);
  ctx.fill();
  ctx.fillStyle = 'rgba(110, 231, 183, 0.95)';
  ctx.beginPath();
  ctx.arc(markerX, supplyY, 3, 0, Math.PI * 2);
  ctx.fill();

  // Clean white marker dot on the Borrow curve.
  const borrowY = yFor(rates.borrowAprPct);
  ctx.fillStyle = 'rgba(244,245,247,0.18)';
  ctx.beginPath();
  ctx.arc(markerX, borrowY, 7.5, 0, Math.PI * 2);
  ctx.fill();
  ctx.fillStyle = '#ffffff';
  ctx.beginPath();
  ctx.arc(markerX, borrowY, 4, 0, Math.PI * 2);
  ctx.fill();

  // Crisp monospace numeric Y-axis APR ticks (0%, mid, top).
  ctx.font = '500 9.5px "JetBrains Mono", ui-monospace, monospace';
  ctx.fillStyle = 'rgba(244,245,247,0.64)';
  ctx.textBaseline = 'middle';
  ctx.textAlign = 'right';
  for (const tick of [0, midApr, maxApr]) {
    ctx.fillText(formatAprTick(tick), plotLeft - 6, yFor(tick));
  }

  // X-axis utilization labels.
  ctx.fillStyle = 'rgba(244,245,247,0.64)';
  ctx.textBaseline = 'top';
  ctx.textAlign = 'center';
  ctx.fillText('0%', plotLeft, plotBottom + 6);
  ctx.textAlign = 'right';
  ctx.fillText('100%', w - 2, plotBottom + 6);

  // Crisp kink label in the top margin, clamped inside the canvas.
  const labels = options.labels ?? {};
  const borrowText =
    typeof labels.borrow === 'string' && labels.borrow.length > 0 ? labels.borrow : 'Borrow';
  const supplyText =
    typeof labels.supply === 'string' && labels.supply.length > 0 ? labels.supply : 'Supply';
  const kinkWord =
    typeof labels.kink === 'string' && labels.kink.length > 0 ? labels.kink : 'Kink';
  const kinkLabel = `${kinkWord} ${formatKinkLabel(kinkPct)}%`;
  ctx.font = '500 9.5px "JetBrains Mono", ui-monospace, monospace';
  const kinkLabelW = ctx.measureText(kinkLabel).width;
  const kinkLabelY = 3;
  let kinkLabelX = kinkX + 5;
  let kinkLabelAlign: CanvasTextAlign = 'left';
  if (kinkLabelX + kinkLabelW > w - 2) {
    kinkLabelAlign = 'right';
    kinkLabelX = kinkX - 5;
  }
  if (kinkLabelAlign === 'right' && kinkLabelX - kinkLabelW < plotLeft) {
    kinkLabelAlign = 'left';
    kinkLabelX = Math.max(2, Math.min(w - kinkLabelW - 2, kinkX + 5));
  }
  ctx.fillStyle = 'rgba(244,245,247,0.62)';
  ctx.textBaseline = 'top';
  ctx.textAlign = kinkLabelAlign;
  ctx.fillText(kinkLabel, kinkLabelX, kinkLabelY);

  // Top-left legend inside the plot padding: Borrow (white) · Supply (emerald).
  ctx.font = '500 9px "JetBrains Mono", ui-monospace, monospace';
  const legendY = plotTop + 8;
  const swatchW = 10;
  const swatchGap = 4;
  const itemGap = 10;
  const borrowW = ctx.measureText(borrowText).width;
  const supplyW = ctx.measureText(supplyText).width;
  const legendW = swatchW + swatchGap + borrowW + itemGap + swatchW + swatchGap + supplyW;
  let legendX = plotLeft + 6;
  ctx.fillStyle = 'rgba(8,10,14,0.42)';
  ctx.fillRect(legendX - 4, legendY - 6.5, legendW + 8, 13);

  ctx.textBaseline = 'middle';
  ctx.textAlign = 'left';
  ctx.lineCap = 'round';
  ctx.strokeStyle = '#f4f5f7';
  ctx.lineWidth = 2;
  ctx.beginPath();
  ctx.moveTo(legendX, legendY);
  ctx.lineTo(legendX + swatchW, legendY);
  ctx.stroke();
  legendX += swatchW + swatchGap;
  ctx.fillStyle = 'rgba(244,245,247,0.74)';
  ctx.fillText(borrowText, legendX, legendY + 0.5);
  legendX += borrowW + itemGap;

  ctx.strokeStyle = 'rgba(110, 231, 183, 0.78)';
  ctx.lineWidth = 1.5;
  ctx.beginPath();
  ctx.moveTo(legendX, legendY);
  ctx.lineTo(legendX + swatchW, legendY);
  ctx.stroke();
  legendX += swatchW + swatchGap;
  ctx.fillStyle = 'rgba(110, 231, 183, 0.88)';
  ctx.fillText(supplyText, legendX, legendY + 0.5);

  ctx.restore();

  return { ...rates, rStarAprPct, maxAprPct: maxApr };
}
