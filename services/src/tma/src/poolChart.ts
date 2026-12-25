/**
 * Aegis TON-PQ — Exchange Pool Deposit / TVL / Flow chart + sparklines (Canvas2D).
 *
 * Swiss exchange visual language: transparent canvas background (lets the
 * translucent frosted-glass card show through), hairline grid, right-side
 * compact Y ticks, crisp 2px metric lines, a bottom net-flow histogram and a
 * restrained interactive crosshair. No neon, no glow, no external assets and
 * no DOM / CSP-unsafe APIs.
 *
 * `buildPoolSeries()` is fully deterministic (mulberry32 seeded from marketId,
 * timeframe and the rounded live snapshot) so curves never jitter between
 * re-renders, and the LAST bucket is an exact 1:1 anchor of the live market
 * (plus the optional pending `sessionFlowUsd`).
 */

export type PoolChartMetric = 'tvl' | 'apy' | 'price';
export type PoolChartTimeframe =
  | '1m'
  | '5m'
  | '15m'
  | '30m'
  | '1h'
  | '4h'
  | '1d'
  | '1w'
  | '1M'
  | '24h'
  | '7d'
  | '30d'
  | '90d'
  | '1y';
export type PoolChartLineStyle =
  | 'area'
  | 'line'
  | 'step'
  | 'candles'
  | 'hollow'
  | 'bars';

export interface PoolChartPoint {
  timestampSec: number;
  tvlUsd: number;
  netFlowUsd: number;
  volumeUsd: number;
  supplyAprPct: number;
  borrowAprPct: number;
  priceUsd: number;
  utilizationPct: number;
  /** Optional real OHLC candle fields (price metric); `priceUsd` mirrors close. */
  openUsd?: number;
  highUsd?: number;
  lowUsd?: number;
}

export interface PoolSeriesInput {
  marketId: number;
  tvlUsd: number;
  supplyAprPct: number;
  borrowAprPct: number;
  priceUsd: number;
  utilizationPct: number;
  timeframe: PoolChartTimeframe;
  sessionFlowUsd?: number;
  nowSec?: number;
}

export interface PoolChartHoverInfo {
  index: number;
  point: PoolChartPoint;
}

export interface PoolChartDrawOptions {
  width: number;
  height: number;
  series: readonly PoolChartPoint[];
  metric: PoolChartMetric;
  timeframe: PoolChartTimeframe;
  /** UI language; defaults to English (`'en'`). */
  lang?: 'ru' | 'en';
  hoverNormX?: number | null;
  colSymbol?: string;
  loanSymbol?: string;
  /** Primary rendering style: gradient area, bare line, step line, or OHLC candles/hollow/bars. Defaults to `'area'`. */
  lineStyle?: PoolChartLineStyle;
  /** Use a log10 Y axis when true and all plotted values are > 0; falls back to linear. Defaults to `false`. */
  logScale?: boolean;
  /** Show the bottom net-flow histogram; when false the main plot uses full height. Defaults to `true`. */
  showVolume?: boolean;
  /** Draw horizontal AND vertical hairline grid lines aligned with Y/X ticks. Defaults to `true`. */
  showGrid?: boolean;
  /** Draw dashed last-value line and right-axis pill tag. Defaults to `true`. */
  showLastLine?: boolean;
  /** Overlay a 7-period SMA line (`#e2b66d`, 1.25px) with legend entry. Defaults to `false`. */
  showMa7?: boolean;
  /** Overlay a 20-period EMA line (`#8db6e2`, 1.25px) with legend entry. Defaults to `false`. */
  showEma20?: boolean;
  /** Inclusive start index of the visible window, clamped to `[0, series.length - 1]`. Defaults to `0`. */
  viewStart?: number;
  /**
   * Inclusive end index of the visible window, clamped to `[0, series.length - 1]`.
   * The window always shows at least 2 points when `series.length >= 2`.
   * Defaults to `series.length - 1`.
   */
  viewEnd?: number;
  /**
   * Optional `0..1` phase for a subtle expanding halo + crisp dot at the last
   * visible point, drawn only while the full series endpoint is in view.
   */
  livePulsePhase?: number;
  /** Optional liquidation price level (USD or quote unit) overlaid as a dashed coral line when
   * `metric === 'price'`. When outside the visible price range a subtle coral
   * indicator tag is shown at the bottom/top edge instead of squashing the curve.
   */
  liquidationPrice?: number | null;
  /** Optional custom label for the liquidation overlay (defaults to `Liquidation`). */
  liquidationLabel?: string;
  /**
   * Display unit for price-axis values. Defaults to `'$'`; non-USD quote
   * markets (e.g. `tsTON/GRAM`) pass `'GRAM'` so ticks/pills render
   * `1.1920 GRAM` instead of `$1.1920`.
   */
  quoteUnit?: string;
}

export interface PoolChartPlotGeometry {
  width: number;
  height: number;
  plotLeft: number;
  plotRight: number;
  plotW: number;
  mainTop: number;
  mainBottom: number;
  flowTop: number;
  flowBottom: number;
  viewStart: number;
  viewEnd: number;
}

export interface PoolChartDrawResult {
  hovered: PoolChartHoverInfo | null;
  latest: PoolChartPoint | null;
  changePct: number;
  periodNetFlowUsd: number;
  minVal: number;
  maxVal: number;
  plot: PoolChartPlotGeometry;
}

/**
 * Maps a pointer clientX onto the chart's plot fraction (0 = plotLeft,
 * 1 = plotRight), accounting for the right-side Y-axis/pill padding. The
 * canvas may be CSS-scaled, so `rectWidth` converts client px to chart px.
 */
export function poolChartClientXToPlotNormX(
  geometry: Pick<PoolChartPlotGeometry, 'width' | 'plotLeft' | 'plotW'>,
  clientX: number,
  rectLeft: number,
  rectWidth: number
): number {
  if (!(rectWidth > 0) || !(geometry.width > 0) || !(geometry.plotW > 0)) return 0;
  const canvasX = ((clientX - rectLeft) / rectWidth) * geometry.width;
  const norm = (canvasX - geometry.plotLeft) / geometry.plotW;
  return norm <= 0 ? 0 : norm >= 1 ? 1 : norm;
}

/**
 * Converts a client-space drag delta into a fraction of the plot width
 * (positive = pointer moved right). Used to pan by the visible plot span.
 */
export function poolChartClientDxToPlotFraction(
  geometry: Pick<PoolChartPlotGeometry, 'width' | 'plotW'>,
  clientDx: number,
  rectWidth: number
): number {
  if (!(rectWidth > 0) || !(geometry.width > 0) || !(geometry.plotW > 0)) return 0;
  const canvasDx = (clientDx / rectWidth) * geometry.width;
  return canvasDx / geometry.plotW;
}

/* ------------------------------------------------------------------------- */
/* Palette & typography (Swiss exchange, opaque hex + quiet rgba only)        */
/* ------------------------------------------------------------------------- */

const COLOR_POSITIVE = '#5fd4a2';
const COLOR_NEGATIVE = '#d98791';
const COLOR_NEUTRAL = '#f5f5f6';
const COLOR_MA7 = '#e2b66d';
const COLOR_EMA20 = '#8db6e2';
const RGB_POSITIVE = '95, 212, 162';
const RGB_NEGATIVE = '217, 135, 145';
const RGB_NEUTRAL = '245, 245, 246';

const COLOR_GRID = 'rgba(255, 255, 255, 0.06)';
const COLOR_AXIS = 'rgba(245, 245, 246, 0.68)';
const COLOR_X_AXIS = 'rgba(245, 245, 246, 0.62)';
const COLOR_CROSSHAIR = 'rgba(245, 245, 246, 0.28)';
const COLOR_SEPARATOR = 'rgba(255, 255, 255, 0.08)';
const COLOR_FLOW_LABEL = 'rgba(245, 245, 246, 0.55)';
const COLOR_LEGEND = 'rgba(245, 245, 246, 0.74)';

const FONT_FAMILY = '"JetBrains Mono", ui-monospace, monospace';
const FONT_AXIS = `500 9px ${FONT_FAMILY}`;
const FONT_LEGEND = `500 9px ${FONT_FAMILY}`;
const FONT_PILL = `600 9px ${FONT_FAMILY}`;
const FONT_FLOW = `500 8.5px ${FONT_FAMILY}`;

const TAU = Math.PI * 2;

const MONTHS_RU = [
  'янв',
  'фев',
  'мар',
  'апр',
  'мая',
  'июн',
  'июл',
  'авг',
  'сен',
  'окт',
  'ноя',
  'дек',
] as const;

const MONTHS_EN = [
  'Jan',
  'Feb',
  'Mar',
  'Apr',
  'May',
  'Jun',
  'Jul',
  'Aug',
  'Sep',
  'Oct',
  'Nov',
  'Dec',
] as const;

/* ------------------------------------------------------------------------- */
/* Deterministic series synthesis                                            */
/* ------------------------------------------------------------------------- */

interface TimeframeShape {
  buckets: number;
  spanSec: number;
  cycles: number;
  tvlGrowth: number;
  tvlWave: number;
  tvlVol: number;
  tvlMaxNoise: number;
  priceAmp: number;
  priceVol: number;
  priceMaxNoise: number;
  utilVol: number;
  utilMaxNoise: number;
  apyVol: number;
}

const TIMEFRAME_SHAPES: Readonly<Record<PoolChartTimeframe, TimeframeShape>> = {
  '1m': {
    buckets: 60,
    spanSec: 3600,
    cycles: 1.25,
    tvlGrowth: 0.0012,
    tvlWave: 0.0007,
    tvlVol: 0.00022,
    tvlMaxNoise: 0.0008,
    priceAmp: 0.0011,
    priceVol: 0.0002,
    priceMaxNoise: 0.0006,
    utilVol: 0.45,
    utilMaxNoise: 1.2,
    apyVol: 0.0035,
  },
  '5m': {
    buckets: 60,
    spanSec: 5 * 3600,
    cycles: 1.55,
    tvlGrowth: 0.004,
    tvlWave: 0.0018,
    tvlVol: 0.00048,
    tvlMaxNoise: 0.0018,
    priceAmp: 0.0024,
    priceVol: 0.00042,
    priceMaxNoise: 0.0011,
    utilVol: 0.75,
    utilMaxNoise: 2,
    apyVol: 0.0058,
  },
  '15m': {
    buckets: 64,
    spanSec: 16 * 3600,
    cycles: 1.85,
    tvlGrowth: 0.009,
    tvlWave: 0.0032,
    tvlVol: 0.0008,
    tvlMaxNoise: 0.003,
    priceAmp: 0.0038,
    priceVol: 0.00068,
    priceMaxNoise: 0.0017,
    utilVol: 1,
    utilMaxNoise: 2.7,
    apyVol: 0.0085,
  },
  '30m': {
    buckets: 48,
    spanSec: 24 * 3600,
    cycles: 1.9,
    tvlGrowth: 0.014,
    tvlWave: 0.0042,
    tvlVol: 0.001,
    tvlMaxNoise: 0.0036,
    priceAmp: 0.0046,
    priceVol: 0.00082,
    priceMaxNoise: 0.0021,
    utilVol: 1.2,
    utilMaxNoise: 3.1,
    apyVol: 0.01,
  },
  '1h': {
    buckets: 48,
    spanSec: 3_600,
    cycles: 2.1,
    tvlGrowth: 0.02,
    tvlWave: 0.0052,
    tvlVol: 0.0012,
    tvlMaxNoise: 0.004,
    priceAmp: 0.0052,
    priceVol: 0.00095,
    priceMaxNoise: 0.0025,
    utilVol: 1.4,
    utilMaxNoise: 3.5,
    apyVol: 0.012,
  },
  '4h': {
    buckets: 48,
    spanSec: 4 * 3_600,
    cycles: 2.7,
    tvlGrowth: 0.06,
    tvlWave: 0.016,
    tvlVol: 0.003,
    tvlMaxNoise: 0.0085,
    priceAmp: 0.02,
    priceVol: 0.0038,
    priceMaxNoise: 0.009,
    utilVol: 2.5,
    utilMaxNoise: 6,
    apyVol: 0.023,
  },
  '1d': {
    buckets: 60,
    spanSec: 86_400,
    cycles: 3.5,
    tvlGrowth: 0.15,
    tvlWave: 0.038,
    tvlVol: 0.0052,
    tvlMaxNoise: 0.017,
    priceAmp: 0.042,
    priceVol: 0.008,
    priceMaxNoise: 0.019,
    utilVol: 4.2,
    utilMaxNoise: 10,
    apyVol: 0.042,
  },
  '1w': {
    buckets: 52,
    spanSec: 7 * 86_400,
    cycles: 4.6,
    tvlGrowth: 0.27,
    tvlWave: 0.062,
    tvlVol: 0.0075,
    tvlMaxNoise: 0.023,
    priceAmp: 0.07,
    priceVol: 0.012,
    priceMaxNoise: 0.027,
    utilVol: 5.2,
    utilMaxNoise: 12,
    apyVol: 0.058,
  },
  '1M': {
    buckets: 24,
    spanSec: 30 * 86_400,
    cycles: 5.5,
    tvlGrowth: 0.45,
    tvlWave: 0.095,
    tvlVol: 0.011,
    tvlMaxNoise: 0.032,
    priceAmp: 0.11,
    priceVol: 0.018,
    priceMaxNoise: 0.04,
    utilVol: 6.5,
    utilMaxNoise: 15,
    apyVol: 0.08,
  },
  '24h': {
    buckets: 24,
    spanSec: 86400,
    cycles: 1.6,
    tvlGrowth: 0.022,
    tvlWave: 0.0055,
    tvlVol: 0.0013,
    tvlMaxNoise: 0.004,
    priceAmp: 0.0055,
    priceVol: 0.001,
    priceMaxNoise: 0.0026,
    utilVol: 1.4,
    utilMaxNoise: 3.6,
    apyVol: 0.012,
  },
  '7d': {
    buckets: 42,
    spanSec: 7 * 86400,
    cycles: 2.4,
    tvlGrowth: 0.055,
    tvlWave: 0.014,
    tvlVol: 0.0026,
    tvlMaxNoise: 0.008,
    priceAmp: 0.018,
    priceVol: 0.0034,
    priceMaxNoise: 0.0085,
    utilVol: 2.4,
    utilMaxNoise: 6,
    apyVol: 0.022,
  },
  '30d': {
    buckets: 45,
    spanSec: 30 * 86400,
    cycles: 3.1,
    tvlGrowth: 0.115,
    tvlWave: 0.03,
    tvlVol: 0.0044,
    tvlMaxNoise: 0.014,
    priceAmp: 0.032,
    priceVol: 0.0065,
    priceMaxNoise: 0.016,
    utilVol: 3.6,
    utilMaxNoise: 9,
    apyVol: 0.036,
  },
  '90d': {
    buckets: 60,
    spanSec: 90 * 86400,
    cycles: 4.2,
    tvlGrowth: 0.23,
    tvlWave: 0.055,
    tvlVol: 0.007,
    tvlMaxNoise: 0.022,
    priceAmp: 0.065,
    priceVol: 0.011,
    priceMaxNoise: 0.026,
    utilVol: 5,
    utilMaxNoise: 12,
    apyVol: 0.055,
  },
  '1y': {
    buckets: 60,
    spanSec: 365 * 86_400,
    cycles: 5.2,
    tvlGrowth: 0.42,
    tvlWave: 0.09,
    tvlVol: 0.011,
    tvlMaxNoise: 0.032,
    priceAmp: 0.12,
    priceVol: 0.018,
    priceMaxNoise: 0.045,
    utilVol: 6.5,
    utilMaxNoise: 15,
    apyVol: 0.085,
  },
};

function clamp(n: number, lo: number, hi: number): number {
  return n <= lo ? lo : n >= hi ? hi : n;
}

function finiteOr(value: unknown, fallback: number): number {
  return typeof value === 'number' && Number.isFinite(value) ? value : fallback;
}

function positiveFiniteOr(value: unknown, fallback: number): number {
  return typeof value === 'number' && Number.isFinite(value) && value > 0
    ? value
    : fallback;
}

function isOhlcLineStyle(style: PoolChartLineStyle): boolean {
  return style === 'candles' || style === 'hollow' || style === 'bars';
}

function normalizeTimeframe(tf: unknown): PoolChartTimeframe {
  return typeof tf === 'string' &&
    Object.prototype.hasOwnProperty.call(TIMEFRAME_SHAPES, tf)
    ? (tf as PoolChartTimeframe)
    : '24h';
}

function resolveVisibleTimeAxis(visibleTime: readonly number[]): {
  valid: boolean;
  min: number;
  max: number;
} {
  const len = visibleTime.length;
  if (len < 2) return { valid: false, min: 0, max: 0 };
  let prev = -Infinity;
  for (let i = 0; i < len; i++) {
    const t = visibleTime[i];
    if (!Number.isFinite(t) || t <= 0 || t < prev) {
      return { valid: false, min: 0, max: 0 };
    }
    prev = t;
  }
  const min = visibleTime[0];
  const max = visibleTime[len - 1];
  if (!(max > min)) return { valid: false, min: 0, max: 0 };
  return { valid: true, min, max };
}

function resolveViewWindow(
  viewStartOpt: number | undefined,
  viewEndOpt: number | undefined,
  n: number
): { start: number; end: number } {
  if (n <= 0) return { start: 0, end: -1 };
  const rawStart =
    typeof viewStartOpt === 'number' && Number.isFinite(viewStartOpt)
      ? Math.floor(viewStartOpt)
      : 0;
  const rawEnd =
    typeof viewEndOpt === 'number' && Number.isFinite(viewEndOpt)
      ? Math.floor(viewEndOpt)
      : n - 1;
  let start = clamp(rawStart, 0, n - 1);
  let end = clamp(rawEnd, 0, n - 1);
  if (n >= 2 && end <= start) {
    if (start < n - 1) {
      end = start + 1;
    } else {
      start = n - 2;
      end = n - 1;
    }
  }
  return { start, end };
}

/** Full-series 7-period SMA (partial window at the left edge, never NaN). */
function computeSma7(values: readonly number[]): number[] {
  const len = values.length;
  const out = new Array<number>(len).fill(0);
  let sum = 0;
  for (let i = 0; i < len; i++) {
    sum += values[i];
    if (i >= 7) sum -= values[i - 7];
    out[i] = sum / (i < 7 ? i + 1 : 7);
  }
  return out;
}

/** Full-series 20-period EMA seeded with the first value (defined at every index). */
function computeEma20(values: readonly number[]): number[] {
  const len = values.length;
  const out = new Array<number>(len).fill(0);
  if (len === 0) return out;
  const k = 2 / (20 + 1);
  let ema = values[0];
  out[0] = ema;
  for (let i = 1; i < len; i++) {
    ema = (values[i] - ema) * k + ema;
    out[i] = ema;
  }
  return out;
}

function mulberry32(seed: number): () => number {
  let a = seed >>> 0;
  return () => {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = a;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

function hashSeed(parts: readonly (string | number)[]): number {
  let h = 2166136261 >>> 0;
  for (let p = 0; p < parts.length; p++) {
    const s = String(parts[p]);
    for (let i = 0; i < s.length; i++) {
      h ^= s.charCodeAt(i);
      h = Math.imul(h, 16777619) >>> 0;
    }
    h ^= 0x9e3779b9;
    h = Math.imul(h, 16777619) >>> 0;
  }
  // Final avalanche so neighboring seeds diverge immediately.
  h ^= h >>> 16;
  h = Math.imul(h, 0x85ebca6b) >>> 0;
  h ^= h >>> 13;
  h = Math.imul(h, 0xc2b2ae35) >>> 0;
  h ^= h >>> 16;
  return h >>> 0;
}

/**
 * Build a deterministic pool history ending at the real live market snapshot.
 *
 * - Last bucket is an exact 1:1 live anchor (`tvlUsd + sessionFlowUsd`,
 *   supply/borrow APR, price, utilization) with `timestampSec === nowSec`.
 * - Earlier buckets are a smooth, mean-reverting walk toward the pre-session
 *   anchor: TVL grows gently with a localized withdrawal dip, utilization and
 *   APY rise/fall together, and price oscillates lightly around the anchor.
 * - A non-zero `sessionFlowUsd` lands entirely in the last bucket, relative to
 *   the pre-session TVL anchor, producing a clear final inflow/outflow bar.
 * - `netFlowUsd` for bucket i is `series[i].tvlUsd - series[i - 1].tvlUsd`
 *   (bucket 0 is always 0).
 */
export function buildPoolSeries(input: PoolSeriesInput): PoolChartPoint[] {
  const tf = TIMEFRAME_SHAPES[input.timeframe] ?? TIMEFRAME_SHAPES['24h'];
  const n = Math.max(2, Math.trunc(tf.buckets));
  const m = n - 1;

  const rawTvl = finiteOr(input.tvlUsd, 0);
  const rawPrice = finiteOr(input.priceUsd, 0);
  const rawSupply = finiteOr(input.supplyAprPct, 0);
  const rawBorrow = finiteOr(input.borrowAprPct, 0);
  const rawUtil = finiteOr(input.utilizationPct, 0);
  const sessionFlow = finiteOr(input.sessionFlowUsd, 0);

  const tvlBase = Math.max(0, rawTvl);
  const tvlLive = Math.max(0, rawTvl + sessionFlow);
  const supplyLive = Math.max(0, rawSupply);
  const borrowLive = Math.max(0, rawBorrow);
  const priceLive = Math.max(0, rawPrice);
  const utilLive = clamp(rawUtil, 0, 100);

  const nowRaw = finiteOr(input.nowSec, NaN);
  const nowSec = Math.floor(Number.isFinite(nowRaw) ? nowRaw : Date.now() / 1000);

  const seed = hashSeed([
    Math.trunc(finiteOr(input.marketId, 0)),
    input.timeframe,
    Math.round(finiteOr(input.tvlUsd, 0) / 100),
    Math.round(finiteOr(input.priceUsd, 0) * 100),
    Math.round(finiteOr(input.supplyAprPct, 0) * 100),
  ]);
  const rng = mulberry32(seed);

  const phTvl1 = rng() * TAU;
  const phTvl2 = rng() * TAU;
  const phPrice = rng() * TAU;
  const phUtil = rng() * TAU;
  const phSupply = rng() * TAU;
  const phBorrow = rng() * TAU;

  // --- TVL history (indices 0..m-1, pre-session), pinned to base at m-1 -----
  const histTvl = new Array<number>(m).fill(0);
  if (tvlBase > 0) {
    const raw = new Array<number>(m);
    const dipCenter = 0.22 + rng() * 0.52;
    const dipDepth =
      Math.min(tf.tvlWave * 1.5, tf.tvlGrowth * 0.35) * (0.75 + rng() * 0.35);
    const dipWidth = 0.052 + rng() * 0.018;
    let nTvl = 0;
    for (let i = 0; i < m; i++) {
      const t = m > 1 ? i / (m - 1) : 1;
      const trend = 1 - tf.tvlGrowth * Math.pow(1 - t, 1.25);
      const wave =
        1 +
        tf.tvlWave * 0.62 * Math.sin(phTvl1 + t * TAU * tf.cycles) +
        tf.tvlWave * 0.38 * Math.sin(phTvl2 + t * TAU * tf.cycles * 1.9 + 1.1);
      const z = (t - dipCenter) / dipWidth;
      const dip = 1 - dipDepth * Math.exp(-0.5 * z * z);
      nTvl = nTvl * 0.85 + (rng() * 2 - 1) * tf.tvlVol;
      const noise = clamp(nTvl, -tf.tvlMaxNoise, tf.tvlMaxNoise);
      raw[i] = Math.max(0.05, trend * wave * dip * (1 + noise));
    }
    const scale = tvlBase / Math.max(1e-9, raw[m - 1]);
    for (let i = 0; i < m; i++) histTvl[i] = Math.max(0, raw[i] * scale);
    histTvl[m - 1] = tvlBase;
  }

  // --- Utilization history: smooth walk + inverse correlation with TVL ------
  const histUtil = new Array<number>(m).fill(0);
  {
    const raw = new Array<number>(m);
    let nUtil = 0;
    for (let i = 0; i < m; i++) {
      const t = m > 1 ? i / (m - 1) : 1;
      nUtil = nUtil * 0.82 + (rng() * 2 - 1) * tf.utilVol;
      const noise = clamp(nUtil, -tf.utilMaxNoise, tf.utilMaxNoise);
      const wave =
        Math.sin(phUtil + t * TAU * tf.cycles * 0.9) * tf.utilVol * 1.05 +
        Math.sin(phUtil * 1.7 + t * TAU * 1.9 + 0.6) * tf.utilVol * 0.45;
      const tvlRel = tvlBase > 0 ? histTvl[i] / tvlBase - 1 : 0;
      // Deposits growing (TVL above historical base) pull utilization down.
      const corr = clamp(-tvlRel * 58, -13, 13);
      raw[i] = clamp(utilLive + wave + noise + corr, 0, 100);
    }
    const endTarget = clamp(
      utilLive + (rng() * 2 - 1) * Math.min(1.1, tf.utilVol * 0.4),
      0,
      100
    );
    const drift = raw[m - 1] - endTarget;
    for (let i = 0; i < m; i++) {
      const t = m > 1 ? i / (m - 1) : 1;
      histUtil[i] = clamp(raw[i] - drift * t, 0, 100);
    }
    histUtil[m - 1] = endTarget;
  }

  // --- Supply / Borrow APY history: driven by utilization ratio -------------
  const histSupply = new Array<number>(m).fill(0);
  const histBorrow = new Array<number>(m).fill(0);
  {
    const rawBorrow = new Array<number>(m);
    const rawSupply = new Array<number>(m);
    let nBorrow = 0;
    let nSupply = 0;
    for (let i = 0; i < m; i++) {
      const t = m > 1 ? i / (m - 1) : 1;
      const u = histUtil[i];
      const uRatio =
        utilLive >= 2
          ? clamp(u / utilLive, 0.25, 4)
          : clamp(1 + (u - utilLive) / 100, 0.5, 1.5);
      nBorrow = nBorrow * 0.8 + (rng() * 2 - 1) * tf.apyVol;
      nSupply = nSupply * 0.8 + (rng() * 2 - 1) * tf.apyVol;
      const bNoise = clamp(nBorrow, -tf.apyVol * 2, tf.apyVol * 2);
      const sNoise = clamp(nSupply, -tf.apyVol * 2, tf.apyVol * 2);
      const bWave = tf.apyVol * 0.55 * Math.sin(phBorrow + t * TAU * tf.cycles * 1.2);
      const sWave =
        tf.apyVol * 0.55 * Math.sin(phSupply + t * TAU * tf.cycles * 1.32 + 0.8);
      rawBorrow[i] = Math.max(0.05, Math.pow(uRatio, 1.85) * (1 + bWave + bNoise));
      rawSupply[i] = Math.max(0.05, Math.pow(uRatio, 2.1) * (1 + sWave + sNoise));
    }
    if (borrowLive > 0 && rawBorrow[m - 1] > 0) {
      const end = rawBorrow[m - 1];
      for (let i = 0; i < m; i++) histBorrow[i] = borrowLive * (rawBorrow[i] / end);
      histBorrow[m - 1] = borrowLive;
    }
    if (supplyLive > 0 && rawSupply[m - 1] > 0) {
      const end = rawSupply[m - 1];
      for (let i = 0; i < m; i++) histSupply[i] = supplyLive * (rawSupply[i] / end);
      histSupply[m - 1] = supplyLive;
    }
  }

  // --- Price history: gentle oscillation around the live anchor -------------
  const histPrice = new Array<number>(m).fill(0);
  if (priceLive > 0) {
    const raw = new Array<number>(m);
    let nPrice = 0;
    for (let i = 0; i < m; i++) {
      const t = m > 1 ? i / (m - 1) : 1;
      nPrice = nPrice * 0.8 + (rng() * 2 - 1) * tf.priceVol;
      const noise = clamp(nPrice, -tf.priceMaxNoise, tf.priceMaxNoise);
      const wave =
        Math.sin(phPrice + t * TAU * tf.cycles * 1.15) * 0.67 +
        Math.sin(phPrice * 1.9 + t * TAU * tf.cycles * 2.35 + 0.7) * 0.33;
      raw[i] = Math.max(0.2, 1 + tf.priceAmp * wave + noise);
    }
    const end = Math.max(0.2, raw[m - 1]);
    for (let i = 0; i < m; i++) histPrice[i] = priceLive * (raw[i] / end);
    histPrice[m - 1] = priceLive;
  }

  // --- Assemble buckets with exact live anchor last -------------------------
  const out = new Array<PoolChartPoint>(n);
  const stepSec = tf.spanSec / (n - 1);
  const startSec = nowSec - tf.spanSec;
  let prevTvl = 0;
  for (let i = 0; i < n; i++) {
    const isLast = i === n - 1;
    const tvlUsd = isLast ? tvlLive : histTvl[i];
    const supplyAprPct = isLast ? supplyLive : histSupply[i];
    const borrowAprPct = isLast ? borrowLive : histBorrow[i];
    const priceUsd = isLast ? priceLive : histPrice[i];
    const utilizationPct = isLast ? utilLive : clamp(histUtil[i], 0, 100);
    const netFlowUsd = i === 0 ? 0 : tvlUsd - prevTvl;
    const volumeUsd =
      Math.abs(netFlowUsd) + Math.max(100, tvlUsd * 0.002 * (0.4 + rng()));
    const timestampSec = isLast ? nowSec : Math.round(startSec + i * stepSec);
    out[i] = {
      timestampSec,
      tvlUsd,
      netFlowUsd,
      volumeUsd,
      supplyAprPct,
      borrowAprPct,
      priceUsd,
      utilizationPct,
    };
    prevTvl = tvlUsd;
  }
  return out;
}

/* ------------------------------------------------------------------------- */
/* Formatting helpers (exported for tooltips / labels in the UI)            */
/* ------------------------------------------------------------------------- */

function decimalsForStep(step: number, scale: number, base: number): number {
  let d = base;
  if (!Number.isFinite(step) || step <= 0 || scale <= 0) return base;
  const scaled = step / scale;
  while (d < base + 3 && d < 6 && scaled < Math.pow(10, -d)) d++;
  return d;
}

function formatUsdWithStep(value: number, step?: number): string {
  const v = finiteOr(value, 0);
  const sign = v < 0 ? '-' : '';
  const a = Math.abs(v);
  const st = step === undefined ? NaN : Math.abs(finiteOr(step, NaN));
  if (a >= 1e9) return `${sign}$${(a / 1e9).toFixed(decimalsForStep(st, 1e9, 2))}B`;
  if (a >= 1e6) return `${sign}$${(a / 1e6).toFixed(decimalsForStep(st, 1e6, 2))}M`;
  if (a >= 1e4) return `${sign}$${(a / 1e3).toFixed(decimalsForStep(st, 1e3, 1))}K`;
  if (a >= 1e3) return `${sign}$${(a / 1e3).toFixed(decimalsForStep(st, 1e3, 2))}K`;
  if (a >= 1) return `${sign}$${a.toFixed(decimalsForStep(st, 1, 2))}`;
  if (a === 0) return `${sign}$0.00`;
  if (a >= 0.01) return `${sign}$${a.toFixed(decimalsForStep(st, 1, 3))}`;
  if (a >= 0.0001) return `${sign}$${a.toFixed(decimalsForStep(st, 1, 4))}`;
  return `${sign}$${a.toFixed(6)}`;
}

function formatQuoteWithStep(
  value: number,
  step: number | undefined,
  quoteUnit: string
): string {
  if (!quoteUnit || quoteUnit === '$') return formatUsdWithStep(value, step);
  const v = finiteOr(value, 0);
  const sign = v < 0 ? '-' : '';
  const a = Math.abs(v);
  const st = step === undefined ? NaN : Math.abs(finiteOr(step, NaN));
  if (a >= 1e9) return `${sign}${(a / 1e9).toFixed(decimalsForStep(st, 1e9, 2))}B ${quoteUnit}`;
  if (a >= 1e6) return `${sign}${(a / 1e6).toFixed(decimalsForStep(st, 1e6, 2))}M ${quoteUnit}`;
  if (a >= 1e4) return `${sign}${(a / 1e3).toFixed(decimalsForStep(st, 1e3, 1))}K ${quoteUnit}`;
  if (a >= 1e3) return `${sign}${(a / 1e3).toFixed(decimalsForStep(st, 1e3, 2))}K ${quoteUnit}`;
  const decimals = Math.max(4, decimalsForStep(st, 1, 4));
  return `${sign}${a.toFixed(decimals)} ${quoteUnit}`;
}

function formatPercentWithStep(value: number, step?: number): string {
  const v = finiteOr(value, 0);
  const st = step === undefined ? NaN : Math.abs(finiteOr(step, NaN));
  return `${v.toFixed(decimalsForStep(st, 1, 2))}%`;
}

/** Compact metric formatting: `$2.41M`, `$48.2K`, `4.10%`, `$5.00`, `1.1920 GRAM`. */
export function formatPoolMetricValue(
  metric: PoolChartMetric,
  value: number,
  quoteUnit = '$'
): string {
  if (metric === 'apy') return formatPercentWithStep(value);
  if (metric === 'price') return formatQuoteWithStep(value, undefined, quoteUnit);
  return formatUsdWithStep(value);
}

const LABEL_TWO_DAY_SEC = 2 * 86_400;
const LABEL_SIXTY_DAY_SEC = 60 * 86_400;

function defaultTimeframeSpanSec(timeframe: PoolChartTimeframe): number {
  const shape = TIMEFRAME_SHAPES[timeframe];
  return shape ? shape.spanSec : TIMEFRAME_SHAPES['24h'].spanSec;
}

function resolveLabelSpanSec(
  timeframe: PoolChartTimeframe,
  visibleSpanSec?: number
): number {
  if (
    typeof visibleSpanSec === 'number' &&
    Number.isFinite(visibleSpanSec) &&
    visibleSpanSec > 0
  ) {
    return visibleSpanSec;
  }
  return defaultTimeframeSpanSec(timeframe);
}

function formatClock(d: Date): string {
  const hh = String(d.getHours()).padStart(2, '0');
  const mm = String(d.getMinutes()).padStart(2, '0');
  return `${hh}:${mm}`;
}

function formatShortDate(d: Date, lang: 'ru' | 'en'): string {
  const months = lang === 'ru' ? MONTHS_RU : MONTHS_EN;
  const month = months[d.getMonth()] ?? '';
  return lang === 'ru' ? `${d.getDate()} ${month}` : `${month} ${d.getDate()}`;
}

function formatMonthYear(d: Date, lang: 'ru' | 'en'): string {
  const months = lang === 'ru' ? MONTHS_RU : MONTHS_EN;
  const month = months[d.getMonth()] ?? '';
  return `${month} ${d.getFullYear()}`;
}

/**
 * Localized bucket timestamp chosen from the effective visible span (the
 * visible window when zoomed, otherwise the timeframe span):
 * - span <= ~2 days -> `HH:MM`
 * - span <= ~60 days -> `DD mon` / `mon DD`
 * - longer spans -> `mon YYYY` (unambiguous full year)
 */
export function formatPoolTimestampLabel(
  timestampSec: number,
  timeframe: PoolChartTimeframe,
  lang: 'ru' | 'en' = 'en',
  visibleSpanSec?: number
): string {
  if (!Number.isFinite(timestampSec) || timestampSec <= 0) return '';
  const d = new Date(timestampSec * 1000);
  if (!Number.isFinite(d.getTime())) return '';
  const span = resolveLabelSpanSec(timeframe, visibleSpanSec);
  if (span <= LABEL_TWO_DAY_SEC) return formatClock(d);
  if (span <= LABEL_SIXTY_DAY_SEC) return formatShortDate(d, lang);
  return formatMonthYear(d, lang);
}

/**
 * Hover/readout timestamp aligned with the axis format. Multi-point day
 * windows keep `HH:MM` (so hovering 7d/30d/90d points is unambiguous), while
 * longer spans add a localized date (and year for >60-day windows).
 */
export function formatPoolHoverTimestampLabel(
  timestampSec: number,
  timeframe: PoolChartTimeframe,
  lang: 'ru' | 'en' = 'en',
  visibleSpanSec?: number
): string {
  if (!Number.isFinite(timestampSec) || timestampSec <= 0) return '—';
  const d = new Date(timestampSec * 1000);
  if (!Number.isFinite(d.getTime())) return '—';
  const clock = formatClock(d);
  const span = resolveLabelSpanSec(timeframe, visibleSpanSec);
  if (span <= LABEL_TWO_DAY_SEC) return clock;
  const date = formatShortDate(d, lang);
  if (span <= LABEL_SIXTY_DAY_SEC) return `${date} ${clock}`;
  return `${date} ${d.getFullYear()} ${clock}`;
}

/** Short calendar-date label for boundary ticks on intraday windows. */
export function formatPoolDateLabel(
  timestampSec: number,
  lang: 'ru' | 'en' = 'en'
): string {
  const sec = finiteOr(timestampSec, 0);
  const d = new Date(sec * 1000);
  if (!Number.isFinite(d.getTime())) return '';
  const months = lang === 'ru' ? MONTHS_RU : MONTHS_EN;
  const month = months[d.getMonth()] ?? '';
  return lang === 'ru'
    ? `${d.getDate()} ${month}`
    : `${month} ${d.getDate()}`;
}

/* ------------------------------------------------------------------------- */
/* Canvas2D helpers (guarded for minimal / Jest mock contexts)               */
/* ------------------------------------------------------------------------- */

function crisp(v: number): number {
  return Math.round(v) + 0.5;
}

function setDash(ctx: CanvasRenderingContext2D, segments: number[]): void {
  if (typeof ctx.setLineDash === 'function') {
    try {
      ctx.setLineDash(segments);
    } catch {
      /* mock or restricted context */
    }
  }
}

function measureTextWidth(ctx: CanvasRenderingContext2D, text: string): number {
  if (typeof ctx.measureText === 'function') {
    try {
      const metrics = ctx.measureText(text);
      if (metrics && typeof metrics.width === 'number' && Number.isFinite(metrics.width)) {
        return metrics.width;
      }
    } catch {
      /* fall through to estimate */
    }
  }
  return text.length * 5.6;
}

function drawText(
  ctx: CanvasRenderingContext2D,
  text: string,
  x: number,
  y: number
): void {
  if (typeof ctx.fillText === 'function') {
    ctx.fillText(text, x, y);
  }
}

function traceRoundedRect(
  ctx: CanvasRenderingContext2D,
  x: number,
  y: number,
  w: number,
  h: number,
  radius: number
): void {
  const rw = Math.max(0, w);
  const rh = Math.max(0, h);
  const r = clamp(radius, 0, Math.min(rw, rh) / 2);
  if (r > 0 && typeof ctx.roundRect === 'function') {
    try {
      ctx.roundRect(x, y, rw, rh, r);
      return;
    } catch {
      ctx.beginPath();
    }
  }
  if (r > 0 && typeof ctx.arcTo === 'function') {
    ctx.moveTo(x + r, y);
    ctx.lineTo(x + rw - r, y);
    ctx.arcTo(x + rw, y, x + rw, y + r, r);
    ctx.lineTo(x + rw, y + rh - r);
    ctx.arcTo(x + rw, y + rh, x + rw - r, y + rh, r);
    ctx.lineTo(x + r, y + rh);
    ctx.arcTo(x, y + rh, x, y + rh - r, r);
    ctx.lineTo(x, y + r);
    ctx.arcTo(x, y, x + r, y, r);
    if (typeof ctx.closePath === 'function') ctx.closePath();
  } else if (typeof ctx.rect === 'function') {
    ctx.rect(x, y, rw, rh);
  } else {
    ctx.moveTo(x, y);
    ctx.lineTo(x + rw, y);
    ctx.lineTo(x + rw, y + rh);
    ctx.lineTo(x, y + rh);
    if (typeof ctx.closePath === 'function') ctx.closePath();
  }
}

function fillCircle(
  ctx: CanvasRenderingContext2D,
  x: number,
  y: number,
  radius: number,
  color: string
): void {
  ctx.fillStyle = color;
  if (typeof ctx.arc === 'function') {
    ctx.beginPath();
    ctx.arc(x, y, Math.max(0, radius), 0, TAU);
    ctx.fill();
  } else {
    ctx.fillRect(x - radius, y - radius, radius * 2, radius * 2);
  }
}

function verticalFill(
  ctx: CanvasRenderingContext2D,
  topY: number,
  bottomY: number,
  rgb: string,
  alphaTop: number
): string | CanvasGradient {
  if (typeof ctx.createLinearGradient === 'function') {
    try {
      const grad = ctx.createLinearGradient(0, topY, 0, bottomY);
      if (grad && typeof grad.addColorStop === 'function') {
        grad.addColorStop(0, `rgba(${rgb}, ${alphaTop.toFixed(2)})`);
        grad.addColorStop(1, `rgba(${rgb}, 0.00)`);
        return grad;
      }
    } catch {
      /* fall back to flat translucent fill */
    }
  }
  return `rgba(${rgb}, ${(alphaTop * 0.45).toFixed(3)})`;
}

function fillSeriesArea(
  ctx: CanvasRenderingContext2D,
  xs: readonly number[],
  ys: readonly number[],
  baseY: number,
  fillStyle: string | CanvasGradient
): void {
  const len = Math.min(xs.length, ys.length);
  if (len < 2) return;
  ctx.fillStyle = fillStyle;
  ctx.beginPath();
  ctx.moveTo(xs[0], baseY);
  ctx.lineTo(xs[0], ys[0]);
  for (let i = 1; i < len; i++) ctx.lineTo(xs[i], ys[i]);
  ctx.lineTo(xs[len - 1], baseY);
  if (typeof ctx.closePath === 'function') ctx.closePath();
  ctx.fill();
}

function strokeSeriesLine(
  ctx: CanvasRenderingContext2D,
  xs: readonly number[],
  ys: readonly number[],
  color: string,
  lineWidth: number
): void {
  const len = Math.min(xs.length, ys.length);
  if (len < 2) return;
  ctx.strokeStyle = color;
  ctx.lineWidth = lineWidth;
  ctx.lineJoin = 'round';
  ctx.lineCap = 'round';
  setDash(ctx, []);
  ctx.beginPath();
  ctx.moveTo(xs[0], ys[0]);
  for (let i = 1; i < len; i++) ctx.lineTo(xs[i], ys[i]);
  ctx.stroke();
}

function strokeSeriesStep(
  ctx: CanvasRenderingContext2D,
  xs: readonly number[],
  ys: readonly number[],
  color: string,
  lineWidth: number
): void {
  const len = Math.min(xs.length, ys.length);
  if (len < 2) return;
  ctx.strokeStyle = color;
  ctx.lineWidth = lineWidth;
  ctx.lineJoin = 'round';
  ctx.lineCap = 'butt';
  setDash(ctx, []);
  ctx.beginPath();
  ctx.moveTo(xs[0], ys[0]);
  for (let i = 1; i < len; i++) {
    ctx.lineTo(xs[i], ys[i - 1]);
    ctx.lineTo(xs[i], ys[i]);
  }
  ctx.stroke();
  ctx.lineCap = 'round';
}

function strokeCrispLine(
  ctx: CanvasRenderingContext2D,
  x0: number,
  y0: number,
  x1: number,
  y1: number,
  color: string,
  lineWidth: number,
  dashSegments: number[]
): void {
  ctx.strokeStyle = color;
  ctx.lineWidth = lineWidth;
  setDash(ctx, dashSegments);
  ctx.beginPath();
  ctx.moveTo(x0, y0);
  ctx.lineTo(x1, y1);
  ctx.stroke();
  if (dashSegments.length > 0) setDash(ctx, []);
}

function drawPill(
  ctx: CanvasRenderingContext2D,
  rect: { x: number; y: number; w: number; h: number },
  text: string
): void {
  ctx.beginPath();
  traceRoundedRect(ctx, rect.x, rect.y, rect.w, rect.h, 4);
  ctx.fillStyle = 'rgba(10, 11, 15, 0.94)';
  ctx.fill();

  if (rect.w > 2 && rect.h > 2) {
    ctx.beginPath();
    traceRoundedRect(ctx, rect.x + 0.5, rect.y + 0.5, rect.w - 1, rect.h - 1, 3.5);
    ctx.strokeStyle = 'rgba(245, 245, 246, 0.22)';
    ctx.lineWidth = 1;
    setDash(ctx, []);
    ctx.stroke();
  }

  ctx.font = FONT_PILL;
  ctx.fillStyle = COLOR_NEUTRAL;
  ctx.textAlign = 'center';
  ctx.textBaseline = 'middle';
  drawText(ctx, text, rect.x + rect.w / 2, rect.y + rect.h / 2 + 0.5);
}

function formatLiquidationPriceValue(value: number, quoteUnit = '$'): string {
  if (!Number.isFinite(value) || value <= 0) return '';
  if (quoteUnit && quoteUnit !== '$') return formatQuoteWithStep(value, undefined, quoteUnit);
  if (value >= 1) return formatUsdWithStep(value);
  if (value >= 0.01) return `$${value.toFixed(4)}`;
  if (value >= 0.0001) return `$${value.toFixed(6)}`;
  return `$${value.toExponential(2)}`;
}

function drawLiquidationTag(
  ctx: CanvasRenderingContext2D,
  x: number,
  y: number,
  text: string
): void {
  ctx.font = FONT_LEGEND;
  const w = measureTextWidth(ctx, text) + 10;
  const h = 14;
  ctx.beginPath();
  traceRoundedRect(ctx, x, y, w, h, 3);
  ctx.fillStyle = 'rgba(10, 11, 15, 0.82)';
  ctx.fill();
  ctx.beginPath();
  traceRoundedRect(ctx, x + 0.5, y + 0.5, w - 1, h - 1, 2.5);
  ctx.strokeStyle = 'rgba(217, 135, 145, 0.45)';
  ctx.lineWidth = 0.75;
  setDash(ctx, []);
  ctx.stroke();
  ctx.fillStyle = 'rgba(217, 135, 145, 0.92)';
  ctx.textAlign = 'left';
  ctx.textBaseline = 'middle';
  drawText(ctx, text, x + 5, y + h / 2 + 0.5);
}

interface ChartLegendItem {
  color: string;
  label: string;
}

function drawLegendRow(
  ctx: CanvasRenderingContext2D,
  startX: number,
  centerY: number,
  items: readonly ChartLegendItem[]
): void {
  ctx.font = FONT_LEGEND;
  ctx.textAlign = 'left';
  ctx.textBaseline = 'middle';
  let x = startX;
  for (const item of items) {
    ctx.strokeStyle = item.color;
    ctx.lineWidth = 1.5;
    ctx.lineCap = 'round';
    setDash(ctx, []);
    ctx.beginPath();
    ctx.moveTo(x, centerY);
    ctx.lineTo(x + 10, centerY);
    ctx.stroke();
    x += 14;
    ctx.fillStyle = COLOR_LEGEND;
    drawText(ctx, item.label, x, centerY + 0.5);
    x += measureTextWidth(ctx, item.label) + 12;
  }
}

function drawApyLegend(
  ctx: CanvasRenderingContext2D,
  startX: number,
  centerY: number,
  lang: 'ru' | 'en',
  extraItems?: readonly ChartLegendItem[]
): void {
  const items: ChartLegendItem[] = [
    { color: COLOR_POSITIVE, label: lang === 'ru' ? 'Вклад' : 'Supply' },
    { color: COLOR_NEUTRAL, label: lang === 'ru' ? 'Заём' : 'Borrow' },
  ];
  if (extraItems && extraItems.length > 0) {
    for (const item of extraItems) items.push(item);
  }
  drawLegendRow(ctx, startX, centerY, items);
}

function drawHoverDot(
  ctx: CanvasRenderingContext2D,
  x: number,
  y: number,
  color: string,
  haloColor: string
): void {
  fillCircle(ctx, x, y, 7, haloColor);
  fillCircle(ctx, x, y, 3, color);
}

function drawLivePulse(
  ctx: CanvasRenderingContext2D,
  x: number,
  y: number,
  color: string,
  rgb: string,
  phase: number
): void {
  const p = clamp(phase, 0, 1);
  const haloRadius = 3.5 + p * 8.5;
  const haloAlpha = 0.26 * (1 - p);
  fillCircle(
    ctx,
    x,
    y,
    haloRadius,
    `rgba(${rgb}, ${haloAlpha.toFixed(3)})`
  );
  fillCircle(ctx, x, y, 2.6, color);
}

function computeDomain(
  values: readonly number[],
  pct: boolean
): { lo: number; hi: number } {
  let lo = Infinity;
  let hi = -Infinity;
  for (let i = 0; i < values.length; i++) {
    const v = values[i];
    if (!Number.isFinite(v)) continue;
    if (v < lo) lo = v;
    if (v > hi) hi = v;
  }
  if (!Number.isFinite(lo) || !Number.isFinite(hi)) {
    return pct ? { lo: 0, hi: 0.5 } : { lo: 0, hi: 1 };
  }
  const span = hi - lo;
  let loP: number;
  let hiP: number;
  if (span <= 1e-12) {
    if (hi === 0) return pct ? { lo: 0, hi: 0.5 } : { lo: 0, hi: 1 };
    const pad = pct
      ? Math.max(Math.abs(hi) * 0.08, 0.5)
      : Math.max(Math.abs(hi) * 0.08, Math.min(0.01, Math.abs(hi) * 0.1));
    loP = lo - pad;
    hiP = hi + pad;
  } else {
    const pad = span * 0.14;
    loP = lo - pad;
    hiP = hi + pad;
  }
  loP = Math.max(0, loP);
  if (!(hiP > loP)) hiP = loP + (pct ? 0.25 : 1);
  return { lo: loP, hi: hiP };
}

interface OhlcSeriesDrawOptions {
  style: 'candles' | 'hollow' | 'bars';
  xs: readonly number[];
  opens: readonly number[];
  highs: readonly number[];
  lows: readonly number[];
  closes: readonly number[];
  hasOhlc: readonly boolean[];
  startIndex: number;
  yFor: (value: number) => number;
  plotLeft: number;
  plotRight: number;
  hoverVisIdx: number;
}

function drawOhlcPriceSeries(
  ctx: CanvasRenderingContext2D,
  options: OhlcSeriesDrawOptions
): void {
  const { style, xs, opens, highs, lows, closes, hasOhlc, startIndex, yFor } = options;
  const vn = xs.length;
  if (vn <= 0) return;
  const plotW = Math.max(1, options.plotRight - options.plotLeft);
  const slotW = vn > 1 ? plotW / Math.max(1, vn - 1) : plotW;
  const bodyW = Math.max(1, Math.min(12, slotW * 0.62));
  const tickW = Math.max(1, Math.min(3.5, bodyW * 0.55));
  for (let i = 0; i < vn; i += 1) {
    const orig = startIndex + i;
    if (!hasOhlc[orig]) continue;
    const open = opens[orig];
    const high = highs[orig];
    const low = lows[orig];
    const close = closes[orig];
    if (
      !Number.isFinite(open) ||
      open <= 0 ||
      !Number.isFinite(high) ||
      high <= 0 ||
      !Number.isFinite(low) ||
      low <= 0 ||
      !Number.isFinite(close) ||
      close <= 0
    ) {
      continue;
    }
    const x = xs[i];
    if (!Number.isFinite(x)) continue;
    const up = close >= open;
    const color = up ? COLOR_POSITIVE : COLOR_NEGATIVE;
    const yHigh = yFor(high);
    const yLow = yFor(low);
    const yOpen = yFor(open);
    const yClose = yFor(close);
    if (
      !Number.isFinite(yHigh) ||
      !Number.isFinite(yLow) ||
      !Number.isFinite(yOpen) ||
      !Number.isFinite(yClose)
    ) {
      continue;
    }
    const hovered = i === options.hoverVisIdx;
    ctx.strokeStyle = color;
    ctx.lineWidth = hovered ? 1.5 : 1;
    setDash(ctx, []);
    if (style === 'bars') {
      const cx = crisp(x);
      ctx.beginPath();
      ctx.moveTo(cx, yHigh);
      ctx.lineTo(cx, yLow);
      ctx.moveTo(cx - tickW, yOpen);
      ctx.lineTo(cx, yOpen);
      ctx.moveTo(cx, yClose);
      ctx.lineTo(cx + tickW, yClose);
      ctx.stroke();
      continue;
    }
    // Wick through the real high-low range.
    const cx = crisp(x);
    ctx.beginPath();
    ctx.moveTo(cx, yHigh);
    ctx.lineTo(cx, yLow);
    ctx.stroke();

    const top = Math.min(yOpen, yClose);
    const bottom = Math.max(yOpen, yClose);
    const bodyH = Math.max(1, bottom - top);
    const bodyX = x - bodyW / 2;
    if (style === 'hollow' && up) {
      // Hollow up candle: transparent body with a crisp outline.
      ctx.beginPath();
      if (typeof ctx.rect === 'function') {
        ctx.rect(bodyX, top, bodyW, bodyH);
      } else {
        ctx.moveTo(bodyX, top);
        ctx.lineTo(bodyX + bodyW, top);
        ctx.lineTo(bodyX + bodyW, top + bodyH);
        ctx.lineTo(bodyX, top + bodyH);
        if (typeof ctx.closePath === 'function') ctx.closePath();
      }
      ctx.stroke();
    } else {
      ctx.fillStyle = color;
      ctx.fillRect(bodyX, top, bodyW, bodyH);
    }
  }
}

/* ------------------------------------------------------------------------- */
/* Main chart                                                                */
/* ------------------------------------------------------------------------- */

export function drawPoolChart(
  ctx: CanvasRenderingContext2D,
  options: PoolChartDrawOptions
): PoolChartDrawResult {
  const w = Math.max(1, finiteOr(options.width, 1));
  const h = Math.max(1, finiteOr(options.height, 1));
  const rawSeries: readonly PoolChartPoint[] = Array.isArray(options.series)
    ? options.series
    : [];
  const n = rawSeries.length;

  ctx.clearRect(0, 0, w, h);
  if (n === 0) {
    const emptyPlotLeft = Math.max(2, Math.min(10, w * 0.03));
    const emptyPadRight = Math.min(40, Math.max(20, w * 0.46));
    const emptyPlotRight = Math.max(emptyPlotLeft + 1, w - emptyPadRight);
    return {
      hovered: null,
      latest: null,
      changePct: 0,
      periodNetFlowUsd: 0,
      minVal: 0,
      maxVal: 0,
      plot: {
        width: w,
        height: h,
        plotLeft: emptyPlotLeft,
        plotRight: emptyPlotRight,
        plotW: Math.max(1, emptyPlotRight - emptyPlotLeft),
        mainTop: 0,
        mainBottom: h,
        flowTop: h,
        flowBottom: h,
        viewStart: 0,
        viewEnd: -1,
      },
    };
  }

  const metric: PoolChartMetric =
    options.metric === 'apy' || options.metric === 'price' ? options.metric : 'tvl';
  const timeframe: PoolChartTimeframe = normalizeTimeframe(options.timeframe);
  const lang: 'ru' | 'en' = options.lang === 'ru' ? 'ru' : 'en';
  const quoteUnit =
    typeof options.quoteUnit === 'string' && options.quoteUnit.trim().length > 0
      ? options.quoteUnit.trim()
      : '$';
  const rawLineStyle =
    typeof options.lineStyle === 'string' ? options.lineStyle.trim().toLowerCase() : '';
  const lineStyle: PoolChartLineStyle =
    rawLineStyle === 'line'
      ? 'line'
      : rawLineStyle === 'step'
        ? 'step'
        : rawLineStyle === 'candles' || rawLineStyle === 'candle'
          ? 'candles'
          : rawLineStyle === 'hollow'
            ? 'hollow'
            : rawLineStyle === 'bars' || rawLineStyle === 'bar'
              ? 'bars'
              : 'area';
  const priceUsesOhlc = metric === 'price' && isOhlcLineStyle(lineStyle);
  const showVolume = options.showVolume !== false;
  const showGrid = options.showGrid !== false;
  const showLastLine = options.showLastLine !== false;
  const showMa7 = options.showMa7 === true;
  const showEma20 = options.showEma20 === true;

  // Sanitized per-bucket arrays over the FULL series (needed for overlays) --
  const tvlVals = new Array<number>(n);
  const supplyVals = new Array<number>(n);
  const borrowVals = new Array<number>(n);
  const priceVals = new Array<number>(n);
  const openVals = new Array<number>(n);
  const highVals = new Array<number>(n);
  const lowVals = new Array<number>(n);
  const hasOhlcVals = new Array<boolean>(n);
  const flowVals = new Array<number>(n);
  const timeVals = new Array<number>(n);
  for (let i = 0; i < n; i++) {
    const p = rawSeries[i] as PoolChartPoint | undefined;
    tvlVals[i] = Math.max(0, finiteOr(p ? p.tvlUsd : 0, 0));
    supplyVals[i] = Math.max(0, finiteOr(p ? p.supplyAprPct : 0, 0));
    borrowVals[i] = Math.max(0, finiteOr(p ? p.borrowAprPct : 0, 0));
    const close = Math.max(0, finiteOr(p ? p.priceUsd : 0, 0));
    priceVals[i] = close;
    const open = positiveFiniteOr(p ? p.openUsd : undefined, close);
    const high = Math.max(
      positiveFiniteOr(p ? p.highUsd : undefined, Math.max(open, close)),
      open,
      close
    );
    const low = Math.min(
      positiveFiniteOr(p ? p.lowUsd : undefined, Math.min(open, close)),
      open,
      close
    );
    openVals[i] = open;
    highVals[i] = high;
    lowVals[i] = low;
    hasOhlcVals[i] =
      close > 0 &&
      ((typeof p?.openUsd === 'number' && Number.isFinite(p.openUsd) && p.openUsd > 0) ||
        (typeof p?.highUsd === 'number' && Number.isFinite(p.highUsd) && p.highUsd > 0) ||
        (typeof p?.lowUsd === 'number' && Number.isFinite(p.lowUsd) && p.lowUsd > 0));
    flowVals[i] = finiteOr(p ? p.netFlowUsd : 0, 0);
    timeVals[i] = finiteOr(p ? p.timestampSec : 0, 0);
  }

  // Visible window (inclusive indices, at least 2 points when n >= 2) ------
  const { start: viewStart, end: viewEnd } = resolveViewWindow(
    options.viewStart,
    options.viewEnd,
    n
  );
  const vn = viewEnd - viewStart + 1;
  const visibleTvl = tvlVals.slice(viewStart, viewEnd + 1);
  const visibleSupply = supplyVals.slice(viewStart, viewEnd + 1);
  const visibleBorrow = borrowVals.slice(viewStart, viewEnd + 1);
  const visiblePrice = priceVals.slice(viewStart, viewEnd + 1);
  const visibleFlow = flowVals.slice(viewStart, viewEnd + 1);
  const visibleTime = timeVals.slice(viewStart, viewEnd + 1);
  const timeAxis = resolveVisibleTimeAxis(visibleTime);
  const visibleSpanSec = timeAxis.valid ? timeAxis.max - timeAxis.min : undefined;

  const primaryVals =
    metric === 'tvl' ? tvlVals : metric === 'apy' ? supplyVals : priceVals;
  const primaryVisible =
    metric === 'tvl'
      ? visibleTvl
      : metric === 'apy'
        ? visibleSupply
        : visiblePrice;

  // `flow[viewStart]` belongs to the transition from the off-screen point
  // `viewStart - 1`; the visible-period net flow starts at `viewStart + 1`.
  let periodNetFlowUsd = 0;
  for (let i = 1; i < vn; i++) periodNetFlowUsd += visibleFlow[i];
  if (!Number.isFinite(periodNetFlowUsd)) periodNetFlowUsd = 0;

  // Result stats (active metric over the visible window; APY = Supply) -----
  let minVal = primaryVisible[0];
  let maxVal = primaryVisible[0];
  for (let i = 1; i < vn; i++) {
    const v = primaryVisible[i];
    if (v < minVal) minVal = v;
    if (v > maxVal) maxVal = v;
  }
  const firstVal = primaryVisible[0];
  const lastPrimaryVal = primaryVisible[vn - 1];
  let changePct = 0;
  if (Math.abs(firstVal) > 1e-9) {
    const pct = ((lastPrimaryVal - firstVal) / Math.abs(firstVal)) * 100;
    changePct = Number.isFinite(pct) ? pct : 0;
  }

  // Drawing domain spans both APY curves, otherwise the active metric. For
  // OHLC price candles include real highs/lows so wicks are never clipped.
  let priceHasOhlc = false;
  if (priceUsesOhlc) {
    for (let i = 0; i < vn; i += 1) {
      if (hasOhlcVals[viewStart + i]) {
        priceHasOhlc = true;
        break;
      }
    }
  }
  let domainVals: number[];
  if (metric === 'apy') {
    domainVals = visibleSupply.concat(visibleBorrow);
  } else if (priceUsesOhlc && priceHasOhlc) {
    domainVals = primaryVisible.slice();
    for (let i = 0; i < vn; i += 1) {
      const orig = viewStart + i;
      if (!hasOhlcVals[orig]) continue;
      domainVals.push(highVals[orig], lowVals[orig]);
    }
  } else {
    domainVals = primaryVisible;
  }
  let useLog = options.logScale === true && domainVals.length > 0;
  if (useLog) {
    for (let i = 0; i < domainVals.length; i++) {
      const v = domainVals[i];
      if (!Number.isFinite(v) || v <= 0) {
        useLog = false;
        break;
      }
    }
  }
  let domainLo = 0;
  let domainHi = 1;
  let logLo = 0;
  let logHi = 1;
  if (useLog) {
    let minLog = Infinity;
    let maxLog = -Infinity;
    for (let i = 0; i < domainVals.length; i++) {
      const lv = Math.log10(domainVals[i]);
      if (lv < minLog) minLog = lv;
      if (lv > maxLog) maxLog = lv;
    }
    if (!Number.isFinite(minLog) || !Number.isFinite(maxLog)) {
      useLog = false;
      const lin = computeDomain(domainVals, metric === 'apy');
      domainLo = lin.lo;
      domainHi = lin.hi;
    } else {
      const logSpan = maxLog - minLog;
      const pad = logSpan > 1e-12 ? logSpan * 0.14 : 0.04;
      logLo = minLog - pad;
      logHi = maxLog + pad;
      if (!(logHi > logLo)) logHi = logLo + 0.08;
      domainLo = Math.pow(10, logLo);
      domainHi = Math.pow(10, logHi);
    }
  } else {
    const lin = computeDomain(domainVals, metric === 'apy');
    domainLo = lin.lo;
    domainHi = lin.hi;
  }

  ctx.save();
  ctx.lineJoin = 'round';
  ctx.lineCap = 'round';

  // Tick plan + text measurements for right-axis layout --------------------
  const tickCount = h >= 120 ? 4 : 3;
  const tickValues = new Array<number>(tickCount);
  const tickLabels = new Array<string>(tickCount);
  if (useLog) {
    for (let k = 0; k < tickCount; k++) {
      const frac = tickCount > 1 ? k / (tickCount - 1) : 0;
      tickValues[k] = Math.pow(10, logLo + (logHi - logLo) * frac);
    }
  } else {
    const tickStepLin = (domainHi - domainLo) / (tickCount - 1);
    for (let k = 0; k < tickCount; k++) {
      tickValues[k] = domainLo + tickStepLin * k;
    }
  }
  let labelStep = (domainHi - domainLo) / (tickCount - 1);
  if (useLog) {
    let minDelta = Infinity;
    for (let k = 1; k < tickCount; k++) {
      const d = Math.abs(tickValues[k] - tickValues[k - 1]);
      if (d > 0 && d < minDelta) minDelta = d;
    }
    if (Number.isFinite(minDelta)) labelStep = minDelta;
  }
  for (let k = 0; k < tickCount; k++) {
    const v = tickValues[k];
    tickLabels[k] =
      metric === 'apy'
        ? formatPercentWithStep(v, labelStep)
        : metric === 'price'
          ? formatQuoteWithStep(v, labelStep, quoteUnit)
          : formatUsdWithStep(v, labelStep);
  }

  ctx.font = FONT_AXIS;
  let maxTickW = 0;
  for (let k = 0; k < tickCount; k++) {
    const tw = measureTextWidth(ctx, tickLabels[k]);
    if (tw > maxTickW) maxTickW = tw;
  }
  const pillText =
    showLastLine && metric !== 'apy'
      ? formatPoolMetricValue(metric, lastPrimaryVal, quoteUnit)
      : '';
  ctx.font = FONT_PILL;
  const pillBoxW = pillText ? measureTextWidth(ctx, pillText) + 12 : 0;
  ctx.font = FONT_AXIS;

  // Layout -----------------------------------------------------------------
  const padLeft = Math.max(2, Math.min(10, w * 0.03));
  let padRight = Math.max(40, maxTickW + 12, pillBoxW + 8);
  const maxRight = Math.max(20, w * 0.46);
  if (padRight > maxRight) padRight = maxRight;
  const plotLeft = padLeft;
  const plotRight = Math.max(plotLeft + 1, w - padRight);
  const plotW = Math.max(1, plotRight - plotLeft);

  const padTop = Math.max(2, Math.min(7, h * 0.04));
  const axisH = Math.max(8, Math.min(17, h * 0.09));
  const gap = Math.max(2, Math.min(7, h * 0.035));
  const availH = Math.max(2, h - padTop - axisH - gap);
  const mainTop = padTop;
  let mainH: number;
  let mainBottom: number;
  let flowTop: number;
  let flowBottom: number;
  let flowH: number;
  if (showVolume) {
    mainH = Math.max(1, availH * 0.76);
    mainBottom = mainTop + mainH;
    flowTop = mainBottom + gap;
    flowBottom = Math.max(flowTop + 1, h - axisH);
    flowH = Math.max(1, flowBottom - flowTop);
  } else {
    mainH = Math.max(1, availH);
    mainBottom = mainTop + mainH;
    flowTop = mainBottom;
    flowBottom = mainBottom;
    flowH = 0;
  }

  const xFor = (index: number): number => {
    if (vn <= 1) return plotLeft + plotW * 0.5;
    if (timeAxis.valid) {
      const t = visibleTime[index];
      const frac = (t - timeAxis.min) / (timeAxis.max - timeAxis.min);
      return plotLeft + clamp(frac, 0, 1) * plotW;
    }
    return plotLeft + (index / (vn - 1)) * plotW;
  };
  const yFor = (value: number): number => {
    if (useLog) {
      if (!(value > 0) || !Number.isFinite(value)) return mainBottom;
      const t = clamp((Math.log10(value) - logLo) / (logHi - logLo), 0, 1);
      return mainBottom - t * mainH;
    }
    const t = clamp((value - domainLo) / (domainHi - domainLo), 0, 1);
    return mainBottom - t * mainH;
  };

  // Hover target: map hoverNormX over the visible window -------------------
  const hasHover =
    typeof options.hoverNormX === 'number' && Number.isFinite(options.hoverNormX);
  let hoverVisIdx = -1;
  let hoverOrigIdx = -1;
  if (hasHover) {
    const norm = clamp(options.hoverNormX as number, 0, 1);
    const targetX = plotLeft + norm * plotW;
    if (vn <= 1) {
      hoverVisIdx = 0;
    } else {
      let bestIdx = 0;
      let bestDist = Infinity;
      for (let i = 0; i < vn; i++) {
        const dist = Math.abs(xFor(i) - targetX);
        // Ties resolve to the later point, matching Math.round on uniform data.
        if (dist <= bestDist) {
          bestDist = dist;
          bestIdx = i;
        }
      }
      hoverVisIdx = bestIdx;
    }
    hoverOrigIdx = viewStart + hoverVisIdx;
  }
  const hovered: PoolChartHoverInfo | null =
    hoverOrigIdx >= 0 && rawSeries[hoverOrigIdx]
      ? { index: hoverOrigIdx, point: rawSeries[hoverOrigIdx] }
      : null;

  const xs = new Array<number>(vn);
  for (let i = 0; i < vn; i++) xs[i] = xFor(i);

  // Overlay series computed on FULL history, then sliced to the view -------
  const overlayLegend: ChartLegendItem[] = [];
  if (showMa7) overlayLegend.push({ color: COLOR_MA7, label: 'MA7' });
  if (showEma20) overlayLegend.push({ color: COLOR_EMA20, label: 'EMA20' });
  const ma7Visible = showMa7
    ? computeSma7(primaryVals).slice(viewStart, viewEnd + 1)
    : null;
  const ema20Visible = showEma20
    ? computeEma20(primaryVals).slice(viewStart, viewEnd + 1)
    : null;

  // X tick indices (visible-local) for vertical grid + timestamp labels ----
  const maxXTicks = plotW >= 250 ? 5 : plotW >= 165 ? 4 : plotW >= 96 ? 3 : 2;
  const xTickCount = Math.max(1, Math.min(vn, maxXTicks));
  const xTickVisibleIdx: number[] = [];
  if (xTickCount === 1) {
    xTickVisibleIdx.push(vn - 1);
  } else if (timeAxis.valid) {
    for (let k = 0; k < xTickCount; k++) {
      let idx: number;
      if (k === 0) {
        idx = 0;
      } else if (k === xTickCount - 1) {
        idx = vn - 1;
      } else {
        const targetTime =
          timeAxis.min + ((timeAxis.max - timeAxis.min) * k) / (xTickCount - 1);
        idx = 0;
        let bestDist = Infinity;
        for (let i = 0; i < vn; i++) {
          const dist = Math.abs(visibleTime[i] - targetTime);
          if (dist <= bestDist) {
            bestDist = dist;
            idx = i;
          }
        }
      }
      if (xTickVisibleIdx.indexOf(idx) >= 0) continue;
      xTickVisibleIdx.push(idx);
    }
  } else {
    for (let k = 0; k < xTickCount; k++) {
      const idx = Math.round((k * (vn - 1)) / (xTickCount - 1));
      if (xTickVisibleIdx.indexOf(idx) >= 0) continue;
      xTickVisibleIdx.push(idx);
    }
  }

  // Right-axis current-value pill geometry (TVL / price) --------------------
  const lastY = yFor(lastPrimaryVal);
  const pillH = 16;
  let pillRect: { x: number; y: number; w: number; h: number } | null = null;
  if (pillText) {
    const pillX = plotRight + 4;
    const availW = w - 2 - pillX;
    const pw = Math.min(pillBoxW, availW);
    if (pw >= 12) {
      const py = clamp(lastY - pillH / 2, mainTop, Math.max(mainTop, mainBottom - pillH));
      pillRect = { x: pillX, y: py, w: pw, h: pillH };
    }
  }

  // 1) Grid (horizontal + vertical hairlines) + right-side Y ticks ---------
  const gridYs = new Array<number>(tickCount);
  for (let k = 0; k < tickCount; k++) {
    const gy = crisp(yFor(tickValues[k]));
    gridYs[k] = gy;
    if (showGrid) {
      strokeCrispLine(ctx, plotLeft, gy, plotRight, gy, COLOR_GRID, 1, []);
    }
  }
  if (showGrid) {
    const gridBottom = showVolume ? flowBottom : mainBottom;
    for (let k = 0; k < xTickVisibleIdx.length; k++) {
      const gx = crisp(xFor(xTickVisibleIdx[k]));
      strokeCrispLine(ctx, gx, mainTop, gx, gridBottom, COLOR_GRID, 1, []);
    }
  }

  ctx.font = FONT_AXIS;
  ctx.fillStyle = COLOR_AXIS;
  ctx.textAlign = 'right';
  ctx.textBaseline = 'middle';
  for (let k = 0; k < tickCount; k++) {
    const labelY = clamp(gridYs[k], mainTop, mainBottom);
    if (
      pillRect &&
      labelY > pillRect.y - 4 &&
      labelY < pillRect.y + pillRect.h + 4
    ) {
      continue;
    }
    drawText(ctx, tickLabels[k], w - 4, labelY);
  }

  // 2) Main plot (full remaining height when net-flow is collapsed) --------
  if (metric === 'tvl') {
    const ys = new Array<number>(vn);
    for (let i = 0; i < vn; i++) ys[i] = yFor(visibleTvl[i]);
    if (lineStyle === 'area' && vn >= 2) {
      fillSeriesArea(
        ctx,
        xs,
        ys,
        mainBottom,
        verticalFill(ctx, mainTop, mainBottom, RGB_POSITIVE, 0.2)
      );
    }
    if (showLastLine) {
      strokeCrispLine(
        ctx,
        plotLeft,
        crisp(lastY),
        plotRight,
        crisp(lastY),
        'rgba(95, 212, 162, 0.42)',
        1,
        [3, 3]
      );
    }
    if (vn >= 2) {
      if (lineStyle === 'step') strokeSeriesStep(ctx, xs, ys, COLOR_POSITIVE, 2);
      else strokeSeriesLine(ctx, xs, ys, COLOR_POSITIVE, 2);
    } else {
      fillCircle(ctx, xs[0], ys[0], 3, COLOR_POSITIVE);
    }
    if (pillRect && pillText) drawPill(ctx, pillRect, pillText);
  } else if (metric === 'apy') {
    const supplyYs = new Array<number>(vn);
    const borrowYs = new Array<number>(vn);
    for (let i = 0; i < vn; i++) {
      supplyYs[i] = yFor(visibleSupply[i]);
      borrowYs[i] = yFor(visibleBorrow[i]);
    }
    if (vn >= 2) {
      if (lineStyle === 'area') {
        fillSeriesArea(
          ctx,
          xs,
          supplyYs,
          mainBottom,
          verticalFill(ctx, mainTop, mainBottom, RGB_POSITIVE, 0.12)
        );
      }
      if (lineStyle === 'step') {
        strokeSeriesStep(ctx, xs, borrowYs, COLOR_NEUTRAL, 2);
        strokeSeriesStep(ctx, xs, supplyYs, COLOR_POSITIVE, 2);
      } else {
        strokeSeriesLine(ctx, xs, borrowYs, COLOR_NEUTRAL, 2);
        strokeSeriesLine(ctx, xs, supplyYs, COLOR_POSITIVE, 2);
      }
    } else {
      fillCircle(ctx, xs[0], borrowYs[0], 3, COLOR_NEUTRAL);
      fillCircle(ctx, xs[0], supplyYs[0], 3, COLOR_POSITIVE);
    }
  } else {
    const ys = new Array<number>(vn);
    for (let i = 0; i < vn; i++) ys[i] = yFor(visiblePrice[i]);
    const effectivePriceStyle: PoolChartLineStyle =
      priceUsesOhlc && priceHasOhlc
        ? lineStyle
        : isOhlcLineStyle(lineStyle)
          ? 'line'
          : lineStyle;
    if (effectivePriceStyle === 'area' && vn >= 2) {
      fillSeriesArea(
        ctx,
        xs,
        ys,
        mainBottom,
        verticalFill(ctx, mainTop, mainBottom, RGB_NEUTRAL, 0.14)
      );
    }
    if (showLastLine) {
      strokeCrispLine(
        ctx,
        plotLeft,
        crisp(lastY),
        plotRight,
        crisp(lastY),
        'rgba(245, 245, 246, 0.26)',
        1,
        [3, 3]
      );
    }
    if (priceUsesOhlc && priceHasOhlc) {
      drawOhlcPriceSeries(ctx, {
        style: lineStyle as 'candles' | 'hollow' | 'bars',
        xs,
        opens: openVals,
        highs: highVals,
        lows: lowVals,
        closes: priceVals,
        hasOhlc: hasOhlcVals,
        startIndex: viewStart,
        yFor,
        plotLeft,
        plotRight,
        hoverVisIdx,
      });
    } else if (vn >= 2) {
      if (effectivePriceStyle === 'step') {
        strokeSeriesStep(ctx, xs, ys, COLOR_NEUTRAL, 2);
      } else {
        strokeSeriesLine(ctx, xs, ys, COLOR_NEUTRAL, 2);
      }
    } else {
      fillCircle(ctx, xs[0], ys[0], 3, COLOR_NEUTRAL);
    }
    if (pillRect && pillText) drawPill(ctx, pillRect, pillText);
  }

  // Liquidation-price overlay (price metric only): dashed coral line when in
  // the visible price range, otherwise a subtle edge tag so the price curve is
  // never squashed toward an out-of-range liquidation level.
  if (metric === 'price') {
    const liqRaw = options.liquidationPrice;
    if (typeof liqRaw === 'number' && Number.isFinite(liqRaw) && liqRaw > 0) {
      const customLabel =
        typeof options.liquidationLabel === 'string' ? options.liquidationLabel.trim() : '';
      const priceText = formatLiquidationPriceValue(liqRaw, quoteUnit);
      const labelText = customLabel
        ? quoteUnit !== '$' && priceText && !customLabel.includes(priceText)
          ? `${customLabel} ${priceText}`
          : customLabel
        : `Liquidation ${priceText}`;
      // Compare against the plotted domain values (including OHLC wicks) so
      // wick-level liquidation prices draw at their true Y coordinate instead
      // of snapping to top/bottom edge tags.
      let liqMin = minVal;
      let liqMax = maxVal;
      for (let i = 0; i < domainVals.length; i++) {
        const v = domainVals[i];
        if (!Number.isFinite(v)) continue;
        if (v < liqMin) liqMin = v;
        if (v > liqMax) liqMax = v;
      }
      if (liqRaw >= liqMin && liqRaw <= liqMax) {
        const liqY = yFor(liqRaw);
        strokeCrispLine(
          ctx,
          plotLeft,
          crisp(liqY),
          plotRight,
          crisp(liqY),
          'rgba(217, 135, 145, 0.78)',
          1.2,
          [4, 4]
        );
        ctx.font = FONT_PILL;
        const liqPillW = measureTextWidth(ctx, labelText) + 12;
        const liqPillH = 14;
        const liqPillX = clamp(
          plotRight - liqPillW - 4,
          plotLeft + 2,
          Math.max(plotLeft + 2, plotRight - liqPillW - 2)
        );
        const liqPillY = clamp(
          liqY - liqPillH / 2,
          mainTop,
          Math.max(mainTop, mainBottom - liqPillH)
        );
        drawPill(ctx, { x: liqPillX, y: liqPillY, w: liqPillW, h: liqPillH }, labelText);
      } else if (liqRaw < liqMin) {
        drawLiquidationTag(ctx, plotLeft + 4, Math.max(mainTop, mainBottom - 17), `↓ ${labelText}`);
      } else {
        drawLiquidationTag(ctx, plotLeft + 4, mainTop + 3, `↑ ${labelText}`);
      }
    }
  }

  // MA-7 / EMA-20 overlays (computed on full history, drawn over the metric)
  if (ma7Visible && vn >= 2) {
    const ysMa = new Array<number>(vn);
    for (let i = 0; i < vn; i++) ysMa[i] = yFor(ma7Visible[i]);
    strokeSeriesLine(ctx, xs, ysMa, COLOR_MA7, 1.25);
  }
  if (ema20Visible && vn >= 2) {
    const ysEma = new Array<number>(vn);
    for (let i = 0; i < vn; i++) ysEma[i] = yFor(ema20Visible[i]);
    strokeSeriesLine(ctx, xs, ysEma, COLOR_EMA20, 1.25);
  }

  // Live pulse halo + crisp dot at the last visible point ------------------
  if (
    typeof options.livePulsePhase === 'number' &&
    Number.isFinite(options.livePulsePhase) &&
    viewEnd === n - 1
  ) {
    const pulseX = xs[vn - 1];
    const pulseY = yFor(lastPrimaryVal);
    if (metric === 'price') {
      drawLivePulse(
        ctx,
        pulseX,
        pulseY,
        COLOR_NEUTRAL,
        RGB_NEUTRAL,
        options.livePulsePhase
      );
    } else {
      drawLivePulse(
        ctx,
        pulseX,
        pulseY,
        COLOR_POSITIVE,
        RGB_POSITIVE,
        options.livePulsePhase
      );
    }
  }

  // Legend rows / pair caption ---------------------------------------------
  const legendY = mainTop + Math.min(9, Math.max(5, mainH * 0.1));
  if (metric === 'apy') {
    drawApyLegend(ctx, plotLeft + 3, legendY, lang, overlayLegend);
  } else if (metric === 'tvl') {
    if (overlayLegend.length > 0) {
      drawLegendRow(ctx, plotLeft + 3, legendY, overlayLegend);
    }
  } else {
    const col = typeof options.colSymbol === 'string' ? options.colSymbol.trim() : '';
    const loan = typeof options.loanSymbol === 'string' ? options.loanSymbol.trim() : '';
    let legendStartX = plotLeft + 3;
    if (col && loan) {
      const caption = `${col.slice(0, 16)}/${loan.slice(0, 16)}`;
      ctx.font = FONT_LEGEND;
      ctx.fillStyle = COLOR_FLOW_LABEL;
      ctx.textAlign = 'left';
      ctx.textBaseline = 'middle';
      drawText(ctx, caption, plotLeft + 3, legendY);
      legendStartX = plotLeft + 3 + measureTextWidth(ctx, caption) + 12;
    }
    if (overlayLegend.length > 0) {
      drawLegendRow(ctx, legendStartX, legendY, overlayLegend);
    }
  }

  if (showVolume) {
    // 3) Faint separator hairline ------------------------------------------
    const sepY = crisp(mainBottom + gap * 0.45);
    strokeCrispLine(ctx, plotLeft, sepY, plotRight, sepY, COLOR_SEPARATOR, 1, []);

    // 4) Bottom net-flow histogram (~22%) ----------------------------------
    const flowLabelH = Math.min(11, Math.max(0, flowH * 0.3));
    const barsTop = flowTop + flowLabelH;
    const barsBottom = flowBottom;
    const barsH = Math.max(0.5, barsBottom - barsTop);

    ctx.font = FONT_FLOW;
    ctx.fillStyle = COLOR_FLOW_LABEL;
    ctx.textAlign = 'left';
    ctx.textBaseline = 'middle';
    drawText(
      ctx,
      lang === 'ru' ? 'Приток / отток' : 'Net flow',
      plotLeft + 2,
      flowTop + flowLabelH * 0.5 + 0.5
    );

    let maxPos = 0;
    let maxNeg = 0;
    for (let i = 0; i < vn; i++) {
      const f = visibleFlow[i];
      if (f > maxPos) maxPos = f;
      else if (f < 0 && -f > maxNeg) maxNeg = -f;
    }
    const flowTotal = maxPos + maxNeg;
    const flowScale = flowTotal > 1e-12 ? barsH / flowTotal : 0;
    const zeroY = flowTotal > 1e-12 ? barsTop + maxPos * flowScale : barsBottom;
    const sideUp = Math.max(0, zeroY - barsTop);
    const sideDown = Math.max(0, barsBottom - zeroY);

    if (flowTotal > 1e-12) {
      strokeCrispLine(
        ctx,
        plotLeft,
        crisp(zeroY),
        plotRight,
        crisp(zeroY),
        COLOR_SEPARATOR,
        1,
        []
      );
      const slotW = plotW / vn;
      for (let i = 0; i < vn; i++) {
        const f = visibleFlow[i];
        if (f === 0) continue;
        const prevX = i > 0 ? xFor(i - 1) : null;
        const nextX = i < vn - 1 ? xFor(i + 1) : null;
        let localSlot = slotW;
        if (prevX !== null && nextX !== null) {
          localSlot = Math.min(xFor(i) - prevX, nextX - xFor(i)) * 2;
        } else if (prevX !== null) {
          localSlot = (xFor(i) - prevX) * 2;
        } else if (nextX !== null) {
          localSlot = (nextX - xFor(i)) * 2;
        }
        const barW = Math.max(1, Math.min(14, localSlot * 0.62));
        const isHovered = i === hoverVisIdx;
        let bt: number;
        let bh: number;
        if (f > 0) {
          bh = Math.min(sideUp, Math.max(0.75, f * flowScale));
          bt = clamp(zeroY - bh, barsTop, zeroY);
        } else {
          bh = Math.min(sideDown, Math.max(0.75, -f * flowScale));
          bt = clamp(zeroY, zeroY, Math.max(zeroY, barsBottom - bh));
        }
        ctx.fillStyle =
          f < 0
            ? isHovered
              ? 'rgba(217, 135, 145, 0.85)'
              : 'rgba(217, 135, 145, 0.45)'
            : isHovered
              ? 'rgba(95, 212, 162, 0.90)'
              : 'rgba(95, 212, 162, 0.54)';
        // Center the flow bar on the time-scaled bucket position used by the
        // main line (clamped inside the plot so edge bars stay visible).
        const bx = clamp(
          xFor(i) - barW / 2,
          plotLeft,
          Math.max(plotLeft, plotRight - barW)
        );
        ctx.fillRect(bx, bt, barW, bh);
      }
    }
  }

  // 5) Bottom X-axis localized timestamps -----------------------------------
  ctx.font = FONT_AXIS;
  ctx.fillStyle = COLOR_X_AXIS;
  ctx.textBaseline = 'middle';
  const xLabelY = Math.max(
    1,
    Math.min(h - 5, flowBottom + Math.max(4, axisH * 0.5))
  );
  const xTickLabels = new Array<string>(xTickVisibleIdx.length);
  for (let k = 0; k < xTickVisibleIdx.length; k++) {
    const idx = xTickVisibleIdx[k];
    xTickLabels[k] = formatPoolTimestampLabel(
      visibleTime[idx],
      timeframe,
      lang,
      visibleSpanSec
    );
  }
  if (
    xTickLabels.length > 1 &&
    xTickLabels[0] &&
    xTickLabels[0] === xTickLabels[xTickLabels.length - 1]
  ) {
    // A wall-clock window starting exactly 24h ago repeats the first HH:MM at
    // the right edge; show the calendar date on the left edge instead.
    const dateLabel = formatPoolDateLabel(visibleTime[xTickVisibleIdx[0]], lang);
    if (dateLabel && dateLabel !== xTickLabels[0]) xTickLabels[0] = dateLabel;
  }
  const seenXLabels = new Set<string>();
  const drawnXLabels = new Array<string>(xTickVisibleIdx.length).fill('');
  for (let k = 0; k < xTickVisibleIdx.length; k++) {
    const idx = xTickVisibleIdx[k];
    let label = xTickLabels[k];
    if (label && seenXLabels.has(label)) {
      const dateLabel = formatPoolDateLabel(visibleTime[idx], lang);
      const clockLabel = formatPoolTimestampLabel(visibleTime[idx], '24h', lang);
      const refined = dateLabel && clockLabel ? `${dateLabel} ${clockLabel}` : '';
      if (refined && !seenXLabels.has(refined)) label = refined;
    }
    if (!label || seenXLabels.has(label)) continue;
    seenXLabels.add(label);
    drawnXLabels[k] = label;
  }
  for (let k = 0; k < xTickVisibleIdx.length; k++) {
    const label = drawnXLabels[k];
    if (!label) continue;
    const idx = xTickVisibleIdx[k];
    const tx = xFor(idx);
    if (xTickVisibleIdx.length === 1) {
      ctx.textAlign = 'center';
      drawText(ctx, label, tx, xLabelY);
    } else if (idx === 0) {
      ctx.textAlign = 'left';
      drawText(ctx, label, plotLeft, xLabelY);
    } else if (idx === vn - 1) {
      ctx.textAlign = 'right';
      drawText(ctx, label, plotRight, xLabelY);
    } else {
      ctx.textAlign = 'center';
      drawText(ctx, label, tx, xLabelY);
    }
  }

  // 6) Interactive crosshair ------------------------------------------------
  if (hoverVisIdx >= 0) {
    const hx = crisp(xs[hoverVisIdx]);
    const hy = crisp(yFor(primaryVisible[hoverVisIdx]));
    strokeCrispLine(
      ctx,
      hx,
      mainTop,
      hx,
      flowBottom,
      COLOR_CROSSHAIR,
      1,
      [3, 3]
    );
    strokeCrispLine(
      ctx,
      plotLeft,
      hy,
      plotRight,
      hy,
      COLOR_CROSSHAIR,
      1,
      [3, 3]
    );

    if (metric === 'tvl') {
      drawHoverDot(
        ctx,
        xs[hoverVisIdx],
        yFor(visibleTvl[hoverVisIdx]),
        COLOR_POSITIVE,
        'rgba(95, 212, 162, 0.22)'
      );
    } else if (metric === 'price') {
      drawHoverDot(
        ctx,
        xs[hoverVisIdx],
        yFor(visiblePrice[hoverVisIdx]),
        COLOR_NEUTRAL,
        'rgba(245, 245, 246, 0.18)'
      );
    } else {
      drawHoverDot(
        ctx,
        xs[hoverVisIdx],
        yFor(visibleSupply[hoverVisIdx]),
        COLOR_POSITIVE,
        'rgba(95, 212, 162, 0.22)'
      );
      drawHoverDot(
        ctx,
        xs[hoverVisIdx],
        yFor(visibleBorrow[hoverVisIdx]),
        COLOR_NEUTRAL,
        'rgba(245, 245, 246, 0.16)'
      );
    }
  }

  ctx.restore();

  return {
    hovered,
    latest: rawSeries[n - 1],
    changePct,
    periodNetFlowUsd,
    minVal,
    maxVal,
    plot: {
      width: w,
      height: h,
      plotLeft,
      plotRight,
      plotW,
      mainTop,
      mainBottom,
      flowTop,
      flowBottom,
      viewStart,
      viewEnd,
    },
  };
}

/* ------------------------------------------------------------------------- */
/* Mini sparklines                                                           */
/* ------------------------------------------------------------------------- */

function traceSmoothCurve(
  ctx: CanvasRenderingContext2D,
  pts: ReadonlyArray<{ x: number; y: number }>
): void {
  const len = pts.length;
  if (len < 2) return;
  if (len === 2 || typeof ctx.quadraticCurveTo !== 'function') {
    for (let i = 1; i < len; i++) ctx.lineTo(pts[i].x, pts[i].y);
    return;
  }
  for (let i = 1; i < len - 1; i++) {
    const mx = (pts[i].x + pts[i + 1].x) / 2;
    const my = (pts[i].y + pts[i + 1].y) / 2;
    ctx.quadraticCurveTo(pts[i].x, pts[i].y, mx, my);
  }
  const last = pts[len - 1];
  ctx.quadraticCurveTo(last.x, last.y, last.x, last.y);
}

/**
 * Transparent-background mini sparkline: smooth 1.5px polyline + soft area.
 * Safe on empty, 1-point, flat and non-finite arrays.
 */
export function drawMiniSparkline(
  ctx: CanvasRenderingContext2D,
  width: number,
  height: number,
  values: readonly number[],
  positive?: boolean
): void {
  const w = Math.max(1, finiteOr(width, 1));
  const h = Math.max(1, finiteOr(height, 1));
  ctx.clearRect(0, 0, w, h);

  const vals: number[] = [];
  if (Array.isArray(values)) {
    for (let i = 0; i < values.length; i++) {
      const v = values[i];
      if (typeof v === 'number' && Number.isFinite(v)) vals.push(v);
    }
  }
  if (vals.length === 0) return;

  // Downsample dense series for tiny sparkline widths (~76px) while keeping
  // exact first/last samples so direction and endpoints stay faithful.
  const maxSparkPoints = 48;
  const targetSparkPoints = 44;
  let plotted: number[] = vals;
  if (vals.length > maxSparkPoints) {
    const reduced: number[] = [];
    const lastIndex = vals.length - 1;
    for (let i = 0; i < targetSparkPoints; i++) {
      const idx = Math.min(lastIndex, Math.round((i * lastIndex) / (targetSparkPoints - 1)));
      reduced.push(vals[idx]!);
    }
    reduced[0] = vals[0]!;
    reduced[reduced.length - 1] = vals[lastIndex]!;
    plotted = reduced;
  }

  const isPositive = positive !== false;
  const stroke = isPositive ? COLOR_POSITIVE : COLOR_NEGATIVE;
  const rgb = isPositive ? RGB_POSITIVE : RGB_NEGATIVE;

  const padX = Math.min(1.5, w * 0.08);
  const padY = Math.min(3, h * 0.16);
  const innerW = Math.max(0, w - padX * 2);
  const innerH = Math.max(0, h - padY * 2);

  let min = vals[0]!;
  let max = vals[0]!;
  for (let i = 1; i < vals.length; i++) {
    if (vals[i]! < min) min = vals[i]!;
    if (vals[i]! > max) max = vals[i]!;
  }

  const pts: Array<{ x: number; y: number }> = [];
  if (plotted.length === 1 || max - min <= 1e-12) {
    const y = h * 0.5;
    pts.push({ x: padX, y });
    pts.push({ x: Math.max(padX + 0.5, w - padX), y });
  } else {
    const span = max - min;
    const last = plotted.length - 1;
    for (let i = 0; i < plotted.length; i++) {
      const x = padX + (i / last) * innerW;
      const norm = (plotted[i]! - min) / span;
      const y = padY + (1 - norm) * innerH;
      pts.push({ x, y });
    }
  }

  ctx.save();
  ctx.lineJoin = 'round';
  ctx.lineCap = 'round';
  ctx.lineWidth = 1.5;

  // Soft area fill under the curve.
  ctx.fillStyle = verticalFill(ctx, 0, h, rgb, 0.16);
  ctx.beginPath();
  ctx.moveTo(pts[0].x, h);
  ctx.lineTo(pts[0].x, pts[0].y);
  traceSmoothCurve(ctx, pts);
  const lastPt = pts[pts.length - 1];
  ctx.lineTo(lastPt.x, h);
  if (typeof ctx.closePath === 'function') ctx.closePath();
  ctx.fill();

  // Smooth 1.5px polyline.
  ctx.strokeStyle = stroke;
  ctx.lineWidth = 1.5;
  setDash(ctx, []);
  ctx.beginPath();
  ctx.moveTo(pts[0].x, pts[0].y);
  traceSmoothCurve(ctx, pts);
  ctx.stroke();

  ctx.restore();
}
