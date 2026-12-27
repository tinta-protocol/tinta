/**
 * Aegis TON-PQ — Live oracle price source adapters.
 *
 * Real HTTPS adapters for:
 *   - Pyth Hermes (cumulative price + confidence interval)
 *   - Binance (spot 24h ticker)
 *   - OKX (spot ticker)
 *   - STON.fi & DeDust (on-chain AMM pool reserves -> DEX spot)
 *   - Tonstakers (tsTON/TON exchange rate)
 *
 * Hardening:
 *   - Injectable `fetchFn` (fully offline deterministic tests)
 *   - AbortController + hard timeout on every request
 *   - Strict JSON schema validation (no NaN/Infinity/negative/zero prices)
 *   - Strict timestamp freshness + future-skew rejection
 *   - Response byte cap and safe error messages (no secrets/tokens)
 *
 * Integrates with `aggregator.ts` (Median + MAD + sigma floor + Byzantine
 * outlier rejection) without weakening any H5/H6/M8/L8 rule.
 */
import { WAD } from '../config/markets';
import { muldiv, PriceQuote } from './aggregator';

const MAX_U128 = (1n << 128n) - 1n;
const MAX_U32 = 0xffffffff;
const DEFAULT_TIMEOUT_MS = 5_000;
const DEFAULT_MAX_AGE_SEC = 60;
const DEFAULT_FUTURE_SKEW_SEC = 5;
const DEFAULT_MAX_RESPONSE_BYTES = 4_000_000;
const DEDUST_MAX_RESPONSE_BYTES = 32_000_000;

// ============================================================
// Injectable fetch / adapter contracts
// ============================================================

export interface FetchInitLike {
  method?: string;
  headers?: Record<string, string>;
  signal?: AbortSignal;
}

export interface FetchResponseLike {
  ok: boolean;
  status: number;
  text(): Promise<string>;
}

export type FetchLike = (url: string, init?: FetchInitLike) => Promise<FetchResponseLike>;

export interface CommonAdapterOptions {
  sourceId?: string;
  fetchFn?: FetchLike;
  timeoutMs?: number;
  maxResponseBytes?: number;
  /** Fixed observation time (unix seconds) for deterministic tests. */
  nowTs?: number;
  /** Optional injectable clock; used when nowTs is not set. */
  nowFn?: () => number;
  maxAgeSec?: number;
  futureSkewSec?: number;
}

/**
 * Currency in which an adapter quote is denominated. `USDT` quotes are
 * normalized by the canonical USDT/USD aggregate before TON/tsTON feeds are
 * aggregated. `USDC` marks proxy quotes on the USDT/USD feed derived from a
 * USDC cross (e.g. inverted `USDCUSDT` or `USDT-USDC`) so a USDC depeg cannot
 * masquerade as a USDT depeg when correlated crosses are collapsed.
 */
export type QuoteCurrency = 'USD' | 'USDT' | 'USDC';

export interface PriceSourceAdapter {
  readonly sourceId: string;
  /**
   * Currency in which this adapter's quote is denominated. `USDT` quotes are
   * normalized by the canonical USDT/USD aggregate before TON/tsTON feeds are
   * aggregated. Defaults to `USD` when omitted.
   */
  readonly quoteCurrency?: QuoteCurrency;
  fetchQuote(): Promise<PriceQuote>;
}

function normalizeQuoteCurrency(raw: QuoteCurrency | undefined): QuoteCurrency {
  const value = raw ?? 'USD';
  if (value !== 'USD' && value !== 'USDT' && value !== 'USDC') {
    throw new Error('Invalid quoteCurrency (expected USD, USDT, or USDC)');
  }
  return value;
}

/** Returns true when `symbol` is a USDT-quoted pair (ends with `USDT`). */
export function isUsdtQuotedSymbol(symbol: string): boolean {
  return symbol.trim().toUpperCase().endsWith('USDT');
}

const INVERTED_USDT_STABLE_BASES = new Set(['USDC', 'FDUSD', 'TUSD', 'DAI', 'USDP']);

/**
 * Returns true when `symbol` is an allowlisted stablecoin-quoted inverted USDT
 * pair (e.g. `USDCUSDT`, `FDUSDUSDT`, `TUSDUSDT`, `DAIUSDT`, `USDPUSDT`) that
 * must be inverted to obtain USDT/USD.
 */
export function isInvertedUsdtSymbol(symbol: string): boolean {
  const s = symbol.trim().toUpperCase();
  return s.endsWith('USDT') && INVERTED_USDT_STABLE_BASES.has(s.slice(0, -4));
}

/** Returns true when `instId` is a USDT-quoted OKX instrument (ends `-USDT`). */
export function isUsdtQuotedInstId(instId: string): boolean {
  return instId.trim().toUpperCase().endsWith('-USDT');
}

/** Returns true when `instId` is a USDC-quoted OKX instrument (ends `-USDC`). */
export function isUsdcQuotedInstId(instId: string): boolean {
  return instId.trim().toUpperCase().endsWith('-USDC');
}

// ============================================================
// Strict parsing / validation helpers
// ============================================================

function isRecord(v: unknown): v is Record<string, unknown> {
  return typeof v === 'object' && v !== null && !Array.isArray(v);
}

function errMsg(err: unknown): string {
  return err instanceof Error ? err.message : String(err);
}

export function parseDecimalToWad(raw: unknown, field: string): bigint {
  let s: string;
  if (typeof raw === 'string') {
    s = raw.trim();
  } else if (typeof raw === 'number') {
    if (!Number.isFinite(raw)) throw new Error(`${field}: non-finite number`);
    s = String(raw);
  } else {
    throw new Error(`${field}: expected decimal string or finite number`);
  }
  const m = /^(\d+)(?:\.(\d+))?$/.exec(s);
  if (!m) throw new Error(`${field}: malformed non-negative decimal`);
  const whole = BigInt(m[1]);
  const frac = (m[2] ?? '').slice(0, 18).padEnd(18, '0');
  const wad = whole * WAD + BigInt(frac || '0');
  if (wad < 0n) throw new Error(`${field}: negative value`);
  return wad;
}

export function parsePositiveDecimalToWad(raw: unknown, field: string): bigint {
  const wad = parseDecimalToWad(raw, field);
  if (wad <= 0n) throw new Error(`${field}: must be strictly positive`);
  if (wad > MAX_U128) throw new Error(`${field}: exceeds uint128`);
  return wad;
}

export function parseUintString(raw: unknown, field: string): bigint {
  let s: string;
  if (typeof raw === 'string') s = raw.trim();
  else if (typeof raw === 'number' && Number.isInteger(raw) && raw >= 0) s = String(raw);
  else throw new Error(`${field}: expected unsigned integer`);
  if (!/^\d+$/.test(s)) throw new Error(`${field}: malformed unsigned integer`);
  return BigInt(s);
}

export function parseTimestampSec(raw: unknown, field: string): number {
  const n = parseUintString(raw, field);
  if (n > BigInt(MAX_U32)) throw new Error(`${field}: timestamp out of range`);
  return Number(n);
}

export function parseTimestampMsToSec(raw: unknown, field: string): number {
  const ms = parseUintString(raw, field);
  if (ms <= 0n) throw new Error(`${field}: timestamp must be positive`);
  const sec = ms / 1000n;
  if (sec > BigInt(MAX_U32)) throw new Error(`${field}: timestamp out of range`);
  return Number(sec);
}

function parseExpo(raw: unknown, field: string): number {
  if (typeof raw !== 'number' || !Number.isFinite(raw) || !Number.isInteger(raw)) {
    throw new Error(`${field}: exponent must be an integer`);
  }
  if (raw < -18 || raw > 18) throw new Error(`${field}: exponent out of supported range`);
  return raw;
}

function scaleIntToWad(value: bigint, expo: number, field: string): bigint {
  const shift = 18 + expo;
  if (shift >= 0) return value * 10n ** BigInt(shift);
  const div = 10n ** BigInt(-shift);
  const out = value / div;
  if (out < 0n) throw new Error(`${field}: negative scaled value`);
  return out;
}

function parseTimestampedNumberToSec(raw: unknown, field: string): number {
  if (typeof raw === 'number') {
    if (!Number.isFinite(raw) || !Number.isInteger(raw) || raw < 0) {
      throw new Error(`${field}: invalid timestamp`);
    }
    if (raw > Number(MAX_U32)) throw new Error(`${field}: timestamp out of range`);
    return raw;
  }
  if (typeof raw === 'string' && /^\d+$/.test(raw.trim())) {
    return parseTimestampSec(raw, field);
  }
  throw new Error(`${field}: invalid timestamp`);
}

function resolveNow(opts: CommonAdapterOptions): number {
  let now: number;
  if (opts.nowFn) {
    now = opts.nowFn();
  } else if (opts.nowTs !== undefined) {
    now = opts.nowTs;
  } else {
    now = Math.floor(Date.now() / 1000);
  }
  if (!Number.isFinite(now) || now < 0) {
    throw new Error('Invalid observation clock (nowTs)');
  }
  return now;
}

function normalizeBounds(opts: CommonAdapterOptions): {
  timeoutMs: number;
  maxAgeSec: number;
  futureSkewSec: number;
} {
  const timeoutMs = opts.timeoutMs ?? DEFAULT_TIMEOUT_MS;
  const maxAgeSec = opts.maxAgeSec ?? DEFAULT_MAX_AGE_SEC;
  const futureSkewSec = opts.futureSkewSec ?? DEFAULT_FUTURE_SKEW_SEC;
  if (!Number.isFinite(timeoutMs) || timeoutMs <= 0 || timeoutMs > 120_000) {
    throw new Error('timeoutMs must be in (0, 120000]');
  }
  if (!Number.isFinite(maxAgeSec) || maxAgeSec < 0) {
    throw new Error('maxAgeSec must be a non-negative finite number');
  }
  if (!Number.isFinite(futureSkewSec) || futureSkewSec < 0) {
    throw new Error('futureSkewSec must be a non-negative finite number');
  }
  return { timeoutMs, maxAgeSec, futureSkewSec };
}

export function assertQuoteFresh(
  sampleTs: number,
  nowTs: number,
  maxAgeSec: number,
  futureSkewSec: number,
  sourceId: string
): void {
  if (!Number.isFinite(sampleTs) || !Number.isInteger(sampleTs) || sampleTs < 0) {
    throw new Error(`${sourceId}: invalid sample timestamp`);
  }
  if (!Number.isFinite(nowTs) || nowTs < 0) {
    throw new Error(`${sourceId}: invalid observation timestamp`);
  }
  if (sampleTs > nowTs + futureSkewSec) {
    throw new Error(`${sourceId}: sample timestamp is in the future`);
  }
  if (nowTs - sampleTs > maxAgeSec) {
    throw new Error(
      `${sourceId}: stale quote (age ${nowTs - sampleTs}s > maxAge ${maxAgeSec}s)`
    );
  }
}

function finalizeQuote(
  sourceId: string,
  priceWad: bigint,
  sigmaWad: bigint,
  sampleTs: number,
  opts: CommonAdapterOptions
): PriceQuote {
  const { maxAgeSec, futureSkewSec } = normalizeBounds(opts);
  if (typeof priceWad !== 'bigint' || priceWad <= 0n || priceWad > MAX_U128) {
    throw new Error(`${sourceId}: price must be a positive uint128`);
  }
  if (typeof sigmaWad !== 'bigint' || sigmaWad < 0n || sigmaWad > MAX_U128) {
    throw new Error(`${sourceId}: sigma must be a non-negative uint128`);
  }
  const nowTs = resolveNow(opts);
  assertQuoteFresh(sampleTs, nowTs, maxAgeSec, futureSkewSec, sourceId);
  return { sourceId, priceWad, sigmaWad, sampleTs };
}

async function fetchJson(
  url: string,
  opts: CommonAdapterOptions,
  extraHeaders: Record<string, string> = {}
): Promise<unknown> {
  const { timeoutMs } = normalizeBounds(opts);
  const fetchFn = opts.fetchFn ?? (globalThis.fetch as unknown as FetchLike | undefined);
  if (typeof fetchFn !== 'function') {
    throw new Error('No fetch implementation available');
  }
  const maxBytes = opts.maxResponseBytes ?? DEFAULT_MAX_RESPONSE_BYTES;
  if (!Number.isFinite(maxBytes) || maxBytes < 1) {
    throw new Error('maxResponseBytes must be a positive finite number');
  }
  const controller = new AbortController();
  let timedOut = false;
  let timer: ReturnType<typeof setTimeout> | undefined;

  const timeoutPromise = new Promise<never>((_, reject) => {
    timer = setTimeout(() => {
      timedOut = true;
      controller.abort();
      reject(new Error(`Request timed out after ${timeoutMs}ms`));
    }, timeoutMs);
  });

  const doFetch = (async () => {
    const res = await fetchFn(url, {
      method: 'GET',
      headers: { accept: 'application/json', ...extraHeaders },
      signal: controller.signal,
    });
    if (!res || typeof res !== 'object') {
      throw new Error('Invalid fetch response');
    }
    if (!res.ok) {
      throw new Error(`HTTP status ${res.status}`);
    }
    const text = await res.text();
    if (typeof text !== 'string') throw new Error('Response body is not text');
    if (Buffer.byteLength(text, 'utf8') > maxBytes) {
      throw new Error(`Response exceeds max byte cap (${maxBytes})`);
    }
    try {
      return JSON.parse(text) as unknown;
    } catch {
      throw new Error('Malformed JSON response');
    }
  })();

  try {
    return await Promise.race([doFetch, timeoutPromise]);
  } catch (err) {
    if (timedOut || controller.signal.aborted) {
      throw new Error(`Request timed out after ${timeoutMs}ms`);
    }
    throw new Error(`Feed request failed: ${errMsg(err)}`);
  } finally {
    if (timer !== undefined) clearTimeout(timer);
  }
}

// ============================================================
// Pyth Hermes
// ============================================================

export interface PythHermesAdapterOptions extends CommonAdapterOptions {
  priceId: string;
  baseUrl?: string;
  apiKey?: string;
}

export const DEFAULT_PYTH_PRICE_IDS = {
  TON_USD: '0x8963217838ab4cf5cadc172203c1f0b763fbaa45f346d8ee50ba994bbcac3026',
  USDT_USD: '0x2b89b9dc8fdf9f34709a5b106b472f0f39bb6ca9ce04b0fd7f2e971688e2e53b',
} as const;

function normalizePythId(id: string): string {
  const trimmed = id.trim().toLowerCase();
  const hex = trimmed.startsWith('0x') ? trimmed.slice(2) : trimmed;
  if (!/^[0-9a-f]{64}$/.test(hex)) {
    throw new Error('Invalid Pyth priceId (expected 32-byte hex)');
  }
  return `0x${hex}`;
}

export function createPythHermesAdapter(
  opts: PythHermesAdapterOptions
): PriceSourceAdapter {
  const sourceId = opts.sourceId ?? 'pyth-hermes';
  const priceId = normalizePythId(opts.priceId);
  const baseUrl = (opts.baseUrl ?? 'https://hermes.pyth.network').replace(/\/+$/, '');
  normalizeBounds(opts);

  return {
    sourceId,
    quoteCurrency: 'USD',
    async fetchQuote(): Promise<PriceQuote> {
      const url = `${baseUrl}/v2/updates/price/latest?ids[]=${encodeURIComponent(priceId)}`;
      const headers: Record<string, string> = {};
      if (opts.apiKey) headers.Authorization = `Bearer ${opts.apiKey}`;
      const json = await fetchJson(url, opts, headers);
      if (!isRecord(json) || !Array.isArray(json.parsed) || json.parsed.length === 0) {
        throw new Error(`${sourceId}: missing parsed price feeds`);
      }
      const wanted = priceId.slice(2);
      const entry = json.parsed.find(
        (e): e is Record<string, unknown> =>
          isRecord(e) &&
          typeof e.id === 'string' &&
          e.id.trim().toLowerCase().replace(/^0x/, '') === wanted
      );
      if (!entry) throw new Error(`${sourceId}: requested price id not found`);
      if (!isRecord(entry.price)) {
        throw new Error(`${sourceId}: missing price object`);
      }
      const p = entry.price;
      if (typeof p.price !== 'string' || !/^-?\d+$/.test(p.price)) {
        throw new Error(`${sourceId}: invalid integer price`);
      }
      if (typeof p.conf !== 'string' || !/^\d+$/.test(p.conf)) {
        throw new Error(`${sourceId}: invalid confidence value`);
      }
      const rawPrice = BigInt(p.price);
      const rawConf = BigInt(p.conf);
      if (rawPrice <= 0n) throw new Error(`${sourceId}: price must be positive`);
      if (rawConf < 0n) throw new Error(`${sourceId}: confidence must be non-negative`);
      const expo = parseExpo(p.expo, `${sourceId}.price.expo`);
      const priceWad = scaleIntToWad(rawPrice, expo, `${sourceId}.price`);
      const sigmaWad = scaleIntToWad(rawConf, expo, `${sourceId}.conf`);
      if (priceWad <= 0n) throw new Error(`${sourceId}: scaled price is zero`);
      const sampleTs = parseTimestampSec(p.publish_time, `${sourceId}.publish_time`);
      return finalizeQuote(sourceId, priceWad, sigmaWad, sampleTs, opts);
    },
  };
}

// ============================================================
// Binance
// ============================================================

export interface BinanceAdapterOptions extends CommonAdapterOptions {
  symbol: string;
  baseUrl?: string;
  priceField?: 'lastPrice' | 'weightedAvgPrice' | 'price';
  /** Invert the price (`WAD^2 / raw`) for pairs such as `USDCUSDT`. */
  invert?: boolean;
  quoteCurrency?: QuoteCurrency;
}

export function createBinanceAdapter(
  opts: BinanceAdapterOptions
): PriceSourceAdapter {
  const sourceId = opts.sourceId ?? 'binance';
  const symbol = opts.symbol.trim().toUpperCase();
  if (!/^[A-Z0-9]{4,24}$/.test(symbol)) {
    throw new Error('Invalid Binance symbol');
  }
  const baseUrl = (opts.baseUrl ?? 'https://api.binance.com').replace(/\/+$/, '');
  const priceField = opts.priceField ?? 'lastPrice';
  const invert = opts.invert === true;
  const quoteCurrency = normalizeQuoteCurrency(opts.quoteCurrency);
  normalizeBounds(opts);

  return {
    sourceId,
    quoteCurrency,
    async fetchQuote(): Promise<PriceQuote> {
      const url = `${baseUrl}/api/v3/ticker/24hr?symbol=${encodeURIComponent(symbol)}`;
      const json = await fetchJson(url, opts);
      if (!isRecord(json)) throw new Error(`${sourceId}: malformed ticker payload`);
      if (typeof json.symbol !== 'string' || json.symbol.toUpperCase() !== symbol) {
        throw new Error(`${sourceId}: symbol mismatch`);
      }
      const rawPrice = isRecord(json) ? json[priceField] : undefined;
      if (rawPrice === undefined) throw new Error(`${sourceId}: missing ${priceField}`);
      const rawPriceWad = parsePositiveDecimalToWad(rawPrice, `${sourceId}.${priceField}`);
      let priceWad = rawPriceWad;
      if (invert) {
        if (rawPriceWad <= 0n) throw new Error(`${sourceId}: raw price is zero`);
        priceWad = muldiv(WAD, WAD, rawPriceWad);
        if (priceWad <= 0n) throw new Error(`${sourceId}: inverted price is zero`);
      }
      const sampleTs = parseTimestampMsToSec(json.closeTime, `${sourceId}.closeTime`);
      return finalizeQuote(sourceId, priceWad, 0n, sampleTs, opts);
    },
  };
}

// ============================================================
// OKX
// ============================================================

export interface OkxAdapterOptions extends CommonAdapterOptions {
  instId: string;
  baseUrl?: string;
  quoteCurrency?: QuoteCurrency;
}

export function createOkxAdapter(opts: OkxAdapterOptions): PriceSourceAdapter {
  const sourceId = opts.sourceId ?? 'okx';
  const instId = opts.instId.trim().toUpperCase();
  if (!/^[A-Z0-9]+-[A-Z0-9]+$/.test(instId)) {
    throw new Error('Invalid OKX instId');
  }
  const baseUrl = (opts.baseUrl ?? 'https://www.okx.com').replace(/\/+$/, '');
  const quoteCurrency = normalizeQuoteCurrency(opts.quoteCurrency);
  normalizeBounds(opts);

  return {
    sourceId,
    quoteCurrency,
    async fetchQuote(): Promise<PriceQuote> {
      const url = `${baseUrl}/api/v5/market/ticker?instId=${encodeURIComponent(instId)}`;
      const json = await fetchJson(url, opts);
      if (!isRecord(json)) throw new Error(`${sourceId}: malformed ticker payload`);
      if (String(json.code) !== '0') {
        throw new Error(`${sourceId}: OKX error code ${String(json.code)}`);
      }
      if (!Array.isArray(json.data) || json.data.length === 0) {
        throw new Error(`${sourceId}: empty data`);
      }
      const entry = json.data.find(
        (e): e is Record<string, unknown> =>
          isRecord(e) && typeof e.instId === 'string' && e.instId.toUpperCase() === instId
      );
      if (!entry) throw new Error(`${sourceId}: instrument ${instId} not found`);
      const priceWad = parsePositiveDecimalToWad(entry.last, `${sourceId}.last`);
      const sampleTs = parseTimestampMsToSec(entry.ts, `${sourceId}.ts`);
      return finalizeQuote(sourceId, priceWad, 0n, sampleTs, opts);
    },
  };
}

// ============================================================
// DEX spot helpers (STON.fi / DeDust)
// ============================================================

function pow10(decimals: number, field: string): bigint {
  if (!Number.isInteger(decimals) || decimals < 0 || decimals > 18) {
    throw new Error(`${field}: decimals must be an integer in [0, 18]`);
  }
  return 10n ** BigInt(decimals);
}

function ratioToWad(
  reserveBase: bigint,
  reserveQuote: bigint,
  baseDecimals: number,
  quoteDecimals: number,
  sourceId: string
): bigint {
  if (reserveBase <= 0n || reserveQuote <= 0n) {
    throw new Error(`${sourceId}: pool has zero/negative reserves`);
  }
  const num = reserveQuote * pow10(baseDecimals, `${sourceId}.baseDecimals`) * WAD;
  const den = reserveBase * pow10(quoteDecimals, `${sourceId}.quoteDecimals`);
  const priceWad = num / den;
  if (priceWad <= 0n) throw new Error(`${sourceId}: computed spot price is zero`);
  if (priceWad > MAX_U128) throw new Error(`${sourceId}: computed spot price exceeds uint128`);
  return priceWad;
}

/**
 * Optional DEX timestamp extraction. Many DEX APIs omit timestamps; when
 * absent we use the observation timestamp (fetched now). When present we
 * strictly validate and enforce freshness like any other source.
 */
function extractOptionalTimestampSec(obj: Record<string, unknown>, field: string): number | null {
  const keys = ['timestamp', 'ts', 'updatedAt', 'updated_at', 'fetched_at'];
  for (const k of keys) {
    if (obj[k] !== undefined) {
      const v = obj[k];
      if (typeof v === 'number' && Number.isInteger(v) && v >= 0) {
        return v > 1_000_000_000_000 ? Math.floor(v / 1000) : v;
      }
      if (typeof v === 'string' && /^\d+$/.test(v)) {
        const n = Number(v);
        if (!Number.isSafeInteger(n) || n < 0) throw new Error(`${field}: invalid timestamp`);
        return n > 1_000_000_000_000 ? Math.floor(n / 1000) : n;
      }
      throw new Error(`${field}: invalid timestamp field ${k}`);
    }
  }
  return null;
}

export interface StonFiSpotAdapterOptions extends CommonAdapterOptions {
  baseAsset: string;
  quoteAsset: string;
  baseDecimals: number;
  quoteDecimals: number;
  poolAddress?: string;
  /** When true, allow selecting stableswap/weighted_stableswap pools even when
   * `poolAddress` is not explicitly pinned. Defaults to false because reserve
   * ratios do not represent marginal price in stableswap pools. */
  allowStableSwap?: boolean;
  /** Alias for `allowStableSwap`. */
  allowStableswap?: boolean;
  baseUrl?: string;
  quoteCurrency?: QuoteCurrency;
}

function isStonFiStableSwapPool(pool: Record<string, unknown>): boolean {
  const looksStable = (s: string): boolean => {
    const v = s.trim().toLowerCase();
    return v.includes('stableswap') || v.includes('stable_swap');
  };
  for (const key of ['pool_type', 'poolType', 'type', 'kind']) {
    const v = pool[key];
    if (typeof v === 'string' && looksStable(v)) return true;
  }
  if (Array.isArray(pool.tags)) {
    for (const tag of pool.tags) {
      if (typeof tag !== 'string') continue;
      const t = tag.trim().toLowerCase();
      if (t.startsWith('pool:type:') && looksStable(t.slice('pool:type:'.length))) {
        return true;
      }
      if (looksStable(t)) return true;
    }
  }
  return false;
}

function parsePositiveDecimalScore(raw: unknown): bigint | null {
  const parse = (): bigint | null => {
    if (typeof raw === 'number') {
      if (!Number.isFinite(raw) || raw <= 0) return null;
      try {
        return parseDecimalToWad(raw, 'score');
      } catch {
        return null;
      }
    }
    if (typeof raw === 'string') {
      try {
        return parseDecimalToWad(raw, 'score');
      } catch {
        return null;
      }
    }
    return null;
  };
  const v = parse();
  // L4: bound lp_total_supply_usd score to uint128 (matches Rust sources.rs).
  return v !== null && v > 0n && v <= MAX_U128 ? v : null;
}

function parseStonFiReserveU128(raw: unknown): bigint | null {
  try {
    const v = parseUintString(raw, 'reserve');
    return v <= MAX_U128 ? v : null;
  } catch {
    return null;
  }
}

function hasValidStonFiReserves(pool: Record<string, unknown>): boolean {
  // Discard zero, overflow, or malformed reserve pools BEFORE deepest-pool selection.
  const r0 = parseStonFiReserveU128(pool.reserve0);
  const r1 = parseStonFiReserveU128(pool.reserve1);
  return r0 !== null && r1 !== null && r0 > 0n && r1 > 0n;
}

function matchesStonFiPairOrder(
  pool: Record<string, unknown>,
  baseAsset: string,
  quoteAsset: string
): boolean {
  const token0 = typeof pool.token0_address === 'string' ? pool.token0_address.trim() : '';
  const token1 = typeof pool.token1_address === 'string' ? pool.token1_address.trim() : '';
  return (
    (token0 === baseAsset && token1 === quoteAsset) ||
    (token1 === baseAsset && token0 === quoteAsset)
  );
}

function stonFiReserveDepthProduct(pool: Record<string, unknown>): bigint {
  const r0 = parseStonFiReserveU128(pool.reserve0);
  const r1 = parseStonFiReserveU128(pool.reserve1);
  if (r0 === null || r1 === null || r0 <= 0n || r1 <= 0n) return 0n;
  return r0 * r1;
}

function selectDeepestStonFiPool(
  candidates: Record<string, unknown>[]
): Record<string, unknown> {
  if (candidates.length <= 1) return candidates[0];
  let anyUsdTvl = false;
  const scored = candidates.map((pool) => {
    const usdTvl = parsePositiveDecimalScore(pool.lp_total_supply_usd);
    if (usdTvl !== null) anyUsdTvl = true;
    return {
      pool,
      usdTvl,
      reserveDepth: stonFiReserveDepthProduct(pool),
    };
  });
  let best = scored[0];
  let bestScore: bigint;
  if (anyUsdTvl) {
    bestScore = best.usdTvl ?? 0n;
    for (const s of scored.slice(1)) {
      const score = s.usdTvl ?? 0n;
      if (score > bestScore) {
        best = s;
        bestScore = score;
      }
    }
  } else {
    bestScore = best.reserveDepth;
    for (const s of scored.slice(1)) {
      if (s.reserveDepth > bestScore) {
        best = s;
        bestScore = s.reserveDepth;
      }
    }
  }
  return best.pool;
}

export function createStonFiSpotAdapter(
  opts: StonFiSpotAdapterOptions
): PriceSourceAdapter {
  const sourceId = opts.sourceId ?? 'stonfi';
  const baseUrl = (opts.baseUrl ?? 'https://api.ston.fi').replace(/\/+$/, '');
  const baseAsset = opts.baseAsset.trim();
  const quoteAsset = opts.quoteAsset.trim();
  if (!baseAsset || !quoteAsset || baseAsset === quoteAsset) {
    throw new Error('STON.fi adapter requires two distinct asset addresses');
  }
  pow10(opts.baseDecimals, 'baseDecimals');
  pow10(opts.quoteDecimals, 'quoteDecimals');
  normalizeBounds(opts);
  const pinnedPool = opts.poolAddress !== undefined;
  const allowStableSwap = opts.allowStableSwap === true || opts.allowStableswap === true;
  const quoteCurrency = normalizeQuoteCurrency(opts.quoteCurrency);

  return {
    sourceId,
    quoteCurrency,
    async fetchQuote(): Promise<PriceQuote> {
      const url =
        `${baseUrl}/v1/pools/by_market/` +
        `${encodeURIComponent(baseAsset)}/${encodeURIComponent(quoteAsset)}`;
      const json = await fetchJson(url, opts);
      if (!isRecord(json) || !Array.isArray(json.pool_list)) {
        throw new Error(`${sourceId}: missing pool_list`);
      }
      const matchingCandidates = json.pool_list.filter(
        (e): e is Record<string, unknown> =>
          isRecord(e) &&
          e.is_locked !== true &&
          e.deprecated !== true &&
          (opts.poolAddress === undefined || e.address === opts.poolAddress) &&
          (pinnedPool || allowStableSwap || !isStonFiStableSwapPool(e))
      );
      // Discard zero, overflow, malformed reserve, or mismatched token-pair pools
      // BEFORE deepest-pool selection (pinned pools still validate directly below).
      const candidates = pinnedPool
        ? matchingCandidates
        : matchingCandidates.filter(
            (p) => matchesStonFiPairOrder(p, baseAsset, quoteAsset) && hasValidStonFiReserves(p)
          );
      if (candidates.length === 0) {
        if (!pinnedPool) {
          const pairMatched = matchingCandidates.filter((p) =>
            matchesStonFiPairOrder(p, baseAsset, quoteAsset)
          );
          if (
            pairMatched.length > 0 &&
            pairMatched.every((p) => {
              const r0 = parseStonFiReserveU128(p.reserve0);
              const r1 = parseStonFiReserveU128(p.reserve1);
              return r0 !== null && r1 !== null && (r0 === 0n || r1 === 0n);
            })
          ) {
            throw new Error(`${sourceId}: pool has zero/negative reserves`);
          }
        }
        throw new Error(`${sourceId}: no matching STON.fi pool`);
      }
      const pool = pinnedPool ? candidates[0] : selectDeepestStonFiPool(candidates);
      const token0 = typeof pool.token0_address === 'string' ? pool.token0_address.trim() : '';
      const token1 = typeof pool.token1_address === 'string' ? pool.token1_address.trim() : '';
      let baseIdx: 0 | 1;
      if (token0 === baseAsset && token1 === quoteAsset) baseIdx = 0;
      else if (token1 === baseAsset && token0 === quoteAsset) baseIdx = 1;
      else throw new Error(`${sourceId}: pool token order does not match configured pair`);

      const r0 = parseUintString(pool.reserve0, `${sourceId}.reserve0`);
      const r1 = parseUintString(pool.reserve1, `${sourceId}.reserve1`);
      if (r0 > MAX_U128) throw new Error(`${sourceId}: reserve0 exceeds uint128`);
      if (r1 > MAX_U128) throw new Error(`${sourceId}: reserve1 exceeds uint128`);
      const reserveBase = baseIdx === 0 ? r0 : r1;
      const reserveQuote = baseIdx === 0 ? r1 : r0;
      const priceWad = ratioToWad(
        reserveBase,
        reserveQuote,
        opts.baseDecimals,
        opts.quoteDecimals,
        sourceId
      );
      const embeddedTs =
        extractOptionalTimestampSec(pool, sourceId) ??
        extractOptionalTimestampSec(json, sourceId);
      const sampleTs = embeddedTs ?? resolveNow(opts);
      return finalizeQuote(sourceId, priceWad, 0n, sampleTs, opts);
    },
  };
}

export interface DeDustAssetRef {
  type: 'native' | 'jetton';
  address?: string;
}

export interface DeDustSpotAdapterOptions extends CommonAdapterOptions {
  baseAsset: DeDustAssetRef;
  quoteAsset: DeDustAssetRef;
  baseDecimals: number;
  quoteDecimals: number;
  poolAddress?: string;
  baseUrl?: string;
  quoteCurrency?: QuoteCurrency;
}

function assetMatches(asset: unknown, ref: DeDustAssetRef): boolean {
  if (!isRecord(asset)) return false;
  if (asset.type !== ref.type) return false;
  if (ref.type === 'native') return true;
  return (
    typeof asset.address === 'string' &&
    typeof ref.address === 'string' &&
    asset.address.trim() === ref.address.trim()
  );
}

export function createDeDustSpotAdapter(
  opts: DeDustSpotAdapterOptions
): PriceSourceAdapter {
  const sourceId = opts.sourceId ?? 'dedust';
  const baseUrl = (opts.baseUrl ?? 'https://api.dedust.io').replace(/\/+$/, '');
  pow10(opts.baseDecimals, 'baseDecimals');
  pow10(opts.quoteDecimals, 'quoteDecimals');
  if (opts.baseAsset.type === 'jetton' && !opts.baseAsset.address) {
    throw new Error('DeDust base jetton address is required');
  }
  if (opts.quoteAsset.type === 'jetton' && !opts.quoteAsset.address) {
    throw new Error('DeDust quote jetton address is required');
  }
  const quoteCurrency = normalizeQuoteCurrency(opts.quoteCurrency);
  normalizeBounds(opts);

  return {
    sourceId,
    quoteCurrency,
    async fetchQuote(): Promise<PriceQuote> {
      const url = `${baseUrl}/v2/pools`;
      const json = await fetchJson(url, {
        ...opts,
        maxResponseBytes: opts.maxResponseBytes ?? DEDUST_MAX_RESPONSE_BYTES,
      });
      if (!Array.isArray(json)) throw new Error(`${sourceId}: malformed pool array`);
      const pinnedPool = opts.poolAddress !== undefined;
      const matchingPools = json.filter((entry): entry is Record<string, unknown> => {
        if (!isRecord(entry)) return false;
        if (opts.poolAddress !== undefined && entry.address !== opts.poolAddress) return false;
        if (!Array.isArray(entry.assets) || entry.assets.length !== 2) return false;
        const baseIdx = entry.assets.findIndex((a) => assetMatches(a, opts.baseAsset));
        const quoteIdx = entry.assets.findIndex((a) => assetMatches(a, opts.quoteAsset));
        return baseIdx >= 0 && quoteIdx >= 0 && baseIdx !== quoteIdx;
      });
      let pool: Record<string, unknown> | undefined;
      if (pinnedPool) {
        pool = matchingPools[0];
      } else {
        let bestDepth = 0n;
        for (const entry of matchingPools) {
          if (!Array.isArray(entry.reserves) || entry.reserves.length !== 2) continue;
          const r0 = parseStonFiReserveU128(entry.reserves[0]);
          const r1 = parseStonFiReserveU128(entry.reserves[1]);
          if (r0 === null || r1 === null || r0 <= 0n || r1 <= 0n) continue;
          const depth = r0 * r1;
          if (depth > bestDepth) {
            bestDepth = depth;
            pool = entry;
          }
        }
      }
      if (!pool) throw new Error(`${sourceId}: no matching DeDust pool`);
      const assets = pool.assets as unknown[];
      const baseIdx = assets.findIndex((a) => assetMatches(a, opts.baseAsset));
      const quoteIdx = assets.findIndex((a) => assetMatches(a, opts.quoteAsset));
      if (baseIdx < 0 || quoteIdx < 0 || baseIdx === quoteIdx) {
        throw new Error(`${sourceId}: pool asset mismatch`);
      }
      if (!Array.isArray(pool.reserves) || pool.reserves.length !== 2) {
        throw new Error(`${sourceId}: malformed reserves`);
      }
      const reserveBase = parseUintString(pool.reserves[baseIdx], `${sourceId}.reserveBase`);
      const reserveQuote = parseUintString(pool.reserves[quoteIdx], `${sourceId}.reserveQuote`);
      if (reserveBase > MAX_U128) throw new Error(`${sourceId}: reserveBase exceeds uint128`);
      if (reserveQuote > MAX_U128) throw new Error(`${sourceId}: reserveQuote exceeds uint128`);
      const priceWad = ratioToWad(
        reserveBase,
        reserveQuote,
        opts.baseDecimals,
        opts.quoteDecimals,
        sourceId
      );
      const embeddedTs = extractOptionalTimestampSec(pool, sourceId);
      const sampleTs = embeddedTs ?? resolveNow(opts);
      return finalizeQuote(sourceId, priceWad, 0n, sampleTs, opts);
    },
  };
}

// ============================================================
// Tonstakers tsTON/TON exchange rate
// ============================================================

export interface TonstakersAdapterOptions extends CommonAdapterOptions {
  baseUrl?: string;
}

export function createTonstakersAdapter(
  opts: TonstakersAdapterOptions = {}
): PriceSourceAdapter {
  const sourceId = opts.sourceId ?? 'tonstakers';
  const baseUrl = (opts.baseUrl ?? 'https://api.tonstakers.com').replace(/\/+$/, '');
  normalizeBounds(opts);

  return {
    sourceId,
    quoteCurrency: 'USD',
    async fetchQuote(): Promise<PriceQuote> {
      const url = `${baseUrl}/cache/v1/blockchain/staking`;
      const json = await fetchJson(url, opts);
      if (!isRecord(json) || json.status !== 0) {
        throw new Error(`${sourceId}: non-zero Tonstakers status`);
      }
      if (!isRecord(json.data)) throw new Error(`${sourceId}: missing data`);
      const stakingData = json.data.staking_data;
      const fetchedAt = json.data.fetched_at;
      if (!isRecord(stakingData)) throw new Error(`${sourceId}: missing staking_data`);
      if (!isRecord(fetchedAt)) throw new Error(`${sourceId}: missing fetched_at`);
      const priceWad = parsePositiveDecimalToWad(
        stakingData.tsTONPrice,
        `${sourceId}.tsTONPrice`
      );
      const sampleTs = parseTimestampedNumberToSec(
        fetchedAt.staking_data,
        `${sourceId}.fetched_at.staking_data`
      );
      return finalizeQuote(sourceId, priceWad, 0n, sampleTs, opts);
    },
  };
}

// ============================================================
// Kraken public ticker
// ============================================================

export const DEFAULT_KRAKEN_BASE_URL = 'https://api.kraken.com';
export const DEFAULT_KRAKEN_USDT_PAIR = 'USDTUSD';
export const DEFAULT_COINBASE_BASE_URL = 'https://api.exchange.coinbase.com';
export const DEFAULT_COINBASE_USDT_PRODUCT_ID = 'USDT-USD';

export interface KrakenAdapterOptions extends CommonAdapterOptions {
  /** Kraken pair symbol (default `USDTUSD`). */
  pair?: string;
  baseUrl?: string;
}

function validateHttpsBaseUrl(raw: string, fieldName: string): string {
  const trimmed = raw.trim();
  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    throw new Error(`${fieldName}: invalid URL`);
  }
  if (parsed.protocol !== 'https:') {
    throw new Error(`${fieldName}: must use HTTPS`);
  }
  if (parsed.username || parsed.password) {
    throw new Error(`${fieldName}: must not contain embedded credentials`);
  }
  if (parsed.search || parsed.hash) {
    throw new Error(`${fieldName}: base URL must not contain a query string or fragment`);
  }
  return trimmed.replace(/\/+$/, '');
}

function validateKrakenBaseUrl(raw: string): string {
  return validateHttpsBaseUrl(raw, 'KRAKEN_BASE_URL');
}

function validateCoinbaseBaseUrl(raw: string): string {
  return validateHttpsBaseUrl(raw, 'COINBASE_BASE_URL');
}

/** Validates a Coinbase product id (`BASE-QUOTE`, e.g. `USDT-USD`). */
export function normalizeCoinbaseProductId(raw: string): string {
  const product = raw.trim().toUpperCase();
  if (!/^[A-Z0-9]{2,12}-[A-Z0-9]{2,12}$/.test(product)) {
    throw new Error('Invalid Coinbase productId (expected BASE-QUOTE, e.g. USDT-USD)');
  }
  return product;
}

/**
 * Strict UTC RFC3339 parser accepting `YYYY-MM-DDTHH:MM:SS(.fraction)?Z`
 * and returning Unix seconds.
 */
export function parseRfc3339UtcSec(raw: unknown, field: string): number {
  if (typeof raw !== 'string') {
    throw new Error(`${field}: expected RFC3339 UTC timestamp string`);
  }
  const s = raw.trim();
  const m = /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})(?:\.\d+)?Z$/.exec(s);
  if (!m) throw new Error(`${field}: malformed RFC3339 UTC timestamp`);
  const year = Number(m[1]);
  const month = Number(m[2]);
  const day = Number(m[3]);
  const hour = Number(m[4]);
  const minute = Number(m[5]);
  const second = Number(m[6]);
  if (
    year < 1970 ||
    month < 1 ||
    month > 12 ||
    hour > 23 ||
    minute > 59 ||
    second > 59
  ) {
    throw new Error(`${field}: malformed RFC3339 UTC timestamp`);
  }
  const leap = (year % 4 === 0 && year % 100 !== 0) || year % 400 === 0;
  const daysInMonth = [31, leap ? 29 : 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];
  if (day < 1 || day > daysInMonth[month - 1]) {
    throw new Error(`${field}: malformed RFC3339 UTC timestamp`);
  }
  const ms = Date.UTC(year, month - 1, day, hour, minute, second);
  const sec = Math.floor(ms / 1000);
  if (!Number.isFinite(sec) || sec < 0 || sec > MAX_U32) {
    throw new Error(`${field}: timestamp out of range`);
  }
  return sec;
}

export function createKrakenAdapter(opts: KrakenAdapterOptions = {}): PriceSourceAdapter {
  const sourceId = opts.sourceId ?? 'kraken';
  const pair = (opts.pair ?? DEFAULT_KRAKEN_USDT_PAIR).trim().toUpperCase();
  if (!/^[A-Z0-9]{4,24}$/.test(pair)) {
    throw new Error('Invalid Kraken pair');
  }
  const baseUrl = validateKrakenBaseUrl(opts.baseUrl ?? DEFAULT_KRAKEN_BASE_URL);
  normalizeBounds(opts);

  return {
    sourceId,
    quoteCurrency: 'USD',
    async fetchQuote(): Promise<PriceQuote> {
      const url = `${baseUrl}/0/public/Ticker?pair=${encodeURIComponent(pair)}`;
      const json = await fetchJson(url, opts);
      if (!isRecord(json)) throw new Error(`${sourceId}: malformed ticker payload`);
      if (!Array.isArray(json.error)) {
        throw new Error(`${sourceId}: missing or malformed error array`);
      }
      if (json.error.length > 0) {
        throw new Error(
          `${sourceId}: Kraken error ${json.error.map((e) => String(e)).join(', ')}`
        );
      }
      if (!isRecord(json.result) || Object.keys(json.result).length === 0) {
        throw new Error(`${sourceId}: empty ticker result`);
      }
      const resultKeys = Object.keys(json.result);
      const exactKey = resultKeys.find((k) => k.toUpperCase() === pair);
      const entryKey =
        exactKey ?? (resultKeys.length === 1 ? resultKeys[0] : undefined);
      if (entryKey === undefined) {
        throw new Error(`${sourceId}: ambiguous or missing Kraken ticker result`);
      }
      const ticker = json.result[entryKey];
      if (
        !isRecord(ticker) ||
        !Array.isArray(ticker.c) ||
        ticker.c.length === 0
      ) {
        throw new Error(`${sourceId}: missing c[0] close price`);
      }
      const priceWad = parsePositiveDecimalToWad(ticker.c[0], `${sourceId}.c[0]`);
      // Kraken's Ticker payload carries no timestamp; use the observation
      // clock (mirroring STON.fi / DeDust spot adapters).
      const sampleTs = resolveNow(opts);
      return finalizeQuote(sourceId, priceWad, 0n, sampleTs, opts);
    },
  };
}

// ============================================================
// Coinbase public Exchange Ticker (true-USD anchor for USDT/USD)
// ============================================================

export interface CoinbaseAdapterOptions extends CommonAdapterOptions {
  /** Coinbase product id (default `USDT-USD`). */
  productId?: string;
  baseUrl?: string;
}

export function createCoinbaseAdapter(
  opts: CoinbaseAdapterOptions = {}
): PriceSourceAdapter {
  const sourceId = opts.sourceId ?? 'coinbase';
  const productId = normalizeCoinbaseProductId(
    opts.productId ?? DEFAULT_COINBASE_USDT_PRODUCT_ID
  );
  const baseUrl = validateCoinbaseBaseUrl(opts.baseUrl ?? DEFAULT_COINBASE_BASE_URL);
  normalizeBounds(opts);

  return {
    sourceId,
    quoteCurrency: 'USD',
    async fetchQuote(): Promise<PriceQuote> {
      const url = `${baseUrl}/products/${productId}/ticker`;
      const json = await fetchJson(url, opts);
      if (!isRecord(json)) throw new Error(`${sourceId}: malformed ticker payload`);
      const priceWad = parsePositiveDecimalToWad(json.price, `${sourceId}.price`);
      const sampleTs =
        json.time !== undefined
          ? parseRfc3339UtcSec(json.time, `${sourceId}.time`)
          : resolveNow(opts);
      return finalizeQuote(sourceId, priceWad, 0n, sampleTs, opts);
    },
  };
}

// ============================================================
// Composed adapter + safe multi-source collection
// ============================================================

export interface ProductAdapterOptions {
  sourceId: string;
  first: PriceSourceAdapter;
  second: PriceSourceAdapter;
  nowTs?: number;
  nowFn?: () => number;
  maxAgeSec?: number;
  futureSkewSec?: number;
}

/**
 * Computes product of two oracle feeds in WAD, e.g. tsTON/TON × TON/USD = tsTON/USD.
 * Propagates relative uncertainty conservatively and takes the oldest sampleTs.
 */
export function createProductPriceAdapter(
  opts: ProductAdapterOptions
): PriceSourceAdapter {
  const { sourceId } = opts;
  const quoteCurrency: QuoteCurrency =
    opts.first.quoteCurrency === 'USDT' || opts.second.quoteCurrency === 'USDT'
      ? 'USDT'
      : opts.first.quoteCurrency === 'USDC' || opts.second.quoteCurrency === 'USDC'
        ? 'USDC'
        : 'USD';

  return {
    sourceId,
    quoteCurrency,
    async fetchQuote(): Promise<PriceQuote> {
      const [a, b] = await Promise.all([opts.first.fetchQuote(), opts.second.fetchQuote()]);
      const priceWad = muldiv(a.priceWad, b.priceWad, WAD);
      if (priceWad <= 0n || priceWad > MAX_U128) {
        throw new Error(`${sourceId}: product price out of range`);
      }
      const sigmaAB = muldiv(a.priceWad, b.sigmaWad, WAD);
      const sigmaBA = muldiv(a.sigmaWad, b.priceWad, WAD);
      let sigmaWad = sigmaAB + sigmaBA;
      if (sigmaWad > MAX_U128) sigmaWad = MAX_U128;
      const sampleTs = Math.min(a.sampleTs, b.sampleTs);
      return finalizeQuote(sourceId, priceWad, sigmaWad, sampleTs, {
        sourceId,
        nowTs: opts.nowTs,
        nowFn: opts.nowFn,
        maxAgeSec: opts.maxAgeSec,
        futureSkewSec: opts.futureSkewSec,
      });
    },
  };
}

export interface QuoteCollection {
  quotes: PriceQuote[];
  failures: Array<{ sourceId: string; error: string }>;
}

/**
 * Fetches all configured adapters in parallel. Individual failures are
 * captured (never thrown) so the aggregator can enforce minSources / quorum.
 */
export async function collectQuotes(
  adapters: PriceSourceAdapter[]
): Promise<QuoteCollection> {
  const settled = await Promise.allSettled(
    adapters.map(async (adapter) => ({
      sourceId: adapter.sourceId,
      quote: await adapter.fetchQuote(),
    }))
  );
  const quotes: PriceQuote[] = [];
  const failures: Array<{ sourceId: string; error: string }> = [];
  for (let i = 0; i < settled.length; i++) {
    const res = settled[i];
    const adapter = adapters[i];
    const sourceId = adapter?.sourceId ?? `source-${i}`;
    if (res.status === 'fulfilled') {
      // Preserve the adapter's declared sourceId even if returned quote differs.
      quotes.push({ ...res.value.quote, sourceId: res.value.sourceId });
    } else {
      failures.push({ sourceId, error: errMsg(res.reason) });
    }
  }
  return { quotes, failures };
}
