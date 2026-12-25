/**
 * Aegis TON-PQ — Live 3-source TON / tsTON / USDT prices & historical charts.
 *
 * Public, CORS-enabled, key-free endpoints:
 *   - TonAPI rates + rates/chart (TON, USDT, tsTON)
 *   - STON.fi v1 assets (TON, tsTON DEX prices)
 *   - DeFiLlama coins prices/chart (TON, tsTON current + chart fallback)
 *
 * Design:
 *   - Parallel source fetches via Promise.allSettled with per-request
 *     AbortController timeouts (default 5000 ms).
 *   - Exact median across valid finite positive readings per token.
 *   - USDT peg fallback (1.0) when no live USDT reading is available.
 *   - In-memory TTL cache (prices 25s, history 60s per market/timeframe) with
 *     in-flight deduplication for default fetch calls.
 *   - Token-level chart cache/in-flight dedupe (provider+token+timeframe) so
 *     concurrent markets share identical provider fetches.
 *   - Market 2 (tsTON/TON) fetches both legs from DeFiLlama first and falls
 *     back to both legs from TonAPI; ratio legs never mix providers.
 *   - Markets 0/1 (TON/USDT, tsTON/USDT) prefer DeFiLlama deterministically for
 *     multi-day windows (7d/30d/90d/1y and aliases) when it covers the window,
 *     so rate limits can never flip sparkline shape between providers; intraday
 *     (and 24h) stays TonAPI-first with DeFiLlama fallback.
 *   - Pure data module (Node-safe, no DOM dependencies, no API keys).
 */

import { canonicalizeTonAddress } from './walletAdapter';

export type LiveTokenSymbol = 'TON' | 'tsTON' | 'USDT';
export type WalletBalancesNetwork = 'mainnet' | 'testnet';
export type PriceTimeframe =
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

export interface WalletTokenBalances {
  address: string;
  ton: number;
  usdt: number;
  tston: number;
  source: 'tonapi';
  fetchedAtSec: number;
}

export interface LiveTokenPrice {
  symbol: LiveTokenSymbol;
  priceUsd: number;
  diff24hPct: number | null;
  diff7dPct: number | null;
  diff30dPct: number | null;
  sources: string[];
  updatedAtSec: number;
}

export interface LiveMarketPricesSnapshot {
  TON: LiveTokenPrice;
  tsTON: LiveTokenPrice;
  USDT: LiveTokenPrice;
  tstonPerTon: number;
  sourcesUsed: string[];
  fetchedAtSec: number;
}

export interface HistoricalPricePoint {
  timestampSec: number;
  price: number;
}

export interface LivePriceHistoryResult {
  points: HistoricalPricePoint[];
  source: string;
  timeframe: PriceTimeframe;
}

// ---------------------------------------------------------------------------
// Constants
// ---------------------------------------------------------------------------

const DEFAULT_TIMEOUT_MS = 5_000;
const MAX_TIMEOUT_MS = 120_000;
const MAX_RESPONSE_TEXT_LENGTH = 8_000_000;

const SNAPSHOT_TTL_MS = 25_000;
const HISTORY_TTL_MS = 60_000;
const TOKEN_CHART_TTL_MS = 60_000;
const WALLET_BALANCES_TTL_MS = 20_000;
const MAX_HISTORY_POINTS = 96;

const TON_MASTER = 'EQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAM9c';
const USDT_MASTER = 'EQCxE6mUtQJKFnGfaROTKOt1lZbDiiX1kCixRv7Nw2Id_sDs';
const TSTON_MASTER = 'EQC98_qAmNEptUtPc7W6xdHh_ZHrBUFpw5Ft_IzNU20QAJav';
const USDT_RAW_ADDRESS =
  '0:b113a994b5024a16719f69139328eb759596c38a25f59028b146fecdc3621dfe';
const TSTON_RAW_ADDRESS =
  '0:bdf3fa8098d129b54b4f73b5bac5d1e1fd91eb054169c3916dfc8ccd536d1000';
const TONAPI_MAINNET_BASE = 'https://tonapi.io';
const TONAPI_TESTNET_BASE = 'https://testnet.tonapi.io';
const WALLET_DEFAULT_DECIMALS = 9;
const USDT_FALLBACK_DECIMALS = 6;
const TSTON_FALLBACK_DECIMALS = 9;

const TONAPI_RATES_URL =
  `https://tonapi.io/v2/rates?tokens=ton,${USDT_MASTER},${TSTON_MASTER}&currencies=usd`;

const STONFI_TON_URL = `https://api.ston.fi/v1/assets/${TON_MASTER}`;
const STONFI_TSTON_URL = `https://api.ston.fi/v1/assets/${TSTON_MASTER}`;

const DEFILLAMA_TON_COIN = 'coingecko:the-open-network';
const DEFILLAMA_TSTON_COIN = `ton:${TSTON_MASTER}`;
const DEFILLAMA_CURRENT_URL =
  `https://coins.llama.fi/prices/current/${DEFILLAMA_TON_COIN},${DEFILLAMA_TSTON_COIN}`;

const SOURCE_TONAPI = 'tonapi';
const SOURCE_STONFI = 'stonfi';
const SOURCE_DEFILLAMA = 'defillama';
const SOURCE_PEG_FALLBACK = 'peg-fallback';

const SOURCE_ORDER: readonly string[] = [
  SOURCE_TONAPI,
  SOURCE_STONFI,
  SOURCE_DEFILLAMA,
  SOURCE_PEG_FALLBACK,
];

interface TimeframeSpec {
  durationSec: number;
  llamaSpan: number;
  llamaPeriod: string;
}

// Line-chart time windows (NOT candlestick bar widths): every key spans the
// intuitive wall-clock window users expect, with a provider-friendly sampling
// cadence covering the entire window from `now - durationSec` to `now`.
const TIMEFRAME_SPECS: Readonly<Record<PriceTimeframe, TimeframeSpec>> = {
  '1m': { durationSec: 3600, llamaSpan: 60, llamaPeriod: '1m' },
  '5m': { durationSec: 5 * 3600, llamaSpan: 60, llamaPeriod: '5m' },
  '15m': { durationSec: 16 * 3600, llamaSpan: 64, llamaPeriod: '15m' },
  '30m': { durationSec: 24 * 3600, llamaSpan: 48, llamaPeriod: '30m' },
  '1h': { durationSec: 3_600, llamaSpan: 60, llamaPeriod: '1m' },
  '4h': { durationSec: 4 * 3_600, llamaSpan: 48, llamaPeriod: '5m' },
  '24h': { durationSec: 86_400, llamaSpan: 48, llamaPeriod: '30m' },
  '1d': { durationSec: 86_400, llamaSpan: 48, llamaPeriod: '30m' },
  '7d': { durationSec: 7 * 86_400, llamaSpan: 56, llamaPeriod: '3h' },
  '1w': { durationSec: 7 * 86_400, llamaSpan: 56, llamaPeriod: '3h' },
  '30d': { durationSec: 30 * 86_400, llamaSpan: 60, llamaPeriod: '12h' },
  '1M': { durationSec: 30 * 86_400, llamaSpan: 60, llamaPeriod: '12h' },
  '90d': { durationSec: 90 * 86_400, llamaSpan: 90, llamaPeriod: '1d' },
  '1y': { durationSec: 365 * 86_400, llamaSpan: 73, llamaPeriod: '5d' },
};

// DeFiLlama covers these windows for both TON and tsTON (~98-99% span on
// live probes: 56/60/90/73 points), so a deterministic DeFiLlama-first policy
// removes TonAPI 429 provider flips. Short intraday windows stay TonAPI-first
// because DeFiLlama tsTON is empty/sparse there, and 24h tsTON was observed as
// sparse/variable (5-22 points, 65-92% span).
const DEFILLAMA_FIRST_USD_TIMEFRAMES: ReadonlySet<PriceTimeframe> = new Set<PriceTimeframe>([
  '7d',
  '1w',
  '30d',
  '1M',
  '90d',
  '1y',
]);
const PREFERRED_CHART_MIN_COVERAGE_RATIO = 0.75;

type ChartToken = 'TON' | 'tsTON';

interface TokenChartSpec {
  tonApiToken: string;
  defiLlamaCoin: string;
}

const CHART_TOKEN_SPECS: Readonly<Record<ChartToken, TokenChartSpec>> = {
  TON: { tonApiToken: 'ton', defiLlamaCoin: DEFILLAMA_TON_COIN },
  tsTON: { tonApiToken: TSTON_MASTER, defiLlamaCoin: DEFILLAMA_TSTON_COIN },
};

// ---------------------------------------------------------------------------
// Cache / in-flight state
// ---------------------------------------------------------------------------

interface CachedSnapshot {
  snapshot: LiveMarketPricesSnapshot;
  cachedAtMs: number;
}

interface CachedHistory {
  result: LivePriceHistoryResult;
  cachedAtMs: number;
}

interface TokenChartResult {
  points: HistoricalPricePoint[];
  source: string;
}

interface CachedTokenChart {
  result: TokenChartResult;
  cachedAtMs: number;
}

let snapshotCache: CachedSnapshot | null = null;
let snapshotInFlight: Promise<LiveMarketPricesSnapshot | null> | null = null;
const historyCache = new Map<string, CachedHistory>();
const historyInFlight = new Map<string, Promise<LivePriceHistoryResult | null>>();
const tokenChartCache = new Map<string, CachedTokenChart>();
const tokenChartInFlight = new Map<string, Promise<TokenChartResult | null>>();
interface CachedWalletBalances {
  balances: WalletTokenBalances;
  cachedAtMs: number;
}

const walletBalancesCache = new Map<string, CachedWalletBalances>();
const walletBalancesInFlight = new Map<string, Promise<WalletTokenBalances | null>>();
let cacheGeneration = 0;

// ---------------------------------------------------------------------------
// Parsing helpers
// ---------------------------------------------------------------------------

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function getField(obj: Record<string, unknown>, key: string): unknown {
  if (Object.prototype.hasOwnProperty.call(obj, key)) return obj[key];
  const lower = key.toLowerCase();
  for (const candidate of Object.keys(obj)) {
    if (candidate.toLowerCase() === lower) return obj[candidate];
  }
  return undefined;
}

function parsePositiveNumber(raw: unknown): number | null {
  let value: number;
  if (typeof raw === 'number') {
    value = raw;
  } else if (typeof raw === 'string') {
    const normalized = raw.trim().replace(/\u2212/g, '-');
    if (normalized.length === 0) return null;
    value = Number(normalized);
  } else {
    return null;
  }
  return Number.isFinite(value) && value > 0 ? value : null;
}

function parseSignedPercent(raw: unknown): number | null {
  if (typeof raw === 'number') {
    return Number.isFinite(raw) ? raw : null;
  }
  if (typeof raw !== 'string') return null;
  const normalized = raw
    .replace(/\u2212/g, '-')
    .replace(/[\u2012\u2013\u2014]/g, '-')
    .replace(/,/g, '.')
    .trim();
  if (normalized.length === 0) return null;
  if (!/^[+-]?(?:\d+(?:\.\d+)?|\.\d+)\s*%?$/.test(normalized)) return null;
  const value = Number.parseFloat(normalized);
  return Number.isFinite(value) ? value : null;
}

function parseTimestampSecValue(raw: unknown): number | null {
  let value: number;
  if (typeof raw === 'number') {
    value = raw;
  } else if (typeof raw === 'string' && raw.trim().length > 0) {
    value = Number(raw.trim());
  } else {
    return null;
  }
  if (!Number.isFinite(value) || value <= 0) return null;
  // Tolerate millisecond timestamps from chart providers; seconds timestamps
  // stay well below 1e12 until the year 33658 (matches tradeView history).
  if (value > 1e12) value = Math.floor(value / 1000);
  return value;
}

// ---------------------------------------------------------------------------
// TonAPI account / jetton balance parsers
// ---------------------------------------------------------------------------

function parseNonNegativeRawAmount(raw: unknown): bigint | null {
  if (typeof raw === 'bigint') return raw >= 0n ? raw : null;
  if (typeof raw === 'number') {
    if (!Number.isFinite(raw) || !Number.isInteger(raw) || raw < 0) return null;
    try {
      return BigInt(raw);
    } catch {
      return null;
    }
  }
  if (typeof raw === 'string') {
    const trimmed = raw.trim();
    if (trimmed.length === 0 || trimmed.length > 128 || !/^[0-9]+$/.test(trimmed)) {
      return null;
    }
    try {
      return BigInt(trimmed);
    } catch {
      return null;
    }
  }
  return null;
}

function rawAmountToUnits(raw: bigint, decimals: number): number | null {
  if (raw < 0n) return null;
  const dec =
    Number.isInteger(decimals) && decimals >= 0 && decimals <= 18
      ? decimals
      : WALLET_DEFAULT_DECIMALS;
  const scale = 10n ** BigInt(dec);
  const whole = raw / scale;
  const frac = raw % scale;
  const wholeNum = Number(whole);
  if (!Number.isFinite(wholeNum)) return null;
  const value = wholeNum + Number(frac) / 10 ** dec;
  if (!Number.isFinite(value) || value < 0) return null;
  return value;
}

function readJettonDecimals(jetton: Record<string, unknown>, fallback: number): number {
  const raw = getField(jetton, 'decimals');
  if (typeof raw === 'number') {
    if (Number.isFinite(raw) && Number.isInteger(raw) && raw >= 0 && raw <= 18) return raw;
    return fallback;
  }
  if (typeof raw === 'string' && /^[0-9]{1,2}$/.test(raw)) {
    const parsed = Number(raw);
    if (Number.isInteger(parsed) && parsed >= 0 && parsed <= 18) return parsed;
  }
  return fallback;
}

interface WalletJettonMasterMatcher {
  usdt: Set<string>;
  tston: Set<string>;
}

function normalizeJettonAddressKey(address: string): string {
  const trimmed = address.trim();
  if (!trimmed) return '';
  try {
    return canonicalizeTonAddress(trimmed).raw.toLowerCase();
  } catch {
    return trimmed.toLowerCase();
  }
}

function addJettonMaster(target: Set<string>, master: string | null | undefined): void {
  if (typeof master !== 'string') return;
  const key = normalizeJettonAddressKey(master);
  if (key) target.add(key);
}

function buildWalletJettonMasterMatcher(
  network: WalletBalancesNetwork,
  usdtMaster?: string | null,
  tstonMaster?: string | null
): WalletJettonMasterMatcher {
  const matcher: WalletJettonMasterMatcher = {
    usdt: new Set<string>(),
    tston: new Set<string>(),
  };
  // Built-in masters are Mainnet-only; Testnet jettons must come from the
  // caller / indexer market telemetry so Mainnet balances are never matched.
  if (network === 'mainnet') {
    addJettonMaster(matcher.usdt, USDT_RAW_ADDRESS);
    addJettonMaster(matcher.usdt, USDT_MASTER);
    addJettonMaster(matcher.tston, TSTON_RAW_ADDRESS);
    addJettonMaster(matcher.tston, TSTON_MASTER);
  }
  addJettonMaster(matcher.usdt, usdtMaster);
  addJettonMaster(matcher.tston, tstonMaster);
  return matcher;
}

function matchWalletJettonToken(
  address: string,
  matcher: WalletJettonMasterMatcher
): 'usdt' | 'tston' | null {
  const normalized = normalizeJettonAddressKey(address);
  if (!normalized) return null;
  if (matcher.usdt.has(normalized)) return 'usdt';
  if (matcher.tston.has(normalized)) return 'tston';
  return null;
}

function parseTonApiAccountTonBalance(json: unknown): number | null {
  if (!isRecord(json)) return null;
  const raw = parseNonNegativeRawAmount(getField(json, 'balance'));
  if (raw === null) return null;
  return rawAmountToUnits(raw, 9);
}

function parseTonApiJettonBalances(
  json: unknown,
  matcher: WalletJettonMasterMatcher
): { usdt: number; tston: number } | null {
  if (!isRecord(json)) return null;
  const rawBalances = getField(json, 'balances');
  if (!Array.isArray(rawBalances)) return null;
  let usdt = 0;
  let tston = 0;
  for (const entry of rawBalances) {
    if (!isRecord(entry)) continue;
    const jetton = getField(entry, 'jetton');
    if (!isRecord(jetton)) continue;
    const address = getField(jetton, 'address');
    if (typeof address !== 'string') continue;
    const token = matchWalletJettonToken(address, matcher);
    if (!token) continue;
    const raw = parseNonNegativeRawAmount(getField(entry, 'balance'));
    if (raw === null) continue;
    if (token === 'usdt') {
      const value = rawAmountToUnits(raw, readJettonDecimals(jetton, USDT_FALLBACK_DECIMALS));
      if (value !== null && Number.isFinite(usdt + value)) usdt += value;
    } else {
      const value = rawAmountToUnits(raw, readJettonDecimals(jetton, TSTON_FALLBACK_DECIMALS));
      if (value !== null && Number.isFinite(tston + value)) tston += value;
    }
  }
  return {
    usdt: Number.isFinite(usdt) && usdt >= 0 ? usdt : 0,
    tston: Number.isFinite(tston) && tston >= 0 ? tston : 0,
  };
}

// ---------------------------------------------------------------------------
// Current price source parsers
// ---------------------------------------------------------------------------

interface TonApiRateInfo {
  price: number | null;
  diff24h: number | null;
  diff7d: number | null;
  diff30d: number | null;
}

interface TonApiRatesParsed {
  TON: TonApiRateInfo;
  tsTON: TonApiRateInfo;
  USDT: TonApiRateInfo;
}

interface DefiLlamaCurrentParsed {
  TON: number | null;
  tsTON: number | null;
}

function emptyRateInfo(): TonApiRateInfo {
  return { price: null, diff24h: null, diff7d: null, diff30d: null };
}

function parseDiffField(entry: Record<string, unknown>, key: string): number | null {
  const raw = getField(entry, key);
  if (isRecord(raw)) {
    const usd = getField(raw, 'USD');
    return parseSignedPercent(usd);
  }
  return parseSignedPercent(raw);
}

function parseTonApiRateEntry(raw: unknown): TonApiRateInfo {
  if (!isRecord(raw)) return emptyRateInfo();
  const prices = getField(raw, 'prices');
  const price = isRecord(prices) ? parsePositiveNumber(getField(prices, 'USD')) : null;
  return {
    price,
    diff24h: parseDiffField(raw, 'diff_24h'),
    diff7d: parseDiffField(raw, 'diff_7d'),
    diff30d: parseDiffField(raw, 'diff_30d'),
  };
}

function parseTonApiRates(json: unknown): TonApiRatesParsed | null {
  if (!isRecord(json)) return null;
  const rates = getField(json, 'rates');
  if (!isRecord(rates)) return null;
  return {
    TON: parseTonApiRateEntry(getField(rates, 'TON')),
    tsTON: parseTonApiRateEntry(getField(rates, TSTON_MASTER)),
    USDT: parseTonApiRateEntry(getField(rates, USDT_MASTER)),
  };
}

function parseStonFiAssetPrice(json: unknown): number | null {
  if (!isRecord(json)) return null;
  const asset = getField(json, 'asset');
  if (!isRecord(asset)) return null;
  return parsePositiveNumber(getField(asset, 'dex_price_usd'));
}

function parseDefiLlamaCurrent(json: unknown): DefiLlamaCurrentParsed | null {
  if (!isRecord(json)) return null;
  const coins = getField(json, 'coins');
  if (!isRecord(coins)) return null;
  const readCoin = (coinKey: string): number | null => {
    const entry = getField(coins, coinKey);
    if (!isRecord(entry)) return null;
    return parsePositiveNumber(getField(entry, 'price'));
  };
  return {
    TON: readCoin(DEFILLAMA_TON_COIN),
    tsTON: readCoin(DEFILLAMA_TSTON_COIN),
  };
}

// ---------------------------------------------------------------------------
// Fetch helpers
// ---------------------------------------------------------------------------

function resolveFetchFn(fetchImpl?: typeof fetch): typeof fetch | null {
  if (typeof fetchImpl === 'function') return fetchImpl;
  const globalFetch = (globalThis as { fetch?: typeof fetch }).fetch;
  if (typeof globalFetch === 'function') return globalFetch.bind(globalThis);
  return null;
}

function resolveTimeoutMs(timeoutMs: number | undefined): number {
  if (typeof timeoutMs === 'number' && Number.isFinite(timeoutMs) && timeoutMs > 0) {
    return Math.min(timeoutMs, MAX_TIMEOUT_MS);
  }
  return DEFAULT_TIMEOUT_MS;
}

function readResponseJson(response: unknown): Promise<unknown> {
  if (!response || typeof response !== 'object') {
    return Promise.reject(new Error('Invalid fetch response'));
  }
  const res = response as {
    ok?: unknown;
    status?: unknown;
    json?: unknown;
    text?: unknown;
  };
  const ok =
    typeof res.ok === 'boolean'
      ? res.ok
      : typeof res.status === 'number'
        ? res.status >= 200 && res.status < 300
        : true;
  if (!ok) {
    const status = typeof res.status === 'number' ? res.status : 'error';
    return Promise.reject(new Error(`HTTP ${status}`));
  }
  if (typeof res.json === 'function') {
    return Promise.resolve()
      .then(() => (res.json as () => Promise<unknown>).call(response))
      .then((data) => data as unknown);
  }
  if (typeof res.text === 'function') {
    return Promise.resolve()
      .then(() => (res.text as () => Promise<unknown>).call(response))
      .then((text) => {
        if (typeof text !== 'string') throw new Error('Invalid response text');
        if (text.length > MAX_RESPONSE_TEXT_LENGTH) throw new Error('Response too large');
        return JSON.parse(text) as unknown;
      });
  }
  return Promise.reject(new Error('Invalid response body'));
}

async function fetchJsonWithTimeout(
  url: string,
  timeoutMs: number,
  fetchImpl?: typeof fetch
): Promise<unknown> {
  const fetchFn = resolveFetchFn(fetchImpl);
  if (!fetchFn) throw new Error('fetch is unavailable in this runtime');

  const controller = typeof AbortController === 'function' ? new AbortController() : null;
  let timer: ReturnType<typeof setTimeout> | undefined;

  const timeoutPromise = new Promise<never>((_, reject) => {
    timer = setTimeout(() => {
      if (controller) {
        try {
          controller.abort();
        } catch {
          // Ignore abort failures.
        }
      }
      reject(new Error(`Request timed out after ${timeoutMs}ms`));
    }, timeoutMs);
  });

  const requestPromise = (async () => {
    const init: RequestInit = {
      method: 'GET',
      headers: { Accept: 'application/json' },
    };
    if (controller) init.signal = controller.signal;
    const response = await fetchFn(url, init);
    return readResponseJson(response);
  })();

  try {
    return await Promise.race([requestPromise, timeoutPromise]);
  } finally {
    if (timer !== undefined) clearTimeout(timer);
  }
}

// ---------------------------------------------------------------------------
// Current prices aggregation
// ---------------------------------------------------------------------------

interface PriceCandidate {
  source: string;
  price: number;
}

function computeMedian(candidates: readonly PriceCandidate[]): {
  price: number;
  sources: string[];
} | null {
  const valid = candidates.filter(
    (candidate) => Number.isFinite(candidate.price) && candidate.price > 0
  );
  if (valid.length === 0) return null;

  const prices = valid.map((candidate) => candidate.price).sort((a, b) => a - b);
  const middle = Math.floor(prices.length / 2);
  const median =
    prices.length % 2 === 1
      ? prices[middle]
      : (prices[middle - 1] + prices[middle]) / 2;
  if (!Number.isFinite(median) || median <= 0) return null;

  const sources: string[] = [];
  for (const candidate of valid) {
    if (!sources.includes(candidate.source)) sources.push(candidate.source);
  }
  return { price: median, sources };
}

function orderedSourcesUsed(sources: readonly string[]): string[] {
  const unique = Array.from(new Set(sources));
  const ordered = SOURCE_ORDER.filter((source) => unique.includes(source));
  for (const source of unique) {
    if (!ordered.includes(source)) ordered.push(source);
  }
  return ordered;
}

async function performFetchLiveMarketPrices(options?: {
  timeoutMs?: number;
  forceRefresh?: boolean;
  fetchImpl?: typeof fetch;
}): Promise<LiveMarketPricesSnapshot | null> {
  const timeoutMs = resolveTimeoutMs(options?.timeoutMs);
  const fetchImpl = options?.fetchImpl;

  const results = await Promise.allSettled([
    fetchJsonWithTimeout(TONAPI_RATES_URL, timeoutMs, fetchImpl).then(parseTonApiRates),
    fetchJsonWithTimeout(STONFI_TON_URL, timeoutMs, fetchImpl).then(parseStonFiAssetPrice),
    fetchJsonWithTimeout(STONFI_TSTON_URL, timeoutMs, fetchImpl).then(parseStonFiAssetPrice),
    fetchJsonWithTimeout(DEFILLAMA_CURRENT_URL, timeoutMs, fetchImpl).then(parseDefiLlamaCurrent),
  ]);

  const [tonApiRes, stonTonRes, stonTstonRes, llamaRes] = results;

  const tonCandidates: PriceCandidate[] = [];
  const tstonCandidates: PriceCandidate[] = [];
  const usdtCandidates: PriceCandidate[] = [];

  let tonInfo: TonApiRateInfo = emptyRateInfo();
  let tstonInfo: TonApiRateInfo = emptyRateInfo();
  let usdtInfo: TonApiRateInfo = emptyRateInfo();

  if (tonApiRes.status === 'fulfilled' && tonApiRes.value) {
    const parsed = tonApiRes.value;
    tonInfo = parsed.TON;
    tstonInfo = parsed.tsTON;
    usdtInfo = parsed.USDT;
    if (parsed.TON.price !== null) {
      tonCandidates.push({ source: SOURCE_TONAPI, price: parsed.TON.price });
    }
    if (parsed.tsTON.price !== null) {
      tstonCandidates.push({ source: SOURCE_TONAPI, price: parsed.tsTON.price });
    }
    if (parsed.USDT.price !== null) {
      usdtCandidates.push({ source: SOURCE_TONAPI, price: parsed.USDT.price });
    }
  }

  if (stonTonRes.status === 'fulfilled' && stonTonRes.value !== null) {
    tonCandidates.push({ source: SOURCE_STONFI, price: stonTonRes.value });
  }
  if (stonTstonRes.status === 'fulfilled' && stonTstonRes.value !== null) {
    tstonCandidates.push({ source: SOURCE_STONFI, price: stonTstonRes.value });
  }

  if (llamaRes.status === 'fulfilled' && llamaRes.value) {
    const parsed = llamaRes.value;
    if (parsed.TON !== null) {
      tonCandidates.push({ source: SOURCE_DEFILLAMA, price: parsed.TON });
    }
    if (parsed.tsTON !== null) {
      tstonCandidates.push({ source: SOURCE_DEFILLAMA, price: parsed.tsTON });
    }
  }

  const tonMedian = computeMedian(tonCandidates);
  const tstonMedian = computeMedian(tstonCandidates);
  const usdtMedian = computeMedian(usdtCandidates);

  // Both legs are required for a coherent snapshot (including tstonPerTon).
  if (!tonMedian || !tstonMedian) return null;

  const tstonPerTon = tstonMedian.price / tonMedian.price;
  if (!Number.isFinite(tstonPerTon) || tstonPerTon <= 0) return null;

  const nowSec = Math.floor(Date.now() / 1000);

  const tonPrice: LiveTokenPrice = {
    symbol: 'TON',
    priceUsd: tonMedian.price,
    diff24hPct: tonInfo.diff24h,
    diff7dPct: tonInfo.diff7d,
    diff30dPct: tonInfo.diff30d,
    sources: tonMedian.sources,
    updatedAtSec: nowSec,
  };

  const tstonPrice: LiveTokenPrice = {
    symbol: 'tsTON',
    priceUsd: tstonMedian.price,
    diff24hPct: tstonInfo.diff24h,
    diff7dPct: tstonInfo.diff7d,
    diff30dPct: tstonInfo.diff30d,
    sources: tstonMedian.sources,
    updatedAtSec: nowSec,
  };

  let usdtPrice: LiveTokenPrice;
  if (usdtMedian) {
    usdtPrice = {
      symbol: 'USDT',
      priceUsd: usdtMedian.price,
      diff24hPct: usdtInfo.diff24h,
      diff7dPct: usdtInfo.diff7d,
      diff30dPct: usdtInfo.diff30d,
      sources: usdtMedian.sources,
      updatedAtSec: nowSec,
    };
  } else {
    usdtPrice = {
      symbol: 'USDT',
      priceUsd: 1.0,
      diff24hPct: null,
      diff7dPct: null,
      diff30dPct: null,
      sources: [SOURCE_PEG_FALLBACK],
      updatedAtSec: nowSec,
    };
  }

  const sourcesUsed = orderedSourcesUsed([
    ...tonPrice.sources,
    ...tstonPrice.sources,
    ...usdtPrice.sources,
  ]);

  return {
    TON: tonPrice,
    tsTON: tstonPrice,
    USDT: usdtPrice,
    tstonPerTon,
    sourcesUsed,
    fetchedAtSec: nowSec,
  };
}

// ---------------------------------------------------------------------------
// Historical chart helpers
// ---------------------------------------------------------------------------

function normalizePoints(points: readonly HistoricalPricePoint[]): HistoricalPricePoint[] {
  const sorted = points
    .filter(
      (point) =>
        Number.isFinite(point.timestampSec) &&
        point.timestampSec > 0 &&
        Number.isFinite(point.price) &&
        point.price > 0
    )
    .map((point) => ({ timestampSec: point.timestampSec, price: point.price }))
    .sort((a, b) => a.timestampSec - b.timestampSec);
  // Deduplicate equal provider timestamps (keep the last reading for that
  // second) so charts never receive duplicate x values.
  const deduped: HistoricalPricePoint[] = [];
  for (const point of sorted) {
    const last = deduped[deduped.length - 1];
    if (last && last.timestampSec === point.timestampSec) {
      deduped[deduped.length - 1] = point;
    } else {
      deduped.push(point);
    }
  }
  return deduped;
}

function parseTonApiChart(json: unknown): HistoricalPricePoint[] {
  if (!isRecord(json)) return [];
  const rawPoints = getField(json, 'points');
  if (!Array.isArray(rawPoints)) return [];
  const points: HistoricalPricePoint[] = [];
  for (const rawPoint of rawPoints) {
    if (!Array.isArray(rawPoint) || rawPoint.length < 2) continue;
    const tuple = rawPoint as unknown[];
    const timestampSec = parseTimestampSecValue(tuple[0]);
    const price = parsePositiveNumber(tuple[1]);
    if (timestampSec !== null && price !== null) {
      points.push({ timestampSec, price });
    }
  }
  return normalizePoints(points);
}

function parseDefiLlamaChart(json: unknown, coinKey: string): HistoricalPricePoint[] {
  if (!isRecord(json)) return [];
  const coins = getField(json, 'coins');
  if (!isRecord(coins)) return [];
  const coinEntry = getField(coins, coinKey);
  if (!isRecord(coinEntry)) return [];
  const rawPrices = getField(coinEntry, 'prices');
  if (!Array.isArray(rawPrices)) return [];
  const points: HistoricalPricePoint[] = [];
  for (const rawPoint of rawPrices) {
    if (!isRecord(rawPoint)) continue;
    const timestampSec = parseTimestampSecValue(getField(rawPoint, 'timestamp'));
    const price = parsePositiveNumber(getField(rawPoint, 'price'));
    if (timestampSec !== null && price !== null) {
      points.push({ timestampSec, price });
    }
  }
  return normalizePoints(points);
}

function buildTonApiChartUrl(
  token: string,
  startSec: number,
  endSec: number
): string {
  return (
    `https://tonapi.io/v2/rates/chart?token=${token}` +
    `&currency=usd&start_date=${startSec}&end_date=${endSec}`
  );
}

function buildDefiLlamaChartUrl(
  coinKey: string,
  startSec: number,
  span: number,
  period: string
): string {
  const coinPath = encodeURIComponent(coinKey).replace(/%3A/gi, ':');
  return (
    `https://coins.llama.fi/chart/${coinPath}` +
    `?start=${startSec}&span=${span}&period=${period}`
  );
}

type ChartProvider = 'tonapi' | 'defillama';

interface TokenChartFetchOptions {
  timeoutMs: number;
  forceRefresh: boolean;
  fetchImpl?: typeof fetch;
}

function tokenChartCacheKey(
  provider: ChartProvider,
  token: ChartToken,
  timeframe: PriceTimeframe
): string {
  return `${provider}:${token}:${timeframe}`;
}

async function performTokenChartProviderFetch(
  provider: ChartProvider,
  token: ChartToken,
  spec: TimeframeSpec,
  startSec: number,
  endSec: number,
  timeoutMs: number,
  fetchImpl?: typeof fetch
): Promise<TokenChartResult | null> {
  const chartSpec = CHART_TOKEN_SPECS[token];
  try {
    if (provider === 'defillama') {
      const json = await fetchJsonWithTimeout(
        buildDefiLlamaChartUrl(
          chartSpec.defiLlamaCoin,
          startSec,
          spec.llamaSpan,
          spec.llamaPeriod
        ),
        timeoutMs,
        fetchImpl
      );
      const points = parseDefiLlamaChart(json, chartSpec.defiLlamaCoin);
      if (points.length > 0) {
        return { points, source: SOURCE_DEFILLAMA };
      }
      return null;
    }

    const json = await fetchJsonWithTimeout(
      buildTonApiChartUrl(chartSpec.tonApiToken, startSec, endSec),
      timeoutMs,
      fetchImpl
    );
    const points = parseTonApiChart(json);
    if (points.length > 0) {
      return { points, source: SOURCE_TONAPI };
    }
  } catch {
    // Provider failed; caller decides whether to retry or fall back.
  }
  return null;
}

async function fetchTokenChartForProvider(
  provider: ChartProvider,
  token: ChartToken,
  timeframe: PriceTimeframe,
  spec: TimeframeSpec,
  startSec: number,
  endSec: number,
  options: TokenChartFetchOptions
): Promise<TokenChartResult | null> {
  const key = tokenChartCacheKey(provider, token, timeframe);
  if (!options.forceRefresh) {
    const cached = tokenChartCache.get(key);
    if (cached) {
      const ageMs = Date.now() - cached.cachedAtMs;
      if (Number.isFinite(ageMs) && ageMs < TOKEN_CHART_TTL_MS) {
        return cached.result;
      }
      tokenChartCache.delete(key);
    }
    const existing = tokenChartInFlight.get(key);
    if (existing) return existing;
  }

  const generation = cacheGeneration;
  const task = (async (): Promise<TokenChartResult | null> => {
    try {
      const result = await performTokenChartProviderFetch(
        provider,
        token,
        spec,
        startSec,
        endSec,
        options.timeoutMs,
        options.fetchImpl
      );
      if (result && generation === cacheGeneration) {
        tokenChartCache.set(key, { result, cachedAtMs: Date.now() });
      }
      return result;
    } catch {
      return null;
    }
  })();

  if (!options.forceRefresh) {
    tokenChartInFlight.set(key, task);
    const clearInFlight = () => {
      if (tokenChartInFlight.get(key) === task) tokenChartInFlight.delete(key);
    };
    task.then(clearInFlight, clearInFlight);
  }

  return task;
}

async function fetchTokenChartWithRetry(
  provider: ChartProvider,
  token: ChartToken,
  timeframe: PriceTimeframe,
  spec: TimeframeSpec,
  startSec: number,
  endSec: number,
  options: TokenChartFetchOptions
): Promise<TokenChartResult | null> {
  const first = await fetchTokenChartForProvider(
    provider,
    token,
    timeframe,
    spec,
    startSec,
    endSec,
    options
  );
  if (first) return first;
  // One retry keeps a transient 429/network blip from flipping the chart to
  // the fallback provider on the next render/reload.
  return fetchTokenChartForProvider(
    provider,
    token,
    timeframe,
    spec,
    startSec,
    endSec,
    options
  );
}

function hasMinimumChartPoints(
  chart: TokenChartResult | null,
  minPoints: number
): chart is TokenChartResult {
  return chart !== null && chart.points.length >= minPoints;
}

function maxChartTailLagSec(spec: TimeframeSpec): number {
  // DeFiLlama chart sampling cadence and tail lag scale with the window:
  // long windows may trail by hours (1y 36h, 90d 18h, 30d/1M 12h, 7d/1w 6h);
  // intraday/24h windows must stay within two buckets or one hour.
  if (spec.durationSec >= 365 * 86_400) return 36 * 3_600;
  if (spec.durationSec >= 90 * 86_400) return 18 * 3_600;
  if (spec.durationSec >= 30 * 86_400) return 12 * 3_600;
  if (spec.durationSec >= 7 * 86_400) return 6 * 3_600;
  const cadenceSec = spec.durationSec / Math.max(1, spec.llamaSpan);
  return Math.min(3_600, Math.max(2 * cadenceSec, 300));
}

function hasSufficientChartCoverage(
  chart: TokenChartResult | null,
  spec: TimeframeSpec,
  endSec: number
): chart is TokenChartResult {
  if (!chart || chart.points.length < 2) return false;
  const first = chart.points[0].timestampSec;
  const last = chart.points[chart.points.length - 1].timestampSec;
  if (!Number.isFinite(first) || !Number.isFinite(last)) return false;
  if (last - first < spec.durationSec * PREFERRED_CHART_MIN_COVERAGE_RATIO) return false;
  if (Number.isFinite(endSec)) {
    const maxLagSec = maxChartTailLagSec(spec);
    if (endSec - last > maxLagSec) return false;
  }
  return true;
}

async function fetchTokenUsdChartForMarket(
  token: ChartToken,
  timeframe: PriceTimeframe,
  spec: TimeframeSpec,
  startSec: number,
  endSec: number,
  options: TokenChartFetchOptions
): Promise<TokenChartResult | null> {
  // Multi-day windows (markets 0/1): DeFiLlama has stable full-window coverage
  // for both TON and tsTON, so prefer it deterministically to avoid shape
  // flips when TonAPI rate-limits. Fall back to TonAPI when coverage or tail
  // recency is short; if TonAPI also 429s keep the best >=2-point DeFiLlama
  // series so charts never go blank.
  if (DEFILLAMA_FIRST_USD_TIMEFRAMES.has(timeframe)) {
    const defiLlama = await fetchTokenChartWithRetry(
      'defillama',
      token,
      timeframe,
      spec,
      startSec,
      endSec,
      options
    );
    if (hasSufficientChartCoverage(defiLlama, spec, endSec)) return defiLlama;
    const tonApi = await fetchTokenChartWithRetry(
      'tonapi',
      token,
      timeframe,
      spec,
      startSec,
      endSec,
      options
    );
    if (hasMinimumChartPoints(tonApi, 2)) return tonApi;
    if (hasMinimumChartPoints(defiLlama, 2)) return defiLlama;
    return null;
  }

  // Intraday / 24h single-token charts: TonAPI has the densest coverage
  // (DeFiLlama tsTON is empty/sparse on short spans), so TonAPI stays primary
  // with one retry before DeFiLlama fallback. A degenerate 1-point fallback is
  // rejected instead of rendering a zero-span chart.
  const primary = await fetchTokenChartWithRetry(
    'tonapi',
    token,
    timeframe,
    spec,
    startSec,
    endSec,
    options
  );
  if (hasMinimumChartPoints(primary, 2)) return primary;
  const fallback = await fetchTokenChartForProvider(
    'defillama',
    token,
    timeframe,
    spec,
    startSec,
    endSec,
    options
  );
  if (hasMinimumChartPoints(fallback, 2)) return fallback;
  if (hasMinimumChartPoints(primary, 2)) return primary;
  return null;
}

async function fetchPairRatioChart(
  timeframe: PriceTimeframe,
  spec: TimeframeSpec,
  startSec: number,
  endSec: number,
  options: TokenChartFetchOptions
): Promise<TokenChartResult | null> {
  // Market 2 (tsTON/TON): prefer DeFiLlama's real market ratio over TonAPI's
  // staking-index staircase, always taking BOTH legs from the same provider.
  // Both legs must cover the window and end near `endSec`; otherwise try
  // TonAPI (with one retry), then keep the best >=2-point DeFiLlama ratio
  // series as a non-blank last resort.
  const periodSec = spec.durationSec / spec.llamaSpan;
  const [defiTston, defiTon] = await Promise.all([
    fetchTokenChartWithRetry('defillama', 'tsTON', timeframe, spec, startSec, endSec, options),
    fetchTokenChartWithRetry('defillama', 'TON', timeframe, spec, startSec, endSec, options),
  ]);
  const defiLlamaLegsFresh =
    hasSufficientChartCoverage(defiTston, spec, endSec) &&
    hasSufficientChartCoverage(defiTon, spec, endSec);
  if (defiLlamaLegsFresh) {
    const points = buildRatioSeries(defiTston.points, defiTon.points, { periodSec });
    if (points.length >= 2) {
      return { points, source: SOURCE_DEFILLAMA };
    }
  }

  const [tonApiTston, tonApiTon] = await Promise.all([
    fetchTokenChartWithRetry('tonapi', 'tsTON', timeframe, spec, startSec, endSec, options),
    fetchTokenChartWithRetry('tonapi', 'TON', timeframe, spec, startSec, endSec, options),
  ]);
  if (hasMinimumChartPoints(tonApiTston, 1) && hasMinimumChartPoints(tonApiTon, 1)) {
    const points = buildRatioSeries(tonApiTston.points, tonApiTon.points, { periodSec });
    if (points.length >= 2) return { points, source: SOURCE_TONAPI };
  }

  if (hasMinimumChartPoints(defiTston, 1) && hasMinimumChartPoints(defiTon, 1)) {
    const points = buildRatioSeries(defiTston.points, defiTon.points, { periodSec });
    if (points.length >= 2) return { points, source: SOURCE_DEFILLAMA };
  }
  return null;
}

function interpolateDenominatorPrice(
  sortedPoints: readonly HistoricalPricePoint[],
  targetSec: number,
  maxGapSec: number
): number | null {
  const count = sortedPoints.length;
  if (count === 0) return null;
  const first = sortedPoints[0];
  const last = sortedPoints[count - 1];
  if (targetSec <= first.timestampSec) {
    const distance = first.timestampSec - targetSec;
    if (maxGapSec > 0 && distance >= maxGapSec) return null;
    return first.price;
  }
  if (targetSec >= last.timestampSec) {
    const distance = targetSec - last.timestampSec;
    if (maxGapSec > 0 && distance >= maxGapSec) return null;
    return last.price;
  }
  let low = 0;
  let high = count - 1;
  while (low < high) {
    const mid = (low + high) >> 1;
    if (sortedPoints[mid].timestampSec < targetSec) {
      low = mid + 1;
    } else {
      high = mid;
    }
  }
  const after = sortedPoints[low];
  const before = sortedPoints[low - 1];
  if (after.timestampSec === targetSec) return after.price;
  const bracketSpan = after.timestampSec - before.timestampSec;
  if (!(bracketSpan > 0) || !Number.isFinite(bracketSpan)) return null;
  if (maxGapSec > 0 && bracketSpan > maxGapSec) return null;
  const ratio = (targetSec - before.timestampSec) / bracketSpan;
  if (!Number.isFinite(ratio)) return null;
  const price = before.price + (after.price - before.price) * ratio;
  return Number.isFinite(price) && price > 0 ? price : null;
}

function estimateMedianChartSpacing(
  numeratorPoints: readonly HistoricalPricePoint[],
  denominatorPoints: readonly HistoricalPricePoint[]
): number | null {
  const gaps: number[] = [];
  for (const series of [numeratorPoints, denominatorPoints]) {
    for (let i = 1; i < series.length; i += 1) {
      const gap = series[i].timestampSec - series[i - 1].timestampSec;
      if (Number.isFinite(gap) && gap > 0) gaps.push(gap);
    }
  }
  if (gaps.length === 0) return null;
  gaps.sort((a, b) => a - b);
  // Lower median: robust to a single large provider hole while staying
  // anchored to the leg's real sampling cadence.
  return gaps[Math.floor((gaps.length - 1) / 2)] ?? null;
}

function buildRatioSeries(
  numeratorPoints: readonly HistoricalPricePoint[],
  denominatorPoints: readonly HistoricalPricePoint[],
  options?: { periodSec?: number }
): HistoricalPricePoint[] {
  const numerator = normalizePoints(numeratorPoints);
  const denominator = normalizePoints(denominatorPoints);
  if (numerator.length === 0 || denominator.length === 0) return [];
  const periodSec =
    typeof options?.periodSec === 'number' && Number.isFinite(options.periodSec) && options.periodSec > 0
      ? options.periodSec
      : 0;
  const medianSpacing = estimateMedianChartSpacing(numerator, denominator);
  // Reject nearest-leg alignments that are multiple sampling periods away
  // (e.g. a numerator tail beyond the denominator's coverage) so the ratio
  // series never silently carries stale endpoints.
  const maxGapSec = Math.max(
    medianSpacing !== null ? 3 * medianSpacing : 0,
    periodSec * 2
  );
  const points: HistoricalPricePoint[] = [];
  for (const numeratorPoint of numerator) {
    const denominatorPrice = interpolateDenominatorPrice(
      denominator,
      numeratorPoint.timestampSec,
      maxGapSec
    );
    if (denominatorPrice === null || !Number.isFinite(denominatorPrice) || denominatorPrice <= 0) {
      continue;
    }
    const ratio = numeratorPoint.price / denominatorPrice;
    if (!Number.isFinite(ratio) || ratio <= 0) continue;
    points.push({ timestampSec: numeratorPoint.timestampSec, price: ratio });
  }
  return normalizePoints(points);
}

function downsamplePoints(
  points: readonly HistoricalPricePoint[],
  maxPoints = MAX_HISTORY_POINTS
): HistoricalPricePoint[] {
  const total = points.length;
  if (total === 0 || maxPoints <= 0) return [];
  if (total <= maxPoints) return points.slice();
  if (maxPoints === 1) return [points[0]];

  const lastIndex = total - 1;
  const sampled: HistoricalPricePoint[] = [];
  let previousIndex = -1;
  for (let i = 0; i < maxPoints; i += 1) {
    let index = Math.round((i * lastIndex) / (maxPoints - 1));
    if (index <= previousIndex) index = previousIndex + 1;
    if (index > lastIndex) index = lastIndex;
    if (index !== previousIndex) {
      sampled.push(points[index]);
      previousIndex = index;
    }
  }
  if (sampled.length === 0) return [points[0], points[lastIndex]];
  return sampled;
}

async function performFetchLivePairPriceHistory(
  marketId: number,
  timeframe: PriceTimeframe,
  spec: TimeframeSpec,
  options?: {
    timeoutMs?: number;
    forceRefresh?: boolean;
    fetchImpl?: typeof fetch;
  }
): Promise<LivePriceHistoryResult | null> {
  const timeoutMs = resolveTimeoutMs(options?.timeoutMs);
  const fetchImpl = options?.fetchImpl;
  const forceRefresh = options?.forceRefresh === true;
  const nowSec = Math.floor(Date.now() / 1000);
  const endSec = nowSec;
  const startSec = nowSec - spec.durationSec;
  const chartOptions: TokenChartFetchOptions = { timeoutMs, forceRefresh, fetchImpl };

  let points: HistoricalPricePoint[] = [];
  let source = '';

  if (marketId === 0 || marketId === 1) {
    const token: ChartToken = marketId === 0 ? 'TON' : 'tsTON';
    const chart = await fetchTokenUsdChartForMarket(
      token,
      timeframe,
      spec,
      startSec,
      endSec,
      chartOptions
    );
    if (!chart) return null;
    points = chart.points;
    source = chart.source;
  } else {
    const ratioChart = await fetchPairRatioChart(
      timeframe,
      spec,
      startSec,
      endSec,
      chartOptions
    );
    if (!ratioChart) return null;
    points = ratioChart.points;
    source = ratioChart.source;
  }

  const normalized = normalizePoints(points);
  if (normalized.length === 0) return null;

  return {
    points: downsamplePoints(normalized, MAX_HISTORY_POINTS),
    source,
    timeframe,
  };
}

// ---------------------------------------------------------------------------
// Public cached API
// ---------------------------------------------------------------------------

export async function fetchLiveMarketPrices(options?: {
  timeoutMs?: number;
  forceRefresh?: boolean;
  fetchImpl?: typeof fetch;
}): Promise<LiveMarketPricesSnapshot | null> {
  const forceRefresh = options?.forceRefresh === true;

  if (!forceRefresh) {
    const cached = getCachedLivePrices();
    if (cached) return cached;
  }

  const useInFlightDedupe = !forceRefresh && options?.fetchImpl === undefined;
  if (useInFlightDedupe && snapshotInFlight) {
    return snapshotInFlight;
  }

  const generation = cacheGeneration;
  const task = (async (): Promise<LiveMarketPricesSnapshot | null> => {
    try {
      const snapshot = await performFetchLiveMarketPrices(options);
      if (snapshot && generation === cacheGeneration) {
        snapshotCache = { snapshot, cachedAtMs: Date.now() };
      }
      return snapshot;
    } catch {
      return null;
    }
  })();

  if (useInFlightDedupe) {
    snapshotInFlight = task;
    const clearInFlight = () => {
      if (snapshotInFlight === task) snapshotInFlight = null;
    };
    task.then(clearInFlight, clearInFlight);
  }

  return task;
}

export async function fetchLivePairPriceHistory(
  marketId: number,
  timeframe: PriceTimeframe,
  options?: {
    timeoutMs?: number;
    forceRefresh?: boolean;
    fetchImpl?: typeof fetch;
  }
): Promise<LivePriceHistoryResult | null> {
  if (marketId !== 0 && marketId !== 1 && marketId !== 2) return null;
  if (
    typeof timeframe !== 'string' ||
    !Object.prototype.hasOwnProperty.call(TIMEFRAME_SPECS, timeframe)
  ) {
    return null;
  }
  const spec = TIMEFRAME_SPECS[timeframe];
  if (!spec) return null;

  const key = `${marketId}:${timeframe}`;
  const forceRefresh = options?.forceRefresh === true;

  if (!forceRefresh) {
    const cached = historyCache.get(key);
    if (cached) {
      const ageMs = Date.now() - cached.cachedAtMs;
      if (Number.isFinite(ageMs) && ageMs < HISTORY_TTL_MS) {
        return cached.result;
      }
      historyCache.delete(key);
    }
  }

  const useInFlightDedupe = !forceRefresh && options?.fetchImpl === undefined;
  if (useInFlightDedupe) {
    const existing = historyInFlight.get(key);
    if (existing) return existing;
  }

  const generation = cacheGeneration;
  const task = (async (): Promise<LivePriceHistoryResult | null> => {
    try {
      const result = await performFetchLivePairPriceHistory(
        marketId,
        timeframe,
        spec,
        options
      );
      if (result && generation === cacheGeneration) {
        historyCache.set(key, { result, cachedAtMs: Date.now() });
      }
      return result;
    } catch {
      return null;
    }
  })();

  if (useInFlightDedupe) {
    historyInFlight.set(key, task);
    const clearInFlight = () => {
      if (historyInFlight.get(key) === task) historyInFlight.delete(key);
    };
    task.then(clearInFlight, clearInFlight);
  }

  return task;
}

export interface WalletJettonMasters {
  usdtMaster: string | null;
  tstonMaster: string | null;
}

/**
 * Extracts USDT / tsTON jetton master addresses from live indexer market
 * telemetry so Testnet wallet-balance lookups match the deployed jettons
 * instead of hardcoded Mainnet masters.
 */
export function resolveWalletJettonMasters(
  markets: ReadonlyArray<{
    colSymbol?: string | null;
    loanSymbol?: string | null;
    colJettonMaster?: string | null;
    loanJettonMaster?: string | null;
  }> | null | undefined
): WalletJettonMasters {
  let usdtMaster: string | null = null;
  let tstonMaster: string | null = null;
  for (const market of markets ?? []) {
    if (!market) continue;
    const colSymbol =
      typeof market.colSymbol === 'string' ? market.colSymbol.trim().toUpperCase() : '';
    const loanSymbol =
      typeof market.loanSymbol === 'string' ? market.loanSymbol.trim().toUpperCase() : '';
    if (
      usdtMaster === null &&
      loanSymbol === 'USDT' &&
      typeof market.loanJettonMaster === 'string' &&
      market.loanJettonMaster.trim().length > 0
    ) {
      usdtMaster = market.loanJettonMaster.trim();
    }
    if (
      tstonMaster === null &&
      colSymbol === 'TSTON' &&
      typeof market.colJettonMaster === 'string' &&
      market.colJettonMaster.trim().length > 0
    ) {
      tstonMaster = market.colJettonMaster.trim();
    }
  }
  return { usdtMaster, tstonMaster };
}

export async function fetchWalletTokenBalances(
  address: string,
  options?: {
    timeoutMs?: number;
    fetchImpl?: typeof fetch;
    forceRefresh?: boolean;
    network?: WalletBalancesNetwork;
    usdtMaster?: string | null;
    tstonMaster?: string | null;
  }
): Promise<WalletTokenBalances | null> {
  if (typeof address !== 'string') return null;
  const trimmed = address.trim();
  if (
    trimmed.length === 0 ||
    trimmed.length > 128 ||
    !/^[A-Za-z0-9:_-]+$/.test(trimmed)
  ) {
    return null;
  }

  const network: WalletBalancesNetwork = options?.network === 'testnet' ? 'testnet' : 'mainnet';
  const matcher = buildWalletJettonMasterMatcher(
    network,
    options?.usdtMaster,
    options?.tstonMaster
  );
  const key =
    `${network}|${Array.from(matcher.usdt).sort().join(',')}|` +
    `${Array.from(matcher.tston).sort().join(',')}|${trimmed}`;
  const forceRefresh = options?.forceRefresh === true;

  if (!forceRefresh) {
    const cached = walletBalancesCache.get(key);
    if (cached) {
      const ageMs = Date.now() - cached.cachedAtMs;
      if (Number.isFinite(ageMs) && ageMs >= 0 && ageMs < WALLET_BALANCES_TTL_MS) {
        return cached.balances;
      }
      walletBalancesCache.delete(key);
    }
  }

  const useInFlightDedupe = !forceRefresh && options?.fetchImpl === undefined;
  if (useInFlightDedupe) {
    const existing = walletBalancesInFlight.get(key);
    if (existing) return existing;
  }

  const generation = cacheGeneration;
  const task = (async (): Promise<WalletTokenBalances | null> => {
    try {
      const timeoutMs = resolveTimeoutMs(options?.timeoutMs);
      const encoded = encodeURIComponent(trimmed);
      const apiBase = network === 'testnet' ? TONAPI_TESTNET_BASE : TONAPI_MAINNET_BASE;
      const accountUrl = `${apiBase}/v2/accounts/${encoded}`;
      const jettonsUrl = `${apiBase}/v2/accounts/${encoded}/jettons`;

      const results = await Promise.allSettled([
        fetchJsonWithTimeout(accountUrl, timeoutMs, options?.fetchImpl),
        fetchJsonWithTimeout(jettonsUrl, timeoutMs, options?.fetchImpl),
      ]);

      const accountRes = results[0];
      const jettonsRes = results[1];
      if (accountRes.status !== 'fulfilled') return null;
      const ton = parseTonApiAccountTonBalance(accountRes.value);
      if (ton === null) return null;

      let usdt = 0;
      let tston = 0;
      if (jettonsRes.status === 'fulfilled') {
        const parsedJettons = parseTonApiJettonBalances(jettonsRes.value, matcher);
        if (parsedJettons !== null) {
          usdt = parsedJettons.usdt;
          tston = parsedJettons.tston;
        }
      }

      const balances: WalletTokenBalances = {
        address: trimmed,
        ton,
        usdt,
        tston,
        source: 'tonapi',
        fetchedAtSec: Math.floor(Date.now() / 1000),
      };

      if (generation === cacheGeneration) {
        walletBalancesCache.set(key, { balances, cachedAtMs: Date.now() });
      }
      return balances;
    } catch {
      return null;
    }
  })();

  if (useInFlightDedupe) {
    walletBalancesInFlight.set(key, task);
    const clearInFlight = () => {
      if (walletBalancesInFlight.get(key) === task) walletBalancesInFlight.delete(key);
    };
    task.then(clearInFlight, clearInFlight);
  }

  return task;
}

export function getCachedLivePrices(): LiveMarketPricesSnapshot | null {
  if (!snapshotCache) return null;
  const ageMs = Date.now() - snapshotCache.cachedAtMs;
  if (!Number.isFinite(ageMs) || ageMs >= SNAPSHOT_TTL_MS) {
    snapshotCache = null;
    return null;
  }
  return snapshotCache.snapshot;
}

export function clearLivePricesCache(): void {
  cacheGeneration += 1;
  snapshotCache = null;
  snapshotInFlight = null;
  historyCache.clear();
  historyInFlight.clear();
  tokenChartCache.clear();
  tokenChartInFlight.clear();
  walletBalancesCache.clear();
  walletBalancesInFlight.clear();
}
