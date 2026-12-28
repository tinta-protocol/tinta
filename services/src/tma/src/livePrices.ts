/**
 * Aegis TON-PQ — Live spot prices & unified self-hosted indexer OHLCV history.
 *
 * Current spot prices (CORS-enabled, key-free):
 *   - TonAPI rates (TON, USDT, tsTON, STON)
 *   - STON.fi v1 assets (TON, tsTON, STON DEX prices)
 *   - DeFiLlama coins prices/current (TON, tsTON current fallback)
 *   - TonAPI account/jetton balances (wallet balances)
 *
 * Historical charts (ONE source for Trade, Swap and Markets sparklines):
 *   - Self-hosted Tinta Indexer OHLCV `GET /api/v1/ohlcv/{market_id}?tf=...&limit=...`
 *     for canonical lending markets 0..2 and dedicated swap pool IDs 0..4.
 *     `price` is the candle close; OHLC + volume are carried through when present.
 *   - 5-minute TTL cache keyed by `(marketId, timeframe)` for lending markets
 *     and `swap:${pairId}:${timeframe}` for swap pairs + in-flight dedupe so
 *     Markets 7d sparklines are reused directly by Trade 7D without colliding
 *     with real multi-market IDs >= 3.
 *   - Pure data module (Node-safe, no DOM dependencies, no API keys).
 */

import { canonicalizeTonAddress } from './walletAdapter';

export type LiveTokenSymbol = 'TON' | 'tsTON' | 'USDT' | 'STON';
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
  /** Optional STON.fi jetton balance; omitted for legacy payloads with no STON jetton. */
  ston?: number | null;
  /** True when the TonAPI jetton lookup failed; jetton fields are unknown (not real zeros). */
  jettonsUnavailable?: boolean;
  source: 'indexer' | 'tonapi';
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
  /** Optional STON.fi STON USD price; omitted when the STON leg is unavailable. */
  stonUsd?: number;
  /** Optional STON token price entry (mirrors `stonUsd`). */
  STON?: LiveTokenPrice;
  tstonPerTon: number;
  sourcesUsed: string[];
  fetchedAtSec: number;
}

export interface HistoricalPricePoint {
  timestampSec: number;
  /** Candle close (or line value), always finite and positive. */
  price: number;
  open?: number;
  high?: number;
  low?: number;
  volumeUsd?: number;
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
const INDEXER_HISTORY_TTL_MS = 5 * 60_000;
const WALLET_BALANCES_TTL_MS = 20_000;

const TON_MASTER = 'EQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAM9c';
const USDT_MASTER = 'EQCxE6mUtQJKFnGfaROTKOt1lZbDiiX1kCixRv7Nw2Id_sDs';
const TSTON_MASTER = 'EQC98_qAmNEptUtPc7W6xdHh_ZHrBUFpw5Ft_IzNU20QAJav';
const STON_MASTER = 'EQA2kCVNwVsil2EM2mB0SkXytxCqQjS4mttjDpnXmwG9T6bO';
const USDT_RAW_ADDRESS =
  '0:b113a994b5024a16719f69139328eb759596c38a25f59028b146fecdc3621dfe';
const TSTON_RAW_ADDRESS =
  '0:bdf3fa8098d129b54b4f73b5bac5d1e1fd91eb054169c3916dfc8ccd536d1000';
const STON_RAW_ADDRESS =
  '0:3690254dc15b2297610cda60744a45f2b710aa4234b89adb630e99d79b01bd4f';
const TONAPI_MAINNET_BASE = 'https://tonapi.io';
const TONAPI_TESTNET_BASE = 'https://testnet.tonapi.io';
const WALLET_DEFAULT_DECIMALS = 9;
const USDT_FALLBACK_DECIMALS = 6;
const TSTON_FALLBACK_DECIMALS = 9;
const STON_FALLBACK_DECIMALS = 9;

const TONAPI_RATES_URL =
  `https://tonapi.io/v2/rates?tokens=ton,${USDT_MASTER},${TSTON_MASTER},${STON_MASTER}&currencies=usd`;

const STONFI_TON_URL = `https://api.ston.fi/v1/assets/${TON_MASTER}`;
const STONFI_TSTON_URL = `https://api.ston.fi/v1/assets/${TSTON_MASTER}`;
const STONFI_STON_URL = `https://api.ston.fi/v1/assets/${STON_MASTER}`;

const DEFILLAMA_TON_COIN = `ton:${TON_MASTER}`;
const DEFILLAMA_TSTON_COIN = `ton:${TSTON_MASTER}`;
const DEFILLAMA_CURRENT_URL =
  `https://coins.llama.fi/prices/current/${DEFILLAMA_TON_COIN},${DEFILLAMA_TSTON_COIN}`;

const SOURCE_TONAPI = 'tonapi';
const SOURCE_STONFI = 'stonfi';
const SOURCE_DEFILLAMA = 'defillama';
const SOURCE_PEG_FALLBACK = 'peg-fallback';
const SOURCE_INDEXER = 'indexer';

const SOURCE_ORDER: readonly string[] = [
  SOURCE_TONAPI,
  SOURCE_STONFI,
  SOURCE_DEFILLAMA,
  SOURCE_PEG_FALLBACK,
];

interface IndexerTimeframeSpec {
  tf: '1m' | '5m' | '15m' | '30m' | '1h' | '4h' | '1d';
  limit: number;
}

// Canonical lending markets 0..2 ONLY (so real multi-market IDs >= 3 never
// silently inherit STON/USDT or STON/GRAM swap pool history):
//   0 GRAM/USDT  -> pool 0
//   1 tsTON/USDT -> pool 1
//   2 tsTON/GRAM -> pool 2
const INDEXER_CANONICAL_MARKET_COUNT = 3;

// Dedicated self-hosted indexer swap pool IDs, namespaced separately from
// lending market IDs (`swap:${pairId}:${timeframe}`). `tsTON/STON` is a
// cross-rate pair derived from pool 2 / pool 4 with pool 1 / pool 3 fallback.
const INDEXER_SWAP_POOL_IDS: Readonly<Record<string, number>> = {
  'GRAM/USDT': 0,
  'tsTON/USDT': 1,
  'tsTON/GRAM': 2,
  'STON/USDT': 3,
  'STON/GRAM': 4,
};

const CROSS_SWAP_PAIR_ID = 'tsTON/STON';
const CROSS_PRIMARY_POOLS = { a: 2, b: 4 } as const;
const CROSS_FALLBACK_POOLS = { a: 1, b: 3 } as const;

const INDEXER_TIMEFRAME_SPECS: Readonly<Record<PriceTimeframe, IndexerTimeframeSpec>> = {
  '1m': { tf: '1m', limit: 60 },
  '5m': { tf: '5m', limit: 60 },
  '15m': { tf: '15m', limit: 64 },
  '30m': { tf: '30m', limit: 64 },
  '1h': { tf: '1m', limit: 60 },
  '4h': { tf: '5m', limit: 48 },
  '24h': { tf: '15m', limit: 96 },
  '1d': { tf: '15m', limit: 96 },
  '7d': { tf: '1h', limit: 168 },
  '1w': { tf: '1h', limit: 168 },
  '30d': { tf: '4h', limit: 180 },
  '1M': { tf: '4h', limit: 180 },
  '90d': { tf: '1d', limit: 90 },
  '1y': { tf: '1d', limit: 365 },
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

let snapshotCache: CachedSnapshot | null = null;
let snapshotInFlight: Promise<LiveMarketPricesSnapshot | null> | null = null;
const historyCache = new Map<string, CachedHistory>();
const historyInFlight = new Map<string, Promise<LivePriceHistoryResult | null>>();
const historyRequestSeq = new Map<string, number>();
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

function parseNonNegativeNumber(raw: unknown): number | null {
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
  return Number.isFinite(value) && value >= 0 ? value : null;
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
  ston: Set<string>;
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
  tstonMaster?: string | null,
  stonMaster?: string | null
): WalletJettonMasterMatcher {
  const matcher: WalletJettonMasterMatcher = {
    usdt: new Set<string>(),
    tston: new Set<string>(),
    ston: new Set<string>(),
  };
  // Built-in masters are Mainnet-only; Testnet jettons must come from the
  // caller / indexer market telemetry so Mainnet balances are never matched.
  if (network === 'mainnet') {
    addJettonMaster(matcher.usdt, USDT_RAW_ADDRESS);
    addJettonMaster(matcher.usdt, USDT_MASTER);
    addJettonMaster(matcher.tston, TSTON_RAW_ADDRESS);
    addJettonMaster(matcher.tston, TSTON_MASTER);
    addJettonMaster(matcher.ston, STON_RAW_ADDRESS);
    addJettonMaster(matcher.ston, STON_MASTER);
  }
  addJettonMaster(matcher.usdt, usdtMaster);
  addJettonMaster(matcher.tston, tstonMaster);
  addJettonMaster(matcher.ston, stonMaster);
  return matcher;
}

function matchWalletJettonToken(
  address: string,
  matcher: WalletJettonMasterMatcher
): 'usdt' | 'tston' | 'ston' | null {
  const normalized = normalizeJettonAddressKey(address);
  if (!normalized) return null;
  if (matcher.usdt.has(normalized)) return 'usdt';
  if (matcher.tston.has(normalized)) return 'tston';
  if (matcher.ston.has(normalized)) return 'ston';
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
): { usdt: number; tston: number; ston: number; hasSton: boolean } | null {
  if (!isRecord(json)) return null;
  const rawBalances = getField(json, 'balances');
  if (!Array.isArray(rawBalances)) return null;
  let usdt = 0;
  let tston = 0;
  let ston = 0;
  let hasSton = false;
  for (const entry of rawBalances) {
    if (!isRecord(entry)) continue;
    const jetton = getField(entry, 'jetton');
    if (!isRecord(jetton)) continue;
    const address = getField(jetton, 'address');
    if (typeof address !== 'string') continue;
    const token = matchWalletJettonToken(address, matcher);
    if (!token) continue;
    if (token === 'ston') hasSton = true;
    const raw = parseNonNegativeRawAmount(getField(entry, 'balance'));
    if (raw === null) continue;
    if (token === 'usdt') {
      const value = rawAmountToUnits(raw, readJettonDecimals(jetton, USDT_FALLBACK_DECIMALS));
      if (value !== null && Number.isFinite(usdt + value)) usdt += value;
    } else if (token === 'tston') {
      const value = rawAmountToUnits(raw, readJettonDecimals(jetton, TSTON_FALLBACK_DECIMALS));
      if (value !== null && Number.isFinite(tston + value)) tston += value;
    } else {
      const value = rawAmountToUnits(raw, readJettonDecimals(jetton, STON_FALLBACK_DECIMALS));
      if (value !== null && Number.isFinite(ston + value)) ston += value;
    }
  }
  return {
    usdt: Number.isFinite(usdt) && usdt >= 0 ? usdt : 0,
    tston: Number.isFinite(tston) && tston >= 0 ? tston : 0,
    ston: Number.isFinite(ston) && ston >= 0 ? ston : 0,
    hasSton,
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
  STON: TonApiRateInfo;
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
    STON: parseTonApiRateEntry(
      getField(rates, STON_MASTER) ?? getField(rates, STON_RAW_ADDRESS)
    ),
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
  fetchImpl?: typeof fetch,
  requireStatus200 = false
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
    if (requireStatus200 && response && typeof response === 'object') {
      const status = (response as { status?: unknown }).status;
      if (typeof status === 'number' && status !== 200) {
        throw new Error(`HTTP ${status}`);
      }
    }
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
  /** Opt-in STON.fi `/v1/assets/...` STON leg. Defaults on for ambient production fetches. */
  includeSton?: boolean;
}): Promise<LiveMarketPricesSnapshot | null> {
  const timeoutMs = resolveTimeoutMs(options?.timeoutMs);
  const fetchImpl = options?.fetchImpl;
  const includeSton =
    options?.includeSton === true ||
    (options?.includeSton === undefined && fetchImpl === undefined);

  const requests: Array<Promise<unknown>> = [
    fetchJsonWithTimeout(TONAPI_RATES_URL, timeoutMs, fetchImpl).then(parseTonApiRates),
    fetchJsonWithTimeout(STONFI_TON_URL, timeoutMs, fetchImpl).then(parseStonFiAssetPrice),
    fetchJsonWithTimeout(STONFI_TSTON_URL, timeoutMs, fetchImpl).then(parseStonFiAssetPrice),
    fetchJsonWithTimeout(DEFILLAMA_CURRENT_URL, timeoutMs, fetchImpl).then(parseDefiLlamaCurrent),
  ];
  if (includeSton) {
    requests.push(
      fetchJsonWithTimeout(STONFI_STON_URL, timeoutMs, fetchImpl).then(parseStonFiAssetPrice)
    );
  }
  const results = await Promise.allSettled(requests);

  const [tonApiRes, stonTonRes, stonTstonRes, llamaRes, stonStonRes] = results;

  const tonCandidates: PriceCandidate[] = [];
  const tstonCandidates: PriceCandidate[] = [];
  const usdtCandidates: PriceCandidate[] = [];
  const stonCandidates: PriceCandidate[] = [];

  let tonInfo: TonApiRateInfo = emptyRateInfo();
  let tstonInfo: TonApiRateInfo = emptyRateInfo();
  let usdtInfo: TonApiRateInfo = emptyRateInfo();
  let stonInfo: TonApiRateInfo = emptyRateInfo();

  if (tonApiRes.status === 'fulfilled' && tonApiRes.value) {
    const parsed = tonApiRes.value as TonApiRatesParsed;
    tonInfo = parsed.TON;
    tstonInfo = parsed.tsTON;
    usdtInfo = parsed.USDT;
    if (parsed.STON) {
      stonInfo = parsed.STON;
      if (parsed.STON.price !== null) {
        stonCandidates.push({ source: SOURCE_TONAPI, price: parsed.STON.price });
      }
    }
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
    tonCandidates.push({ source: SOURCE_STONFI, price: stonTonRes.value as number });
  }
  if (stonTstonRes.status === 'fulfilled' && stonTstonRes.value !== null) {
    tstonCandidates.push({ source: SOURCE_STONFI, price: stonTstonRes.value as number });
  }
  if (
    stonStonRes &&
    stonStonRes.status === 'fulfilled' &&
    stonStonRes.value !== null &&
    stonStonRes.value !== undefined
  ) {
    stonCandidates.push({ source: SOURCE_STONFI, price: stonStonRes.value as number });
  }

  if (llamaRes.status === 'fulfilled' && llamaRes.value) {
    const parsed = llamaRes.value as DefiLlamaCurrentParsed;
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
  const stonMedian = computeMedian(stonCandidates);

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

  const stonPrice: LiveTokenPrice | null = stonMedian
    ? {
        symbol: 'STON',
        priceUsd: stonMedian.price,
        diff24hPct: stonInfo.diff24h,
        diff7dPct: stonInfo.diff7d,
        diff30dPct: stonInfo.diff30d,
        sources: stonMedian.sources,
        updatedAtSec: nowSec,
      }
    : null;

  const sourcesUsed = orderedSourcesUsed([
    ...tonPrice.sources,
    ...tstonPrice.sources,
    ...usdtPrice.sources,
    ...(stonPrice ? stonPrice.sources : []),
  ]);

  return {
    TON: tonPrice,
    tsTON: tstonPrice,
    USDT: usdtPrice,
    ...(stonPrice
      ? { stonUsd: stonPrice.priceUsd, STON: stonPrice }
      : {}),
    tstonPerTon,
    sourcesUsed,
    fetchedAtSec: nowSec,
  };
}

/**
 * Best-effort STON.fi `/v1/assets/{STON}` USD price lookup. Returns `null` on
 * timeout, HTTP error, or malformed payload so callers can stay offline-safe.
 */
export async function fetchStonUsdPrice(options?: {
  timeoutMs?: number;
  fetchImpl?: typeof fetch;
}): Promise<number | null> {
  try {
    const json = await fetchJsonWithTimeout(
      STONFI_STON_URL,
      resolveTimeoutMs(options?.timeoutMs),
      options?.fetchImpl
    );
    return parseStonFiAssetPrice(json);
  } catch {
    return null;
  }
}

// ---------------------------------------------------------------------------
// Historical chart helpers — self-hosted Tinta Indexer OHLCV
// ---------------------------------------------------------------------------

function isFinitePositiveNumber(raw: unknown): raw is number {
  return typeof raw === 'number' && Number.isFinite(raw) && raw > 0;
}

function normalizePoints(points: readonly HistoricalPricePoint[]): HistoricalPricePoint[] {
  const sorted: HistoricalPricePoint[] = [];
  for (const point of points) {
    if (!point) continue;
    if (!Number.isFinite(point.timestampSec) || point.timestampSec <= 0) continue;
    if (!Number.isFinite(point.price) || point.price <= 0) continue;
    const normalized: HistoricalPricePoint = {
      timestampSec: point.timestampSec,
      price: point.price,
    };
    if (isFinitePositiveNumber(point.open)) normalized.open = point.open;
    if (isFinitePositiveNumber(point.high)) normalized.high = point.high;
    if (isFinitePositiveNumber(point.low)) normalized.low = point.low;
    if (
      typeof point.volumeUsd === 'number' &&
      Number.isFinite(point.volumeUsd) &&
      point.volumeUsd >= 0
    ) {
      normalized.volumeUsd = point.volumeUsd;
    }
    sorted.push(normalized);
  }
  sorted.sort((a, b) => a.timestampSec - b.timestampSec);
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

function parseIndexerOhlcv(json: unknown): HistoricalPricePoint[] {
  if (!isRecord(json)) return [];
  const rawPoints = getField(json, 'points');
  if (!Array.isArray(rawPoints)) return [];
  const points: HistoricalPricePoint[] = [];
  for (const rawPoint of rawPoints) {
    if (!isRecord(rawPoint)) continue;
    const timestampSec = parseTimestampSecValue(getField(rawPoint, 'timestampSec'));
    const close = parsePositiveNumber(getField(rawPoint, 'price'));
    if (timestampSec === null || close === null) continue;
    const open = parsePositiveNumber(getField(rawPoint, 'open'));
    const high = parsePositiveNumber(getField(rawPoint, 'high'));
    const low = parsePositiveNumber(getField(rawPoint, 'low'));
    const volumeUsd = parseNonNegativeNumber(getField(rawPoint, 'volumeUsd'));
    const point: HistoricalPricePoint = { timestampSec, price: close };
    if (open !== null) point.open = open;
    if (high !== null) point.high = high;
    if (low !== null) point.low = low;
    if (volumeUsd !== null) point.volumeUsd = volumeUsd;
    points.push(point);
  }
  return normalizePoints(points);
}

function getIndexerMarketPoolId(marketId: number): number | null {
  if (
    !Number.isInteger(marketId) ||
    marketId < 0 ||
    marketId >= INDEXER_CANONICAL_MARKET_COUNT
  ) {
    return null;
  }
  return marketId;
}

function getIndexerSwapPoolId(pairId: string): number | null {
  if (typeof pairId !== 'string') return null;
  const trimmed = pairId.trim();
  if (!Object.prototype.hasOwnProperty.call(INDEXER_SWAP_POOL_IDS, trimmed)) {
    return null;
  }
  return INDEXER_SWAP_POOL_IDS[trimmed] ?? null;
}

export function normalizeIndexerBaseUrl(raw: string | null | undefined): string {
  if (typeof raw !== 'string') return '';
  const trimmed = raw.trim();
  if (trimmed.length === 0) return '';
  return trimmed.replace(/\/+$/, '');
}

function buildIndexerOhlcvUrl(
  baseUrl: string | null | undefined,
  poolId: number,
  spec: IndexerTimeframeSpec
): string {
  const base = normalizeIndexerBaseUrl(baseUrl);
  return `${base}/api/v1/ohlcv/${poolId}?tf=${spec.tf}&limit=${spec.limit}`;
}

class CacheClearedError extends Error {
  constructor() {
    super('Live prices cache cleared');
    this.name = 'CacheClearedError';
  }
}

async function fetchIndexerHistoryJson(
  url: string,
  timeoutMs: number,
  generation: number,
  fetchImpl?: typeof fetch
): Promise<unknown> {
  if (generation !== cacheGeneration) {
    throw new CacheClearedError();
  }
  return fetchJsonWithTimeout(url, timeoutMs, fetchImpl);
}

async function performFetchPoolPriceHistory(
  poolId: number,
  baseUrl: string | null | undefined,
  timeframe: PriceTimeframe,
  spec: IndexerTimeframeSpec,
  generation: number,
  options?: {
    timeoutMs?: number;
    forceRefresh?: boolean;
    fetchImpl?: typeof fetch;
    throwOnError?: boolean;
  }
): Promise<LivePriceHistoryResult | null> {
  const timeoutMs = resolveTimeoutMs(options?.timeoutMs);
  try {
    const json = await fetchIndexerHistoryJson(
      buildIndexerOhlcvUrl(baseUrl, poolId, spec),
      timeoutMs,
      generation,
      options?.fetchImpl
    );
    const points = parseIndexerOhlcv(json);
    if (points.length === 0) return null;
    return {
      points,
      source: SOURCE_INDEXER,
      timeframe,
    };
  } catch (error) {
    if (options?.throwOnError && !(error instanceof CacheClearedError)) {
      throw error;
    }
    return null;
  }
}

// ---------------------------------------------------------------------------
// Public cached API
// ---------------------------------------------------------------------------

export async function fetchLiveMarketPrices(options?: {
  timeoutMs?: number;
  forceRefresh?: boolean;
  fetchImpl?: typeof fetch;
  includeSton?: boolean;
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

export interface FetchPriceHistoryOptions {
  timeoutMs?: number;
  forceRefresh?: boolean;
  fetchImpl?: typeof fetch;
  /** When true, real HTTP/timeout/network failures reject instead of resolving null. */
  throwOnError?: boolean;
  /** Indexer origin (normalized); omitted/empty means same-origin `/api/v1/...`. */
  indexerBaseUrl?: string | null;
}

async function fetchCachedPoolPriceHistory(
  key: string,
  poolId: number,
  timeframe: PriceTimeframe,
  spec: IndexerTimeframeSpec,
  options?: FetchPriceHistoryOptions
): Promise<LivePriceHistoryResult | null> {
  const forceRefresh = options?.forceRefresh === true;
  const throwOnError = options?.throwOnError === true;

  if (!forceRefresh) {
    const cached = historyCache.get(key);
    if (cached) {
      const ageMs = Date.now() - cached.cachedAtMs;
      if (Number.isFinite(ageMs) && ageMs < INDEXER_HISTORY_TTL_MS) {
        return cached.result;
      }
      historyCache.delete(key);
    }
  }

  const useInFlightDedupe = !forceRefresh && !throwOnError;
  if (useInFlightDedupe) {
    const existing = historyInFlight.get(key);
    if (existing) return existing;
  }

  const generation = cacheGeneration;
  const requestSeq = (historyRequestSeq.get(key) ?? 0) + 1;
  historyRequestSeq.set(key, requestSeq);
  const task = (async (): Promise<LivePriceHistoryResult | null> => {
    try {
      const result = await performFetchPoolPriceHistory(
        poolId,
        options?.indexerBaseUrl,
        timeframe,
        spec,
        generation,
        options
      );
      if (
        result &&
        generation === cacheGeneration &&
        historyRequestSeq.get(key) === requestSeq
      ) {
        historyCache.set(key, { result, cachedAtMs: Date.now() });
      }
      return result;
    } catch (error) {
      if (throwOnError && !(error instanceof CacheClearedError)) {
        throw error;
      }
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

export async function fetchLivePairPriceHistory(
  marketId: number,
  timeframe: PriceTimeframe,
  options?: FetchPriceHistoryOptions
): Promise<LivePriceHistoryResult | null> {
  const poolId = getIndexerMarketPoolId(marketId);
  if (poolId === null) return null;
  if (
    typeof timeframe !== 'string' ||
    !Object.prototype.hasOwnProperty.call(INDEXER_TIMEFRAME_SPECS, timeframe)
  ) {
    return null;
  }
  const spec = INDEXER_TIMEFRAME_SPECS[timeframe];
  if (!spec) return null;
  const baseKey = normalizeIndexerBaseUrl(options?.indexerBaseUrl);
  return fetchCachedPoolPriceHistory(
    `${baseKey}|${marketId}:${timeframe}`,
    poolId,
    timeframe,
    spec,
    options
  );
}

function crossRatePoints(
  legA: readonly HistoricalPricePoint[],
  legB: readonly HistoricalPricePoint[]
): HistoricalPricePoint[] {
  if (legA.length === 0 || legB.length === 0) return [];
  const sortedA = [...legA].sort((a, b) => a.timestampSec - b.timestampSec);
  const sortedB = [...legB].sort((a, b) => a.timestampSec - b.timestampSec);
  const firstA = sortedA[0];
  const firstB = sortedB[0];
  if (!firstA || !firstB) return [];
  const startSec = Math.max(firstA.timestampSec, firstB.timestampSec);
  const mapA = new Map<number, HistoricalPricePoint>();
  const mapB = new Map<number, HistoricalPricePoint>();
  const stamps = new Set<number>();
  for (const point of sortedA) {
    if (!point) continue;
    mapA.set(point.timestampSec, point);
    if (point.timestampSec >= startSec) stamps.add(point.timestampSec);
  }
  for (const point of sortedB) {
    if (!point) continue;
    mapB.set(point.timestampSec, point);
    if (point.timestampSec >= startSec) stamps.add(point.timestampSec);
  }
  let lastA: HistoricalPricePoint | null = null;
  let lastB: HistoricalPricePoint | null = null;
  for (const point of sortedA) {
    if (point.timestampSec <= startSec) lastA = point;
    else break;
  }
  for (const point of sortedB) {
    if (point.timestampSec <= startSec) lastB = point;
    else break;
  }
  if (!lastA) lastA = firstA;
  if (!lastB) lastB = firstB;
  const orderedStamps = Array.from(stamps).sort((a, b) => a - b);
  const result: HistoricalPricePoint[] = [];
  for (const timestampSec of orderedStamps) {
    const exactA = mapA.get(timestampSec);
    const exactB = mapB.get(timestampSec);
    if (exactA) lastA = exactA;
    if (exactB) lastB = exactB;
    if (!lastA || !lastB) continue;
    const aClose = lastA.price;
    const bClose = lastB.price;
    const aOpen = exactA ? exactA.open ?? aClose : aClose;
    const bOpen = exactB ? exactB.open ?? bClose : bClose;
    const aHigh = exactA ? exactA.high ?? Math.max(aOpen, aClose) : aClose;
    const bHigh = exactB ? exactB.high ?? Math.max(bOpen, bClose) : bClose;
    const aLow = exactA ? exactA.low ?? Math.min(aOpen, aClose) : aClose;
    const bLow = exactB ? exactB.low ?? Math.min(bOpen, bClose) : bClose;
    const open = aOpen / bOpen;
    const price = aClose / bClose;
    const high = Math.max(open, price, aHigh / bHigh);
    const low = Math.min(open, price, aLow / bLow);
    if (
      !Number.isFinite(open) ||
      !Number.isFinite(price) ||
      !Number.isFinite(high) ||
      !Number.isFinite(low) ||
      open <= 0 ||
      price <= 0 ||
      high <= 0 ||
      low <= 0
    ) {
      continue;
    }
    result.push({
      timestampSec,
      open,
      high,
      low,
      price,
      volumeUsd: 0,
    });
  }
  return result;
}

async function performFetchCrossSwapPriceHistory(
  timeframe: PriceTimeframe,
  spec: IndexerTimeframeSpec,
  generation: number,
  options?: FetchPriceHistoryOptions
): Promise<LivePriceHistoryResult | null> {
  const timeoutMs = resolveTimeoutMs(options?.timeoutMs);
  const fetchLeg = async (
    poolId: number
  ): Promise<{ points: HistoricalPricePoint[]; error: unknown }> => {
    try {
      const json = await fetchIndexerHistoryJson(
        buildIndexerOhlcvUrl(options?.indexerBaseUrl, poolId, spec),
        timeoutMs,
        generation,
        options?.fetchImpl
      );
      return { points: parseIndexerOhlcv(json), error: null };
    } catch (error) {
      if (error instanceof CacheClearedError) throw error;
      return { points: [], error };
    }
  };

  let firstError: unknown = null;
  const primary = await Promise.all([
    fetchLeg(CROSS_PRIMARY_POOLS.a),
    fetchLeg(CROSS_PRIMARY_POOLS.b),
  ]);
  for (const leg of primary) {
    if (leg.error !== null && firstError === null) firstError = leg.error;
  }
  let points = crossRatePoints(primary[0].points, primary[1].points);
  if (points.length < 2) {
    const fallback = await Promise.all([
      fetchLeg(CROSS_FALLBACK_POOLS.a),
      fetchLeg(CROSS_FALLBACK_POOLS.b),
    ]);
    for (const leg of fallback) {
      if (leg.error !== null && firstError === null) firstError = leg.error;
    }
    points = crossRatePoints(fallback[0].points, fallback[1].points);
  }
  if (points.length < 2) {
    if (options?.throwOnError && firstError !== null) throw firstError;
    return null;
  }
  return {
    points,
    source: SOURCE_INDEXER,
    timeframe,
  };
}

async function fetchCachedCrossSwapPriceHistory(
  timeframe: PriceTimeframe,
  spec: IndexerTimeframeSpec,
  options?: FetchPriceHistoryOptions
): Promise<LivePriceHistoryResult | null> {
  const baseKey = normalizeIndexerBaseUrl(options?.indexerBaseUrl);
  const key = `${baseKey}|swap:${CROSS_SWAP_PAIR_ID}:${timeframe}`;
  const forceRefresh = options?.forceRefresh === true;
  const throwOnError = options?.throwOnError === true;

  if (!forceRefresh) {
    const cached = historyCache.get(key);
    if (cached) {
      const ageMs = Date.now() - cached.cachedAtMs;
      if (Number.isFinite(ageMs) && ageMs < INDEXER_HISTORY_TTL_MS) {
        return cached.result;
      }
      historyCache.delete(key);
    }
  }

  const useInFlightDedupe = !forceRefresh && !throwOnError;
  if (useInFlightDedupe) {
    const existing = historyInFlight.get(key);
    if (existing) return existing;
  }

  const generation = cacheGeneration;
  const requestSeq = (historyRequestSeq.get(key) ?? 0) + 1;
  historyRequestSeq.set(key, requestSeq);
  const task = (async (): Promise<LivePriceHistoryResult | null> => {
    try {
      const result = await performFetchCrossSwapPriceHistory(
        timeframe,
        spec,
        generation,
        options
      );
      if (
        result &&
        generation === cacheGeneration &&
        historyRequestSeq.get(key) === requestSeq
      ) {
        historyCache.set(key, { result, cachedAtMs: Date.now() });
      }
      return result;
    } catch (error) {
      if (throwOnError && !(error instanceof CacheClearedError)) {
        throw error;
      }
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

/**
 * Fetches self-hosted indexer OHLCV history for a Swap pair ID (namespaced under
 * `swap:${pairId}:${timeframe}` so it never collides with canonical lending
 * market IDs). `tsTON/STON` is derived as a cross-rate from `tsTON/GRAM` and
 * `STON/GRAM` (with `tsTON/USDT` / `STON/USDT` fallback when sparse) and cached
 * under `swap:tsTON/STON:${timeframe}`.
 */
export async function fetchSwapPairPriceHistory(
  pairId: string,
  timeframe: PriceTimeframe,
  options?: FetchPriceHistoryOptions
): Promise<LivePriceHistoryResult | null> {
  if (
    typeof timeframe !== 'string' ||
    !Object.prototype.hasOwnProperty.call(INDEXER_TIMEFRAME_SPECS, timeframe)
  ) {
    return null;
  }
  const spec = INDEXER_TIMEFRAME_SPECS[timeframe];
  if (!spec) return null;
  if (typeof pairId !== 'string') return null;
  const trimmedPairId = pairId.trim();
  if (trimmedPairId === CROSS_SWAP_PAIR_ID) {
    return fetchCachedCrossSwapPriceHistory(timeframe, spec, options);
  }
  const poolId = getIndexerSwapPoolId(trimmedPairId);
  if (poolId === null) return null;
  const baseKey = normalizeIndexerBaseUrl(options?.indexerBaseUrl);
  return fetchCachedPoolPriceHistory(
    `${baseKey}|swap:${trimmedPairId}:${timeframe}`,
    poolId,
    timeframe,
    spec,
    options
  );
}

export interface WalletJettonMasters {
  usdtMaster: string | null;
  tstonMaster: string | null;
  /** Present only when a loaded market uses STON with a jetton master. */
  stonMaster?: string;
}

/**
 * Extracts USDT / tsTON / STON jetton master addresses from live indexer market
 * telemetry so Testnet wallet-balance lookups match the deployed jettons
 * instead of hardcoded Mainnet masters. `stonMaster` is omitted when no
 * loaded market uses STON so legacy `{ usdtMaster, tstonMaster }` payloads
 * stay byte-compatible.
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
  let stonMaster: string | null = null;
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
    if (
      stonMaster === null &&
      colSymbol === 'STON' &&
      typeof market.colJettonMaster === 'string' &&
      market.colJettonMaster.trim().length > 0
    ) {
      stonMaster = market.colJettonMaster.trim();
    }
    if (
      stonMaster === null &&
      loanSymbol === 'STON' &&
      typeof market.loanJettonMaster === 'string' &&
      market.loanJettonMaster.trim().length > 0
    ) {
      stonMaster = market.loanJettonMaster.trim();
    }
  }
  return stonMaster !== null
    ? { usdtMaster, tstonMaster, stonMaster }
    : { usdtMaster, tstonMaster };
}

function isFiniteNonNegativeNumber(raw: unknown): raw is number {
  return typeof raw === 'number' && Number.isFinite(raw) && raw >= 0;
}

function buildIndexerWalletBalancesUrl(
  indexerBase: string,
  encodedAddress: string,
  usdtMaster?: string | null,
  tstonMaster?: string | null,
  stonMaster?: string | null,
  forceRefresh = false
): string {
  const queryParts: string[] = [];
  const usdt = typeof usdtMaster === 'string' ? usdtMaster.trim() : '';
  const tston = typeof tstonMaster === 'string' ? tstonMaster.trim() : '';
  const ston = typeof stonMaster === 'string' ? stonMaster.trim() : '';
  if (usdt) queryParts.push(`usdtMaster=${encodeURIComponent(usdt)}`);
  if (tston) queryParts.push(`tstonMaster=${encodeURIComponent(tston)}`);
  if (ston) queryParts.push(`stonMaster=${encodeURIComponent(ston)}`);
  // `fresh=1` asks the indexer to bypass its short-lived wallet-balances
  // cache so an explicit wallet refresh never resolves stale balances.
  if (forceRefresh) queryParts.push('fresh=1');
  const query = queryParts.length > 0 ? `?${queryParts.join('&')}` : '';
  return `${indexerBase}/api/v1/wallet/${encodedAddress}/balances${query}`;
}

function parseIndexerWalletTokenBalances(
  json: unknown,
  address: string,
  expectedNetwork: WalletBalancesNetwork
): WalletTokenBalances | null {
  if (!isRecord(json)) return null;
  if (json.network !== expectedNetwork) return null;
  const ton = json.ton;
  const usdt = json.usdt;
  const tston = json.tston;
  if (
    !isFiniteNonNegativeNumber(ton) ||
    !isFiniteNonNegativeNumber(usdt) ||
    !isFiniteNonNegativeNumber(tston)
  ) {
    return null;
  }
  const fetchedAtSec = json.fetchedAtSec;
  if (!isFinitePositiveNumber(fetchedAtSec)) return null;

  let hasSton = false;
  let ston = 0;
  if (json.ston !== undefined && json.ston !== null) {
    if (!isFiniteNonNegativeNumber(json.ston)) return null;
    hasSton = true;
    ston = json.ston;
  }

  let jettonsUnavailable = false;
  if (json.jettonsUnavailable !== undefined) {
    if (typeof json.jettonsUnavailable !== 'boolean') return null;
    jettonsUnavailable = json.jettonsUnavailable;
  }

  const balances: WalletTokenBalances = {
    address,
    ton,
    usdt,
    tston,
    ...(jettonsUnavailable ? { jettonsUnavailable: true } : {}),
    source: 'indexer',
    fetchedAtSec,
  };
  if (hasSton) balances.ston = ston;
  return balances;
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
    stonMaster?: string | null;
    indexerBaseUrl?: string | null;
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
  const indexerBase = normalizeIndexerBaseUrl(options?.indexerBaseUrl);
  const matcher = buildWalletJettonMasterMatcher(
    network,
    options?.usdtMaster,
    options?.tstonMaster,
    options?.stonMaster
  );
  const key =
    `${indexerBase}|${network}|${Array.from(matcher.usdt).sort().join(',')}|` +
    `${Array.from(matcher.tston).sort().join(',')}|` +
    `${Array.from(matcher.ston).sort().join(',')}|${trimmed}`;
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
      // Single absolute deadline shared across the indexer attempt and the
      // TonAPI fallback so the total budget never doubles.
      const deadlineMs = Date.now() + timeoutMs;
      const encoded = encodeURIComponent(trimmed);

      if (indexerBase) {
        try {
          const indexerRemainingMs = Math.max(0, deadlineMs - Date.now());
          if (indexerRemainingMs > 0) {
            const indexerUrl = buildIndexerWalletBalancesUrl(
              indexerBase,
              encoded,
              options?.usdtMaster,
              options?.tstonMaster,
              options?.stonMaster,
              forceRefresh
            );
            const indexerJson = await fetchJsonWithTimeout(
              indexerUrl,
              indexerRemainingMs,
              options?.fetchImpl,
              true
            );
            const parsedIndexer = parseIndexerWalletTokenBalances(indexerJson, trimmed, network);
            if (parsedIndexer !== null) {
              if (generation === cacheGeneration) {
                walletBalancesCache.set(key, { balances: parsedIndexer, cachedAtMs: Date.now() });
              }
              return parsedIndexer;
            }
          }
        } catch {
          // Silently fall back to TonAPI on any indexer error or timeout.
        }
      }

      const tonApiRemainingMs = Math.max(0, deadlineMs - Date.now());
      if (tonApiRemainingMs <= 0) return null;

      const apiBase = network === 'testnet' ? TONAPI_TESTNET_BASE : TONAPI_MAINNET_BASE;
      const accountUrl = `${apiBase}/v2/accounts/${encoded}`;
      const jettonsUrl = `${apiBase}/v2/accounts/${encoded}/jettons`;

      const results = await Promise.allSettled([
        fetchJsonWithTimeout(accountUrl, tonApiRemainingMs, options?.fetchImpl),
        fetchJsonWithTimeout(jettonsUrl, tonApiRemainingMs, options?.fetchImpl),
      ]);

      const accountRes = results[0];
      const jettonsRes = results[1];
      if (accountRes.status !== 'fulfilled') return null;
      const ton = parseTonApiAccountTonBalance(accountRes.value);
      if (ton === null) return null;

      let usdt = 0;
      let tston = 0;
      let ston = 0;
      let hasSton = false;
      let jettonsUnavailable = false;
      if (jettonsRes.status === 'fulfilled') {
        const parsedJettons = parseTonApiJettonBalances(jettonsRes.value, matcher);
        if (parsedJettons !== null) {
          usdt = parsedJettons.usdt;
          tston = parsedJettons.tston;
          ston = parsedJettons.ston;
          hasSton = parsedJettons.hasSton;
        } else {
          jettonsUnavailable = true;
        }
      } else {
        jettonsUnavailable = true;
      }

      const balances: WalletTokenBalances = {
        address: trimmed,
        ton,
        usdt,
        tston,
        ...(jettonsUnavailable ? { jettonsUnavailable: true } : {}),
        source: 'tonapi',
        fetchedAtSec: Math.floor(Date.now() / 1000),
      };
      // Keep the legacy payload shape for wallets with no STON jetton entry;
      // populate `ston` only when a canonical STON master matched.
      if (hasSton) balances.ston = ston;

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
  historyRequestSeq.clear();
  walletBalancesCache.clear();
  walletBalancesInFlight.clear();
}
