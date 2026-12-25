/**
 * Aegis TON-PQ — Live spot prices & unified GeckoTerminal OHLCV chart history.
 *
 * Current spot prices (CORS-enabled, key-free):
 *   - TonAPI rates (TON, USDT, tsTON, STON)
 *   - STON.fi v1 assets (TON, tsTON, STON DEX prices)
 *   - DeFiLlama coins prices/current (TON, tsTON current fallback)
 *   - TonAPI account/jetton balances (wallet balances)
 *
 * Historical charts (ONE source for Trade, Swap and Markets sparklines):
 *   - GeckoTerminal STON.fi v2 OHLCV `/networks/ton/pools/{address}/ohlcv/...`
 *     for canonical lending markets 0..2 and dedicated swap pair pools.
 *     `price` is the candle close; OHLC + volume are carried through when present.
 *   - 5-minute TTL cache keyed by `(marketId, timeframe)` for lending markets
 *     and `swap:${pairId}:${timeframe}` for swap pairs + in-flight dedupe so
 *     Markets 7d sparklines are reused directly by Trade 7D without colliding
 *     with real multi-market IDs >= 3.
 *   - Serial 350ms-paced request queue with one 1200ms HTTP 429 retry for
 *     default browser fetches; bypassed when a custom `fetchImpl` is injected.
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
const GECKOTERMINAL_HISTORY_TTL_MS = 5 * 60_000;
const WALLET_BALANCES_TTL_MS = 20_000;
const GECKOTERMINAL_MIN_REQUEST_SPACING_MS = 350;
const GECKOTERMINAL_RETRY_DELAY_MS = 1_200;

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

const DEFILLAMA_TON_COIN = 'coingecko:the-open-network';
const DEFILLAMA_TSTON_COIN = `ton:${TSTON_MASTER}`;
const DEFILLAMA_CURRENT_URL =
  `https://coins.llama.fi/prices/current/${DEFILLAMA_TON_COIN},${DEFILLAMA_TSTON_COIN}`;

const SOURCE_TONAPI = 'tonapi';
const SOURCE_STONFI = 'stonfi';
const SOURCE_DEFILLAMA = 'defillama';
const SOURCE_PEG_FALLBACK = 'peg-fallback';
const SOURCE_GECKOTERMINAL = 'geckoterminal';

const SOURCE_ORDER: readonly string[] = [
  SOURCE_TONAPI,
  SOURCE_STONFI,
  SOURCE_DEFILLAMA,
  SOURCE_PEG_FALLBACK,
];

interface GeckoTerminalPoolSpec {
  /** STON.fi v2 pool address on TON mainnet. */
  address: string;
  /** `usd` for USD-quoted pairs, `token` for GRAM-quoted pairs. */
  currency: 'usd' | 'token';
  /** `quote`/`base` orientation verified live against GeckoTerminal meta+close. */
  token: 'base' | 'quote';
}

interface GeckoTerminalTimeframeSpec {
  resolution: 'minute' | 'hour' | 'day';
  aggregate: number;
  limit: number;
}

// Canonical lending markets 0..2 ONLY (so real multi-market IDs >= 3 never
// silently inherit STON/USDT or STON/GRAM swap pool history):
//   0 GRAM/USDT  -> USD price (pool base TON)        currency=usd&token=quote
//   1 tsTON/USDT -> USD price (pool base tsTON)      currency=usd&token=quote
//   2 tsTON/GRAM -> ratio in GRAM (pool TON/tsTON)   currency=token&token=base
const GECKOTERMINAL_MARKET_POOLS: readonly GeckoTerminalPoolSpec[] = [
  {
    address: 'EQCGScrZe1xbyWqWDvdI6mzP-GAcAWFv6ZXuaJOuSqemxku4',
    currency: 'usd',
    token: 'quote',
  },
  {
    address: 'EQAFtMZmka_ki1em2CeWcYKZiia5IHeHzs2c9ll4cmSAePdX',
    currency: 'usd',
    token: 'quote',
  },
  {
    address: 'EQBjiBVhFLQVCMS8mKMA3gS823m9Xeu9aXiZUYD4TP8GDvui',
    currency: 'token',
    token: 'base',
  },
];

// Dedicated STON.fi v2 swap pair pools, namespaced separately from lending
// market IDs (`swap:${pairId}:${timeframe}`). `tsTON/STON` has no direct pool
// and intentionally returns null.
const GECKOTERMINAL_SWAP_POOLS: Readonly<Record<string, GeckoTerminalPoolSpec>> = {
  'GRAM/USDT': GECKOTERMINAL_MARKET_POOLS[0]!,
  'tsTON/USDT': GECKOTERMINAL_MARKET_POOLS[1]!,
  'tsTON/GRAM': GECKOTERMINAL_MARKET_POOLS[2]!,
  'STON/USDT': {
    address: 'EQBbsMjyLRj-xJE4eqMbtgABvPq34TF_hwiAGEAUGUb5sNGO',
    currency: 'usd',
    token: 'quote',
  },
  'STON/GRAM': {
    address: 'EQDtZHOtVWaf9UIU6rmjLPNLTGxNLNogvK5xUZlMRgZwQ4Gt',
    currency: 'token',
    token: 'base',
  },
};

const GECKOTERMINAL_API_BASE = 'https://api.geckoterminal.com/api/v2';

const GECKOTERMINAL_TIMEFRAME_SPECS: Readonly<
  Record<PriceTimeframe, GeckoTerminalTimeframeSpec>
> = {
  '1m': { resolution: 'minute', aggregate: 1, limit: 60 },
  '5m': { resolution: 'minute', aggregate: 5, limit: 60 },
  '15m': { resolution: 'minute', aggregate: 15, limit: 64 },
  '30m': { resolution: 'minute', aggregate: 15, limit: 96 },
  '1h': { resolution: 'minute', aggregate: 1, limit: 60 },
  '4h': { resolution: 'minute', aggregate: 5, limit: 48 },
  '24h': { resolution: 'minute', aggregate: 15, limit: 96 },
  '1d': { resolution: 'minute', aggregate: 15, limit: 96 },
  '7d': { resolution: 'hour', aggregate: 1, limit: 168 },
  '1w': { resolution: 'hour', aggregate: 1, limit: 168 },
  '30d': { resolution: 'hour', aggregate: 4, limit: 180 },
  '1M': { resolution: 'hour', aggregate: 4, limit: 180 },
  '90d': { resolution: 'day', aggregate: 1, limit: 90 },
  '1y': { resolution: 'day', aggregate: 1, limit: 365 },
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
let geckoTerminalPacingTail: Promise<void> = Promise.resolve();
let geckoTerminalLastRequestAtMs = 0;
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
// Historical chart helpers — unified GeckoTerminal (STON.fi v2) OHLCV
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

function parseGeckoTerminalOhlcv(json: unknown): HistoricalPricePoint[] {
  if (!isRecord(json)) return [];
  const data = getField(json, 'data');
  if (!isRecord(data)) return [];
  const attributes = getField(data, 'attributes');
  if (!isRecord(attributes)) return [];
  const rawList = getField(attributes, 'ohlcv_list');
  if (!Array.isArray(rawList)) return [];
  const points: HistoricalPricePoint[] = [];
  for (const rawRow of rawList) {
    if (!Array.isArray(rawRow) || rawRow.length < 5) continue;
    const tuple = rawRow as unknown[];
    const timestampSec = parseTimestampSecValue(tuple[0]);
    const open = parsePositiveNumber(tuple[1]);
    const high = parsePositiveNumber(tuple[2]);
    const low = parsePositiveNumber(tuple[3]);
    const close = parsePositiveNumber(tuple[4]);
    const volumeUsd = tuple.length >= 6 ? parseNonNegativeNumber(tuple[5]) : null;
    if (timestampSec === null || close === null) continue;
    const point: HistoricalPricePoint = { timestampSec, price: close };
    if (open !== null) point.open = open;
    if (high !== null) point.high = high;
    if (low !== null) point.low = low;
    if (volumeUsd !== null) point.volumeUsd = volumeUsd;
    points.push(point);
  }
  return normalizePoints(points);
}

function getGeckoTerminalPoolSpec(marketId: number): GeckoTerminalPoolSpec | null {
  if (
    !Number.isInteger(marketId) ||
    marketId < 0 ||
    marketId >= GECKOTERMINAL_MARKET_POOLS.length
  ) {
    return null;
  }
  return GECKOTERMINAL_MARKET_POOLS[marketId] ?? null;
}

function getGeckoTerminalSwapPoolSpec(pairId: string): GeckoTerminalPoolSpec | null {
  if (typeof pairId !== 'string') return null;
  const trimmed = pairId.trim();
  if (!Object.prototype.hasOwnProperty.call(GECKOTERMINAL_SWAP_POOLS, trimmed)) {
    return null;
  }
  return GECKOTERMINAL_SWAP_POOLS[trimmed] ?? null;
}

function buildGeckoTerminalOhlcvUrl(
  pool: GeckoTerminalPoolSpec,
  spec: GeckoTerminalTimeframeSpec
): string {
  const address = encodeURIComponent(pool.address);
  return (
    `${GECKOTERMINAL_API_BASE}/networks/ton/pools/${address}/ohlcv/${spec.resolution}` +
    `?aggregate=${spec.aggregate}&limit=${spec.limit}` +
    `&currency=${pool.currency}&token=${pool.token}`
  );
}

function delayMs(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

class CacheClearedError extends Error {
  constructor() {
    super('Live prices cache cleared');
    this.name = 'CacheClearedError';
  }
}

function enqueueGeckoTerminalFetch<T>(
  task: () => Promise<T>,
  generation: number
): Promise<T> {
  const run = async (): Promise<T> => {
    if (generation !== cacheGeneration) {
      throw new CacheClearedError();
    }
    const now = Date.now();
    const waitMs = Math.max(
      0,
      geckoTerminalLastRequestAtMs + GECKOTERMINAL_MIN_REQUEST_SPACING_MS - now
    );
    if (waitMs > 0) await delayMs(waitMs);
    // Re-check immediately BEFORE calling fetch so queued requests are aborted
    // without touching the network if clearLivePricesCache() ran while waiting.
    if (generation !== cacheGeneration) {
      throw new CacheClearedError();
    }
    geckoTerminalLastRequestAtMs = Date.now();
    return task();
  };
  const result = geckoTerminalPacingTail.then(run, run);
  geckoTerminalPacingTail = result.then(
    () => undefined,
    () => undefined
  );
  return result;
}

function isHttp429Error(error: unknown): boolean {
  if (!error || typeof error !== 'object') return false;
  const status = (error as { status?: unknown }).status;
  if (status === 429) return true;
  const message = (error as { message?: unknown }).message;
  return typeof message === 'string' && /^HTTP 429\b/.test(message);
}

async function fetchGeckoTerminalJson(
  url: string,
  timeoutMs: number,
  generation: number,
  fetchImpl?: typeof fetch
): Promise<unknown> {
  // Default browser fetches are serialized through the pacing queue (350ms
  // minimum spacing) and back off 1200ms before retrying a single HTTP 429.
  // Injected test fetchers bypass pacing/backoff so Jest stays fast.
  const useDefaultPacing = fetchImpl === undefined;
  const maxAttempts = 2;
  let lastError: unknown;
  for (let attempt = 0; attempt < maxAttempts; attempt += 1) {
    if (generation !== cacheGeneration) {
      throw new CacheClearedError();
    }
    try {
      if (useDefaultPacing) {
        return await enqueueGeckoTerminalFetch(
          () => fetchJsonWithTimeout(url, timeoutMs),
          generation
        );
      }
      return await fetchJsonWithTimeout(url, timeoutMs, fetchImpl);
    } catch (error) {
      if (error instanceof CacheClearedError || generation !== cacheGeneration) {
        throw error;
      }
      lastError = error;
      if (attempt + 1 < maxAttempts && isHttp429Error(error)) {
        if (useDefaultPacing) await delayMs(GECKOTERMINAL_RETRY_DELAY_MS);
        continue;
      }
      throw error;
    }
  }
  throw lastError;
}

async function performFetchPoolPriceHistory(
  pool: GeckoTerminalPoolSpec,
  timeframe: PriceTimeframe,
  spec: GeckoTerminalTimeframeSpec,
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
    const json = await fetchGeckoTerminalJson(
      buildGeckoTerminalOhlcvUrl(pool, spec),
      timeoutMs,
      generation,
      options?.fetchImpl
    );
    const points = parseGeckoTerminalOhlcv(json);
    if (points.length === 0) return null;
    return {
      points,
      source: SOURCE_GECKOTERMINAL,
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
}

async function fetchCachedPoolPriceHistory(
  key: string,
  pool: GeckoTerminalPoolSpec,
  timeframe: PriceTimeframe,
  spec: GeckoTerminalTimeframeSpec,
  options?: FetchPriceHistoryOptions
): Promise<LivePriceHistoryResult | null> {
  const forceRefresh = options?.forceRefresh === true;
  const throwOnError = options?.throwOnError === true;

  if (!forceRefresh) {
    const cached = historyCache.get(key);
    if (cached) {
      const ageMs = Date.now() - cached.cachedAtMs;
      if (Number.isFinite(ageMs) && ageMs < GECKOTERMINAL_HISTORY_TTL_MS) {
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
        pool,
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
  const pool = getGeckoTerminalPoolSpec(marketId);
  if (!pool) return null;
  if (
    typeof timeframe !== 'string' ||
    !Object.prototype.hasOwnProperty.call(GECKOTERMINAL_TIMEFRAME_SPECS, timeframe)
  ) {
    return null;
  }
  const spec = GECKOTERMINAL_TIMEFRAME_SPECS[timeframe];
  if (!spec) return null;
  return fetchCachedPoolPriceHistory(`${marketId}:${timeframe}`, pool, timeframe, spec, options);
}

/**
 * Fetches STON.fi v2 OHLCV history for a Swap pair ID (namespaced under
 * `swap:${pairId}:${timeframe}` so it never collides with canonical lending
 * market IDs). Unsupported pairs such as `'tsTON/STON'` return `null` cleanly
 * even when `throwOnError: true`.
 */
export async function fetchSwapPairPriceHistory(
  pairId: string,
  timeframe: PriceTimeframe,
  options?: FetchPriceHistoryOptions
): Promise<LivePriceHistoryResult | null> {
  const pool = getGeckoTerminalSwapPoolSpec(pairId);
  if (!pool) return null;
  if (
    typeof timeframe !== 'string' ||
    !Object.prototype.hasOwnProperty.call(GECKOTERMINAL_TIMEFRAME_SPECS, timeframe)
  ) {
    return null;
  }
  const spec = GECKOTERMINAL_TIMEFRAME_SPECS[timeframe];
  if (!spec) return null;
  return fetchCachedPoolPriceHistory(
    `swap:${pairId.trim()}:${timeframe}`,
    pool,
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
    options?.tstonMaster,
    options?.stonMaster
  );
  const key =
    `${network}|${Array.from(matcher.usdt).sort().join(',')}|` +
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
      let ston = 0;
      let hasSton = false;
      if (jettonsRes.status === 'fulfilled') {
        const parsedJettons = parseTonApiJettonBalances(jettonsRes.value, matcher);
        if (parsedJettons !== null) {
          usdt = parsedJettons.usdt;
          tston = parsedJettons.tston;
          ston = parsedJettons.ston;
          hasSton = parsedJettons.hasSton;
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
