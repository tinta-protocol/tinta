/**
 * STON.fi Swap view for the standalone Aegis Exchange App.
 *
 * Swiss two-column layout: real pair price history (self-hosted indexer) on the left
 * (`drawPoolChart`) and a sticky `.glass-card.order-ticket-card` on the right.
 * All DOM is built through the CSP-safe helpers in `./dom`: zero markup-string
 * sinks, zero inline styles, zero external CDNs. Quotes are debounced (300 ms) and
 * guarded by a generation counter so stale simulations never overwrite a fresh
 * input/token/slippage change.
 */

import {
  buildStonFiSwapTx,
  clampStonFiSlippagePct,
  MAX_STONFI_QUOTE_AGE_SEC,
  resolveStonFiReferralConfig,
  simulateStonFiSwap,
  STONFI_ATTRIBUTION,
  STONFI_TOKENS,
  type StonFiSwapSimulation,
  type StonFiTokenId,
} from '../stonfiClient';
import {
  drawPoolChart,
  formatPoolHoverTimestampLabel,
  type PoolChartPoint,
  type PoolChartTimeframe,
} from '../poolChart';
import type {
  LiveMarketPricesSnapshot,
  LivePriceHistoryResult,
  WalletTokenBalances,
} from '../livePrices';
import type { TonConnectRequest } from '../walletAdapter';
import { sanitizeAmountInput } from '../sanitize';
import { buildTokenIcon, buildTokenPairIcon } from '../tokenIcons';
import { el, button, buildArrowSvg, buildChevronSvg, setChildren } from './dom';
import { tonviewerAddressUrl } from './onchainHistory';
import { friendlyWalletError } from './tradeView';
import {
  displayPairLabel,
  displayTokenSymbol,
  fmtPct,
  fmtPriceUsd,
  fmtUsd,
} from './format';
import type { UiLang } from './i18n';
import {
  expectedChainForMode,
  isWalletChainMismatch,
  swapNetworkBlockReason,
} from '../networkGuard';

// ---------------------------------------------------------------------------
// Constants & types
// ---------------------------------------------------------------------------

/** Native GRAM kept in the wallet for network gas when selling GRAM. */
const SWAP_GRAM_GAS_RESERVE = 0.5;
const SWAP_GRAM_GAS_RESERVE_NANO = 500_000_000n;

/** High price-impact warning and hard submission-block thresholds (percent). */
export const SWAP_PRICE_IMPACT_WARN_PCT = 5;
export const SWAP_PRICE_IMPACT_BLOCK_PCT = 15;

const SWAP_QUOTE_DEBOUNCE_MS = 300;
const SWAP_SLIPPAGE_OPTIONS = [0.5, 1, 2] as const;
const SWAP_TOKEN_IDS: readonly StonFiTokenId[] = ['GRAM', 'USDT', 'tsTON', 'STON'];

export type SwapChartTimeframe = '24h' | '7d' | '30d';
export type SwapPairId =
  | 'GRAM/USDT'
  | 'tsTON/USDT'
  | 'tsTON/GRAM'
  | 'STON/USDT'
  | 'STON/GRAM'
  | 'tsTON/STON';
export type SwapUiMode = 'mainnet' | 'testnet' | 'demo';

export interface SwapReceipt {
  kind: 'ok' | 'error';
  title: string;
  detail: string;
  explorerUrl?: string;
  explorerLabel?: string;
  balanceUpdating?: boolean;
  timeSec: number;
}

export interface SwapViewState {
  offerToken: StonFiTokenId;
  askToken: StonFiTokenId;
  offerInput: string;
  slippagePct: number;
  simulation: StonFiSwapSimulation | null;
  simulationError: string | null;
  simulationLoading: boolean;
  quoteStatusNotice?: string | null;
  quoteRefreshPending?: boolean;
  quoteGeneration: number;
  chartTimeframe: SwapChartTimeframe;
  chartHoverNormX: number | null;
  receipt: SwapReceipt | null;
  busy: boolean;
}

export interface SwapDemoApplyParams {
  offerToken: StonFiTokenId;
  offerAmount: number;
  askToken: StonFiTokenId;
  askAmount: number;
}

export interface SwapViewContext {
  state: SwapViewState;
  lang(): UiLang;
  mode(): SwapUiMode;
  tr(ru: string, en: string): string;
  livePrices(): LiveMarketPricesSnapshot | null;
  walletConnected(): boolean;
  walletAddressRaw(): string | null;
  walletMode(): 'watch' | 'tonconnect' | null;
  walletConnectedChain(): string | null;
  walletSendTransaction(): ((tx: TonConnectRequest) => Promise<{ boc?: string } | void>) | null;
  walletBalances(): WalletTokenBalances | null;
  openWalletModal(): void;
  refreshWalletBalances(): Promise<void>;
  applyDemoSwap(params: SwapDemoApplyParams): { ok: boolean; error?: string };
  /**
   * Fail-closed KYT screening callback matching `actionRunKytScreenedAction`.
   * When absent (or when it denies/throws), swaps are blocked before build/send.
   */
  runKytScreenedAction?<T>(
    actorAddresses: Array<string | null | undefined>,
    actionLabel: string,
    action: () => Promise<T> | T
  ): Promise<{ allowed: boolean; result?: T; error?: string }>;
  currentNetworkId(): number;
  switchNetworkMode?(mode: 'mainnet' | 'testnet' | 'demo'): void;
  showToast(message: string): void;
  rerender(): void;
  fetchPriceHistory(
    pairId: SwapPairId,
    timeframe: SwapChartTimeframe,
    options?: { throwOnError?: boolean; indexerBaseUrl?: string | null }
  ): Promise<LivePriceHistoryResult | null>;
  /** Optional self-hosted indexer origin; defaults to same-origin. */
  client?: { baseUrl?: string | null } | null;
}

interface SwapPairMeta {
  id: SwapPairId;
  base: StonFiTokenId;
  quote: StonFiTokenId;
  /** True when self-hosted OHLCV history (direct or cross-rate) is available. */
  chartSupported: boolean;
}

const SWAP_PAIRS: readonly SwapPairMeta[] = [
  { id: 'GRAM/USDT', base: 'GRAM', quote: 'USDT', chartSupported: true },
  { id: 'tsTON/USDT', base: 'tsTON', quote: 'USDT', chartSupported: true },
  { id: 'tsTON/GRAM', base: 'tsTON', quote: 'GRAM', chartSupported: true },
  // STON pairs use namespaced swap pool keys (`swap:${pairId}:${timeframe}`),
  // completely decoupled from lending market IDs 0..2:
  // STON/USDT pool EQBbsMjyLRj-xJE4eqMbtgABvPq34TF_hwiAGEAUGUb5sNGO,
  // STON/GRAM pool EQDtZHOtVWaf9UIU6rmjLPNLTGxNLNogvK5xUZlMRgZwQ4Gt.
  { id: 'STON/USDT', base: 'STON', quote: 'USDT', chartSupported: true },
  { id: 'STON/GRAM', base: 'STON', quote: 'GRAM', chartSupported: true },
  // Cross-rate pair derived from tsTON/GRAM ÷ STON/GRAM (fallback USDT legs).
  { id: 'tsTON/STON', base: 'tsTON', quote: 'STON', chartSupported: true },
];

const SWAP_CHART_TIMEFRAMES: ReadonlyArray<{
  id: SwapChartTimeframe;
  labelRu: string;
  labelEn: string;
}> = [
  { id: '24h', labelRu: '24Ч', labelEn: '24H' },
  { id: '7d', labelRu: '7Д', labelEn: '7D' },
  { id: '30d', labelRu: '1М', labelEn: '1M' },
];

export function createSwapViewState(): SwapViewState {
  return {
    offerToken: 'GRAM',
    askToken: 'USDT',
    offerInput: '',
    slippagePct: 1,
    simulation: null,
    simulationError: null,
    simulationLoading: false,
    quoteStatusNotice: null,
    quoteRefreshPending: false,
    quoteGeneration: 0,
    chartTimeframe: '7d',
    chartHoverNormX: null,
    receipt: null,
    busy: false,
  };
}

// ---------------------------------------------------------------------------
// Pure helpers
// ---------------------------------------------------------------------------

export function swapPairForTokens(
  offer: StonFiTokenId,
  ask: StonFiTokenId
): SwapPairMeta {
  const found = SWAP_PAIRS.find(
    (pair) =>
      (pair.base === offer && pair.quote === ask) ||
      (pair.base === ask && pair.quote === offer)
  );
  if (!found) {
    throw new RangeError(`Unsupported swap pair: ${offer}/${ask}`);
  }
  return found;
}

export function resolveSwapPairLiveRate(
  snapshot: LiveMarketPricesSnapshot | null | undefined,
  pairId: SwapPairId
): number | null {
  if (!snapshot) return null;
  const valid = (value: unknown): value is number =>
    typeof value === 'number' && Number.isFinite(value) && value > 0;
  const ton = snapshot.TON?.priceUsd;
  const tston = snapshot.tsTON?.priceUsd;
  const usdt = snapshot.USDT?.priceUsd ?? 1;
  const ston = snapshot.stonUsd ?? snapshot.STON?.priceUsd;
  if (pairId === 'GRAM/USDT') {
    return valid(ton) && valid(usdt) ? ton / usdt : null;
  }
  if (pairId === 'tsTON/USDT') {
    return valid(tston) && valid(usdt) ? tston / usdt : null;
  }
  if (pairId === 'tsTON/GRAM') {
    return valid(tston) && valid(ton) ? tston / ton : null;
  }
  if (pairId === 'STON/USDT') {
    return valid(ston) && valid(usdt) ? ston / usdt : null;
  }
  if (pairId === 'STON/GRAM') {
    return valid(ston) && valid(ton) ? ston / ton : null;
  }
  return valid(tston) && valid(ston) ? tston / ston : null;
}

function formatSwapPairRate(pairId: SwapPairId, rate: number | null): string {
  if (rate === null || !Number.isFinite(rate) || rate <= 0) return '—';
  const pair = SWAP_PAIRS.find((entry) => entry.id === pairId);
  if (pair && pair.quote !== 'USDT') {
    return `${rate.toFixed(4)} ${displayTokenSymbol(pair.quote)}`;
  }
  return fmtPriceUsd(rate);
}

function tokenUsdPrice(
  snapshot: LiveMarketPricesSnapshot | null | undefined,
  token: StonFiTokenId
): number | null {
  if (token === 'USDT') {
    const price = snapshot?.USDT?.priceUsd;
    return typeof price === 'number' && Number.isFinite(price) && price > 0 ? price : 1;
  }
  if (!snapshot) return null;
  const price =
    token === 'GRAM'
      ? snapshot.TON?.priceUsd
      : token === 'STON'
        ? snapshot.stonUsd ?? snapshot.STON?.priceUsd
        : snapshot.tsTON?.priceUsd;
  return typeof price === 'number' && Number.isFinite(price) && price > 0 ? price : null;
}

function tokenIconSymbol(token: StonFiTokenId): string {
  // Self-hosted icon keys stay TON for the native GRAM asset.
  return token === 'GRAM' ? 'TON' : token;
}

function walletBalanceKey(
  token: StonFiTokenId
): 'ton' | 'usdt' | 'tston' | 'ston' {
  if (token === 'GRAM') return 'ton';
  if (token === 'USDT') return 'usdt';
  if (token === 'STON') return 'ston';
  return 'tston';
}

function balanceForToken(ctx: SwapViewContext, token: StonFiTokenId): number | null {
  if (!ctx.walletConnected()) return null;
  const balances = ctx.walletBalances();
  if (!balances) return null;
  // Failed TonAPI jetton lookups are unknown, not a real zero balance.
  // Otherwise missing optional fields (e.g. legacy payloads without STON)
  // are real zero balances.
  if (balances.jettonsUnavailable && token !== 'GRAM') return null;
  const value = balances[walletBalanceKey(token)];
  return typeof value === 'number' && Number.isFinite(value) && value > 0 ? value : 0;
}

function numberToPlainDecimalString(value: number): string {
  if (!Number.isFinite(value) || value < 0) return '';
  const text = String(value);
  const match = /^(\d+)(?:\.(\d+))?(?:[eE]([+-]?\d+))?$/.exec(text);
  if (!match) return '';
  const integerPart = match[1];
  const fractionPart = match[2] ?? '';
  const exponent = match[3] ? Number.parseInt(match[3], 10) : 0;
  const digits = integerPart + fractionPart;
  const pointIndex = integerPart.length + exponent;
  if (pointIndex <= 0) return `0.${'0'.repeat(-pointIndex)}${digits}`;
  if (pointIndex >= digits.length) {
    return `${digits}${'0'.repeat(pointIndex - digits.length)}`;
  }
  return `${digits.slice(0, pointIndex)}.${digits.slice(pointIndex)}`;
}

function tonToNanoBigInt(value: number): bigint | null {
  if (!Number.isFinite(value) || value < 0) return null;
  const plain = numberToPlainDecimalString(value);
  if (!plain) return null;
  const [wholeRaw, fractionRaw = ''] = plain.split('.');
  const whole = wholeRaw.replace(/^0+(?=\d)/, '') || '0';
  const nanoFraction = `${fractionRaw}${'0'.repeat(9)}`.slice(0, 9);
  try {
    return BigInt(whole) * 1_000_000_000n + BigInt(nanoFraction || '0');
  } catch {
    return null;
  }
}

function simulationForwardGasNanoBigInt(
  simulation: StonFiSwapSimulation | null | undefined
): bigint {
  if (!simulation) return 0n;
  const raw = simulation.forwardGasNano;
  if (typeof raw !== 'string' || !/^\d+$/.test(raw)) return 0n;
  try {
    const nano = BigInt(raw);
    return nano > 0n ? nano : 0n;
  } catch {
    return 0n;
  }
}

function simulationForwardGasTon(
  simulation: StonFiSwapSimulation | null | undefined
): number {
  return Number(simulationForwardGasNanoBigInt(simulation)) / 1_000_000_000;
}

function decimalStringToUnits(text: string, decimals: number): bigint {
  const [wholeRaw, fractionRaw = ''] = text.split('.');
  const whole = wholeRaw.replace(/^0+(?=\d)/, '') || '0';
  const places = Math.max(0, Math.floor(decimals));
  const fraction = `${fractionRaw}${'0'.repeat(places)}`.slice(0, places);
  return BigInt(whole) * 10n ** BigInt(places) + BigInt(fraction || '0');
}

function unitsToPlainAmount(units: bigint, decimals: number): string {
  if (units <= 0n) return '0';
  const places = Math.max(0, Math.floor(decimals));
  const factor = 10n ** BigInt(places);
  const whole = units / factor;
  const fraction = (units % factor)
    .toString()
    .padStart(places, '0')
    .replace(/0+$/, '');
  return fraction.length > 0 ? `${whole.toString()}.${fraction}` : whole.toString();
}

function spendableTokenUnits(
  ctx: SwapViewContext,
  token: StonFiTokenId,
  simulation?: StonFiSwapSimulation | null
): bigint | null {
  const balance = balanceForToken(ctx, token);
  if (balance === null) return null;
  const decimals = STONFI_TOKENS[token].decimals;
  const plain = numberToPlainDecimalString(balance);
  if (!plain) return null;
  let units = decimalStringToUnits(plain, decimals);
  if (token === 'GRAM') {
    units -= SWAP_GRAM_GAS_RESERVE_NANO + simulationForwardGasNanoBigInt(simulation);
  }
  return units > 0n ? units : 0n;
}

function spendableBalance(
  ctx: SwapViewContext,
  token: StonFiTokenId,
  simulation?: StonFiSwapSimulation | null
): number | null {
  const balance = balanceForToken(ctx, token);
  if (balance === null) return null;
  const reserve =
    token === 'GRAM'
      ? SWAP_GRAM_GAS_RESERVE + simulationForwardGasTon(simulation)
      : 0;
  return Math.max(0, balance - reserve);
}

/** Format a positive token amount truncated (floored) to `decimals` places. */
function formatPlainAmount(value: number, decimals = 6): string {
  if (!Number.isFinite(value) || value <= 0) return '0';
  const plain = numberToPlainDecimalString(value);
  if (!plain) return '0';
  const [wholeRaw, fractionRaw = ''] = plain.split('.');
  const whole = wholeRaw.replace(/^0+(?=\d)/, '') || '0';
  const places = Math.max(0, Math.floor(decimals));
  if (places === 0) return whole;
  const fraction = fractionRaw.slice(0, places).replace(/0+$/, '');
  return fraction ? `${whole}.${fraction}` : whole;
}

function parseOfferAmount(raw: string): number | null {
  const sanitized = sanitizeAmountInput(raw);
  if (!sanitized) return null;
  const parsed = Number.parseFloat(sanitized);
  return Number.isFinite(parsed) && parsed > 0 ? parsed : null;
}

function formatBalanceText(ctx: SwapViewContext, token: StonFiTokenId): string {
  const balance = balanceForToken(ctx, token);
  if (balance === null) return '—';
  return `${formatPlainAmount(balance, 6)} ${displayTokenSymbol(token)}`;
}

function errorMessage(err: unknown, fallback: string): string {
  if (err instanceof Error && err.message) return err.message;
  if (typeof err === 'string' && err) return err;
  return fallback;
}

function sourceDisplay(source: string | undefined, pairId?: SwapPairId): string {
  const indexerLabel = pairId === 'tsTON/STON' ? 'STON.fi · Cross' : 'STON.fi · Live';
  if (!source) return indexerLabel;
  return source
    .split('+')
    .map((part) => {
      const normalized = part.trim().toLowerCase();
      if (normalized === 'indexer') return indexerLabel;
      if (normalized === 'stonfi') return 'STON.fi';
      if (normalized === 'demo') return 'Demo model';
      return part.trim();
    })
    .filter((part) => part.length > 0)
    .join(' + ');
}

// ---------------------------------------------------------------------------
// Chart history cache + drawing
// ---------------------------------------------------------------------------

interface SwapHistoryCacheEntry {
  result: LivePriceHistoryResult | null;
  fetchedAtMs: number;
  failedAtMs?: number;
}

const SWAP_HISTORY_TTL_MS = 60_000;
const SWAP_HISTORY_RETRY_MS = 10_000;
const swapHistoryCache = new Map<string, SwapHistoryCacheEntry>();
const swapHistoryInFlight = new Map<string, number>();
let swapHistoryGeneration = 0;
let swapHistoryRequestSeq = 0;

const SWAP_POST_SEND_REFRESH_DELAYS_MS = [4000, 10000] as const;
const swapPostSendTimers = new Set<ReturnType<typeof setTimeout>>();

let swapPairDropdownCleanup: (() => void) | null = null;

/** Removes any document listeners owned by the Swap pair dropdown. */
export function cleanupSwapPairDropdown(): void {
  const cleanup = swapPairDropdownCleanup;
  swapPairDropdownCleanup = null;
  if (cleanup) cleanup();
}

/** Cancels delayed post-send balance refreshes (called on disconnect / reset). */
export function clearSwapPostSendTimers(): void {
  for (const timer of swapPostSendTimers) clearTimeout(timer);
  swapPostSendTimers.clear();
}

function scheduleSwapPostSendRefresh(ctx: SwapViewContext): void {
  clearSwapPostSendTimers();
  for (const delayMs of SWAP_POST_SEND_REFRESH_DELAYS_MS) {
    const timer = setTimeout(() => {
      swapPostSendTimers.delete(timer);
      Promise.resolve(ctx.refreshWalletBalances()).catch(() => undefined);
    }, delayMs);
    swapPostSendTimers.add(timer);
  }
}

export function resetSwapHistoryCache(): void {
  cleanupSwapPairDropdown();
  swapHistoryGeneration += 1;
  swapHistoryCache.clear();
  swapHistoryInFlight.clear();
  clearSwapPostSendTimers();
}

function historySeries(result: LivePriceHistoryResult | null): PoolChartPoint[] {
  if (!result || !Array.isArray(result.points)) return [];
  const points: PoolChartPoint[] = [];
  for (const point of result.points) {
    if (
      !point ||
      typeof point.timestampSec !== 'number' ||
      !Number.isFinite(point.timestampSec) ||
      typeof point.price !== 'number' ||
      !Number.isFinite(point.price) ||
      point.price <= 0
    ) {
      continue;
    }
    const mapped: PoolChartPoint = {
      timestampSec: point.timestampSec,
      tvlUsd: 0,
      netFlowUsd: 0,
      volumeUsd:
        typeof point.volumeUsd === 'number' &&
        Number.isFinite(point.volumeUsd) &&
        point.volumeUsd >= 0
          ? point.volumeUsd
          : 0,
      supplyAprPct: 0,
      borrowAprPct: 0,
      priceUsd: point.price,
      utilizationPct: 0,
    };
    if (typeof point.open === 'number' && Number.isFinite(point.open) && point.open > 0) {
      mapped.openUsd = point.open;
    }
    if (typeof point.high === 'number' && Number.isFinite(point.high) && point.high > 0) {
      mapped.highUsd = point.high;
    }
    if (typeof point.low === 'number' && Number.isFinite(point.low) && point.low > 0) {
      mapped.lowUsd = point.low;
    }
    points.push(mapped);
  }
  return points;
}

function setChartOverlay(title: string, sub: string, visible: boolean): void {
  const overlay = document.getElementById('swapChartOverlay');
  const titleEl = document.getElementById('swapChartOverlayTitle');
  const subEl = document.getElementById('swapChartOverlaySub');
  if (titleEl) titleEl.textContent = title;
  if (subEl) subEl.textContent = sub;
  if (overlay instanceof HTMLElement) overlay.hidden = !visible;
}

function swapLiveRateText(ctx: SwapViewContext, pair: SwapPairMeta): string {
  return formatSwapPairRate(pair.id, resolveSwapPairLiveRate(ctx.livePrices(), pair.id));
}

function updateSwapChartHeader(ctx: SwapViewContext, source?: string): void {
  const pair = swapPairForTokens(ctx.state.offerToken, ctx.state.askToken);
  const pairLabel = document.getElementById('swapChartPairLabel');
  if (pairLabel) pairLabel.textContent = displayPairLabel(pair.base, pair.quote);
  const rateEl = document.getElementById('swapChartLiveRate');
  if (rateEl) rateEl.textContent = swapLiveRateText(ctx, pair);
  const sourceEl = document.getElementById('swapChartSource');
  if (sourceEl && source !== undefined) sourceEl.textContent = sourceDisplay(source, pair.id);
}

function clearSwapCanvas(canvas: HTMLCanvasElement): void {
  try {
    const context = canvas.getContext('2d');
    if (context) {
      context.clearRect(0, 0, Math.max(1, canvas.width), Math.max(1, canvas.height));
    }
  } catch {
    // Restricted or mock canvas contexts are safe to ignore.
  }
}

function clearSwapChartHoverReadout(ctx: SwapViewContext, pair: SwapPairMeta): void {
  const rateEl = document.getElementById('swapChartLiveRate');
  if (rateEl) rateEl.textContent = swapLiveRateText(ctx, pair);
  const node = document.getElementById('swapChartHoverReadout');
  if (!(node instanceof HTMLElement)) return;
  node.textContent = '';
  node.hidden = true;
}

function updateSwapChartHoverReadout(
  ctx: SwapViewContext,
  hovered: { point: PoolChartPoint } | null,
  pair: SwapPairMeta,
  timeframe: SwapChartTimeframe
): void {
  const rateEl = document.getElementById('swapChartLiveRate');
  const node = document.getElementById('swapChartHoverReadout');
  if (!hovered || !hovered.point || !Number.isFinite(hovered.point.priceUsd)) {
    if (rateEl) rateEl.textContent = swapLiveRateText(ctx, pair);
    if (node instanceof HTMLElement) {
      node.textContent = '';
      node.hidden = true;
    }
    return;
  }
  const priceText = formatSwapPairRate(pair.id, hovered.point.priceUsd);
  const timeText = formatPoolHoverTimestampLabel(
    hovered.point.timestampSec,
    timeframe as PoolChartTimeframe,
    ctx.lang()
  );
  // Replace the primary rate in place with the hovered price and keep only the
  // compact timestamp in the secondary slot: never two full rates side-by-side.
  if (rateEl) rateEl.textContent = priceText;
  if (node instanceof HTMLElement) {
    node.textContent = timeText;
    node.hidden = false;
  }
}

export function redrawSwapChart(ctx: SwapViewContext): void {
  if (typeof document === 'undefined') return;
  const canvas = document.getElementById('swapChartCanvas');
  if (!(canvas instanceof HTMLCanvasElement)) return;
  const pair = swapPairForTokens(ctx.state.offerToken, ctx.state.askToken);
  const timeframe = ctx.state.chartTimeframe;
  const mode = ctx.mode();

  // Demo mode is synthetic-only: never call the live price-history API.
  if (mode === 'demo') {
    updateSwapChartHeader(ctx, 'demo');
    clearSwapCanvas(canvas);
    clearSwapChartHoverReadout(ctx, pair);
    setChartOverlay(
      ctx.tr('Демо-режим', 'Demo mode'),
      ctx.tr(
        'Синтетическая модель · рыночная история отключена',
        'Synthetic model · live market history disabled'
      ),
      true
    );
    return;
  }

  const key = `${mode}:${pair.id}:${timeframe}`;
  const now = Date.now();
  const entry = swapHistoryCache.get(key);
  const result = entry?.result ?? null;
  const hasValidCache = historySeries(result).length >= 2;
  const successFresh =
    entry !== undefined &&
    entry.failedAtMs === undefined &&
    Number.isFinite(entry.fetchedAtMs) &&
    now - entry.fetchedAtMs < SWAP_HISTORY_TTL_MS;
  const failureCooldown =
    entry !== undefined &&
    entry.failedAtMs !== undefined &&
    Number.isFinite(entry.failedAtMs) &&
    now - entry.failedAtMs < SWAP_HISTORY_RETRY_MS;
  const isInFlight = swapHistoryInFlight.has(key);
  const shouldFetch = !isInFlight && !successFresh && !failureCooldown;
  const fetching = isInFlight || shouldFetch;

  updateSwapChartHeader(ctx, result?.source);

  if (shouldFetch) {
    const requestGeneration = swapHistoryGeneration;
    const requestMode = mode;
    const requestId = ++swapHistoryRequestSeq;
    swapHistoryInFlight.set(key, requestId);
    const previousValidResult = (): LivePriceHistoryResult | null => {
      const previous = swapHistoryCache.get(key);
      return previous && historySeries(previous.result).length >= 2
        ? previous.result
        : null;
    };
    void ctx
      .fetchPriceHistory(pair.id, timeframe, {
        throwOnError: true,
        ...(ctx.client ? { indexerBaseUrl: ctx.client.baseUrl ?? null } : {}),
      })
      .then((res) => {
        if (requestGeneration !== swapHistoryGeneration || ctx.mode() !== requestMode) {
          return;
        }
        const previousResult = previousValidResult();
        if (res && historySeries(res).length >= 2) {
          swapHistoryCache.set(key, { result: res, fetchedAtMs: Date.now() });
        } else if (previousResult) {
          swapHistoryCache.set(key, {
            result: previousResult,
            fetchedAtMs: Date.now(),
          });
        } else {
          swapHistoryCache.set(key, { result: null, fetchedAtMs: Date.now() });
        }
      })
      .catch(() => {
        if (requestGeneration !== swapHistoryGeneration || ctx.mode() !== requestMode) {
          return;
        }
        const previous = swapHistoryCache.get(key);
        const previousResult = previousValidResult();
        swapHistoryCache.set(
          key,
          previousResult
            ? {
                result: previousResult,
                fetchedAtMs: previous?.fetchedAtMs ?? 0,
                failedAtMs: Date.now(),
              }
            : { result: null, fetchedAtMs: 0, failedAtMs: Date.now() }
        );
      })
      .finally(() => {
        if (swapHistoryInFlight.get(key) === requestId) {
          swapHistoryInFlight.delete(key);
        }
        if (requestGeneration !== swapHistoryGeneration || ctx.mode() !== requestMode) {
          return;
        }
        redrawSwapChart(ctx);
      });
  }

  const series = historySeries(result);
  if (series.length < 2) {
    updateSwapChartHeader(ctx, result?.source ?? '—');
    clearSwapCanvas(canvas);
    clearSwapChartHoverReadout(ctx, pair);
    const failed = entry !== undefined && entry.failedAtMs !== undefined;
    if (fetching) {
      setChartOverlay(
        ctx.tr('Загрузка истории…', 'Loading history…'),
        ctx.tr('Реальные цены · STON.fi · Live', 'Real prices · STON.fi · Live'),
        true
      );
    } else if (failed && !hasValidCache) {
      setChartOverlay(
        ctx.tr('История цен недоступна', 'Price history unavailable'),
        ctx.tr(
          'Не удалось загрузить историю цен для этой пары — повторим попытку автоматически',
          'Could not load price history for this pair — retrying automatically'
        ),
        true
      );
    } else if (!pair.chartSupported) {
      setChartOverlay(
        ctx.tr('Прямой график пула недоступен', 'Direct pool chart unavailable'),
        ctx.tr(
          'Для этой пары нет прямого пула OHLCV',
          'No direct OHLCV pool is available for this pair'
        ),
        true
      );
    } else {
      setChartOverlay(
        ctx.tr('Нет истории цен', 'No price history'),
        ctx.tr(
          'Для выбранной пары нет точек истории',
          'No price history points returned for this pair'
        ),
        true
      );
    }
    return;
  }

  const wrap = document.getElementById('swapChartWrap');
  const rect = wrap ? wrap.getBoundingClientRect() : canvas.getBoundingClientRect();
  const cssW = Math.max(180, Math.round(rect && rect.width > 0 ? rect.width : 720));
  const cssH = Math.max(160, Math.round(rect && rect.height > 0 ? rect.height : 340));
  const dpr = Math.min(typeof window !== 'undefined' ? window.devicePixelRatio || 1 : 1, 2);
  const targetW = Math.max(1, Math.round(cssW * dpr));
  const targetH = Math.max(1, Math.round(cssH * dpr));
  if (canvas.width !== targetW) canvas.width = targetW;
  if (canvas.height !== targetH) canvas.height = targetH;
  let context: CanvasRenderingContext2D | null = null;
  try {
    context = canvas.getContext('2d');
  } catch {
    context = null;
  }
  if (!context) {
    clearSwapChartHoverReadout(ctx, pair);
    setChartOverlay(
      ctx.tr('График недоступен', 'Chart unavailable'),
      '',
      true
    );
    return;
  }
  if (typeof context.setTransform === 'function') context.setTransform(dpr, 0, 0, dpr, 0, 0);
  const drawResult = drawPoolChart(context, {
    width: cssW,
    height: cssH,
    series,
    metric: 'price',
    timeframe: timeframe as PoolChartTimeframe,
    lang: ctx.lang(),
    hoverNormX: ctx.state.chartHoverNormX,
    colSymbol: displayTokenSymbol(pair.base),
    loanSymbol: displayTokenSymbol(pair.quote),
    lineStyle: 'area',
    logScale: false,
    showVolume: false,
    showGrid: true,
    showLastLine: true,
    showMa7: false,
    showEma20: false,
    quoteUnit: pair.quote === 'USDT' ? '$' : displayTokenSymbol(pair.quote),
  });
  setChartOverlay('', '', false);
  updateSwapChartHeader(ctx, result?.source);
  updateSwapChartHoverReadout(ctx, drawResult.hovered, pair, timeframe);
}

// ---------------------------------------------------------------------------
// Quote simulation (debounced + generation guard)
// ---------------------------------------------------------------------------

const swapQuoteTimers = new WeakMap<SwapViewState, ReturnType<typeof setTimeout>>();

function cancelSwapQuoteTimer(state: SwapViewState): void {
  const timer = swapQuoteTimers.get(state);
  if (timer !== undefined) {
    clearTimeout(timer);
    swapQuoteTimers.delete(state);
  }
}

function invalidateSwapQuote(ctx: SwapViewContext): void {
  cancelSwapQuoteTimer(ctx.state);
  ctx.state.quoteGeneration += 1;
  ctx.state.simulation = null;
  ctx.state.simulationError = null;
  ctx.state.simulationLoading = false;
  ctx.state.quoteStatusNotice = null;
  ctx.state.quoteRefreshPending = false;
  ctx.state.chartHoverNormX = null;
}

function sanitizeSwapError(ctx: SwapViewContext, err: unknown, fallback?: string): string {
  const cleaned = friendlyWalletError(err, ctx.tr);
  if (
    !cleaned ||
    /HTTP\s+\d{3}|from\s+\/api\/v1\/|Request timed out|timed out|Malformed JSON|Unexpected token|Failed to fetch|fetch failed|NetworkError|\{[^}]*\}/i.test(
      cleaned
    )
  ) {
    return (
      fallback ??
      ctx.tr('Не удалось выполнить обмен — попробуйте ещё раз', 'Swap could not be completed — try again')
    );
  }
  return cleaned;
}

function quoteErrorText(ctx: SwapViewContext, err: unknown): string {
  const message = errorMessage(err, '');
  if (/slippage/i.test(message)) {
    return ctx.tr(
      'Котировка отклонена: слиппедж не совпадает с выбранным',
      'Quote rejected: slippage does not match the selected setting'
    );
  }
  if (/price[_\s-]?impact/i.test(message)) {
    return ctx.tr(
      'Котировка отклонена: влияние на цену вне допустимых границ',
      'Quote rejected: price impact is out of bounds'
    );
  }
  return ctx.tr('Котировка недоступна — попробуйте ещё раз', 'Quote unavailable — try again');
}

function demoQuotePrice(ctx: SwapViewContext, token: StonFiTokenId): number {
  const live = tokenUsdPrice(ctx.livePrices(), token);
  if (live !== null && Number.isFinite(live) && live > 0) return live;
  if (token === 'USDT') return 1;
  if (token === 'GRAM') return 0.74;
  if (token === 'tsTON') return 0.88;
  return 0.3;
}

function decimalToUnitsString(value: number, decimals: number): string {
  if (!Number.isFinite(value) || value <= 0) return '1';
  const fixed = Math.max(0, value).toFixed(decimals);
  const dot = fixed.indexOf('.');
  const whole = dot === -1 ? fixed : fixed.slice(0, dot);
  const frac = dotsafeFraction(dot === -1 ? '' : fixed.slice(dot + 1), decimals);
  const digits = `${whole}${frac}`.replace(/^0+(?=\d)/, '');
  return digits.length > 0 && /[1-9]/.test(digits) ? digits : '1';
}

function dotsafeFraction(raw: string, decimals: number): string {
  if (decimals <= 0) return '';
  return `${raw}${'0'.repeat(decimals)}`.slice(0, decimals);
}

function buildDemoSwapSimulation(
  ctx: SwapViewContext,
  amount: number,
  offerToken: StonFiTokenId,
  askToken: StonFiTokenId,
  slippagePct: number
): StonFiSwapSimulation {
  const offerPrice = demoQuotePrice(ctx, offerToken);
  const askPrice = demoQuotePrice(ctx, askToken);
  const grossAsk = (amount * offerPrice) / askPrice;
  const notionalUsd = amount * offerPrice;
  const priceImpactPct = Math.min(3, Math.max(0.05, notionalUsd / 50_000));
  const feePct = 0.3;
  const askAmountRaw = grossAsk * (1 - priceImpactPct / 100) * (1 - feePct / 100);
  const offerDecimals = STONFI_TOKENS[offerToken].decimals;
  const askDecimals = STONFI_TOKENS[askToken].decimals;
  const smallestAskUnit = 1 / 10 ** askDecimals;
  const askAmount = Math.max(smallestAskUnit, askAmountRaw);
  const clampedSlippage = clampStonFiSlippagePct(slippagePct);
  const minAskAmount = Math.max(
    smallestAskUnit,
    askAmount * (1 - clampedSlippage / 100)
  );
  return {
    offerToken,
    askToken,
    offerAmount: amount,
    offerUnits: decimalToUnitsString(amount, offerDecimals),
    askAmount,
    askUnits: decimalToUnitsString(askAmount, askDecimals),
    minAskAmount,
    minAskUnits: decimalToUnitsString(minAskAmount, askDecimals),
    swapRate: askAmount / amount,
    priceImpactPct,
    feePct,
    feeUnits: decimalToUnitsString(
      Math.max(smallestAskUnit, (amount * feePct) / 100),
      offerDecimals
    ),
    forwardGasNano: '300000000',
    estimatedGasTon: 0.35,
    routerAddress: '',
    routerMajorVersion: 2,
    routerMinorVersion: 2,
    ptonMasterAddress: '',
    ptonVersion: '2.1',
    poolAddress: '',
    slippagePct: clampedSlippage,
    simulatedAtSec: Math.floor(Date.now() / 1000),
  };
}

function swapPriceImpactNotice(
  ctx: SwapViewContext,
  simulation: StonFiSwapSimulation
): string | null {
  const impact = simulation.priceImpactPct;
  if (typeof impact !== 'number' || !Number.isFinite(impact)) return null;
  const absImpact = Math.abs(impact);
  if (absImpact > SWAP_PRICE_IMPACT_BLOCK_PCT) {
    return ctx.tr(
      `Влияние на цену ${fmtPct(impact, 2)} выше ${SWAP_PRICE_IMPACT_BLOCK_PCT}% — обмен заблокирован`,
      `Price impact ${fmtPct(impact, 2)} is above ${SWAP_PRICE_IMPACT_BLOCK_PCT}% — swap blocked`
    );
  }
  if (absImpact > SWAP_PRICE_IMPACT_WARN_PCT) {
    return ctx.tr(
      `Высокое влияние на цену ${fmtPct(impact, 2)} — проверьте котировку перед обменом`,
      `High price impact ${fmtPct(impact, 2)} — review the quote before swapping`
    );
  }
  return null;
}

function swapPriceImpactBlockMessage(
  ctx: SwapViewContext,
  simulation: StonFiSwapSimulation
): string | null {
  const impact = simulation.priceImpactPct;
  if (
    typeof impact !== 'number' ||
    !Number.isFinite(impact) ||
    impact <= -99 ||
    impact >= 100
  ) {
    return ctx.tr(
      'Некорректная котировка: влияние на цену вне допустимых границ',
      'Invalid quote: price impact is out of bounds'
    );
  }
  if (Math.abs(impact) > SWAP_PRICE_IMPACT_BLOCK_PCT) {
    return ctx.tr(
      `Влияние на цену ${fmtPct(impact, 2)} превышает допустимый предел ${SWAP_PRICE_IMPACT_BLOCK_PCT}% — обмен заблокирован`,
      `Price impact ${fmtPct(impact, 2)} exceeds the ${SWAP_PRICE_IMPACT_BLOCK_PCT}% limit — swap blocked`
    );
  }
  return null;
}

function markSimulationSuccess(ctx: SwapViewContext, simulation: StonFiSwapSimulation): void {
  const state = ctx.state;
  state.simulation = simulation;
  state.simulationError = null;
  state.simulationLoading = false;
  const impactNotice = swapPriceImpactNotice(ctx, simulation);
  if (state.quoteRefreshPending) {
    state.quoteRefreshPending = false;
    state.quoteStatusNotice =
      impactNotice ??
      ctx.tr(
        'Котировка обновлена — нажмите «Обменять» ещё раз',
        'Quote refreshed — click Swap again'
      );
  } else {
    state.quoteStatusNotice = impactNotice;
  }
}

function isSwapQuoteStale(simulation: StonFiSwapSimulation, nowSec: number): boolean {
  if (
    typeof simulation.simulatedAtSec !== 'number' ||
    !Number.isFinite(simulation.simulatedAtSec) ||
    simulation.simulatedAtSec <= 0
  ) {
    return true;
  }
  const ageSec = nowSec - simulation.simulatedAtSec;
  return ageSec >= 85 || ageSec > MAX_STONFI_QUOTE_AGE_SEC;
}

function isStaleStonFiQuoteError(err: unknown): boolean {
  const message = errorMessage(err, '');
  return /stale ston\.fi swap quote/i.test(message);
}

function triggerStaleSwapQuoteRefresh(ctx: SwapViewContext): void {
  const state = ctx.state;
  state.receipt = null;
  state.simulationError = null;
  state.simulationLoading = true;
  scheduleSwapSimulation(ctx, 0, { preserveStatusNotice: true });
  state.quoteRefreshPending = true;
  state.quoteStatusNotice = ctx.tr(
    'Котировка устарела — обновляем live-котировку…',
    'Quote expired — refreshing live quote…'
  );
  refreshSwapDom(ctx);
}

async function runSwapSimulation(
  ctx: SwapViewContext,
  generation: number,
  amount: number,
  offerToken: StonFiTokenId,
  askToken: StonFiTokenId,
  slippagePct: number
): Promise<void> {
  const state = ctx.state;
  if (ctx.mode() === 'testnet') {
    if (state.quoteGeneration === generation) {
      state.simulation = null;
      state.simulationError = null;
      state.simulationLoading = false;
      state.quoteStatusNotice = null;
      state.quoteRefreshPending = false;
    }
    refreshSwapDom(ctx);
    return;
  }
  const requestMode = ctx.mode();
  if (requestMode === 'demo') {
    // Demo Mode is fully offline: derive a deterministic local quote from the
    // demo token prices and never call the live STON.fi simulate API.
    const simulation = buildDemoSwapSimulation(
      ctx,
      amount,
      offerToken,
      askToken,
      slippagePct
    );
    if (state.quoteGeneration !== generation || ctx.mode() !== 'demo') return;
    if (state.offerToken !== offerToken || state.askToken !== askToken) return;
    if (state.slippagePct !== slippagePct) return;
    if (parseOfferAmount(state.offerInput) !== amount) return;
    markSimulationSuccess(ctx, simulation);
    refreshSwapDom(ctx);
    return;
  }
  try {
    const referral = resolveStonFiReferralConfig();
    const simulation = await simulateStonFiSwap({
      offerToken,
      askToken,
      offerAmount: amount,
      slippagePct,
      ...(referral
        ? { referralAddress: referral.address, referralBps: referral.bps }
        : {}),
    });
    if (ctx.mode() === 'testnet') {
      if (state.quoteGeneration === generation) {
        state.simulation = null;
        state.simulationError = null;
        state.simulationLoading = false;
        state.quoteStatusNotice = null;
        state.quoteRefreshPending = false;
      }
      refreshSwapDom(ctx);
      return;
    }
    if (state.quoteGeneration !== generation || ctx.mode() !== requestMode) return;
    if (state.offerToken !== offerToken || state.askToken !== askToken) return;
    if (state.slippagePct !== slippagePct) return;
    if (parseOfferAmount(state.offerInput) !== amount) return;
    const requestedSlippagePct = clampStonFiSlippagePct(slippagePct);
    if (
      typeof simulation.slippagePct !== 'number' ||
      !Number.isFinite(simulation.slippagePct) ||
      Math.abs(simulation.slippagePct - requestedSlippagePct) > 1e-9
    ) {
      throw new Error(
        `Invalid STON.fi quote: simulation slippage ${simulation.slippagePct}% does not match requested slippage ${requestedSlippagePct}%`
      );
    }
    markSimulationSuccess(ctx, simulation);
  } catch (err) {
    if (ctx.mode() === 'testnet') {
      if (state.quoteGeneration === generation) {
        state.simulation = null;
        state.simulationError = null;
        state.simulationLoading = false;
        state.quoteStatusNotice = null;
        state.quoteRefreshPending = false;
      }
      refreshSwapDom(ctx);
      return;
    }
    if (state.quoteGeneration !== generation || ctx.mode() !== requestMode) return;
    state.simulation = null;
    state.simulationError = quoteErrorText(ctx, err);
    state.simulationLoading = false;
    state.quoteStatusNotice = null;
    state.quoteRefreshPending = false;
  }
  refreshSwapDom(ctx);
}

export function scheduleSwapSimulation(
  ctx: SwapViewContext,
  delayMs = SWAP_QUOTE_DEBOUNCE_MS,
  opts: { preserveStatusNotice?: boolean } = {}
): void {
  const state = ctx.state;
  cancelSwapQuoteTimer(state);
  const generation = ++state.quoteGeneration;
  const amount = parseOfferAmount(state.offerInput);
  const validTokens = state.offerToken !== state.askToken;
  // STON.fi Router is Mainnet-only: never call the live Mainnet simulate API
  // from Testnet; suppress the quote and keep the disabled CTA/banner.
  const suppressed = ctx.mode() === 'testnet';
  state.simulation = null;
  state.simulationError = null;
  state.simulationLoading = Boolean(!suppressed && amount && validTokens);
  if (!opts.preserveStatusNotice) {
    state.quoteStatusNotice = null;
    state.quoteRefreshPending = false;
  }
  refreshSwapDom(ctx);
  if (suppressed || !amount || !validTokens) return;

  const offerToken = state.offerToken;
  const askToken = state.askToken;
  const slippagePct = state.slippagePct;
  const timer = setTimeout(() => {
    swapQuoteTimers.delete(state);
    if (state.quoteGeneration !== generation) return;
    void runSwapSimulation(ctx, generation, amount, offerToken, askToken, slippagePct);
  }, Math.max(0, delayMs));
  swapQuoteTimers.set(state, timer);
}

/** Schedule a quote only when an amount exists and no quote/error is already present. */
export function maybeScheduleSwapQuote(ctx: SwapViewContext): void {
  const state = ctx.state;
  if (ctx.mode() === 'testnet') return;
  if (state.simulation || state.simulationLoading || state.simulationError) return;
  if (swapQuoteTimers.has(state)) return;
  if (!parseOfferAmount(state.offerInput)) return;
  if (state.offerToken === state.askToken) return;
  scheduleSwapSimulation(ctx, SWAP_QUOTE_DEBOUNCE_MS);
}

// ---------------------------------------------------------------------------
// Display helpers for the ticket
// ---------------------------------------------------------------------------

interface QuoteDisplay {
  rate: string;
  minAsk: string;
  fee: string;
  impact: string;
  gas: string;
  route: string;
}

function quoteDisplay(simulation: StonFiSwapSimulation | null): QuoteDisplay {
  if (!simulation) {
    return {
      rate: '—',
      minAsk: '—',
      fee: '—',
      impact: '—',
      gas: '—',
      route: '—',
    };
  }
  const offerSymbol = displayTokenSymbol(simulation.offerToken);
  const askSymbol = displayTokenSymbol(simulation.askToken);
  const gasValue = Number.isFinite(simulation.estimatedGasTon)
    ? Math.max(0, simulation.estimatedGasTon)
    : 0;
  const impactText = fmtPct(simulation.priceImpactPct, 2);
  const highImpact =
    typeof simulation.priceImpactPct === 'number' &&
    Number.isFinite(simulation.priceImpactPct) &&
    Math.abs(simulation.priceImpactPct) > SWAP_PRICE_IMPACT_WARN_PCT;
  return {
    rate: `1 ${offerSymbol} = ${formatPlainAmount(simulation.swapRate, 6)} ${askSymbol}`,
    minAsk: `${formatPlainAmount(simulation.minAskAmount, 6)} ${askSymbol}`,
    fee: fmtPct(simulation.feePct, 2),
    impact: highImpact ? `${impactText} ⚠` : impactText,
    gas: `~${gasValue.toFixed(2)} GRAM`,
    route: `Router v${simulation.routerMajorVersion}.${simulation.routerMinorVersion}`,
  };
}

function activeSimulation(ctx: SwapViewContext): StonFiSwapSimulation | null {
  return ctx.mode() === 'testnet' ? null : ctx.state.simulation;
}

function askUsdText(ctx: SwapViewContext): string {
  const simulation = activeSimulation(ctx);
  if (!simulation) return '≈ —';
  const price = tokenUsdPrice(ctx.livePrices(), simulation.askToken);
  if (price === null) return '≈ —';
  return `≈ ${fmtUsd(simulation.askAmount * price)}`;
}

function primaryCtaLabel(ctx: SwapViewContext): string {
  const state = ctx.state;
  if (state.busy) return ctx.tr('Отправка…', 'Submitting…');
  if (!ctx.walletConnected()) return ctx.tr('Подключить кошелёк', 'Connect wallet');
  const simulation = activeSimulation(ctx);
  if (!simulation) return ctx.tr('Обменять', 'Swap');
  const offerText = `${formatPlainAmount(simulation.offerAmount)} ${displayTokenSymbol(simulation.offerToken)}`;
  const askText = `${formatPlainAmount(simulation.askAmount)} ${displayTokenSymbol(simulation.askToken)}`;
  return ctx.tr(`Обменять ${offerText} → ${askText}`, `Swap ${offerText} → ${askText}`);
}

function isPrimaryCtaEnabled(ctx: SwapViewContext): boolean {
  if (ctx.state.busy) return false;
  if (ctx.mode() === 'testnet') return false;
  if (!ctx.walletConnected()) return true;
  if (isWalletChainMismatch(ctx.mode(), ctx.walletConnectedChain())) return false;
  const simulation = ctx.state.simulation;
  if (!simulation || ctx.state.simulationLoading) return false;
  const impact = simulation.priceImpactPct;
  if (typeof impact !== 'number' || !Number.isFinite(impact)) return false;
  if (impact <= -99 || impact >= 100) return false;
  return Math.abs(impact) <= SWAP_PRICE_IMPACT_BLOCK_PCT;
}

function buildReceiptNode(ctx: SwapViewContext, receipt: SwapReceipt): HTMLElement {
  const node = el(
    'div',
    receipt.kind === 'error' ? 'banner error swap-receipt' : 'tx-receipt-card swap-receipt'
  );
  node.id = 'swapReceipt';
  node.append(el('div', 'swap-receipt-title', receipt.title));
  if (receipt.detail) node.append(el('div', 'swap-receipt-detail', receipt.detail));
  if (receipt.explorerUrl) {
    const rawLabel = receipt.explorerLabel ?? ctx.tr('Открыть в Tonviewer', 'View on Tonviewer');
    const label = rawLabel.replace(/\s*[\u2197\u2192]\s*$/u, '').trim();
    const link = el('a', 'swap-receipt-link', label);
    link.append(buildArrowSvg('up-right'));
    link.href = receipt.explorerUrl;
    link.target = '_blank';
    link.rel = 'noopener noreferrer';
    node.append(link);
  }
  if (receipt.balanceUpdating) {
    node.append(
      el('div', 'swap-receipt-balance', ctx.tr('Баланс обновляется…', 'Balance updating…'))
    );
  }
  return node;
}

function receiptDetail(simulation: StonFiSwapSimulation): string {
  return `${formatPlainAmount(simulation.offerAmount)} ${displayTokenSymbol(
    simulation.offerToken
  )} → ${formatPlainAmount(simulation.askAmount)} ${displayTokenSymbol(simulation.askToken)}`;
}

function updateQuoteDom(ctx: SwapViewContext): void {
  const state = ctx.state;
  const simulation = activeSimulation(ctx);
  const values = quoteDisplay(simulation);
  const setText = (id: string, text: string): void => {
    const node = document.getElementById(id);
    if (node) node.textContent = text;
  };
  const details = document.getElementById('swapQuoteDetails');
  if (details instanceof HTMLElement) details.hidden = !simulation;
  setText('swapQuoteRate', values.rate);
  setText('swapQuoteMinAsk', values.minAsk);
  setText('swapQuoteFee', values.fee);
  setText('swapQuoteImpact', values.impact);
  setText('swapQuoteGas', values.gas);
  setText('swapQuoteRoute', values.route);

  setText(
    'swapAskAmount',
    simulation ? formatPlainAmount(simulation.askAmount) : '—'
  );
  setText('swapAskUsd', askUsdText(ctx));
  setText('swapOfferUnit', displayTokenSymbol(state.offerToken));
  setText('swapAskUnit', displayTokenSymbol(state.askToken));
  setText('swapOfferBalance', formatBalanceText(ctx, state.offerToken));

  const status = document.getElementById('swapQuoteStatus');
  if (status instanceof HTMLElement) {
    const errorText = ctx.mode() === 'testnet' ? null : state.simulationError;
    const loading = ctx.mode() === 'testnet' ? false : state.simulationLoading;
    const notice =
      ctx.mode() === 'testnet'
        ? null
        : state.quoteStatusNotice ??
          (simulation ? swapPriceImpactNotice(ctx, simulation) : null);
    if (errorText) {
      status.textContent = errorText;
      status.className = 'status-line error swap-status';
      status.hidden = false;
    } else if (loading) {
      status.textContent = notice ?? ctx.tr('Расчёт курса…', 'Calculating quote…');
      status.className = 'status-line swap-status';
      status.hidden = false;
    } else if (notice) {
      status.textContent = notice;
      status.className = 'status-line swap-status';
      status.hidden = false;
    } else {
      status.textContent = '';
      status.className = 'status-line swap-status';
      status.hidden = true;
    }
  }

  const cta = document.getElementById('swapPrimaryCta');
  if (cta instanceof HTMLButtonElement) {
    cta.textContent = primaryCtaLabel(ctx);
    cta.disabled = !isPrimaryCtaEnabled(ctx);
  }

  const receiptHost = document.getElementById('swapReceiptHost');
  if (receiptHost) {
    if (state.receipt) setChildren(receiptHost, buildReceiptNode(ctx, state.receipt));
    else setChildren(receiptHost);
  }
}

function refreshSwapDom(ctx: SwapViewContext): void {
  if (typeof document === 'undefined') return;
  updateQuoteDom(ctx);
}

// ---------------------------------------------------------------------------
// Actions
// ---------------------------------------------------------------------------

function selectSwapToken(
  ctx: SwapViewContext,
  side: 'offer' | 'ask',
  token: StonFiTokenId
): void {
  const state = ctx.state;
  if (side === 'offer') {
    if (state.offerToken === token) return;
    if (state.askToken === token) {
      const previousOffer = state.offerToken;
      state.offerToken = token;
      state.askToken = previousOffer;
    } else {
      state.offerToken = token;
    }
  } else {
    if (state.askToken === token) return;
    if (state.offerToken === token) {
      const previousAsk = state.askToken;
      state.askToken = token;
      state.offerToken = previousAsk;
    } else {
      state.askToken = token;
    }
  }
  state.receipt = null;
  invalidateSwapQuote(ctx);
  ctx.rerender();
  maybeScheduleSwapQuote(ctx);
}

function restoreSwapPairTriggerFocus(fallbackTrigger?: HTMLElement | null): void {
  let trigger: HTMLElement | null = null;
  if (typeof document !== 'undefined') {
    const found = document.getElementById('swapPairDropdownBtn');
    if (found instanceof HTMLElement) trigger = found;
    else if (found && typeof (found as HTMLElement).focus === 'function') {
      trigger = found as HTMLElement;
    }
  }
  if (!trigger) trigger = fallbackTrigger ?? null;
  if (!trigger || typeof trigger.focus !== 'function') return;
  try {
    trigger.focus({ preventScroll: true });
  } catch {
    try {
      trigger.focus();
    } catch {
      // Ignore focus failures in restricted/headless DOM environments.
    }
  }
}

function selectSwapPair(
  ctx: SwapViewContext,
  pair: SwapPairMeta,
  fallbackTrigger?: HTMLElement | null
): void {
  const state = ctx.state;
  if (state.offerToken === pair.base && state.askToken === pair.quote) {
    restoreSwapPairTriggerFocus(fallbackTrigger);
    return;
  }
  state.offerToken = pair.base;
  state.askToken = pair.quote;
  state.receipt = null;
  invalidateSwapQuote(ctx);
  ctx.rerender();
  restoreSwapPairTriggerFocus(fallbackTrigger);
  maybeScheduleSwapQuote(ctx);
}

function flipSwapTokens(ctx: SwapViewContext): void {
  const state = ctx.state;
  const previousAskAmount = activeSimulation(ctx)?.askAmount ?? null;
  const previousOffer = state.offerToken;
  state.offerToken = state.askToken;
  state.askToken = previousOffer;
  if (previousAskAmount !== null && Number.isFinite(previousAskAmount) && previousAskAmount > 0) {
    state.offerInput = sanitizeAmountInput(formatPlainAmount(previousAskAmount, 6));
  }
  state.receipt = null;
  invalidateSwapQuote(ctx);
  ctx.rerender();
  maybeScheduleSwapQuote(ctx);
}

function handleSwapPreset(ctx: SwapViewContext, preset: number | 'max'): void {
  const state = ctx.state;
  const simulation = activeSimulation(ctx);
  const spendableUnits = spendableTokenUnits(ctx, state.offerToken, simulation);
  if (spendableUnits === null || spendableUnits <= 0n) {
    ctx.showToast(ctx.tr('Недостаточно средств на балансе', 'Insufficient balance'));
    return;
  }
  const presetPct =
    typeof preset === 'number' && Number.isFinite(preset) ? Math.floor(preset) : 0;
  if (preset !== 'max' && presetPct <= 0) return;
  const presetUnits =
    preset === 'max' ? spendableUnits : (spendableUnits * BigInt(presetPct)) / 100n;
  if (presetUnits <= 0n) return;
  const decimals = STONFI_TOKENS[state.offerToken].decimals;
  const formatted = unitsToPlainAmount(presetUnits, decimals);
  if (!(Number.parseFloat(formatted) > 0)) return;
  state.offerInput = sanitizeAmountInput(formatted);
  state.receipt = null;
  const input = document.getElementById('swapOfferInput');
  if (input instanceof HTMLInputElement) input.value = state.offerInput;
  scheduleSwapSimulation(ctx, SWAP_QUOTE_DEBOUNCE_MS);
}

function handleSlippageSelect(ctx: SwapViewContext, pct: number): void {
  const state = ctx.state;
  if (state.slippagePct === pct) return;
  state.slippagePct = pct;
  state.receipt = null;
  invalidateSwapQuote(ctx);
  ctx.rerender();
  maybeScheduleSwapQuote(ctx);
}

export interface ExecuteSwapResult {
  ok: boolean;
  error?: string;
  blocked?: 'busy' | 'testnet' | 'wallet' | 'chain' | 'simulation' | 'balance' | 'draft' | 'kyt';
}

function swapChainMismatchMessage(ctx: SwapViewContext): string {
  return ctx.tr(
    'Кошелёк подключён к другой сети TON — переключите сеть в кошельке или в настройках',
    'Wallet is connected to a different TON network — switch networks in your wallet or settings'
  );
}

async function runSwapKytGate(
  ctx: SwapViewContext,
  actorAddress: string | null | undefined
): Promise<{ allowed: true } | { allowed: false; error: string }> {
  const gate = ctx.runKytScreenedAction;
  const unavailableMessage = ctx.tr(
    'KYT-проверка недоступна (fail-closed) — обмен заблокирован',
    'KYT screening is unavailable (fail-closed) — swap blocked'
  );
  if (typeof gate !== 'function') {
    return { allowed: false, error: unavailableMessage };
  }
  let outcome: { allowed: boolean; error?: string } | null | undefined;
  try {
    outcome = await gate(
      [actorAddress],
      ctx.tr('обмен токенов', 'token swap'),
      () => true
    );
  } catch {
    return { allowed: false, error: unavailableMessage };
  }
  if (!outcome || outcome.allowed !== true) {
    const reason =
      typeof outcome?.error === 'string' && outcome.error.trim().length > 0
        ? outcome.error.trim()
        : ctx.tr(
            'KYT-проверка отклонила обмен токенов',
            'KYT screening refused the token swap'
          );
    return { allowed: false, error: reason };
  }
  return { allowed: true };
}

function validateNativeGramSwapReserve(
  ctx: SwapViewContext,
  simulation: StonFiSwapSimulation,
  tx: { amount?: unknown }
): string | null {
  if (simulation.offerToken !== 'GRAM') return null;
  const balance = balanceForToken(ctx, 'GRAM');
  if (balance === null) return null;
  const balanceNano = tonToNanoBigInt(balance);
  if (balanceNano === null) {
    return ctx.tr(
      'Не удалось проверить баланс GRAM — обмен отменён',
      'Could not verify GRAM balance — swap cancelled'
    );
  }
  if (typeof tx.amount !== 'string' || !/^\d+$/.test(tx.amount)) {
    return ctx.tr(
      'Некорректная сумма транзакции обмена',
      'Invalid swap transaction amount'
    );
  }
  let txAmountNano: bigint;
  try {
    txAmountNano = BigInt(tx.amount);
  } catch {
    return ctx.tr(
      'Некорректная сумма транзакции обмена',
      'Invalid swap transaction amount'
    );
  }
  if (txAmountNano <= 0n || txAmountNano + SWAP_GRAM_GAS_RESERVE_NANO > balanceNano) {
    return ctx.tr(
      `Недостаточно GRAM для обмена с учётом резерва газа ${SWAP_GRAM_GAS_RESERVE} GRAM`,
      `Insufficient GRAM for swap while keeping the ${SWAP_GRAM_GAS_RESERVE} GRAM network gas reserve`
    );
  }
  return null;
}

export async function executeSwap(ctx: SwapViewContext): Promise<ExecuteSwapResult> {
  const state = ctx.state;
  if (state.busy) return { ok: false, error: 'busy', blocked: 'busy' };
  const failSwap = (
    title: string,
    message: string,
    blocked: ExecuteSwapResult['blocked'],
    toastMessage: string = message
  ): ExecuteSwapResult => {
    state.receipt = {
      kind: 'error',
      title,
      detail: message,
      timeSec: Math.floor(Date.now() / 1000),
    };
    ctx.showToast(toastMessage);
    refreshSwapDom(ctx);
    return { ok: false, error: message, blocked };
  };
  const mode = ctx.mode();
  // STON.fi Router transactions are Mainnet-only: never sign or send on Testnet.
  if (mode === 'testnet') {
    const message = ctx.tr(
      'Обмен STON.fi работает только в Mainnet',
      'STON.fi swaps operate on Mainnet only'
    );
    return failSwap(
      ctx.tr('Обмен недоступен в Testnet', 'Swap unavailable on Testnet'),
      message,
      'testnet'
    );
  }
  if (!ctx.walletConnected()) {
    ctx.openWalletModal();
    return { ok: false, error: 'wallet', blocked: 'wallet' };
  }
  const connectedChain = ctx.walletConnectedChain();
  if (
    swapNetworkBlockReason(mode, connectedChain) === 'wallet_chain_mismatch' ||
    (mode !== 'demo' && isWalletChainMismatch(mode, connectedChain))
  ) {
    const message = swapChainMismatchMessage(ctx);
    return failSwap(
      ctx.tr('Неверная сеть кошелька', 'Wrong wallet network'),
      message,
      'chain',
      ctx.tr('Ошибка сети', 'Network mismatch')
    );
  }
  const simulation = state.simulation;
  if (!simulation || state.simulationLoading) {
    return { ok: false, error: 'simulation', blocked: 'simulation' };
  }

  const requestedSlippagePct = clampStonFiSlippagePct(state.slippagePct);
  if (
    typeof simulation.slippagePct !== 'number' ||
    !Number.isFinite(simulation.slippagePct) ||
    Math.abs(simulation.slippagePct - requestedSlippagePct) > 1e-9
  ) {
    state.simulation = null;
    state.simulationError = ctx.tr(
      'Котировка отклонена: слиппедж не совпадает с выбранным',
      'Quote rejected: slippage does not match the selected setting'
    );
    return failSwap(
      ctx.tr('Котировка отклонена', 'Quote rejected'),
      state.simulationError,
      'simulation'
    );
  }
  const priceImpactError = swapPriceImpactBlockMessage(ctx, simulation);
  if (priceImpactError) {
    return failSwap(
      ctx.tr('Высокое влияние на цену', 'High price impact'),
      priceImpactError,
      'simulation'
    );
  }

  if (mode === 'demo') {
    state.busy = true;
    state.receipt = null;
    refreshSwapDom(ctx);
    try {
      const kyt = await runSwapKytGate(ctx, ctx.walletAddressRaw());
      if (!kyt.allowed) {
        state.receipt = {
          kind: 'error',
          title: ctx.tr('Обмен заблокирован KYT', 'Swap blocked by KYT'),
          detail: kyt.error,
          timeSec: Math.floor(Date.now() / 1000),
        };
        ctx.showToast(kyt.error);
        refreshSwapDom(ctx);
        return { ok: false, error: kyt.error, blocked: 'kyt' };
      }
      const result = ctx.applyDemoSwap({
        offerToken: simulation.offerToken,
        offerAmount: simulation.offerAmount,
        askToken: simulation.askToken,
        askAmount: simulation.askAmount,
      });
      if (!result.ok) {
        const message = result.error ?? ctx.tr('Недостаточно средств', 'Insufficient balance');
        state.receipt = {
          kind: 'error',
          title: ctx.tr('Обмен не выполнен', 'Swap failed'),
          detail: message,
          timeSec: Math.floor(Date.now() / 1000),
        };
        ctx.showToast(message);
        refreshSwapDom(ctx);
        return { ok: false, error: message };
      }
      const title = ctx.tr('Обмен применён локально (демо)', 'Swap applied locally (demo)');
      state.receipt = {
        kind: 'ok',
        title,
        detail: receiptDetail(simulation),
        timeSec: Math.floor(Date.now() / 1000),
      };
      state.offerInput = '';
      state.simulation = null;
      state.simulationError = null;
      state.simulationLoading = false;
      state.quoteStatusNotice = null;
      state.quoteRefreshPending = false;
      state.quoteGeneration += 1;
      ctx.showToast(title);
      await ctx.refreshWalletBalances();
      return { ok: true };
    } finally {
      state.busy = false;
      ctx.rerender();
    }
  }

  if (isSwapQuoteStale(simulation, Math.floor(Date.now() / 1000))) {
    triggerStaleSwapQuoteRefresh(ctx);
    return { ok: false, error: 'quote_expired', blocked: 'simulation' };
  }

  const expectedChain = expectedChainForMode('mainnet');
  const liveConnectedChainBeforeSend = ctx.walletConnectedChain();
  if (!liveConnectedChainBeforeSend || liveConnectedChainBeforeSend !== expectedChain) {
    const message = swapChainMismatchMessage(ctx);
    state.receipt = {
      kind: 'error',
      title: ctx.tr('Неверная сеть кошелька', 'Wrong wallet network'),
      detail: message,
      timeSec: Math.floor(Date.now() / 1000),
    };
    ctx.showToast(ctx.tr('Ошибка сети', 'Network mismatch'));
    refreshSwapDom(ctx);
    return { ok: false, error: message, blocked: 'chain' };
  }
  const sendTransaction = ctx.walletSendTransaction();
  if (ctx.walletMode() !== 'tonconnect' || !sendTransaction) {
    const message = ctx.tr(
      'Отправка доступна только через подключённый TON Connect кошелёк',
      'Sending is available only via a connected TON Connect wallet'
    );
    state.receipt = {
      kind: 'error',
      title: ctx.tr('Кошелёк не готов к отправке', 'Wallet cannot send'),
      detail: message,
      timeSec: Math.floor(Date.now() / 1000),
    };
    ctx.showToast(message);
    refreshSwapDom(ctx);
    return { ok: false, error: message, blocked: 'wallet' };
  }
  const userWalletAddress = ctx.walletAddressRaw();
  if (!userWalletAddress) {
    openWalletModalFallback(ctx);
    return { ok: false, error: 'wallet', blocked: 'wallet' };
  }
  // M2: validate the live offer amount against the spendable wallet balance
  // (native GRAM keeps the gas reserve + quote forward gas) whenever known.
  const spendable = spendableBalance(ctx, simulation.offerToken, simulation);
  if (spendable !== null && simulation.offerAmount > spendable + 1e-9) {
    const offerSymbol = displayTokenSymbol(simulation.offerToken);
    const message = ctx.tr(
      `Недостаточно ${offerSymbol} на балансе (доступно: ${formatPlainAmount(spendable, 6)} ${offerSymbol})`,
      `Insufficient ${offerSymbol} balance (available: ${formatPlainAmount(spendable, 6)} ${offerSymbol})`
    );
    state.receipt = {
      kind: 'error',
      title: ctx.tr('Недостаточно средств', 'Insufficient balance'),
      detail: message,
      timeSec: Math.floor(Date.now() / 1000),
    };
    ctx.showToast(message);
    refreshSwapDom(ctx);
    return { ok: false, error: message, blocked: 'balance' };
  }
  const submittedDraft = {
    offerToken: state.offerToken,
    askToken: state.askToken,
    offerInput: state.offerInput,
    simulation,
    walletAddress: userWalletAddress,
    mode,
  };
  const submittedDraftMatches = (): boolean =>
    ctx.mode() === submittedDraft.mode &&
    ctx.walletAddressRaw() === submittedDraft.walletAddress &&
    ctx.walletMode() === 'tonconnect' &&
    state.offerToken === submittedDraft.offerToken &&
    state.askToken === submittedDraft.askToken &&
    state.offerInput === submittedDraft.offerInput &&
    state.simulation === submittedDraft.simulation;

  state.busy = true;
  state.receipt = null;
  refreshSwapDom(ctx);
  try {
    const kyt = await runSwapKytGate(ctx, userWalletAddress);
    if (!kyt.allowed) {
      state.receipt = {
        kind: 'error',
        title: ctx.tr('Обмен заблокирован KYT', 'Swap blocked by KYT'),
        detail: kyt.error,
        timeSec: Math.floor(Date.now() / 1000),
      };
      ctx.showToast(kyt.error);
      refreshSwapDom(ctx);
      return { ok: false, error: kyt.error, blocked: 'kyt' };
    }
    const referral = resolveStonFiReferralConfig();
    const tx = await buildStonFiSwapTx({
      simulation,
      userWalletAddress,
      maxSlippagePct: requestedSlippagePct,
      ...(referral
        ? { referralAddress: referral.address, referralBps: referral.bps }
        : {}),
    });
    if (!submittedDraftMatches()) {
      const message = ctx.tr(
        'Черновик обмена или кошелёк изменился во время подготовки — отправка отменена. Повторите расчёт.',
        'Swap draft or wallet changed during preparation — send cancelled. Please recalculate.'
      );
      state.receipt = {
        kind: 'error',
        title: ctx.tr('Обмен отменён', 'Swap cancelled'),
        detail: message,
        timeSec: Math.floor(Date.now() / 1000),
      };
      ctx.showToast(message);
      return { ok: false, error: message, blocked: 'draft' };
    }
    const reserveError = validateNativeGramSwapReserve(ctx, simulation, tx);
    if (reserveError) {
      state.receipt = {
        kind: 'error',
        title: ctx.tr('Недостаточно средств', 'Insufficient balance'),
        detail: reserveError,
        timeSec: Math.floor(Date.now() / 1000),
      };
      ctx.showToast(reserveError);
      refreshSwapDom(ctx);
      return { ok: false, error: reserveError, blocked: 'balance' };
    }
    const request: TonConnectRequest = {
      validUntil: Math.floor(Date.now() / 1000) + 600,
      messages: [tx],
    };
    const liveConnectedChain = ctx.walletConnectedChain();
    if (!liveConnectedChain || liveConnectedChain !== expectedChain) {
      const message = swapChainMismatchMessage(ctx);
      state.receipt = {
        kind: 'error',
        title: ctx.tr('Неверная сеть кошелька', 'Wrong wallet network'),
        detail: message,
        timeSec: Math.floor(Date.now() / 1000),
      };
      ctx.showToast(ctx.tr('Ошибка сети', 'Network mismatch'));
      return { ok: false, error: message, blocked: 'chain' };
    }
    await sendTransaction(request);
    const explorerUrl = tonviewerAddressUrl('mainnet', userWalletAddress);
    state.receipt = {
      kind: 'ok',
      title: ctx.tr('Обмен отправлен', 'Swap sent'),
      detail: receiptDetail(simulation),
      ...(explorerUrl
        ? { explorerUrl, explorerLabel: ctx.tr('Открыть в Tonviewer', 'View on Tonviewer') }
        : {}),
      balanceUpdating: true,
      timeSec: Math.floor(Date.now() / 1000),
    };
    const draftStillCurrent = submittedDraftMatches();
    if (state.offerInput === submittedDraft.offerInput) state.offerInput = '';
    if (draftStillCurrent) {
      state.simulation = null;
      state.simulationError = null;
      state.quoteStatusNotice = null;
      state.quoteRefreshPending = false;
      state.quoteGeneration += 1;
    }
    ctx.showToast(ctx.tr('Обмен отправлен', 'Swap sent'));
    scheduleSwapPostSendRefresh(ctx);
    try {
      await ctx.refreshWalletBalances();
    } catch {
      // Delayed refreshes below recover the balance once the tx settles.
    }
    return { ok: true };
  } catch (err) {
    if (isStaleStonFiQuoteError(err)) {
      triggerStaleSwapQuoteRefresh(ctx);
      return { ok: false, error: 'quote_expired', blocked: 'simulation' };
    }
    const detail = sanitizeSwapError(ctx, err);
    state.receipt = {
      kind: 'error',
      title: ctx.tr('Обмен не выполнен', 'Swap failed'),
      detail,
      timeSec: Math.floor(Date.now() / 1000),
    };
    ctx.showToast(ctx.tr('Ошибка обмена', 'Swap failed'));
    return { ok: false, error: detail };
  } finally {
    state.busy = false;
    ctx.rerender();
  }
}

async function handleSwapPrimary(ctx: SwapViewContext): Promise<void> {
  await executeSwap(ctx);
}

function openWalletModalFallback(ctx: SwapViewContext): void {
  ctx.openWalletModal();
}

// ---------------------------------------------------------------------------
// DOM builders
// ---------------------------------------------------------------------------

function buildSwapPairDropdown(ctx: SwapViewContext, pair: SwapPairMeta): HTMLElement {
  // Re-renders rebuild the card: always release listeners owned by the prior
  // dropdown instance before wiring a fresh one.
  cleanupSwapPairDropdown();
  const wrap = el('div', 'swap-pair-dropdown');
  const trigger = button('', 'swap-pair-dropdown-btn', 'swapPairDropdownBtn');
  trigger.setAttribute('aria-haspopup', 'listbox');
  trigger.setAttribute('aria-expanded', 'false');
  trigger.setAttribute('aria-controls', 'swapPairDropdownMenu');
  trigger.setAttribute(
    'aria-label',
    ctx.tr('Выбор пары обмена', 'Select swap pair')
  );
  trigger.append(
    buildTokenPairIcon(tokenIconSymbol(pair.base), tokenIconSymbol(pair.quote)),
    el('span', 'swap-pair-dropdown-label', displayPairLabel(pair.base, pair.quote)),
    buildChevronSvg('pair-dropdown-chevron')
  );

  const menu = el('div', 'chart-popover-menu swap-pair-menu');
  menu.id = 'swapPairDropdownMenu';
  menu.setAttribute('role', 'listbox');
  menu.setAttribute('aria-label', ctx.tr('Пары обмена', 'Swap pairs'));
  menu.hidden = true;

  let isOpen = false;
  let detachDocumentListeners: (() => void) | null = null;
  const optionButtons: HTMLButtonElement[] = [];
  let focusedIndex = -1;
  const selectedIndex = Math.max(
    0,
    SWAP_PAIRS.findIndex((option) => option.id === pair.id)
  );

  const nodeWithin = (node: unknown, container: unknown): boolean => {
    let current: unknown = node;
    while (current && typeof current === 'object') {
      if (current === container) return true;
      current = (current as { parentNode?: unknown }).parentNode;
    }
    return false;
  };

  const focusOption = (index: number): void => {
    if (optionButtons.length === 0) return;
    const count = optionButtons.length;
    const normalized = ((index % count) + count) % count;
    focusedIndex = normalized;
    const btn = optionButtons[normalized];
    if (typeof btn?.focus === 'function') btn.focus();
  };

  const moveFocus = (key: string): boolean => {
    if (optionButtons.length === 0) return false;
    if (key === 'ArrowDown') {
      focusOption(focusedIndex < 0 ? 0 : focusedIndex + 1);
      return true;
    }
    if (key === 'ArrowUp') {
      focusOption(focusedIndex < 0 ? optionButtons.length - 1 : focusedIndex - 1);
      return true;
    }
    if (key === 'Home') {
      focusOption(0);
      return true;
    }
    if (key === 'End') {
      focusOption(optionButtons.length - 1);
      return true;
    }
    return false;
  };

  const onDocumentClick = (event: { target?: unknown }): void => {
    if (!isOpen) return;
    if (nodeWithin(event?.target, wrap)) return;
    setOpen(false);
  };
  const onDocumentKeydown = (event: { key?: string; preventDefault?: () => void }): void => {
    if (!isOpen) return;
    const key = event?.key;
    if (key === 'Escape') {
      if (typeof event.preventDefault === 'function') event.preventDefault();
      setOpen(false);
      if (typeof trigger.focus === 'function') trigger.focus();
      return;
    }
    if (key === 'Tab') {
      // Close without blocking the browser's natural Tab focus movement.
      setOpen(false);
      return;
    }
    if (key && moveFocus(key)) {
      if (typeof event.preventDefault === 'function') event.preventDefault();
    }
  };

  const detach = (): void => {
    if (!detachDocumentListeners) return;
    const remove = detachDocumentListeners;
    detachDocumentListeners = null;
    remove();
  };

  const attach = (): void => {
    if (detachDocumentListeners || typeof document === 'undefined') return;
    document.addEventListener('click', onDocumentClick);
    document.addEventListener('keydown', onDocumentKeydown);
    detachDocumentListeners = () => {
      document.removeEventListener('click', onDocumentClick);
      document.removeEventListener('keydown', onDocumentKeydown);
    };
  };

  const setOpen = (open: boolean): void => {
    isOpen = open;
    menu.hidden = !open;
    trigger.setAttribute('aria-expanded', open ? 'true' : 'false');
    if (open) attach();
    else {
      focusedIndex = -1;
      detach();
    }
  };

  const closeForDispose = (): void => {
    detach();
    isOpen = false;
    focusedIndex = -1;
    menu.hidden = true;
    trigger.setAttribute('aria-expanded', 'false');
  };
  swapPairDropdownCleanup = closeForDispose;

  trigger.addEventListener('click', (event) => {
    if (event && typeof event.stopPropagation === 'function') event.stopPropagation();
    if (isOpen) {
      setOpen(false);
      return;
    }
    setOpen(true);
    focusOption(selectedIndex);
  });
  trigger.addEventListener(
    'keydown',
    (event: {
      key?: string;
      preventDefault?: () => void;
      stopPropagation?: () => void;
    }) => {
      if (isOpen) return; // The open menu handles keys through the document listener.
      if (event?.key !== 'ArrowDown' && event?.key !== 'ArrowUp') return;
      if (typeof event.preventDefault === 'function') event.preventDefault();
      // Do not let this opening keydown bubble into the document listener
      // that `setOpen(true)` is about to attach for the same event.
      if (typeof event.stopPropagation === 'function') event.stopPropagation();
      setOpen(true);
      focusOption(event.key === 'ArrowDown' ? 0 : optionButtons.length - 1);
    }
  );

  for (const option of SWAP_PAIRS) {
    const active = option.id === pair.id;
    const slug = option.id.toLowerCase().replace(/[^a-z0-9]+/g, '-');
    const item = button(
      '',
      `swap-pair-option${active ? ' active' : ''}`,
      `swap-pair-${slug}`
    );
    item.setAttribute('role', 'option');
    item.setAttribute('aria-selected', active ? 'true' : 'false');
    item.append(
      buildTokenPairIcon(tokenIconSymbol(option.base), tokenIconSymbol(option.quote)),
      el('span', 'swap-pair-option-label', displayPairLabel(option.base, option.quote))
    );
    item.addEventListener('click', (event) => {
      if (event && typeof event.stopPropagation === 'function') event.stopPropagation();
      setOpen(false);
      selectSwapPair(ctx, option, trigger);
      restoreSwapPairTriggerFocus(trigger);
    });
    optionButtons.push(item);
    menu.append(item);
  }

  wrap.append(trigger, menu);
  return wrap;
}

function buildSwapChartCard(ctx: SwapViewContext): HTMLElement {
  const state = ctx.state;
  const pair = swapPairForTokens(state.offerToken, state.askToken);
  const liveRate = resolveSwapPairLiveRate(ctx.livePrices(), pair.id);
  const card = el('section', 'glass-card exchange-chart-card swap-chart-card');

  const head = el('div', 'chart-card-head');
  const titleWrap = el('div');
  titleWrap.append(
    el('div', 'micro-label', 'STON.fi · DEX'),
    el('h2', 'card-title display', ctx.tr('Курс пары', 'Pair rate'))
  );

  const tools = el('div', 'swap-chart-tools');
  const pairDropdown = buildSwapPairDropdown(ctx, pair);

  const tfPills = el('div', 'chart-tf-pills swap-tf-pills');
  for (const tf of SWAP_CHART_TIMEFRAMES) {
    const active = state.chartTimeframe === tf.id;
    const pill = button(
      ctx.lang() === 'ru' ? tf.labelRu : tf.labelEn,
      `chart-tf-pill${active ? ' active' : ''}`,
      `swap-tf-${tf.id}`
    );
    pill.setAttribute('aria-pressed', active ? 'true' : 'false');
    pill.addEventListener('click', () => {
      if (state.chartTimeframe === tf.id) return;
      state.chartTimeframe = tf.id;
      state.chartHoverNormX = null;
      ctx.rerender();
    });
    tfPills.append(pill);
  }
  tools.append(pairDropdown, tfPills);
  head.append(titleWrap, tools);
  card.append(head);

  const readout = el('div', 'chart-readout-bar swap-chart-readout');
  const pairLabel = el('span', 'micro-label swap-chart-pair', displayPairLabel(pair.base, pair.quote));
  pairLabel.id = 'swapChartPairLabel';
  const rateEl = el(
    'span',
    'chart-readout-primary mono',
    formatSwapPairRate(pair.id, liveRate)
  );
  rateEl.id = 'swapChartLiveRate';
  const hoverReadout = el('span', 'swap-chart-hover-readout mono', '');
  hoverReadout.id = 'swapChartHoverReadout';
  hoverReadout.hidden = true;
  const sourceTag = el('span', 'chart-source-tag', sourceDisplay('indexer', pair.id));
  sourceTag.id = 'swapChartSource';
  readout.append(pairLabel, rateEl, hoverReadout, sourceTag);
  card.append(readout);

  const wrap = el('div', 'pool-chart-wrap swap-chart-wrap');
  wrap.id = 'swapChartWrap';
  const canvas = el('canvas', 'pool-chart-canvas swap-chart-canvas');
  canvas.id = 'swapChartCanvas';
  canvas.setAttribute('aria-hidden', 'true');
  const overlay = el('div', 'chart-state-overlay');
  overlay.id = 'swapChartOverlay';
  overlay.hidden = true;
  const overlayTitle = el('div', 'chart-state-title', '');
  overlayTitle.id = 'swapChartOverlayTitle';
  const overlaySub = el('div', 'chart-state-sub', '');
  overlaySub.id = 'swapChartOverlaySub';
  overlay.append(overlayTitle, overlaySub);
  wrap.append(canvas, overlay);
  card.append(wrap);

  const TOUCH_PAN_INTENT_PX = 6;
  let pointerDrag: {
    pointerId: number;
    pointerType: string;
    startX: number;
    startY: number;
    active: boolean;
    captured: boolean;
  } | null = null;
  const pointerNormX = (clientX: number): number | null => {
    if (typeof canvas.getBoundingClientRect === 'function') {
      const rect = canvas.getBoundingClientRect();
      if (rect && rect.width > 0) {
        return Math.max(0, Math.min(1, (clientX - rect.left) / rect.width));
      }
    }
    if (typeof canvas.width === 'number' && canvas.width > 0) {
      return Math.max(0, Math.min(1, clientX / canvas.width));
    }
    return null;
  };
  const setHoverNormX = (normX: number | null): void => {
    if (ctx.state.chartHoverNormX === normX) return;
    ctx.state.chartHoverNormX = normX;
    redrawSwapChart(ctx);
  };
  const capturePointer = (pointerId: number): void => {
    if (typeof canvas.setPointerCapture === 'function') {
      try {
        canvas.setPointerCapture(pointerId);
      } catch {
        // Pointer capture can be unavailable in synthetic events.
      }
    }
  };
  const releasePointer = (pointerId: number, captured: boolean): void => {
    if (captured && typeof canvas.releasePointerCapture === 'function') {
      try {
        canvas.releasePointerCapture(pointerId);
      } catch {
        // Pointer capture may already be released.
      }
    }
  };
  canvas.addEventListener('pointerdown', (event) => {
    if (event.pointerType === 'mouse' && typeof event.button === 'number' && event.button !== 0) {
      return;
    }
    const normX = pointerNormX(event.clientX);
    if (normX === null) return;
    const touchLike = event.pointerType === 'touch' || event.pointerType === 'pen';
    pointerDrag = {
      pointerId: event.pointerId,
      pointerType: event.pointerType || 'mouse',
      startX: event.clientX,
      startY: typeof event.clientY === 'number' ? event.clientY : 0,
      active: !touchLike,
      captured: false,
    };
    if (touchLike) {
      // Touch tap immediately shows price + timestamp at that x.
      setHoverNormX(normX);
    } else {
      pointerDrag.captured = true;
      capturePointer(event.pointerId);
      setHoverNormX(normX);
    }
  });
  canvas.addEventListener(
    'pointermove',
    (event) => {
      const normX = pointerNormX(event.clientX);
      if (normX === null) return;
      if (pointerDrag && event.pointerId === pointerDrag.pointerId) {
        if (!pointerDrag.active) {
          const dx = event.clientX - pointerDrag.startX;
          const dy =
            (typeof event.clientY === 'number' ? event.clientY : 0) - pointerDrag.startY;
          const absDx = Math.abs(dx);
          const absDy = Math.abs(dy);
          if (absDx < TOUCH_PAN_INTENT_PX && absDy < TOUCH_PAN_INTENT_PX) {
            setHoverNormX(normX);
            return;
          }
          if (absDy >= absDx) {
            // Vertical swipe belongs to page scrolling; clear the crosshair.
            pointerDrag = null;
            setHoverNormX(null);
            return;
          }
          pointerDrag.active = true;
          if (!pointerDrag.captured) {
            pointerDrag.captured = true;
            capturePointer(event.pointerId);
          }
        }
        if (event.cancelable) event.preventDefault();
        setHoverNormX(normX);
        return;
      }
      if (pointerDrag || event.pointerType === 'touch') return;
      setHoverNormX(normX);
    },
    { passive: false }
  );
  const endPointerDrag = (event: PointerEvent, cancelled: boolean): void => {
    if (!pointerDrag) return;
    if (typeof event.pointerId === 'number' && event.pointerId !== pointerDrag.pointerId) {
      return;
    }
    const captured = pointerDrag.captured;
    const pointerId = pointerDrag.pointerId;
    const wasTouch = pointerDrag.pointerType === 'touch' || pointerDrag.pointerType === 'pen';
    pointerDrag = null;
    releasePointer(pointerId, captured);
    if (wasTouch || cancelled) setHoverNormX(null);
  };
  canvas.addEventListener('pointerup', (event) => endPointerDrag(event, false));
  canvas.addEventListener('pointercancel', (event) => endPointerDrag(event, true));
  canvas.addEventListener('pointerleave', () => {
    if (pointerDrag) return;
    if (ctx.state.chartHoverNormX === null) return;
    setHoverNormX(null);
  });

  return card;
}

function buildTokenPill(
  ctx: SwapViewContext,
  side: 'offer' | 'ask',
  token: StonFiTokenId,
  active: boolean
): HTMLButtonElement {
  const pill = button('', `swap-token-pill${active ? ' active' : ''}`);
  pill.dataset.token = token;
  pill.setAttribute('aria-pressed', active ? 'true' : 'false');
  pill.append(
    buildTokenIcon(tokenIconSymbol(token), 'swap-token-icon', true),
    el('span', undefined, displayTokenSymbol(token))
  );
  pill.addEventListener('click', () => selectSwapToken(ctx, side, token));
  return pill;
}

function buildOfferRow(ctx: SwapViewContext): HTMLElement {
  const state = ctx.state;
  const row = el('div', 'swap-token-row swap-offer-row');
  const head = el('div', 'swap-token-head');
  head.append(el('span', 'micro-label', ctx.tr('Отдаёте', 'You pay')));
  const balanceWrap = el('span', 'swap-balance');
  const balanceVal = el('span', 'ticket-balance-val mono', formatBalanceText(ctx, state.offerToken));
  balanceVal.id = 'swapOfferBalance';
  balanceWrap.append(el('span', 'micro-label', ctx.tr('Баланс', 'Balance')), balanceVal);
  head.append(balanceWrap);
  row.append(head);

  const pills = el('div', 'swap-token-pills');
  for (const token of SWAP_TOKEN_IDS) {
    pills.append(buildTokenPill(ctx, 'offer', token, token === state.offerToken));
  }
  row.append(pills);

  const amountWrap = el('div', 'amount-wrap has-unit');
  const input = el('input', 'field-input swap-amount-input');
  input.id = 'swapOfferInput';
  input.type = 'text';
  input.inputMode = 'decimal';
  input.autocomplete = 'off';
  input.placeholder = '0.00';
  input.value = state.offerInput;
  input.setAttribute(
    'aria-label',
    ctx.tr('Сумма к обмену', 'Amount to swap')
  );
  input.addEventListener('input', () => {
    const sanitized = sanitizeAmountInput(input.value);
    state.offerInput = sanitized;
    if (input.value !== sanitized) input.value = sanitized;
    state.receipt = null;
    scheduleSwapSimulation(ctx, SWAP_QUOTE_DEBOUNCE_MS);
  });
  const unit = el('span', 'amount-unit', displayTokenSymbol(state.offerToken));
  unit.id = 'swapOfferUnit';
  amountWrap.append(input, unit);
  row.append(amountWrap);

  const presets = el('div', 'pct-presets swap-presets');
  const presetDefs: Array<[number | 'max', string, string]> = [
    [25, '25%', 'swap-preset-25'],
    [50, '50%', 'swap-preset-50'],
    [75, '75%', 'swap-preset-75'],
    ['max', 'MAX', 'swap-preset-max'],
  ];
  for (const [preset, label, id] of presetDefs) {
    const btn = button(label, 'pct-preset-btn swap-preset-btn', id);
    btn.dataset.preset = String(preset);
    btn.addEventListener('click', () => handleSwapPreset(ctx, preset));
    presets.append(btn);
  }
  row.append(presets);

  if (state.offerToken === 'GRAM') {
    row.append(
      el(
        'div',
        'hint swap-gas-note',
        ctx.tr(
          'При продаже GRAM резервируется 0.5 GRAM на газ сети',
          'Selling GRAM reserves 0.5 GRAM for network gas'
        )
      )
    );
  }
  return row;
}

function buildAskRow(ctx: SwapViewContext): HTMLElement {
  const state = ctx.state;
  const simulation = activeSimulation(ctx);
  const row = el('div', 'swap-token-row swap-ask-row');
  const head = el('div', 'swap-token-head');
  head.append(el('span', 'micro-label', ctx.tr('Получаете', 'You receive')));
  row.append(head);

  const pills = el('div', 'swap-token-pills');
  for (const token of SWAP_TOKEN_IDS) {
    pills.append(buildTokenPill(ctx, 'ask', token, token === state.askToken));
  }
  row.append(pills);

  const outputWrap = el('div', 'amount-wrap has-unit swap-ask-output');
  const amount = el(
    'span',
    'swap-ask-amount mono',
    simulation ? formatPlainAmount(simulation.askAmount) : '—'
  );
  amount.id = 'swapAskAmount';
  const unit = el('span', 'amount-unit', displayTokenSymbol(state.askToken));
  unit.id = 'swapAskUnit';
  outputWrap.append(amount, unit);
  row.append(outputWrap);

  const usd = el('div', 'hint swap-ask-usd', askUsdText(ctx));
  usd.id = 'swapAskUsd';
  row.append(usd);
  return row;
}

function buildQuoteDetails(ctx: SwapViewContext): HTMLElement {
  const simulation = activeSimulation(ctx);
  const values = quoteDisplay(simulation);
  const section = el('div', 'swap-quote');
  section.id = 'swapQuoteDetails';
  section.hidden = !simulation;

  const addRow = (label: string, valueId: string, value: string): void => {
    const row = el('div', 'swap-quote-row');
    row.append(el('span', 'muted', label), el('span', 'mono', value));
    const valueEl = row.lastElementChild;
    if (valueEl instanceof HTMLElement) valueEl.id = valueId;
    section.append(row);
  };
  addRow(ctx.tr('Курс', 'Rate'), 'swapQuoteRate', values.rate);
  addRow(ctx.tr('Мин. к получению', 'Min. received'), 'swapQuoteMinAsk', values.minAsk);
  addRow(ctx.tr('Комиссия STON.fi', 'STON.fi fee'), 'swapQuoteFee', values.fee);
  addRow(ctx.tr('Влияние на цену', 'Price impact'), 'swapQuoteImpact', values.impact);
  addRow(ctx.tr('Газ', 'Gas'), 'swapQuoteGas', values.gas);
  addRow(ctx.tr('Маршрут', 'Route'), 'swapQuoteRoute', values.route);
  return section;
}

function buildSlippageRow(ctx: SwapViewContext): HTMLElement {
  const state = ctx.state;
  const row = el('div', 'swap-slippage-row');
  row.append(el('span', 'micro-label', ctx.tr('Слиппедж', 'Slippage')));
  const pills = el('div', 'swap-slippage-pills');
  for (const pct of SWAP_SLIPPAGE_OPTIONS) {
    const active = state.slippagePct === pct;
    const btn = button(
      `${pct}%`,
      `swap-slip-pill${active ? ' active' : ''}`,
      `swap-slip-${String(pct).replace('.', '_')}`
    );
    btn.setAttribute('aria-pressed', active ? 'true' : 'false');
    btn.addEventListener('click', () => handleSlippageSelect(ctx, pct));
    pills.append(btn);
  }
  row.append(pills);
  return row;
}

function buildSwapTestnetNotice(ctx: SwapViewContext): HTMLElement {
  const notice = el('div', 'swap-testnet-notice');
  notice.id = 'swapTestnetNotice';
  notice.setAttribute('role', 'note');
  notice.append(
    el(
      'div',
      'swap-testnet-title',
      ctx.tr('Обмен STON.fi работает только в Mainnet', 'STON.fi swaps operate on Mainnet only')
    ),
    el(
      'div',
      'swap-testnet-copy',
      ctx.tr(
        'Транзакции STON.fi Router недоступны в Testnet. Переключите сеть приложения на Mainnet, чтобы обменивать токены.',
        'STON.fi Router transactions are unavailable on Testnet. Switch the app network to Mainnet to swap tokens.'
      )
    )
  );
  const switchBtn = button(
    ctx.tr('Переключить на Mainnet', 'Switch to Mainnet'),
    'btn sm',
    'swapSwitchMainnetBtn'
  );
  switchBtn.addEventListener('click', () => ctx.switchNetworkMode?.('mainnet'));
  notice.append(switchBtn);
  return notice;
}

function buildSwapTicket(ctx: SwapViewContext): HTMLElement {
  const state = ctx.state;
  const ticket = el(
    'section',
    `glass-card order-ticket-card swap-ticket-card${ctx.mode() === 'testnet' ? ' swap-testnet-locked' : ''}`
  );

  const head = el('div', 'card-head swap-ticket-head');
  const titleWrap = el('div');
  const titleRow = el('div', 'row wrap swap-title-row');
  const stonfiBadge = el('a', 'badge accent swap-stonfi-badge swap-stonfi-link', 'STON.fi');
  stonfiBadge.append(buildArrowSvg('up-right'));
  stonfiBadge.href = 'https://ston.fi';
  stonfiBadge.target = '_blank';
  stonfiBadge.rel = 'noopener noreferrer';
  titleRow.append(
    el('h2', 'card-title display', ctx.tr('Обмен токенов', 'Token Swap')),
    stonfiBadge
  );
  titleWrap.append(
    titleRow,
    el(
      'p',
      'card-sub',
      ctx.tr(
        'Некастодиальный обмен через STON.fi Router',
        'Non-custodial swap via STON.fi Router'
      )
    )
  );
  head.append(titleWrap);
  ticket.append(head);
  if (ctx.mode() === 'testnet') ticket.append(buildSwapTestnetNotice(ctx));

  ticket.append(buildOfferRow(ctx));

  const flipRow = el('div', 'swap-flip-row');
  const flipBtn = button('⇅', 'swap-flip-btn btn-glass', 'swapFlipBtn');
  flipBtn.title = ctx.tr('Поменять токены местами', 'Flip tokens');
  flipBtn.setAttribute('aria-label', ctx.tr('Поменять токены местами', 'Flip tokens'));
  flipBtn.addEventListener('click', () => flipSwapTokens(ctx));
  flipRow.append(flipBtn);
  ticket.append(flipRow);

  ticket.append(buildAskRow(ctx));
  ticket.append(buildSlippageRow(ctx));
  ticket.append(buildQuoteDetails(ctx));

  const suppressedStatus = ctx.mode() === 'testnet';
  const statusSimulation = suppressedStatus ? null : activeSimulation(ctx);
  const statusError = suppressedStatus ? null : state.simulationError;
  const statusLoading = suppressedStatus ? false : state.simulationLoading;
  const statusNotice = suppressedStatus
    ? null
    : state.quoteStatusNotice ??
      (statusSimulation ? swapPriceImpactNotice(ctx, statusSimulation) : null);
  const status = el(
    'div',
    'status-line swap-status',
    statusError
      ? statusError
      : statusLoading
        ? statusNotice ?? ctx.tr('Расчёт курса…', 'Calculating quote…')
        : statusNotice ?? ''
  );
  status.id = 'swapQuoteStatus';
  status.hidden = !statusError && !statusNotice && !statusLoading;
  if (statusError) status.className = 'status-line error swap-status';
  ticket.append(status);

  const receiptHost = el('div', 'swap-receipt-host');
  receiptHost.id = 'swapReceiptHost';
  if (state.receipt) receiptHost.append(buildReceiptNode(ctx, state.receipt));
  ticket.append(receiptHost);

  const cta = button(
    primaryCtaLabel(ctx),
    'btn-ceramic tx-primary-cta btn-block',
    'swapPrimaryCta'
  );
  cta.disabled = !isPrimaryCtaEnabled(ctx);
  cta.addEventListener('click', () => {
    void handleSwapPrimary(ctx);
  });
  ticket.append(cta);

  const attributionLink = el(
    'a',
    'swap-attribution swap-attribution-link hint',
    STONFI_ATTRIBUTION
  );
  attributionLink.href = 'https://ston.fi';
  attributionLink.target = '_blank';
  attributionLink.rel = 'noopener noreferrer';
  ticket.append(attributionLink);
  return ticket;
}

export function buildSwapPage(ctx: SwapViewContext): HTMLElement[] {
  const grid = el('div', 'exchange-grid swap-grid');
  const mainCol = el('div', 'exchange-main-col');
  mainCol.append(buildSwapChartCard(ctx));
  const orderCol = el('aside', 'exchange-order-col');
  orderCol.append(buildSwapTicket(ctx));
  grid.append(mainCol, orderCol);
  return [grid];
}
