/**
 * On-chain market activity history via TonAPI account events.
 *
 * The Trade page keeps a local "Session transaction history" (transactions the
 * user built/signed in this browser session). This module adds the complementary
 * on-chain view: recent protocol events observed on the selected market pool
 * contract, decoded into human labels and linked to tonviewer.
 *
 * Pure data helpers (no DOM, no calls at import time) so they can be unit
 * tested in Node.
 */

import { canonicalizeTonAddress } from '../walletAdapter';

export type OnchainNetwork = 'mainnet' | 'testnet';

export interface OnchainHistoryEntry {
  eventId: string;
  timestampSec: number;
  actionLabel: string;
  amountText: string;
  success: boolean;
  pending: boolean;
  txHash: string;
  explorerUrl: string;
}

export interface OnchainHistoryFetchResult {
  entries: OnchainHistoryEntry[];
  rawEventCount: number;
  pagesFetched: number;
}

export interface OnchainMarketMeta {
  colSymbol: string;
  loanSymbol: string;
  colJettonMaster?: string;
  loanJettonMaster?: string;
}

export interface FetchOnchainHistoryOptions {
  network: OnchainNetwork;
  poolAddress: string;
  market: OnchainMarketMeta;
  limit?: number;
  timeoutMs?: number;
  fetchImpl?: typeof fetch;
}

// User-facing protocol opcodes only. Internal/system ops (oracle root pushes,
// wallet setup, acks) are intentionally ignored so the history stays readable.
const USER_OP_LABELS: ReadonlyArray<readonly [string, string]> = [
  ['0xae200001', 'Supply'],
  ['0xae200002', 'Deposit collateral'],
  ['0xae200010', 'Withdraw collateral'],
  ['0xae200011', 'Withdraw supply'],
  ['0xae200020', 'Borrow'],
  ['0xae200021', 'Borrow'],
  ['0xae200030', 'Repay'],
  ['0xae200040', 'Liquidation'],
  ['0xae200060', 'Emergency exit'],
  ['0xae100001', 'Position init'],
  ['0xae100010', 'Withdraw collateral'],
  ['0xae100011', 'Withdraw supply'],
  ['0xae100012', 'Borrow request'],
  ['0xae100014', 'Emergency exit'],
  ['0xae100015', 'Retry release'],
  ['0xae100016', 'Recover lock'],
  ['0xae300001', 'Claim refund'],
];

export function onchainApiBase(network: OnchainNetwork): string {
  return network === 'testnet' ? 'https://testnet.tonapi.io' : 'https://tonapi.io';
}

export function tonviewerTxUrl(network: OnchainNetwork, hash: string): string {
  const host = network === 'testnet' ? 'https://testnet.tonviewer.com' : 'https://tonviewer.com';
  return `${host}/transaction/${encodeURIComponent(hash)}`;
}

function normalizeCursor(value: unknown): string {
  if (typeof value === 'number') {
    return Number.isFinite(value) && value > 0 ? String(Math.trunc(value)) : '';
  }
  if (typeof value === 'string') {
    const trimmed = value.trim();
    return /^[0-9]+$/.test(trimmed) && !/^0+$/.test(trimmed) ? trimmed : '';
  }
  return '';
}

export function onchainMarketEventsUrl(
  network: OnchainNetwork,
  poolAddress: string,
  limit = 12,
  beforeLt?: string | number | null
): string {
  const safeLimit = Number.isInteger(limit) && limit > 0 ? Math.min(50, limit) : 12;
  const base = `${onchainApiBase(network)}/v2/accounts/${encodeURIComponent(poolAddress)}/events?limit=${safeLimit}`;
  const cursor = normalizeCursor(beforeLt);
  return cursor ? `${base}&before_lt=${encodeURIComponent(cursor)}` : base;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function asString(value: unknown): string {
  return typeof value === 'string' ? value.trim() : '';
}

function normalizeAddressKey(raw: unknown): string {
  const s = asString(raw);
  if (!s) return '';
  try {
    return canonicalizeTonAddress(s).raw.toLowerCase();
  } catch {
    return s.toLowerCase();
  }
}

function normalizeOpcode(raw: unknown): string {
  const s = asString(raw).toLowerCase();
  if (!/^0x[0-9a-f]+$/.test(s)) return '';
  try {
    return '0x' + BigInt(s).toString(16);
  } catch {
    return '';
  }
}

function formatRawTokenAmount(raw: unknown, decimalsRaw: unknown): string {
  const rawStr = typeof raw === 'string' ? raw.trim() : typeof raw === 'number' && Number.isFinite(raw) ? String(raw) : '';
  if (!/^[0-9]+$/.test(rawStr)) return '';
  let amount: bigint;
  try {
    amount = BigInt(rawStr);
  } catch {
    return '';
  }
  if (amount === 0n) return '';
  const decimalsNum = typeof decimalsRaw === 'number' ? decimalsRaw : typeof decimalsRaw === 'string' ? Number(decimalsRaw) : 9;
  const decimals = Number.isInteger(decimalsNum) && decimalsNum >= 0 && decimalsNum <= 18 ? decimalsNum : 9;
  const universe = 10n ** BigInt(decimals);
  const whole = amount / universe;
  const frac = amount % universe;
  let fracStr = frac.toString().padStart(decimals, '0').slice(0, 4).replace(/0+$/, '');
  const wholeStr = whole.toString().replace(/\B(?=(\d{3})+(?!\d))/g, ',');
  if (!fracStr) return whole === 0n ? '<0.0001' : wholeStr;
  return `${wholeStr}.${fracStr}`;
}

function resolveJettonSymbol(
  jettonAddress: unknown,
  jettonSymbol: unknown,
  market: OnchainMarketMeta
): string {
  const address = normalizeAddressKey(jettonAddress);
  if (address) {
    const colMaster = normalizeAddressKey(market.colJettonMaster);
    const loanMaster = normalizeAddressKey(market.loanJettonMaster);
    if (colMaster && address === colMaster) return market.colSymbol;
    if (loanMaster && address === loanMaster) return market.loanSymbol;
  }
  const sym = asString(jettonSymbol);
  if (sym && !/^unknown token/i.test(sym)) return sym.toUpperCase() === 'TON' ? 'GRAM' : sym;
  return '';
}

function extractAmountText(actions: unknown[], market: OnchainMarketMeta): string {
  const parts: string[] = [];
  const seen = new Set<string>();
  for (const action of actions) {
    if (!isRecord(action)) continue;
    const kind = asString(action.type);
    if (kind !== 'JettonMint' && kind !== 'JettonTransfer') continue;
    const payload = action[kind];
    if (!isRecord(payload)) continue;
    const jetton = isRecord(payload.jetton) ? payload.jetton : {};
    const amount = formatRawTokenAmount(payload.amount, jetton.decimals);
    if (!amount) continue;
    const symbol = resolveJettonSymbol(jetton.address, jetton.symbol, market);
    const text = symbol ? `${amount} ${symbol}` : amount;
    if (seen.has(text)) continue;
    seen.add(text);
    parts.push(text);
  }
  return parts.join(' + ');
}

function extractActionLabel(actions: unknown[]): string {
  const ops: string[] = [];
  for (const action of actions) {
    if (!isRecord(action)) continue;
    const execPayload = isRecord(action.SmartContractExec) ? action.SmartContractExec : null;
    if (execPayload) {
      const op = normalizeOpcode(execPayload.operation);
      if (op) ops.push(op);
    }
  }
  for (const [op, label] of USER_OP_LABELS) {
    if (ops.includes(op)) return label;
  }
  return '';
}

function extractTxHash(event: Record<string, unknown>, actions: unknown[]): string {
  for (const action of actions) {
    if (!isRecord(action)) continue;
    const txs = action.base_transactions;
    if (Array.isArray(txs)) {
      const first = txs.find((t) => typeof t === 'string' && /^[0-9a-fA-F]{64}$/.test(t));
      if (typeof first === 'string') return first.toLowerCase();
    }
  }
  const id = asString(event.event_id);
  return /^[0-9a-fA-F]{64}$/.test(id) ? id.toLowerCase() : '';
}

export function parseTonApiHistoryEvents(
  raw: unknown,
  market: OnchainMarketMeta,
  network: OnchainNetwork
): OnchainHistoryEntry[] {
  if (!isRecord(raw)) return [];
  const eventsRaw = raw.events;
  if (!Array.isArray(eventsRaw)) return [];

  const out: OnchainHistoryEntry[] = [];
  for (const rawEvent of eventsRaw) {
    if (!isRecord(rawEvent)) continue;
    const actions = Array.isArray(rawEvent.actions) ? rawEvent.actions : [];
    const actionLabel = extractActionLabel(actions);
    if (!actionLabel) continue;
    const timestampSec =
      typeof rawEvent.timestamp === 'number' && Number.isFinite(rawEvent.timestamp)
        ? rawEvent.timestamp
        : 0;
    const eventId = asString(rawEvent.event_id);
    const txHash = extractTxHash(rawEvent, actions);
    if (!eventId || !txHash) continue;
    const pending =
      rawEvent.in_progress === true ||
      timestampSec <= 0 ||
      actions.some((a) => isRecord(a) && asString(a.status).toLowerCase() === 'pending');
    const success =
      !pending &&
      actions.every((a) => !isRecord(a) || asString(a.status).toLowerCase() === 'ok');
    const amountText = extractAmountText(actions, market);
    out.push({
      eventId,
      timestampSec,
      actionLabel,
      amountText,
      success,
      pending,
      txHash,
      explorerUrl: tonviewerTxUrl(network, txHash),
    });
  }
  out.sort((a, b) => b.timestampSec - a.timestampSec);
  return out;
}

const HISTORY_PAGE_SIZE = 50;
const MAX_HISTORY_PAGES = 10;

export async function fetchTonApiMarketHistoryResult(
  options: FetchOnchainHistoryOptions
): Promise<OnchainHistoryFetchResult | null> {
  const pool = asString(options.poolAddress);
  if (!pool) return null;
  const requested = options.limit;
  const targetLimit =
    typeof requested === 'number' && Number.isInteger(requested) && requested > 0
      ? Math.min(50, requested)
      : 12;
  const timeoutMs =
    typeof options.timeoutMs === 'number' && Number.isFinite(options.timeoutMs) && options.timeoutMs > 0
      ? Math.min(30_000, Math.max(100, options.timeoutMs))
      : 6_000;
  const controller = typeof AbortController !== 'undefined' ? new AbortController() : null;
  const timer = controller ? setTimeout(() => controller.abort(), timeoutMs) : null;
  const collected: OnchainHistoryEntry[] = [];
  const seen = new Set<string>();
  let rawEventCount = 0;
  let pagesFetched = 0;
  const snapshot = (): OnchainHistoryFetchResult => {
    const sorted = collected.slice().sort((a, b) => b.timestampSec - a.timestampSec);
    return { entries: sorted.slice(0, targetLimit), rawEventCount, pagesFetched };
  };
  const partialOrError = (): OnchainHistoryFetchResult | null =>
    collected.length > 0 ? snapshot() : null;
  try {
    const fetchFn = options.fetchImpl ?? fetch;
    let cursor: string | undefined;
    for (let page = 0; page < MAX_HISTORY_PAGES; page++) {
      const url = onchainMarketEventsUrl(options.network, pool, HISTORY_PAGE_SIZE, cursor);
      let res: Response;
      try {
        res = await fetchFn(url, {
          method: 'GET',
          headers: { Accept: 'application/json' },
          signal: controller ? controller.signal : undefined,
        });
      } catch {
        return partialOrError();
      }
      if (!res.ok) return partialOrError();
      let json: unknown;
      try {
        json = await res.json();
      } catch {
        return partialOrError();
      }
      if (!isRecord(json) || !Array.isArray(json.events)) return partialOrError();
      pagesFetched += 1;
      rawEventCount += json.events.length;
      for (const entry of parseTonApiHistoryEvents(json, options.market, options.network)) {
        if (seen.has(entry.eventId)) continue;
        seen.add(entry.eventId);
        collected.push(entry);
      }
      if (collected.length >= targetLimit) break;
      const nextCursor = normalizeCursor(json.next_from);
      if (!nextCursor || nextCursor === cursor || json.events.length === 0) break;
      cursor = nextCursor;
    }
    return snapshot();
  } catch {
    return partialOrError();
  } finally {
    if (timer !== null) clearTimeout(timer);
  }
}

export async function fetchTonApiMarketHistory(
  options: FetchOnchainHistoryOptions
): Promise<OnchainHistoryEntry[] | null> {
  const result = await fetchTonApiMarketHistoryResult(options);
  return result ? result.entries : null;
}
