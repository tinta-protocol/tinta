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

export type OnchainNetwork = 'mainnet' | 'testnet';

export interface OnchainHistoryEntry {
  eventId: string;
  timestampSec: number;
  actionLabel: string;
  amountText: string;
  success: boolean;
  txHash: string;
  explorerUrl: string;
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

export function onchainMarketEventsUrl(
  network: OnchainNetwork,
  poolAddress: string,
  limit = 12
): string {
  const safeLimit = Number.isInteger(limit) && limit > 0 ? Math.min(50, limit) : 12;
  return `${onchainApiBase(network)}/v2/accounts/${encodeURIComponent(poolAddress)}/events?limit=${safeLimit}`;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function asString(value: unknown): string {
  return typeof value === 'string' ? value.trim() : '';
}

function normalizeAddressKey(raw: unknown): string {
  const s = asString(raw).toLowerCase();
  if (!s) return '';
  // TonAPI returns raw `0:...` addresses; indexer telemetry uses raw too, but
  // be tolerant of friendly forms by keeping only the comparison-safe suffix.
  return s;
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
  return fracStr ? `${wholeStr}.${fracStr}` : wholeStr;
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
    return symbol ? `${amount} ${symbol}` : amount;
  }
  return '';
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
    const success = actions.every((a) => !isRecord(a) || asString(a.status) === 'ok');
    const amountText = extractAmountText(actions, market);
    out.push({
      eventId,
      timestampSec,
      actionLabel,
      amountText,
      success,
      txHash,
      explorerUrl: tonviewerTxUrl(network, txHash),
    });
  }
  out.sort((a, b) => b.timestampSec - a.timestampSec);
  return out;
}

export async function fetchTonApiMarketHistory(
  options: FetchOnchainHistoryOptions
): Promise<OnchainHistoryEntry[] | null> {
  const pool = asString(options.poolAddress);
  if (!pool) return null;
  const url = onchainMarketEventsUrl(options.network, pool, options.limit ?? 12);
  const timeoutMs =
    typeof options.timeoutMs === 'number' && Number.isFinite(options.timeoutMs) && options.timeoutMs > 0
      ? Math.min(30_000, Math.max(100, options.timeoutMs))
      : 6_000;
  const controller = typeof AbortController !== 'undefined' ? new AbortController() : null;
  const timer = controller ? setTimeout(() => controller.abort(), timeoutMs) : null;
  try {
    const fetchFn = options.fetchImpl ?? fetch;
    const res = await fetchFn(url, {
      method: 'GET',
      headers: { Accept: 'application/json' },
      signal: controller ? controller.signal : undefined,
    });
    if (!res.ok) return null;
    const json: unknown = await res.json();
    return parseTonApiHistoryEvents(json, options.market, options.network);
  } catch {
    return null;
  } finally {
    if (timer !== null) clearTimeout(timer);
  }
}
