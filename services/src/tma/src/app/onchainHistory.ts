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

import { normalizeIndexerBaseUrl } from '../livePrices';
import { canonicalizeTonAddress } from '../walletAdapter';

export type OnchainNetwork = 'mainnet' | 'testnet';
export type OnchainActionDirection = 'inflow' | 'outflow' | 'liquidation' | 'neutral';

export interface OnchainHistoryEntry {
  eventId: string;
  timestampSec: number;
  actionLabel: string;
  amountText: string;
  success: boolean;
  pending: boolean;
  txHash: string;
  explorerUrl: string;
  direction: OnchainActionDirection;
  amountNum: number | null;
  tokenSymbol: string;
  actorAddress: string;
  actorExplorerUrl: string;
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
  indexerBaseUrl?: string | null;
  marketId?: number;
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

/** Canonical TON `networkId` values stored by the PQ contracts. */
export function expectedTonNetworkId(network: OnchainNetwork): number {
  return network === 'testnet' ? -3 : -239;
}

export interface OnchainPqSlotState {
  slot: number;
  nextLeaf: number;
  /** Canonical 0x + 16 lowercase hex digits (uint64 sliding-window bitmap). */
  bitmap: string;
}

export interface OnchainPqStateResult {
  initialized: boolean;
  xmssRootHex: string | null;
  xmssHeight: number;
  networkId: number | null;
  /** Decoded from all 13 getPqState stack items when the full stack is present. */
  slots?: OnchainPqSlotState[];
}

export interface FetchOnchainPqStateOptions {
  network: OnchainNetwork;
  positionAddress: string;
  indexerBaseUrl?: string | null;
  timeoutMs?: number;
  fetchImpl?: typeof fetch;
}

const UINT256_MASK = (1n << 256n) - 1n;

function readStackNum(item: unknown): bigint | null {
  if (!isRecord(item)) return null;
  const raw = item.num;
  if (typeof raw === 'number') {
    return Number.isSafeInteger(raw) ? BigInt(raw) : null;
  }
  if (typeof raw !== 'string') return null;
  const text = raw.trim();
  if (text === '') return null;
  let negative = false;
  let unsigned = text;
  if (unsigned[0] === '-' || unsigned[0] === '+') {
    negative = unsigned[0] === '-';
    unsigned = unsigned.slice(1);
  }
  // Validate the unsigned portion explicitly: BigInt() rejects signed hex
  // literals ("-0xef") and would accept malformed signs like "+-1" or
  // "- 0x1" inconsistently across engines, so strip one optional sign first.
  if (!/^(?:0[xX][0-9a-fA-F]+|[0-9]+)$/.test(unsigned)) return null;
  try {
    const value = BigInt(unsigned);
    return negative ? -value : value;
  } catch {
    return null;
  }
}

function bigintToUint256Hex(value: bigint): string {
  return (value & UINT256_MASK).toString(16).padStart(64, '0');
}

function bigintToSafeInt(value: bigint | null): number | null {
  if (value === null) return null;
  const num = Number(value);
  return Number.isFinite(num) && Number.isInteger(num) ? num : null;
}

const UINT64_MAX = 0xffffffffffffffffn;

/**
 * Parse a TonAPI `getPqState` run-method response into the full position PQ
 * state (13 contract stack items):
 *   [0] xmssRoot uint256, [1] pkSeed uint256, [2] xmssHeight uint8,
 *   [3] networkId int32, [4] tep911BackupHash uint256,
 *   [5..12] four (nextLeaf uint16, bitmap uint64) slot pairs.
 * Pure and never throws. Slot pairs are included only when all four pairs are
 * present and valid (missing/malformed slot state omits `slots` so signing can
 * fail closed instead of guessing zero consumed counters).
 */
export function parseOnchainPqStateResponse(
  payload: unknown,
  expectedNetwork?: OnchainNetwork
): OnchainPqStateResult | null {
  try {
    if (!isRecord(payload)) return null;
    if (payload.success !== true) return null;
    if (payload.exit_code !== 0) return null;
    const stack = payload.stack;
    if (!Array.isArray(stack) || stack.length < 4) return null;
    const rootValue = readStackNum(stack[0]);
    const rootHex =
      rootValue !== null && rootValue >= 0n ? bigintToUint256Hex(rootValue) : null;
    const heightValue = bigintToSafeInt(readStackNum(stack[2]));
    const height = heightValue !== null && heightValue >= 0 ? heightValue : 0;
    const networkId = bigintToSafeInt(readStackNum(stack[3]));
    const initialized =
      height > 0 && rootHex !== null && !/^0+$/.test(rootHex);
    if (
      initialized &&
      expectedNetwork !== undefined &&
      networkId !== expectedTonNetworkId(expectedNetwork)
    ) {
      return null;
    }
    let slots: OnchainPqSlotState[] | undefined;
    if (stack.length >= 13) {
      const parsedSlots: OnchainPqSlotState[] = [];
      let slotsValid = true;
      for (let slotIndex = 0; slotIndex < 4; slotIndex++) {
        const nextLeaf = bigintToSafeInt(readStackNum(stack[5 + slotIndex * 2]));
        const bitmap = readStackNum(stack[6 + slotIndex * 2]);
        if (
          nextLeaf === null ||
          nextLeaf < 0 ||
          nextLeaf > 0xffff ||
          bitmap === null ||
          bitmap < 0n ||
          bitmap > UINT64_MAX
        ) {
          slotsValid = false;
          break;
        }
        parsedSlots.push({
          slot: slotIndex,
          nextLeaf,
          bitmap: `0x${bitmap.toString(16).padStart(16, '0')}`,
        });
      }
      if (slotsValid) slots = parsedSlots;
    }
    return {
      initialized,
      xmssRootHex: rootHex,
      xmssHeight: height,
      networkId,
      ...(slots ? { slots } : {}),
    };
  } catch {
    return null;
  }
}

export function onchainPqStateUrl(network: OnchainNetwork, positionAddress: string): string {
  return `${onchainApiBase(network)}/v2/blockchain/accounts/${encodeURIComponent(positionAddress)}/methods/getPqState`;
}

export function onchainIndexerPqStateUrl(indexerBaseUrl: string, positionAddress: string): string {
  // `fresh=1` asks the indexer gateway to bypass its short-lived getPqState
  // cache (bounded by PQ_STATE_MIN_FRESH_AGE) so pre-sign reconciliation never
  // consumes a stale WOTS slot state. The indexer rejects unknown query keys on
  // its other routes, so this is scoped to the pq-state endpoint.
  return `${normalizeIndexerBaseUrl(indexerBaseUrl)}/api/v1/ton/pq-state/${encodeURIComponent(positionAddress)}?fresh=1`;
}

async function fetchJsonWithAbort(
  url: string,
  timeoutMs: number,
  fetchImpl: typeof fetch,
  requireStatus200: boolean
): Promise<unknown> {
  const controller = typeof AbortController !== 'undefined' ? new AbortController() : null;
  const timer = controller ? setTimeout(() => controller.abort(), timeoutMs) : null;
  try {
    const res = await fetchImpl(url, {
      method: 'GET',
      headers: { Accept: 'application/json' },
      signal: controller ? controller.signal : undefined,
    });
    if (!res.ok) return null;
    if (requireStatus200 && typeof res.status === 'number' && res.status !== 200) return null;
    try {
      return await res.json();
    } catch {
      return null;
    }
  } catch {
    return null;
  } finally {
    if (timer !== null) clearTimeout(timer);
  }
}

export function parseIndexerOnchainPqStateResponse(
  payload: unknown,
  expectedNetwork: OnchainNetwork
): OnchainPqStateResult | null {
  if (!isRecord(payload)) return null;
  if (payload.network !== expectedNetwork) return null;
  if (typeof payload.initialized !== 'boolean') return null;

  let xmssRootHex: string | null;
  if (payload.xmssRootHex === null) {
    xmssRootHex = null;
  } else if (
    typeof payload.xmssRootHex === 'string' &&
    /^[0-9a-fA-F]{64}$/.test(payload.xmssRootHex)
  ) {
    xmssRootHex = payload.xmssRootHex.toLowerCase();
  } else {
    return null;
  }

  if (
    typeof payload.xmssHeight !== 'number' ||
    !Number.isSafeInteger(payload.xmssHeight) ||
    payload.xmssHeight < 0
  ) {
    return null;
  }

  if (
    payload.networkId !== null &&
    (typeof payload.networkId !== 'number' || !Number.isSafeInteger(payload.networkId))
  ) {
    return null;
  }

  let slots: OnchainPqSlotState[] | undefined;
  if (payload.slots !== undefined && payload.slots !== null) {
    if (!Array.isArray(payload.slots) || payload.slots.length !== 4) return null;
    const seenSlots = new Set<number>();
    const parsedSlots: OnchainPqSlotState[] = [];
    for (const item of payload.slots) {
      if (!isRecord(item)) return null;
      if (
        typeof item.slot !== 'number' ||
        !Number.isInteger(item.slot) ||
        item.slot < 0 ||
        item.slot > 3 ||
        seenSlots.has(item.slot)
      ) {
        return null;
      }
      if (
        typeof item.nextLeaf !== 'number' ||
        !Number.isInteger(item.nextLeaf) ||
        item.nextLeaf < 0 ||
        item.nextLeaf > 0xffff
      ) {
        return null;
      }
      if (typeof item.bitmap !== 'string' || !/^0x[0-9a-fA-F]{16}$/.test(item.bitmap)) {
        return null;
      }
      seenSlots.add(item.slot);
      parsedSlots.push({
        slot: item.slot,
        nextLeaf: item.nextLeaf,
        bitmap: item.bitmap.toLowerCase(),
      });
    }
    parsedSlots.sort((a, b) => a.slot - b.slot);
    slots = parsedSlots;
  }

  const expectedNetworkId = expectedTonNetworkId(expectedNetwork);
  if (payload.initialized) {
    // Initialized state must be complete and belong to the expected chain.
    if (!slots) return null;
    if (payload.networkId !== expectedNetworkId) return null;
    if (xmssRootHex === null || /^0+$/.test(xmssRootHex)) return null;
  } else {
    // Uninitialized state must also be explicit and complete: a slotless or
    // null-field response can never be trusted as "no state" (it would let a
    // rogue/stale indexer skip WOTS slot reconciliation).
    if (!slots) return null;
    if (xmssRootHex !== '0'.repeat(64)) return null;
    if (payload.networkId !== expectedNetworkId && payload.networkId !== 0) return null;
    for (const slot of slots) {
      if (slot.nextLeaf !== 0 || slot.bitmap !== '0x0000000000000000') return null;
    }
  }

  return {
    initialized: payload.initialized,
    xmssRootHex,
    xmssHeight: payload.xmssHeight,
    networkId: payload.networkId,
    ...(slots ? { slots } : {}),
  };
}

/**
 * Read a deployed UserPosition's PQ initialization state from the indexer
 * gateway when configured, always corroborated against TON L1 via TonAPI
 * `getPqState` in parallel within one shared deadline. An invalid indexer
 * response falls back silently to L1; or a missing/conflicting L1 response
 * fails closed (null). Never throws; returns null on any HTTP/network/parse
 * failure.
 */
export async function fetchOnchainPqState(
  options: FetchOnchainPqStateOptions
): Promise<OnchainPqStateResult | null> {
  const address = asString(options.positionAddress);
  if (!address) return null;
  const timeoutMs =
    typeof options.timeoutMs === 'number' && Number.isFinite(options.timeoutMs) && options.timeoutMs > 0
      ? Math.min(30_000, Math.max(100, options.timeoutMs))
      : 6_000;
  // Single absolute budget shared by the indexer and TonAPI/L1 requests so a
  // hanging provider cannot double the caller's timeout.
  const deadlineMs = Date.now() + timeoutMs;
  const fetchFn = options.fetchImpl ?? fetch;
  const indexerBase = normalizeIndexerBaseUrl(options.indexerBaseUrl);
  if (!indexerBase) {
    const tonApiRemainingMs = Math.max(0, deadlineMs - Date.now());
    if (tonApiRemainingMs <= 0) return null;
    const tonApiJson = await fetchJsonWithAbort(
      onchainPqStateUrl(options.network, address),
      tonApiRemainingMs,
      fetchFn,
      false
    );
    return parseOnchainPqStateResponse(tonApiJson, options.network);
  }
  const remainingMs = Math.max(0, deadlineMs - Date.now());
  if (remainingMs <= 0) return null;
  // Always fetch the indexer gateway and TON L1 (TonAPI) in parallel within the
  // shared budget. Neither `initialized: false` nor `initialized: true` may
  // bypass L1 corroboration: a rogue/stale indexer must never skip WOTS slot
  // reconciliation or burn leaves on its own.
  const [indexerJson, tonApiJson] = await Promise.all([
    fetchJsonWithAbort(
      onchainIndexerPqStateUrl(indexerBase, address),
      remainingMs,
      fetchFn,
      true
    ),
    fetchJsonWithAbort(onchainPqStateUrl(options.network, address), remainingMs, fetchFn, false),
  ]);
  const parsedIndexer = parseIndexerOnchainPqStateResponse(indexerJson, options.network);
  const parsedTonApi = parseOnchainPqStateResponse(tonApiJson, options.network);
  // Invalid indexer payload -> silent TonAPI/L1 fallback.
  if (!parsedIndexer) return parsedTonApi;
  // L1 unavailable or unparsable -> fail closed.
  if (!parsedTonApi) return null;
  // Initialization status conflict -> fail closed.
  if (parsedIndexer.initialized !== parsedTonApi.initialized) return null;
  // Both corroborated uninitialized -> return L1 state.
  if (!parsedIndexer.initialized) return parsedTonApi;
  // Initialized state must match the L1 commitment/network metadata exactly.
  if (
    parsedIndexer.xmssRootHex !== parsedTonApi.xmssRootHex ||
    parsedIndexer.xmssHeight !== parsedTonApi.xmssHeight ||
    parsedIndexer.networkId !== parsedTonApi.networkId
  ) {
    return null;
  }
  if (parsedTonApi.slots) {
    if (!parsedIndexer.slots) return null;
    for (let slotIndex = 0; slotIndex < 4; slotIndex++) {
      const l1Slot = parsedTonApi.slots.find((slot) => slot.slot === slotIndex);
      const idxSlot = parsedIndexer.slots.find((slot) => slot.slot === slotIndex);
      if (!l1Slot || !idxSlot) return null;
      // A rogue indexer must not claim a consumed leaf beyond L1 (which would
      // allow WOTS leaf burning / slot skipping).
      if (idxSlot.nextLeaf > l1Slot.nextLeaf) return null;
      const delta = l1Slot.nextLeaf - idxSlot.nextLeaf;
      const idxBm = BigInt(idxSlot.bitmap);
      const l1Bm = BigInt(l1Slot.bitmap);
      if (delta === 0 && (idxBm & ~l1Bm) !== 0n) return null;
      if (delta > 0 && delta < 64) {
        const shiftedIdx = (idxBm << BigInt(delta)) & UINT64_MAX;
        if ((shiftedIdx & ~l1Bm) !== 0n) return null;
      }
    }
  }
  return parsedTonApi;
}

export function tonviewerTxUrl(network: OnchainNetwork, hash: string): string {
  const host = network === 'testnet' ? 'https://testnet.tonviewer.com' : 'https://tonviewer.com';
  return `${host}/transaction/${encodeURIComponent(hash)}`;
}

export function tonviewerAddressUrl(network: OnchainNetwork, address: string): string {
  const trimmed = asString(address);
  if (!trimmed) return '';
  const host = network === 'testnet' ? 'https://testnet.tonviewer.com' : 'https://tonviewer.com';
  return `${host}/address/${encodeURIComponent(trimmed)}`;
}

const ACTION_DIRECTION_BY_LABEL: Readonly<Record<string, OnchainActionDirection>> = {
  supply: 'inflow',
  'deposit collateral': 'inflow',
  repay: 'inflow',
  'withdraw supply': 'outflow',
  'withdraw collateral': 'outflow',
  borrow: 'outflow',
  'borrow request': 'outflow',
  'emergency exit': 'outflow',
  liquidation: 'liquidation',
};

export function classifyOnchainActionDirection(actionLabel: string): OnchainActionDirection {
  const key = asString(actionLabel).toLowerCase().replace(/\s+/g, ' ');
  return ACTION_DIRECTION_BY_LABEL[key] ?? 'neutral';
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

export function onchainIndexerMarketActivityUrl(
  indexerBaseUrl: string,
  marketId: number,
  limit = 12
): string {
  const safeLimit = Number.isInteger(limit) && limit > 0 ? Math.min(50, limit) : 12;
  return `${normalizeIndexerBaseUrl(indexerBaseUrl)}/api/v1/markets/${marketId}/activity?limit=${safeLimit}`;
}

const VALID_DIRECTIONS: ReadonlySet<string> = new Set<OnchainActionDirection>([
  'inflow',
  'outflow',
  'liquidation',
  'neutral',
]);

function isValidHttpsUrl(raw: string): boolean {
  if (!raw) return false;
  try {
    return new URL(raw).protocol === 'https:';
  } catch {
    return false;
  }
}

export function parseIndexerMarketActivityResponse(
  payload: unknown,
  expectedNetwork: OnchainNetwork,
  targetLimit: number
): OnchainHistoryFetchResult | null {
  if (!isRecord(payload)) return null;
  if (payload.network !== expectedNetwork) return null;
  if (!Array.isArray(payload.entries)) return null;
  if (
    typeof payload.rawEventCount !== 'number' ||
    !Number.isFinite(payload.rawEventCount) ||
    payload.rawEventCount < 0
  ) {
    return null;
  }
  if (
    typeof payload.pagesFetched !== 'number' ||
    !Number.isFinite(payload.pagesFetched) ||
    payload.pagesFetched < 0
  ) {
    return null;
  }

  const entries: OnchainHistoryEntry[] = [];
  for (const item of payload.entries) {
    if (!isRecord(item)) return null;
    if (typeof item.eventId !== 'string' || item.eventId.trim().length === 0) return null;
    if (typeof item.timestampSec !== 'number' || !Number.isFinite(item.timestampSec)) return null;
    if (typeof item.actionLabel !== 'string') return null;
    if (typeof item.amountText !== 'string') return null;
    if (typeof item.success !== 'boolean') return null;
    if (typeof item.pending !== 'boolean') return null;
    if (typeof item.txHash !== 'string' || !/^[0-9a-fA-F]{64}$/.test(item.txHash)) return null;
    const txHash = item.txHash.toLowerCase();
    if (typeof item.explorerUrl !== 'string' || !isValidHttpsUrl(item.explorerUrl)) return null;
    if (typeof item.direction !== 'string' || !VALID_DIRECTIONS.has(item.direction)) return null;
    if (
      item.amountNum !== null &&
      (typeof item.amountNum !== 'number' || !Number.isFinite(item.amountNum))
    ) {
      return null;
    }
    if (typeof item.tokenSymbol !== 'string') return null;
    if (typeof item.actorAddress !== 'string') return null;
    if (
      typeof item.actorExplorerUrl !== 'string' ||
      (item.actorExplorerUrl !== '' && !isValidHttpsUrl(item.actorExplorerUrl))
    ) {
      return null;
    }
    entries.push({
      eventId: item.eventId,
      timestampSec: item.timestampSec,
      actionLabel: item.actionLabel,
      amountText: item.amountText,
      success: item.success,
      pending: item.pending,
      txHash,
      // Never trust raw explorer URLs from indexer JSON: always rebuild
      // canonical Tonviewer URLs from the validated hash / actor address.
      explorerUrl: tonviewerTxUrl(expectedNetwork, txHash),
      direction: item.direction as OnchainActionDirection,
      amountNum: item.amountNum,
      tokenSymbol: item.tokenSymbol,
      actorAddress: item.actorAddress,
      actorExplorerUrl: item.actorAddress
        ? tonviewerAddressUrl(expectedNetwork, item.actorAddress)
        : '',
    });
  }

  return {
    entries: entries.slice(0, targetLimit),
    rawEventCount: payload.rawEventCount,
    pagesFetched: payload.pagesFetched,
  };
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

function normalizeTokenDecimals(decimalsRaw: unknown): number {
  const decimalsNum =
    typeof decimalsRaw === 'number'
      ? decimalsRaw
      : typeof decimalsRaw === 'string'
        ? Number(decimalsRaw)
        : 9;
  return Number.isInteger(decimalsNum) && decimalsNum >= 0 && decimalsNum <= 18 ? decimalsNum : 9;
}

function normalizeRawTokenAmountString(raw: unknown): string {
  if (typeof raw === 'string') return raw.trim();
  if (typeof raw === 'number' && Number.isFinite(raw)) return String(raw);
  return '';
}

function formatRawTokenAmount(raw: unknown, decimalsRaw: unknown): string {
  const rawStr = normalizeRawTokenAmountString(raw);
  if (!/^[0-9]+$/.test(rawStr)) return '';
  let amount: bigint;
  try {
    amount = BigInt(rawStr);
  } catch {
    return '';
  }
  if (amount === 0n) return '';
  const decimals = normalizeTokenDecimals(decimalsRaw);
  const universe = 10n ** BigInt(decimals);
  const whole = amount / universe;
  const frac = amount % universe;
  let fracStr = frac.toString().padStart(decimals, '0').slice(0, 4).replace(/0+$/, '');
  const wholeStr = whole.toString().replace(/\B(?=(\d{3})+(?!\d))/g, ',');
  if (!fracStr) return whole === 0n ? '<0.0001' : wholeStr;
  return `${wholeStr}.${fracStr}`;
}

/**
 * Parse a raw integer base-unit token amount into a finite positive JS number.
 * Returns null for zero, malformed, unknown-decimal or non-finite values.
 */
export function parseRawTokenNumber(raw: unknown, decimalsRaw: unknown): number | null {
  const rawStr = normalizeRawTokenAmountString(raw);
  if (!/^[0-9]+$/.test(rawStr)) return null;
  let amount: bigint;
  try {
    amount = BigInt(rawStr);
  } catch {
    return null;
  }
  if (amount <= 0n) return null;
  const decimals = normalizeTokenDecimals(decimalsRaw);
  const universe = 10n ** BigInt(decimals);
  const whole = amount / universe;
  const frac = amount % universe;
  const fracStr = decimals > 0 ? frac.toString().padStart(decimals, '0') : '';
  const decimalText = fracStr ? `${whole.toString()}.${fracStr}` : whole.toString();
  const value = Number(decimalText);
  return Number.isFinite(value) && value > 0 ? value : null;
}

function normalizeDisplayTokenSymbol(symbol: unknown): string {
  const trimmed = asString(symbol);
  if (!trimmed) return '';
  const upper = trimmed.toUpperCase();
  if (upper === 'TON' || upper === 'WTON') return 'GRAM';
  return trimmed;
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
    if (colMaster && address === colMaster) return normalizeDisplayTokenSymbol(market.colSymbol);
    if (loanMaster && address === loanMaster) return normalizeDisplayTokenSymbol(market.loanSymbol);
  }
  const sym = asString(jettonSymbol);
  if (sym && !/^unknown token/i.test(sym)) return normalizeDisplayTokenSymbol(sym);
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

function extractPrimaryAmount(
  actions: unknown[],
  market: OnchainMarketMeta
): { amountNum: number | null; tokenSymbol: string } {
  let fallbackSymbol = '';
  for (const action of actions) {
    if (!isRecord(action)) continue;
    const kind = asString(action.type);
    if (kind !== 'JettonMint' && kind !== 'JettonTransfer') continue;
    const payload = action[kind];
    if (!isRecord(payload)) continue;
    const jetton = isRecord(payload.jetton) ? payload.jetton : {};
    const symbol = normalizeDisplayTokenSymbol(
      resolveJettonSymbol(jetton.address, jetton.symbol, market)
    );
    if (!fallbackSymbol && symbol) fallbackSymbol = symbol;
    const amountText = formatRawTokenAmount(payload.amount, jetton.decimals);
    if (!amountText) continue;
    return {
      amountNum: parseRawTokenNumber(payload.amount, jetton.decimals),
      tokenSymbol: symbol,
    };
  }
  return { amountNum: null, tokenSymbol: fallbackSymbol };
}

function readPartyAddress(party: unknown): string {
  if (typeof party === 'string') return party.trim();
  if (!isRecord(party)) return '';
  return asString(party.address);
}

function extractActorAddress(actions: unknown[], poolAddress?: string): string {
  const poolKey = normalizeAddressKey(poolAddress);
  const contractKeys = new Set<string>();
  const jettonWalletKeys = new Set<string>();
  const executorCandidates: string[] = [];
  const humanCandidates: string[] = [];
  const pushHuman = (address: string): void => {
    if (address) humanCandidates.push(address);
  };

  for (const action of actions) {
    if (!isRecord(action)) continue;
    const execPayload = isRecord(action.SmartContractExec) ? action.SmartContractExec : null;
    if (execPayload) {
      const contract = readPartyAddress(execPayload.contract);
      if (contract) contractKeys.add(normalizeAddressKey(contract));
      const executor = readPartyAddress(execPayload.executor);
      if (executor) executorCandidates.push(executor);
      pushHuman(readPartyAddress(execPayload.initiator));
    }
    const transferPayload = isRecord(action.JettonTransfer) ? action.JettonTransfer : null;
    if (transferPayload) {
      pushHuman(readPartyAddress(transferPayload.sender));
      pushHuman(readPartyAddress(transferPayload.initiator));
      const senderWallet = readPartyAddress(transferPayload.sender_jetton_wallet);
      if (senderWallet) jettonWalletKeys.add(normalizeAddressKey(senderWallet));
      const recipientWallet = readPartyAddress(transferPayload.recipient_jetton_wallet);
      if (recipientWallet) jettonWalletKeys.add(normalizeAddressKey(recipientWallet));
    }
    const mintPayload = isRecord(action.JettonMint) ? action.JettonMint : null;
    if (mintPayload) {
      pushHuman(readPartyAddress(mintPayload.recipient));
      pushHuman(readPartyAddress(mintPayload.initiator));
    }
    const tonPayload = isRecord(action.TonTransfer) ? action.TonTransfer : null;
    if (tonPayload) {
      pushHuman(readPartyAddress(tonPayload.sender));
      pushHuman(readPartyAddress(tonPayload.initiator));
    }
    pushHuman(readPartyAddress(action.initiator));
  }

  const isSkipped = (key: string): boolean => {
    if (!key) return true;
    if (poolKey && key === poolKey) return true;
    if (contractKeys.has(key)) return true;
    if (jettonWalletKeys.has(key)) return true;
    return false;
  };

  // Prefer a human-looking executor (existing behavior), but skip pool-owned
  // contracts / executor self-calls so a human sender/initiator can win.
  for (const candidate of executorCandidates) {
    const key = normalizeAddressKey(candidate);
    if (isSkipped(key)) continue;
    return candidate;
  }
  for (const candidate of humanCandidates) {
    const key = normalizeAddressKey(candidate);
    if (isSkipped(key)) continue;
    return candidate;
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
  network: OnchainNetwork,
  poolAddress?: string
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
    const primaryAmount = extractPrimaryAmount(actions, market);
    const actorAddress = extractActorAddress(actions, poolAddress);
    out.push({
      eventId,
      timestampSec,
      actionLabel,
      amountText,
      success,
      pending,
      txHash,
      explorerUrl: tonviewerTxUrl(network, txHash),
      direction: classifyOnchainActionDirection(actionLabel),
      amountNum: primaryAmount.amountNum,
      tokenSymbol: primaryAmount.tokenSymbol,
      actorAddress,
      actorExplorerUrl: actorAddress ? tonviewerAddressUrl(network, actorAddress) : '',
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
  // Single absolute budget shared by the indexer attempt and TonAPI fallback.
  const deadlineMs = Date.now() + timeoutMs;
  const fetchFn = options.fetchImpl ?? fetch;
  const indexerBase = normalizeIndexerBaseUrl(options.indexerBaseUrl);
  if (
    indexerBase &&
    typeof options.marketId === 'number' &&
    Number.isInteger(options.marketId) &&
    options.marketId >= 0
  ) {
    const indexerRemainingMs = Math.max(0, deadlineMs - Date.now());
    if (indexerRemainingMs > 0) {
      const indexerJson = await fetchJsonWithAbort(
        onchainIndexerMarketActivityUrl(indexerBase, options.marketId, targetLimit),
        indexerRemainingMs,
        fetchFn,
        true
      );
      const parsedIndexer = parseIndexerMarketActivityResponse(
        indexerJson,
        options.network,
        targetLimit
      );
      if (
        parsedIndexer &&
        (parsedIndexer.entries.length > 0 || parsedIndexer.rawEventCount === 0)
      ) {
        return parsedIndexer;
      }
      // A valid capped indexer page with raw events but zero decoded user
      // entries (e.g. oracle/system txs only) can hide older activity; fall
      // through to TonAPI within the same shared deadline.
    }
  }
  const tonApiRemainingMs = Math.max(0, deadlineMs - Date.now());
  if (tonApiRemainingMs <= 0) return null;
  const controller = typeof AbortController !== 'undefined' ? new AbortController() : null;
  const timer = controller ? setTimeout(() => controller.abort(), tonApiRemainingMs) : null;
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
      for (const entry of parseTonApiHistoryEvents(json, options.market, options.network, pool)) {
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
