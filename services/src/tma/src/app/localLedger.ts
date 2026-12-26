/**
 * Aegis TON-PQ — Local test ledger, liquidation math & session wallet helpers.
 *
 * Pure, Node-safe, zero-DOM module used by the local loopback testing flow:
 *  - deterministic wallet balances and isolated-market positions for
 *    DEFAULT_TEST_WALLET_ADDRESS when the loopback indexer responds 404 for
 *    `/api/v1/positions/:owner`;
 *  - exact available-balance calculation for 25% / 50% / 75% / MAX buttons
 *    (reserving 0.5 TON gas whenever native TON is spent);
 *  - exact liquidation price, health factor, LTV and buffer-to-liquidation
 *    math (health warnings, risk threshold, % buffer to liquidation);
 *  - best-effort sessionStorage persistence for the local test ledger and the
 *    connected watch/test wallet address.
 *
 * All storage access is guarded: unavailable, throwing or corrupted storage
 * falls back to safe defaults and never throws.
 */

import type { MarketTelemetry, UserAccountRecord, UserPositionRecord } from '../apiClient';
import type { LiveMarketPricesSnapshot } from '../livePrices';
import type { WalletTokenBalances } from '../livePrices';

// ---------------------------------------------------------------------------
// Exported constants & types
// ---------------------------------------------------------------------------

/** Native TON kept in the wallet for gas whenever a TON balance is spent. */
export const NATIVE_TON_GAS_RESERVE = 0.5;

const LOCAL_TEST_LEDGER_STORAGE_KEY = 'aegis.local.test.ledger.v1';
const SESSION_WALLET_STORAGE_KEY = 'aegis.session.wallet.v1';

const MIN_HEALTH_FACTOR = 1.05;
const DEBT_EPSILON = 1e-12;
const HEALTH_FACTOR_NO_DEBT = 1e12;
const MAX_WALLET_ADDRESS_LENGTH = 128;
const WALLET_ADDRESS_PATTERN = /^[A-Za-z0-9:_-]+$/;
const WALLET_BALANCE_KEYS = ['ton', 'usdt', 'tston', 'ston'] as const;
const DEFAULT_DEMO_STON_BALANCE = 100;

export interface LocalTestPosition {
  marketId: number;
  colTokens: number;
  supTokens: number;
  debtTokens: number;
  refundLoanTokens: number;
  refundColTokens: number;
}

export interface LocalTestLedgerState {
  ton: number;
  usdt: number;
  tston: number;
  ston: number;
  positions: Record<number, LocalTestPosition>;
}

export interface LocalTestActionResult {
  ok: boolean;
  nextState: LocalTestLedgerState;
  flowUsdDelta: number;
  errorRu?: string;
  errorEn?: string;
}

export type LiquidationSeverity = 'safe' | 'warn' | 'risk' | 'none';

export interface LiquidationMetrics {
  healthFactor: number;
  ltvPct: number;
  liquidationPriceInLoan: number | null;
  liquidationPriceUsd: number | null;
  currentPriceInLoan: number;
  bufferPct: number | null;
  severity: LiquidationSeverity;
}

// ---------------------------------------------------------------------------
// Numeric & runtime guards
// ---------------------------------------------------------------------------

type WalletBalanceKey = (typeof WALLET_BALANCE_KEYS)[number];

function isPlainRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function isNonNegativeFinite(value: unknown): value is number {
  return typeof value === 'number' && Number.isFinite(value) && value >= 0;
}

/** Finite non-negative number or `0` (never NaN / Infinity / negative). */
function nonNegativeNumber(value: unknown): number {
  return typeof value === 'number' && Number.isFinite(value) && value > 0 ? value : 0;
}

/** Finite positive number or `0`. */
function safeAmount(value: number): number {
  return typeof value === 'number' && Number.isFinite(value) && value > 0 ? value : 0;
}

/** Finite number or `0`, normalising `-0` to `0`. */
function safeFiniteDelta(value: number): number {
  if (typeof value !== 'number' || !Number.isFinite(value) || value === 0) return 0;
  return value;
}

function approxTolerance(value: number): number {
  return Math.max(1e-12, Math.abs(value) * 1e-12);
}

function gteWithTolerance(available: number, requested: number): boolean {
  if (!(requested > 0)) return true;
  return available + approxTolerance(requested) >= requested;
}

function walletKeyForSymbol(symbol: unknown): WalletBalanceKey | null {
  if (typeof symbol !== 'string') return null;
  const normalized = symbol.trim().toUpperCase();
  if (normalized === 'TON' || normalized === 'GRAM') return 'ton';
  if (normalized === 'USDT') return 'usdt';
  if (normalized === 'TSTON') return 'tston';
  if (normalized === 'STON') return 'ston';
  return null;
}

// ---------------------------------------------------------------------------
// Initial ledger & immutable cloning
// ---------------------------------------------------------------------------

function emptyPosition(marketId: number): LocalTestPosition {
  return {
    marketId,
    colTokens: 0,
    supTokens: 0,
    debtTokens: 0,
    refundLoanTokens: 0,
    refundColTokens: 0,
  };
}

export function createInitialLocalTestLedger(): LocalTestLedgerState {
  return {
    ton: 5000,
    usdt: 10000,
    tston: 1500,
    ston: DEFAULT_DEMO_STON_BALANCE,
    positions: {
      0: {
        marketId: 0,
        colTokens: 2000,
        supTokens: 1200,
        debtTokens: 500,
        refundLoanTokens: 0,
        refundColTokens: 0,
      },
      1: emptyPosition(1),
      2: emptyPosition(2),
    },
  };
}

function clonePosition(raw: LocalTestPosition | undefined, marketId: number): LocalTestPosition {
  return {
    marketId,
    colTokens: nonNegativeNumber(raw?.colTokens),
    supTokens: nonNegativeNumber(raw?.supTokens),
    debtTokens: nonNegativeNumber(raw?.debtTokens),
    refundLoanTokens: nonNegativeNumber(raw?.refundLoanTokens),
    refundColTokens: nonNegativeNumber(raw?.refundColTokens),
  };
}

function cloneLedgerState(state: LocalTestLedgerState): LocalTestLedgerState {
  const source: Record<string, unknown> = isPlainRecord(state) ? state : {};
  const rawPositions: Record<string, unknown> = isPlainRecord(source.positions)
    ? source.positions
    : {};
  const positions: Record<number, LocalTestPosition> = {};
  for (const key of Object.keys(rawPositions)) {
    if (!/^\d+$/.test(key)) continue;
    const marketId = Number(key);
    if (!Number.isSafeInteger(marketId) || marketId < 0) continue;
    const rawPosition = rawPositions[key];
    if (!isPlainRecord(rawPosition)) continue;
    positions[marketId] = clonePosition(
      rawPosition as unknown as LocalTestPosition,
      marketId
    );
  }
  // The three configured isolated markets always exist in a local ledger.
  for (const marketId of [0, 1, 2]) {
    if (!positions[marketId]) positions[marketId] = emptyPosition(marketId);
  }
  return {
    ton: nonNegativeNumber(source.ton),
    usdt: nonNegativeNumber(source.usdt),
    tston: nonNegativeNumber(source.tston),
    ston:
      source.ston === undefined
        ? DEFAULT_DEMO_STON_BALANCE
        : nonNegativeNumber(source.ston),
    positions,
  };
}

// ---------------------------------------------------------------------------
// Storage plumbing (sessionStorage-safe, never throws)
// ---------------------------------------------------------------------------

interface StorageLike {
  getItem?(key: string): string | null;
  setItem?(key: string, value: string): void;
  removeItem?(key: string): void;
}

function defaultSessionStorage(): StorageLike | null {
  try {
    const root = globalThis as unknown as { sessionStorage?: unknown };
    const candidate = root.sessionStorage;
    if (!isPlainRecord(candidate)) return null;
    return candidate as unknown as StorageLike;
  } catch {
    return null;
  }
}

/** `undefined` → ambient sessionStorage; `null` → no storage; anything invalid → null. */
function resolveStorage(storage: unknown): StorageLike | null {
  if (storage === undefined) return defaultSessionStorage();
  if (storage === null || typeof storage !== 'object') return null;
  return storage as StorageLike;
}

function parseStoredPosition(raw: unknown, marketId: number): LocalTestPosition | null {
  if (!isPlainRecord(raw)) return null;
  if (
    raw.marketId !== undefined &&
    (typeof raw.marketId !== 'number' || raw.marketId !== marketId)
  ) {
    return null;
  }
  const fields = [
    'colTokens',
    'supTokens',
    'debtTokens',
    'refundLoanTokens',
    'refundColTokens',
  ] as const;
  const position = emptyPosition(marketId);
  for (const field of fields) {
    const value = raw[field];
    if (!isNonNegativeFinite(value)) return null;
    position[field] = value;
  }
  return position;
}

function normalizeLedgerState(raw: unknown): LocalTestLedgerState | null {
  if (!isPlainRecord(raw)) return null;
  const ton = raw.ton;
  const usdt = raw.usdt;
  const tston = raw.tston;
  const ston = raw.ston === undefined ? DEFAULT_DEMO_STON_BALANCE : raw.ston;
  if (
    !isNonNegativeFinite(ton) ||
    !isNonNegativeFinite(usdt) ||
    !isNonNegativeFinite(tston) ||
    !isNonNegativeFinite(ston)
  ) {
    return null;
  }
  if (!isPlainRecord(raw.positions)) return null;
  const positions: Record<number, LocalTestPosition> = {};
  for (const key of Object.keys(raw.positions)) {
    if (!/^\d+$/.test(key)) return null;
    const marketId = Number(key);
    if (!Number.isSafeInteger(marketId) || marketId < 0) return null;
    const position = parseStoredPosition(raw.positions[key], marketId);
    if (!position) return null;
    positions[marketId] = position;
  }
  if (!positions[0] || !positions[1] || !positions[2]) return null;
  return { ton, usdt, tston, ston, positions };
}

export function loadLocalTestLedger(
  storage?: Pick<Storage, 'getItem'> | null
): LocalTestLedgerState {
  try {
    const store = resolveStorage(storage);
    if (!store || typeof store.getItem !== 'function') return createInitialLocalTestLedger();
    const raw = store.getItem(LOCAL_TEST_LEDGER_STORAGE_KEY);
    if (typeof raw !== 'string' || raw.length === 0) return createInitialLocalTestLedger();
    const parsed: unknown = JSON.parse(raw);
    const normalized = normalizeLedgerState(parsed);
    return normalized ?? createInitialLocalTestLedger();
  } catch {
    return createInitialLocalTestLedger();
  }
}

export function saveLocalTestLedger(
  state: LocalTestLedgerState,
  storage?: Pick<Storage, 'setItem'> | null
): boolean {
  try {
    const store = resolveStorage(storage);
    if (!store || typeof store.setItem !== 'function') return false;
    const normalized = normalizeLedgerState(cloneLedgerState(state));
    if (!normalized) return false;
    store.setItem(LOCAL_TEST_LEDGER_STORAGE_KEY, JSON.stringify(normalized));
    return true;
  } catch {
    return false;
  }
}

export function resetLocalTestLedger(
  storage?: Pick<Storage, 'removeItem'> | null
): LocalTestLedgerState {
  try {
    const store = resolveStorage(storage);
    if (store && typeof store.removeItem === 'function') {
      store.removeItem(LOCAL_TEST_LEDGER_STORAGE_KEY);
    }
  } catch {
    // Unavailable storage still yields a fresh in-memory ledger.
  }
  return createInitialLocalTestLedger();
}

function normalizeWalletAddress(value: unknown): string | null {
  if (typeof value !== 'string') return null;
  const trimmed = value.trim();
  if (trimmed.length === 0 || trimmed.length > MAX_WALLET_ADDRESS_LENGTH) return null;
  if (!WALLET_ADDRESS_PATTERN.test(trimmed)) return null;
  return trimmed;
}

export function loadSessionWalletAddress(
  storage?: Pick<Storage, 'getItem'> | null
): string | null {
  try {
    const store = resolveStorage(storage);
    if (!store || typeof store.getItem !== 'function') return null;
    const raw = store.getItem(SESSION_WALLET_STORAGE_KEY);
    return normalizeWalletAddress(raw);
  } catch {
    return null;
  }
}

/**
 * Validates and trims the address, then best-effort persists it to
 * sessionStorage. Returns the validated address, or `null` when invalid.
 */
export function saveSessionWalletAddress(
  address: string,
  storage?: Pick<Storage, 'setItem'> | null
): string | null {
  const normalized = normalizeWalletAddress(address);
  if (!normalized) return null;
  try {
    const store = resolveStorage(storage);
    if (store && typeof store.setItem === 'function') {
      store.setItem(SESSION_WALLET_STORAGE_KEY, normalized);
    }
  } catch {
    // Best-effort persistence: the validated address is still returned.
  }
  return normalized;
}

export function clearSessionWalletAddress(
  storage?: Pick<Storage, 'removeItem'> | null
): boolean {
  try {
    const store = resolveStorage(storage);
    if (store && typeof store.removeItem === 'function') {
      store.removeItem(SESSION_WALLET_STORAGE_KEY);
    }
    return true;
  } catch {
    return false;
  }
}

// ---------------------------------------------------------------------------
// Pending collateral withdraw shares -> asset conversion
// ---------------------------------------------------------------------------

function parseBigIntField(value: unknown): bigint {
  if (typeof value === 'bigint') return value > 0n ? value : 0n;
  if (typeof value === 'number') {
    return Number.isFinite(value) && value > 0 ? BigInt(Math.floor(value)) : 0n;
  }
  if (typeof value === 'string') {
    const trimmed = value.trim();
    if (/^\d+$/.test(trimmed)) {
      try {
        return BigInt(trimmed);
      } catch {
        return 0n;
      }
    }
  }
  return 0n;
}

function decimalAmountToUnits(text: string, decimals: number): bigint {
  const trimmed = text.trim();
  const match = /^(\d+)(?:\.(\d*))?$/.exec(trimmed) ?? /^\.(\d+)$/.exec(trimmed);
  if (!match) return 0n;
  const whole = match.length === 3 ? match[1] ?? '0' : '0';
  const fracRaw = match.length === 3 ? match[2] ?? '' : match[1] ?? '';
  const safeDecimals = Number.isFinite(decimals) ? Math.min(255, Math.max(0, Math.trunc(decimals))) : 0;
  const frac = (fracRaw + '0'.repeat(safeDecimals)).slice(0, safeDecimals);
  try {
    return BigInt(`${whole}${frac}`.replace(/^0+(?=\d)/, '') || '0');
  } catch {
    return 0n;
  }
}

/**
 * Converts `UserPositionRecord.pendingWdCol` into collateral asset base units.
 *
 * On-chain `pendingWdCol` is denominated in pool shares (`effectiveColShares
 * = colShares + pendingWdCol`). The interactive Demo fixture stores a decimal
 * asset amount (`"150.0"`) instead, so decimal strings are parsed as asset
 * tokens while integer strings are converted through `cTotal / cShares`
 * (with a safe asset-unit fallback when share totals are unavailable).
 */
export function resolvePendingWdColAssetsUnits(params: {
  pendingWdCol?: string | number | bigint | null;
  colDecimals?: number;
  cTotal?: string | number | bigint | null;
  totalColAssets?: string | number | bigint | null;
  cShares?: string | number | bigint | null;
  totalColShares?: string | number | bigint | null;
}): bigint {
  const p = isPlainRecord(params) ? params : {};
  const colDecimals = Number.isFinite(p.colDecimals)
    ? Math.min(255, Math.max(0, Math.trunc(Number(p.colDecimals))))
    : 9;
  const raw = p.pendingWdCol;
  if (raw === undefined || raw === null) return 0n;
  if (typeof raw === 'number') {
    if (!Number.isFinite(raw) || raw <= 0) return 0n;
    return decimalAmountToUnits(raw.toString(), colDecimals);
  }
  if (typeof raw === 'bigint') {
    return raw > 0n ? raw : 0n;
  }
  const text = String(raw).trim();
  if (!text) return 0n;
  if (text.includes('.')) {
    return decimalAmountToUnits(text, colDecimals);
  }
  if (!/^\d+$/.test(text)) return 0n;
  let pendingInteger: bigint;
  try {
    pendingInteger = BigInt(text);
  } catch {
    return 0n;
  }
  if (pendingInteger <= 0n) return 0n;

  const totalAssets = parseBigIntField(p.cTotal ?? p.totalColAssets);
  const totalShares = parseBigIntField(p.cShares ?? p.totalColShares);
  if (totalAssets > 0n && totalShares > 0n) {
    // toAssetsFloor(pendingShares, totalAssets, totalShares) with virtual offsets.
    return (pendingInteger * (totalAssets + 1n)) / (totalShares + 1_000_000n);
  }
  // Safe fallback for demo fixtures / legacy asset-unit payloads.
  const scale = 10n ** BigInt(colDecimals);
  if (pendingInteger < scale) return pendingInteger * scale;
  return pendingInteger;
}

export function resolvePendingWdColAssetsTokens(params: {
  pendingWdCol?: string | number | bigint | null;
  colDecimals?: number;
  cTotal?: string | number | bigint | null;
  totalColAssets?: string | number | bigint | null;
  cShares?: string | number | bigint | null;
  totalColShares?: string | number | bigint | null;
}): number {
  const p = isPlainRecord(params) ? params : {};
  const colDecimals = Number.isFinite(p.colDecimals)
    ? Math.min(255, Math.max(0, Math.trunc(Number(p.colDecimals))))
    : 9;
  const units = resolvePendingWdColAssetsUnits(params);
  if (units <= 0n) return 0;
  const scale = 10n ** BigInt(colDecimals);
  const whole = Number(units / scale);
  const frac = Number(units % scale) / 10 ** colDecimals;
  const value = whole + frac;
  return Number.isFinite(value) && value > 0 ? value : 0;
}

// ---------------------------------------------------------------------------
// Liquidation math
// ---------------------------------------------------------------------------

export function computeLiquidationMetrics(params: {
  colTokens: number;
  debtLoanTokens: number;
  lltvPct: number;
  colPriceUsd: number;
  loanPriceUsd: number;
  /** Optional on-chain pending collateral withdrawal (shares or demo assets). */
  pendingWdCol?: string | number | bigint | null;
  colDecimals?: number;
  cTotal?: string | number | bigint | null;
  totalColAssets?: string | number | bigint | null;
  cShares?: string | number | bigint | null;
  totalColShares?: string | number | bigint | null;
}): LiquidationMetrics {
  const p = (isPlainRecord(params) ? params : {}) as Partial<{
    colTokens: number;
    debtLoanTokens: number;
    lltvPct: number;
    colPriceUsd: number;
    loanPriceUsd: number;
    pendingWdCol: string | number | bigint | null;
    colDecimals: number;
    cTotal: string | number | bigint | null;
    totalColAssets: string | number | bigint | null;
    cShares: string | number | bigint | null;
    totalColShares: string | number | bigint | null;
  }>;
  const pendingColTokens = resolvePendingWdColAssetsTokens({
    pendingWdCol: p.pendingWdCol,
    colDecimals: p.colDecimals,
    cTotal: p.cTotal,
    totalColAssets: p.totalColAssets,
    cShares: p.cShares,
    totalColShares: p.totalColShares,
  });
  const colTokens = nonNegativeNumber(p.colTokens) + pendingColTokens;
  const debtLoanTokens = nonNegativeNumber(p.debtLoanTokens);
  const lltvPct = nonNegativeNumber(p.lltvPct);
  const colPriceUsd = nonNegativeNumber(p.colPriceUsd);
  const loanPriceUsd = nonNegativeNumber(p.loanPriceUsd);

  const currentPriceInLoan = loanPriceUsd > 0 ? colPriceUsd / loanPriceUsd : 0;

  if (debtLoanTokens <= DEBT_EPSILON) {
    return {
      healthFactor: Infinity,
      ltvPct: 0,
      liquidationPriceInLoan: null,
      liquidationPriceUsd: null,
      currentPriceInLoan,
      bufferPct: null,
      severity: 'none',
    };
  }

  const colValueLoan = colTokens * currentPriceInLoan;
  const lltv = lltvPct / 100;

  const rawHealthFactor = debtLoanTokens > 0 ? (colValueLoan * lltv) / debtLoanTokens : Infinity;
  const healthFactor = Number.isFinite(rawHealthFactor)
    ? rawHealthFactor
    : rawHealthFactor > 0
      ? Number.MAX_VALUE
      : 0;

  const rawLtvPct = colValueLoan > 0 ? (debtLoanTokens / colValueLoan) * 100 : 100;
  const ltvPct = Number.isFinite(rawLtvPct) ? rawLtvPct : Number.MAX_VALUE;

  let liquidationPriceInLoan: number | null = null;
  if (colTokens > 0 && lltv > 0) {
    const rawLiquidationPrice = debtLoanTokens / (colTokens * lltv);
    if (Number.isFinite(rawLiquidationPrice)) {
      liquidationPriceInLoan = rawLiquidationPrice;
    }
  }

  let liquidationPriceUsd: number | null = null;
  if (liquidationPriceInLoan !== null) {
    const rawUsd = liquidationPriceInLoan * loanPriceUsd;
    if (Number.isFinite(rawUsd)) liquidationPriceUsd = rawUsd;
  }

  let bufferPct: number | null = null;
  if (liquidationPriceInLoan !== null && currentPriceInLoan > 0) {
    const rawBuffer =
      ((currentPriceInLoan - liquidationPriceInLoan) / currentPriceInLoan) * 100;
    if (Number.isFinite(rawBuffer)) bufferPct = rawBuffer;
  }

  let severity: LiquidationSeverity;
  if ((bufferPct !== null && bufferPct < 10) || healthFactor < 1.15) {
    severity = 'risk';
  } else if ((bufferPct !== null && bufferPct < 25) || healthFactor < 1.35) {
    severity = 'warn';
  } else {
    severity = 'safe';
  }

  return {
    healthFactor,
    ltvPct,
    liquidationPriceInLoan,
    liquidationPriceUsd,
    currentPriceInLoan,
    bufferPct,
    severity,
  };
}

// ---------------------------------------------------------------------------
// Available balance for quick-amount buttons (25% / 50% / 75% / MAX)
// ---------------------------------------------------------------------------

function walletBalanceOf(
  balances: Pick<WalletTokenBalances, 'ton' | 'usdt' | 'tston' | 'ston'> | null | undefined,
  symbol: string
): number {
  if (!balances || typeof balances !== 'object') return 0;
  const key = walletKeyForSymbol(symbol);
  if (!key) return 0;
  return nonNegativeNumber((balances as Partial<Record<WalletBalanceKey, unknown>>)[key]);
}

function spendableWalletBalance(
  balances: Pick<WalletTokenBalances, 'ton' | 'usdt' | 'tston' | 'ston'> | null | undefined,
  symbol: string
): { amount: number; gasReservedTon?: number } {
  const key = walletKeyForSymbol(symbol);
  if (!key) return { amount: 0 };
  const raw = walletBalanceOf(balances, symbol);
  if (key === 'ton') {
    return {
      amount: safeAmount(raw - NATIVE_TON_GAS_RESERVE),
      gasReservedTon: NATIVE_TON_GAS_RESERVE,
    };
  }
  return { amount: safeAmount(raw) };
}

export function getAvailableActionBalance(params: {
  balances: Pick<WalletTokenBalances, 'ton' | 'usdt' | 'tston' | 'ston' | 'jettonsUnavailable'> | null;
  position: {
    colTokens: number;
    /** Explicit free (not pending-withdraw) collateral tokens for capacity guards. */
    freeColTokens?: number;
    /** Free + pendingWdCol collateral tokens (display/HF semantics only). */
    effectiveColTokens?: number;
    supTokens: number;
    debtTokens: number;
  } | null;
  market: Pick<MarketTelemetry, 'marketId' | 'colSymbol' | 'loanSymbol' | 'lltvPct'>;
  action: string;
  colPriceUsd: number;
  loanPriceUsd: number;
  /** Emergency exit side: true = collateral only, false/undefined = supply only. */
  exitIsCol?: boolean;
}): { amount: number; symbol: string; gasReservedTon?: number } {
  const p: Partial<typeof params> = isPlainRecord(params) ? params : {};
  const market: Partial<Pick<MarketTelemetry, 'marketId' | 'colSymbol' | 'loanSymbol' | 'lltvPct'>> =
    isPlainRecord(p.market) ? p.market : {};
  const action = typeof p.action === 'string' ? p.action : '';
  const loanSymbol = typeof market.loanSymbol === 'string' ? market.loanSymbol : '';
  const colSymbol = typeof market.colSymbol === 'string' ? market.colSymbol : '';
  const balances = p.balances ?? null;
  const position = isPlainRecord(p.position) ? p.position : null;
  const colPriceUsd = nonNegativeNumber(p.colPriceUsd);
  const loanPriceUsd = nonNegativeNumber(p.loanPriceUsd);
  const lltvPct = nonNegativeNumber(market.lltvPct);
  // Capacity/withdraw/emergency-exit guards must strictly use FREE collateral.
  // Pending withdrawal shares are already earmarked on-chain and cannot be
  // borrowed against or withdrawn again.
  const posCol = position
    ? nonNegativeNumber(position.freeColTokens ?? position.colTokens)
    : 0;
  const posSup = position ? nonNegativeNumber(position.supTokens) : 0;
  const posDebt = position ? nonNegativeNumber(position.debtTokens) : 0;
  const exitIsCol = p.exitIsCol === true;

  let amount = 0;
  let symbol = loanSymbol;
  let gasReservedTon: number | undefined;

  switch (action) {
    case 'supply': {
      symbol = loanSymbol;
      const spend = spendableWalletBalance(balances, loanSymbol);
      amount = spend.amount;
      gasReservedTon = spend.gasReservedTon;
      break;
    }
    case 'deposit_col': {
      symbol = colSymbol;
      const spend = spendableWalletBalance(balances, colSymbol);
      amount = spend.amount;
      gasReservedTon = spend.gasReservedTon;
      break;
    }
    case 'borrow': {
      symbol = loanSymbol;
      const lltv = lltvPct / 100;
      if (posCol > 0 && lltv > 0 && colPriceUsd > 0 && loanPriceUsd > 0) {
        const maxDebt = posCol * (colPriceUsd / loanPriceUsd) * lltv * 0.95;
        if (Number.isFinite(maxDebt)) {
          amount = Math.max(0, maxDebt - posDebt);
        }
      }
      break;
    }
    case 'repay': {
      symbol = loanSymbol;
      const spend = spendableWalletBalance(balances, loanSymbol);
      gasReservedTon = spend.gasReservedTon;
      amount = Math.min(spend.amount, posDebt);
      break;
    }
    case 'withdraw_sup': {
      symbol = loanSymbol;
      amount = posSup;
      break;
    }
    case 'withdraw_col': {
      symbol = colSymbol;
      if (posDebt <= 0) {
        amount = posCol;
      } else {
        const lltv = lltvPct / 100;
        const priceInLoan = loanPriceUsd > 0 ? colPriceUsd / loanPriceUsd : 0;
        if (lltv > 0 && priceInLoan > 0) {
          const minColRequired = (MIN_HEALTH_FACTOR * posDebt) / (priceInLoan * lltv);
          if (Number.isFinite(minColRequired)) {
            amount = Math.max(0, Math.min(posCol, posCol - minColRequired));
          }
        }
      }
      break;
    }
    case 'wton_wrap': {
      symbol = 'TON';
      const spend = spendableWalletBalance(balances, 'TON');
      amount = spend.amount;
      gasReservedTon = spend.gasReservedTon ?? NATIVE_TON_GAS_RESERVE;
      break;
    }
    case 'emergency_exit': {
      if (exitIsCol) {
        symbol = colSymbol;
        amount = posCol;
      } else {
        symbol = loanSymbol;
        amount = posSup;
      }
      break;
    }
    case 'claim_refund': {
      symbol = loanSymbol;
      amount = 0;
      break;
    }
    default: {
      symbol = loanSymbol;
      amount = 0;
      break;
    }
  }

  const result: { amount: number; symbol: string; gasReservedTon?: number } = {
    amount: safeAmount(amount),
    symbol,
  };
  if (gasReservedTon !== undefined) result.gasReservedTon = gasReservedTon;
  return result;
}

// ---------------------------------------------------------------------------
// Local ledger action application
// ---------------------------------------------------------------------------

const KNOWN_ACTIONS: ReadonlySet<string> = new Set([
  'supply',
  'deposit_col',
  'borrow',
  'repay',
  'withdraw_sup',
  'withdraw_col',
  'wton_wrap',
  'emergency_exit',
  'claim_refund',
]);

function actionFailure(
  state: LocalTestLedgerState,
  errorRu: string,
  errorEn: string
): LocalTestActionResult {
  return {
    ok: false,
    nextState: cloneLedgerState(state),
    flowUsdDelta: 0,
    errorRu,
    errorEn,
  };
}

function grossHealthFactor(
  colTokens: number,
  debtTokens: number,
  lltvPct: number,
  colPriceUsd: number,
  loanPriceUsd: number
): number {
  if (!(debtTokens > 0)) return Infinity;
  const col = nonNegativeNumber(colTokens);
  const lltv = nonNegativeNumber(lltvPct) / 100;
  const colPrice = nonNegativeNumber(colPriceUsd);
  const loanPrice = nonNegativeNumber(loanPriceUsd);
  if (!(col > 0) || !(lltv > 0) || !(colPrice > 0) || !(loanPrice > 0)) return 0;
  const colValueLoan = col * (colPrice / loanPrice);
  const hf = (colValueLoan * lltv) / debtTokens;
  if (Number.isNaN(hf)) return 0;
  return hf;
}

function canSpendWallet(
  wallet: LocalTestLedgerState,
  key: WalletBalanceKey,
  amount: number
): boolean {
  if (!(amount > 0)) return true;
  const reserve = key === 'ton' ? NATIVE_TON_GAS_RESERVE : 0;
  const required = amount + reserve;
  if (!Number.isFinite(required)) return false;
  return wallet[key] + approxTolerance(required) >= required;
}

function debitWallet(wallet: LocalTestLedgerState, key: WalletBalanceKey, amount: number): void {
  if (!(amount > 0)) return;
  const nextValue = wallet[key] - amount;
  wallet[key] = nextValue > 0 ? nextValue : 0;
}

function creditWallet(wallet: LocalTestLedgerState, key: WalletBalanceKey, amount: number): void {
  if (!(amount > 0)) return;
  const nextValue = wallet[key] + amount;
  if (Number.isFinite(nextValue)) wallet[key] = nextValue;
}

export function applyLocalTestAction(
  state: LocalTestLedgerState,
  params: {
    market: Pick<MarketTelemetry, 'marketId' | 'colSymbol' | 'loanSymbol' | 'lltvPct'>;
    action: string;
    amount: number;
    colPriceUsd: number;
    loanPriceUsd: number;
    /** Emergency exit side: true = collateral only, false = supply only, undefined = legacy both. */
    exitIsCol?: boolean;
  }
): LocalTestActionResult {
  const p: Partial<typeof params> = isPlainRecord(params) ? params : {};
  const market: Partial<
    Pick<MarketTelemetry, 'marketId' | 'colSymbol' | 'loanSymbol' | 'lltvPct'>
  > = isPlainRecord(p.market) ? p.market : {};
  const action = typeof p.action === 'string' ? p.action : '';
  const amount = typeof p.amount === 'number' && Number.isFinite(p.amount) ? p.amount : NaN;
  const colPriceUsd = nonNegativeNumber(p.colPriceUsd);
  const loanPriceUsd = nonNegativeNumber(p.loanPriceUsd);
  const exitIsColRaw = p.exitIsCol;

  if (
    typeof market.marketId !== 'number' ||
    !Number.isInteger(market.marketId) ||
    market.marketId < 0
  ) {
    return actionFailure(state, 'Некорректный идентификатор рынка', 'Invalid market id');
  }
  if (!KNOWN_ACTIONS.has(action)) {
    return actionFailure(state, 'Неизвестное действие', 'Unknown action');
  }

  const amountRequired = action !== 'emergency_exit' && action !== 'claim_refund';
  if (amountRequired && !(Number.isFinite(amount) && amount > 0)) {
    return actionFailure(
      state,
      'Сумма должна быть положительным числом',
      'Amount must be a positive number'
    );
  }

  const marketId = market.marketId;
  const colSymbol = typeof market.colSymbol === 'string' ? market.colSymbol : '';
  const loanSymbol = typeof market.loanSymbol === 'string' ? market.loanSymbol : '';
  const lltvPct = nonNegativeNumber(market.lltvPct);

  const next = cloneLedgerState(state);
  const existing = next.positions[marketId] as LocalTestPosition | undefined;
  const pos: LocalTestPosition = existing ? { ...existing, marketId } : emptyPosition(marketId);

  const fail = (errorRu: string, errorEn: string): LocalTestActionResult =>
    actionFailure(state, errorRu, errorEn);

  const commit = (flowUsdDelta: number): LocalTestActionResult => {
    next.positions[marketId] = pos;
    return {
      ok: true,
      nextState: next,
      flowUsdDelta: safeFiniteDelta(flowUsdDelta),
    };
  };

  const insufficientWallet = (key: WalletBalanceKey, symbol: string): LocalTestActionResult =>
    key === 'ton'
      ? fail(
          'Недостаточно TON на кошельке с учётом резерва 0.5 TON на газ',
          'Insufficient TON wallet balance after reserving 0.5 TON for gas'
        )
      : fail(`Недостаточно ${symbol} на кошельке`, `Insufficient ${symbol} wallet balance`);

  switch (action) {
    case 'supply': {
      const key = walletKeyForSymbol(loanSymbol);
      if (!key) return fail('Неподдерживаемый токен рынка', 'Unsupported market token');
      if (!canSpendWallet(next, key, amount)) return insufficientWallet(key, loanSymbol);
      debitWallet(next, key, amount);
      pos.supTokens += amount;
      return commit(amount * loanPriceUsd);
    }

    case 'deposit_col': {
      const key = walletKeyForSymbol(colSymbol);
      if (!key) return fail('Неподдерживаемый токен рынка', 'Unsupported market token');
      if (!canSpendWallet(next, key, amount)) return insufficientWallet(key, colSymbol);
      debitWallet(next, key, amount);
      pos.colTokens += amount;
      return commit(amount * colPriceUsd);
    }

    case 'borrow': {
      const key = walletKeyForSymbol(loanSymbol);
      if (!key) return fail('Неподдерживаемый токен рынка', 'Unsupported market token');
      const nextDebt = pos.debtTokens + amount;
      const hf = grossHealthFactor(pos.colTokens, nextDebt, lltvPct, colPriceUsd, loanPriceUsd);
      if (!(hf >= MIN_HEALTH_FACTOR - 1e-9)) {
        return fail(
          'Превышен лимит LTV: здоровье позиции упадёт ниже 1.05',
          'LTV limit exceeded: health factor would fall below 1.05'
        );
      }
      pos.debtTokens = nextDebt;
      creditWallet(next, key, amount);
      return commit(-amount * loanPriceUsd);
    }

    case 'repay': {
      const key = walletKeyForSymbol(loanSymbol);
      if (!key) return fail('Неподдерживаемый токен рынка', 'Unsupported market token');
      const actualRepay = Math.min(amount, pos.debtTokens);
      if (!(actualRepay > 0)) return commit(0);
      if (!canSpendWallet(next, key, actualRepay)) return insufficientWallet(key, loanSymbol);
      debitWallet(next, key, actualRepay);
      const remainingDebt = pos.debtTokens - actualRepay;
      pos.debtTokens = remainingDebt > DEBT_EPSILON ? remainingDebt : 0;
      return commit(actualRepay * loanPriceUsd);
    }

    case 'withdraw_sup': {
      const key = walletKeyForSymbol(loanSymbol);
      if (!key) return fail('Неподдерживаемый токен рынка', 'Unsupported market token');
      if (!gteWithTolerance(pos.supTokens, amount)) {
        return fail(
          'Недостаточно внесённых средств для вывода',
          'Insufficient supplied balance to withdraw'
        );
      }
      const actualWithdraw = Math.min(amount, pos.supTokens);
      pos.supTokens = Math.max(0, pos.supTokens - actualWithdraw);
      creditWallet(next, key, actualWithdraw);
      return commit(-actualWithdraw * loanPriceUsd);
    }

    case 'withdraw_col': {
      const key = walletKeyForSymbol(colSymbol);
      if (!key) return fail('Неподдерживаемый токен рынка', 'Unsupported market token');
      if (!gteWithTolerance(pos.colTokens, amount)) {
        return fail('Недостаточно залога для вывода', 'Insufficient collateral to withdraw');
      }
      const actualWithdraw = Math.min(amount, pos.colTokens);
      if (pos.debtTokens > 0) {
        const hf = grossHealthFactor(
          pos.colTokens - actualWithdraw,
          pos.debtTokens,
          lltvPct,
          colPriceUsd,
          loanPriceUsd
        );
        if (!(hf >= MIN_HEALTH_FACTOR - 1e-9)) {
          return fail(
            'Здоровье позиции упадёт ниже 1.05: уменьшите сумму вывода',
            'Health factor would fall below 1.05: reduce the withdrawal amount'
          );
        }
      }
      pos.colTokens = Math.max(0, pos.colTokens - actualWithdraw);
      creditWallet(next, key, actualWithdraw);
      return commit(-actualWithdraw * colPriceUsd);
    }

    case 'wton_wrap': {
      if (!canSpendWallet(next, 'ton', amount)) {
        return fail(
          'Недостаточно TON для обёртки с учётом резерва 0.5 TON на газ',
          'Insufficient TON to wrap after reserving 0.5 TON for gas'
        );
      }
      debitWallet(next, 'ton', amount);
      return commit(0);
    }

    case 'emergency_exit': {
      if (pos.debtTokens > DEBT_EPSILON) {
        return fail(
          'Экстренный выход недоступен при наличии долга: сначала погасите долг',
          'Emergency exit unavailable with outstanding debt: repay debt first'
        );
      }
      const legacyBothSides = exitIsColRaw === undefined;
      const exitColOnly = exitIsColRaw === true;
      const exitSupOnly = !legacyBothSides && !exitColOnly;
      const supAmount = exitColOnly ? 0 : pos.supTokens;
      const colAmount = exitSupOnly ? 0 : pos.colTokens;
      const loanKey = walletKeyForSymbol(loanSymbol);
      const colKey = walletKeyForSymbol(colSymbol);
      if (supAmount > 0 && !loanKey) {
        return fail('Неподдерживаемый токен рынка', 'Unsupported market token');
      }
      if (colAmount > 0 && !colKey) {
        return fail('Неподдерживаемый токен рынка', 'Unsupported market token');
      }
      if (loanKey && supAmount > 0) creditWallet(next, loanKey, supAmount);
      if (colKey && colAmount > 0) creditWallet(next, colKey, colAmount);
      if (!exitColOnly) pos.supTokens = 0;
      if (!exitSupOnly) pos.colTokens = 0;
      return commit(-(supAmount * loanPriceUsd + colAmount * colPriceUsd));
    }

    case 'claim_refund': {
      const loanRefund = pos.refundLoanTokens;
      const colRefund = pos.refundColTokens;
      const loanKey = walletKeyForSymbol(loanSymbol);
      const colKey = walletKeyForSymbol(colSymbol);
      if (loanRefund > 0 && !loanKey) {
        return fail('Неподдерживаемый токен рынка', 'Unsupported market token');
      }
      if (colRefund > 0 && !colKey) {
        return fail('Неподдерживаемый токен рынка', 'Unsupported market token');
      }
      if (loanKey && loanRefund > 0) creditWallet(next, loanKey, loanRefund);
      if (colKey && colRefund > 0) creditWallet(next, colKey, colRefund);
      pos.refundLoanTokens = 0;
      pos.refundColTokens = 0;
      return commit(-(loanRefund * loanPriceUsd + colRefund * colPriceUsd));
    }

    default:
      // Unreachable: Unknown actions were rejected above.
      return fail('Неизвестное действие', 'Unknown action');
  }
}

// ---------------------------------------------------------------------------
// Account-record synthesis for loopback indexer 404 fallback
// ---------------------------------------------------------------------------

interface LocalMarketDefaults {
  name: string;
  colSymbol: string;
  loanSymbol: string;
  lltvPct: number;
}

const LOCAL_TEST_MARKET_DEFAULTS: Readonly<Record<number, LocalMarketDefaults>> = {
  0: { name: 'GRAM / USDT', colSymbol: 'TON', loanSymbol: 'USDT', lltvPct: 77 },
  1: { name: 'tsTON / USDT', colSymbol: 'tsTON', loanSymbol: 'USDT', lltvPct: 75 },
  2: { name: 'tsTON / GRAM', colSymbol: 'tsTON', loanSymbol: 'TON', lltvPct: 94 },
};

const FALLBACK_TOKEN_PRICE_USD: Readonly<Record<string, number>> = {
  TON: 5.0,
  TSTON: 5.4,
  USDT: 1.0,
  STON: 0.3,
};

function fallbackTokenPriceUsd(symbol: string): number {
  const normalized = symbol.trim().toUpperCase();
  const canonical =
    normalized === 'GRAM' || normalized === 'WTON'
      ? 'TON'
      : normalized === 'LST'
        ? 'TSTON'
        : normalized;
  return FALLBACK_TOKEN_PRICE_USD[canonical] ?? 0;
}

function liveTokenPriceUsd(
  snapshot: LiveMarketPricesSnapshot | null | undefined,
  symbol: string
): number | null {
  if (!snapshot || typeof snapshot !== 'object') return null;
  const normalized = symbol.trim().toUpperCase();
  if (normalized === 'STON') {
    const price = snapshot.stonUsd ?? snapshot.STON?.priceUsd;
    return typeof price === 'number' && Number.isFinite(price) && price > 0 ? price : null;
  }
  const entry =
    normalized === 'TON' || normalized === 'GRAM'
      ? snapshot.TON
      : normalized === 'TSTON' || normalized === 'LST'
        ? snapshot.tsTON
        : normalized === 'USDT'
          ? snapshot.USDT
          : null;
  if (!entry || typeof entry !== 'object') return null;
  const price = (entry as { priceUsd?: unknown }).priceUsd;
  return typeof price === 'number' && Number.isFinite(price) && price > 0 ? price : null;
}

function resolveMarketPricesUsd(
  market: Partial<MarketTelemetry> | null,
  colSymbol: string,
  loanSymbol: string,
  livePrices: LiveMarketPricesSnapshot | null
): { colPriceUsd: number; loanPriceUsd: number } {
  const liveCol = liveTokenPriceUsd(livePrices, colSymbol);
  const liveLoan = liveTokenPriceUsd(livePrices, loanSymbol);

  const oracleCol =
    market &&
    typeof market.oraclePriceUsd === 'number' &&
    Number.isFinite(market.oraclePriceUsd) &&
    market.oraclePriceUsd > 0
      ? market.oraclePriceUsd
      : null;
  const pairPrice =
    market &&
    typeof market.pairPrice === 'number' &&
    Number.isFinite(market.pairPrice) &&
    market.pairPrice > 0
      ? market.pairPrice
      : null;

  const fallbackCol = oracleCol ?? fallbackTokenPriceUsd(colSymbol);
  const derivedLoan = pairPrice !== null && fallbackCol > 0 ? fallbackCol / pairPrice : 0;
  const fallbackLoan =
    derivedLoan > 0 && Number.isFinite(derivedLoan)
      ? derivedLoan
      : fallbackTokenPriceUsd(loanSymbol);

  return {
    colPriceUsd: liveCol ?? (fallbackCol > 0 ? fallbackCol : fallbackTokenPriceUsd(colSymbol)),
    loanPriceUsd: liveLoan ?? (fallbackLoan > 0 ? fallbackLoan : fallbackTokenPriceUsd(loanSymbol)),
  };
}

/** Decimal amount string matching the indexer schema: `^[0-9]+(\.[0-9]+)?$`. */
function formatLedgerAmount(value: number): string {
  const safe = nonNegativeNumber(value);
  if (safe === 0) return '0';
  let fixed: string;
  if (safe >= 1e21) {
    fixed = safe.toLocaleString('en-US', { useGrouping: false, maximumFractionDigits: 0 });
    if (!/^[0-9]+$/.test(fixed)) return '0';
    return fixed;
  }
  fixed = safe.toFixed(9);
  if (!fixed.includes('.')) return fixed;
  const trimmed = fixed.replace(/0+$/, '').replace(/\.$/, '');
  return trimmed.length > 0 && trimmed !== '0' ? trimmed : '0';
}

/** Unsigned integer string for optional `refundL` / `refundC` fields. */
function formatLedgerUint(value: number): string {
  const safe = nonNegativeNumber(value);
  const floored = Math.floor(safe);
  if (!Number.isFinite(floored) || floored <= 0) return '0';
  if (floored <= Number.MAX_SAFE_INTEGER) return BigInt(floored).toString();
  const fixed = floored.toFixed(0);
  return /^[0-9]+$/.test(fixed) ? fixed : '0';
}

function sanitizeRecordAddress(address: string): string {
  const raw = typeof address === 'string' ? address : '';
  const cleaned = raw
    .trim()
    .replace(/[\u0000-\u001f\u007f]/g, '')
    .slice(0, 128);
  if (cleaned.length > 0) return cleaned;
  return `0:${'0'.repeat(64)}`;
}

function fnv1a32(seed: number, input: string): number {
  let hash = seed >>> 0;
  for (let i = 0; i < input.length; i++) {
    hash ^= input.charCodeAt(i);
    hash = Math.imul(hash, 0x01000193) >>> 0;
  }
  return hash >>> 0;
}

/** Deterministic 32-byte lowercase hex derived from the address. */
function deterministicHex64(label: string, address: string): string {
  let out = '';
  for (let round = 0; round < 8; round++) {
    const seed = (0x811c9dc5 ^ Math.imul(round + 1, 0x9e3779b1)) >>> 0;
    const value = fnv1a32(seed, `${label}|${round}|${address}`);
    out += value.toString(16).padStart(8, '0');
  }
  return out;
}

export function buildLocalTestAccountRecord(
  address: string,
  ledger: LocalTestLedgerState,
  markets: readonly MarketTelemetry[],
  livePrices: LiveMarketPricesSnapshot | null
): UserAccountRecord {
  const safeAddress = sanitizeRecordAddress(address);
  const source: Record<string, unknown> = isPlainRecord(ledger) ? ledger : {};
  const positionsSource: Record<string, unknown> = isPlainRecord(source.positions)
    ? source.positions
    : {};
  const marketList: readonly MarketTelemetry[] = Array.isArray(markets) ? markets : [];

  // Canonical 0..2 always emit placeholder entries; additional markets 3..31
  // are included only when present in market telemetry or local ledger positions.
  const marketIds = new Set<number>([0, 1, 2]);
  for (const entry of marketList) {
    if (
      entry &&
      typeof entry === 'object' &&
      Number.isInteger(entry.marketId) &&
      entry.marketId >= 0 &&
      entry.marketId <= 31
    ) {
      marketIds.add(entry.marketId);
    }
  }
  for (const rawKey of Object.keys(positionsSource)) {
    if (!/^[0-9]+$/.test(rawKey)) continue;
    const id = Number(rawKey);
    if (Number.isInteger(id) && id >= 0 && id <= 31) {
      marketIds.add(id);
    }
  }
  const orderedMarketIds = Array.from(marketIds).sort((a, b) => a - b);

  const positions: UserPositionRecord[] = orderedMarketIds.map((marketId) => {
    const defaults = LOCAL_TEST_MARKET_DEFAULTS[marketId];
    const market =
      marketList.find(
        (entry) => entry && typeof entry === 'object' && entry.marketId === marketId
      ) ?? null;

    const colSymbol =
      market && typeof market.colSymbol === 'string' && market.colSymbol.trim().length > 0
        ? market.colSymbol.trim()
        : defaults?.colSymbol ?? 'COLLATERAL';
    const loanSymbol =
      market && typeof market.loanSymbol === 'string' && market.loanSymbol.trim().length > 0
        ? market.loanSymbol.trim()
        : defaults?.loanSymbol ?? 'LOAN';
    const rawName = market && typeof market.name === 'string' ? market.name.trim() : '';
    const marketName =
      rawName.length > 0
        ? rawName.slice(0, 64)
        : defaults?.name ?? `${colSymbol} / ${loanSymbol}`;
    const lltvRaw = market ? market.lltvPct : undefined;
    const lltvPct =
      typeof lltvRaw === 'number' && Number.isFinite(lltvRaw) && lltvRaw > 0
        ? lltvRaw
        : defaults?.lltvPct ?? 0;

    const rawPosition = positionsSource[marketId] as Partial<LocalTestPosition> | undefined;
    const colTokens = nonNegativeNumber(rawPosition?.colTokens);
    const supTokens = nonNegativeNumber(rawPosition?.supTokens);
    const debtTokens = nonNegativeNumber(rawPosition?.debtTokens);
    const refundLoanTokens = nonNegativeNumber(rawPosition?.refundLoanTokens);
    const refundColTokens = nonNegativeNumber(rawPosition?.refundColTokens);

    const prices = resolveMarketPricesUsd(market, colSymbol, loanSymbol, livePrices);
    const metrics = computeLiquidationMetrics({
      colTokens,
      debtLoanTokens: debtTokens,
      lltvPct,
      colPriceUsd: prices.colPriceUsd,
      loanPriceUsd: prices.loanPriceUsd,
    });
    const healthFactor = Number.isFinite(metrics.healthFactor)
      ? Math.max(0, metrics.healthFactor)
      : HEALTH_FACTOR_NO_DEBT;

    return {
      marketId,
      marketName,
      colAmount: formatLedgerAmount(colTokens),
      supAmount: formatLedgerAmount(supTokens),
      debtAmount: formatLedgerAmount(debtTokens),
      healthFactor,
      pendingWdCol: '0',
      pendingWdSup: '0',
      refundL: formatLedgerUint(refundLoanTokens),
      refundC: formatLedgerUint(refundColTokens),
      isSunset: false,
    };
  });

  return {
    address: safeAddress,
    xmssHeight: 12,
    xmssRootHex: deterministicHex64('xmss-root', safeAddress),
    networkId: -239,
    tep911BackupHash: deterministicHex64('tep911', safeAddress),
    slots: [
      { slot: 0, nextLeaf: 14, capacity: 1024, remaining: 1010 },
      { slot: 1, nextLeaf: 3, capacity: 1024, remaining: 1021 },
      { slot: 2, nextLeaf: 0, capacity: 1024, remaining: 1024 },
      { slot: 3, nextLeaf: 0, capacity: 1024, remaining: 1024 },
    ],
    positions,
  };
}
