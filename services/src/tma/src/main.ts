/**
 * Aegis TON-PQ — Standalone Test Web App
 *
 * - Demo / Local API / Testnet / Custom URL indexer modes
 * - 3 isolated markets (TON/USDT 77%, tsTON/USDT 75%, tsTON/TON 94%)
 * - Wallet watch mode + optional injected TON Connect bridge detection
 * - Position breakdown + live C1 Health Factor What-If simulator
 * - Exact @ton/core transaction payload/BOC builder for all 7 user actions
 * - 4-device PQ slot manager (slots 0..=3) with rotation warnings
 * - In-browser real aegis_pq_wasm.wasm WOTS+C-256-Fast signing + verification
 * - Strict CSP: every element is created via DOM APIs and textContent only.
 */

import './bufferShim';
import { Address } from '@ton/core';
import { sanitizeAmountInput } from './sanitize';
import { initAsciiShader } from './asciiShader';
import {
  computeIrmRates,
  deriveRStarAprPct,
  drawIrmChart,
  resolveMarketIrmParams,
  resolveMarketKinkPct,
} from './irmChart';
import { buildBrandLogoImg, buildTokenIcon, buildTokenPairIcon } from './tokenIcons';
import {
  AEGIS_KEYSTORE_STORAGE_KEY,
  AegisPqKeystoreV1,
  AegisPqKeystoreVault,
  AegisWasmLike,
  decryptAegisPqKeystore,
  EncryptedKeystoreVault,
  exportAegisPqKeystoreFromVaultLocked,
  exportAegisPqKeystoreJson,
  extractCommittedKeystoreFromError,
  FourSlotLeafTracker,
  generateAegisPqKeystore,
  hexToBytesStrict,
  importAegisPqKeystoreJson,
  importAegisPqPassphraseKey,
  KEYSTORE_STORAGE_KEY,
  KeystoreLockUnavailableError,
  loadSelectedPqSlot,
  makeFourSlotLeafState,
  reencryptAegisPqKeystore,
  reserveNextAegisPqKeystoreLeaf,
  resolveAvailableSigningSlot,
  sameAegisPqKeyIdentity,
  saveAegisPqKeystoreToVaultLocked,
  saveSelectedPqSlot,
  setAegisPqKeystoreBackupConfirmedLocked,
  setDefaultAegisWasmLoader,
  signWithAegisPqKeystoreFromVault,
  StaleKeystoreError,
  verifyAegisPqSignature,
  withAegisKeystoreLock,
  type PqPassphraseInput,
} from './pqKeystore';
import {
  precheckRestoredKeystoreAgainstOnchain,
  reconcileKeystoreAcrossOnchainPositions,
  reconcileKeystoreForOnchainPosition,
} from './app/pqOnchainGate';
import { createKeystoreAutoLock, type KeystoreAutoLockController } from './app/keystoreAutoLock';
import {
  checkAmountAgainstAvailableBalance,
  evaluatePosInitRequirement,
  evaluateUnsafeActionGuard,
  posInitRequiredMessage,
  resolveGuardMarketPricesUsd,
  validateOracleProofFreshness,
  type TradeViewContext,
} from './app/tradeView';
import { loadAegisWasm } from './wasm/aegisWasm';
import {
  AegisIndexerClient,
  computeMarketMetrics,
  createIndexerClient,
  DEMO_ADDRESS,
  formatHealthErrorSummary,
  getConfiguredApiBaseUrl,
  HealthResponse,
  IndexerApiError,
  IndexerClient,
  loadRegistryStatus,
  MAX_MARKET_ID,
  MarketMetrics,
  MarketTelemetry,
  MarketsResponse,
  normalizeMarketTokenSymbol,
  ProtocolRegistryResponse,
  RegistryMarket,
  resolveDefaultApiBaseUrl,
  resolveDefaultNetworkMode,
  resolveHealthState,
  resolveMainnetApiBaseUrl,
  resolveMarketColDecimals,
  resolveMarketLoanDecimals,
  resolveTestnetApiBaseUrl,
  UserAccountRecord,
  UserPositionRecord,
} from './apiClient';
import { projectQuickYield } from './quickYield';
import { buildArrowSvg } from './app/dom';
import {
  buildRegistryExplorerLinksRow,
  buildRegistryPreviewNotice,
} from './app/registryNotice';
import {
  canonicalizeTonAddress,
  createWalletAdapter,
  DEFAULT_TEST_WALLET_ADDRESS,
  toTonConnectRequest,
  validateTonAddress,
  WalletAdapterError,
} from './walletAdapter';
import {
  getKytDisclaimer,
  getKytDisplayStatus,
  KYT_DISCLAIMER,
  KytActorScreening,
  runKytGatedAction,
  screenTransactionActors,
} from './kytClient';
import { fetchLiveMarketPrices, type LiveMarketPricesSnapshot } from './livePrices';
import {
  fetchWalletTokenBalances,
  resolveWalletJettonMasters,
  type WalletTokenBalances,
} from './livePrices';
import {
  buildMigrationStep1ExitTx,
  buildMigrationStep2DepositTx,
  hasUpgradeAvailable,
  isMigrationDeadlineExpired,
  MigrationDepositAsset,
  MigrationExitAsset,
  MigrationTxResult,
  renderMigrationSection,
  selectUpgradeRegistryMarkets,
  selectV1MigrationPosition,
  convertMigrationAssetsToShares,
  verifyRegistryMarket,
} from './migrationPanel';
import {
  actionRequiresPqSignature,
  buildTransaction,
  BuiltTransaction,
  computeAutoBorrowMaxDebtShares,
  computeAutoShareWithdrawMinAssetsOut,
  convertAssetsToShares,
  formatUnitsDisplay,
  generateRandomOpId,
  getDefaultPoolAddress,
  getDefaultUserPositionAddress,
  getTxMarketConfig,
  HF_INFINITY_WAD,
  HfSimAction,
  HfSimulationResult,
  isDeterministicUserPositionPlaceholder,
  isDirectPoolAction,
  isJettonAction,
  isPlaceholderAddress,
  isShareAction,
  isTonConnectChainMismatch,
  resolveMarketShareTotals,
  resolveNetworkId,
  SimPoolState,
  SimPositionState,
  SimPrices,
  simulateHealthFactor,
  TX_ACTION_LABELS,
  TX_ACTIONS,
  TxAction,
  validateActionPreSign,
  WotsSignatureInput,
  WAD,
} from './txBuilder';
import {
  clearSessionWalletAddress,
  loadSessionWalletAddress,
  resolvePendingWdColAssetsTokens,
  resolvePendingWdColAssetsUnits,
  saveSessionWalletAddress,
} from './app/localLedger';

// ---------------------------------------------------------------------------
// DOM helpers (no markup strings, no inline styles, no URL attributes)
// ---------------------------------------------------------------------------

type Child = Node | string | null | undefined | false;

function el<K extends keyof HTMLElementTagNameMap>(
  tag: K,
  className?: string,
  text?: string
): HTMLElementTagNameMap[K] {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined) node.textContent = text;
  return node;
}

function appendChildren(parent: Node, children: Child[]): void {
  for (const child of children) {
    if (child === null || child === undefined || child === false) continue;
    parent.appendChild(typeof child === 'string' ? document.createTextNode(child) : child);
  }
}

function badge(text: string, kind: 'ok' | 'warn' | 'danger' | 'accent' | 'neutral' = 'neutral'): HTMLSpanElement {
  return el('span', `badge ${kind}`, text);
}

/**
 * Display-only token symbol helpers for the standalone landing bundle:
 * native TON is shown as GRAM while wire/API/icon keys stay TON.
 */
function displayTokenSymbol(sym: string): string {
  if (typeof sym !== 'string') return '';
  const trimmed = sym.trim();
  if (!trimmed) return '';
  return trimmed.toUpperCase() === 'TON' ? 'GRAM' : trimmed;
}

function displayPairLabel(col: string, loan: string): string {
  return `${displayTokenSymbol(col)}/${displayTokenSymbol(loan)}`;
}

function displayTokenSubtitle(col: string, loan: string): string {
  const pair = `${(typeof col === 'string' ? col.trim() : '')}/${(
    typeof loan === 'string' ? loan.trim() : ''
  )}`;
  if (pair === 'TON/USDT') return 'Gram · Tether USD';
  if (pair === 'tsTON/USDT') return 'Tonstakers · Tether USD';
  if (pair === 'tsTON/TON') return 'Tonstakers · Gram';
  return `${displayTokenSymbol(col)} · ${displayTokenSymbol(loan)}`;
}

function cardMeta(text: string, kind: '' | 'ok' | 'warn' | 'danger' | 'accent' = ''): HTMLSpanElement {
  return el('span', `card-meta mono${kind ? ` ${kind}` : ''}`, text);
}

function statusLine(text: string, kind: 'ok' | 'error' | 'plain' = 'plain'): HTMLDivElement {
  return el('div', kind === 'plain' ? 'status-line' : `status-line ${kind}`, text);
}

function progressBar(value: number, max: number, kind = '', tall = false): HTMLProgressElement {
  const p = el('progress', `bar ${kind}${tall ? ' tall' : ''}`.trim());
  const safeMax = Number.isFinite(max) && max > 0 ? max : 1;
  p.max = safeMax;
  p.value = Number.isFinite(value) ? Math.max(0, Math.min(safeMax, value)) : 0;
  return p;
}

function button(label: string, className = 'btn', id?: string): HTMLButtonElement {
  const b = el('button', className, label);
  b.type = 'button';
  if (id) b.id = id;
  return b;
}

function appendArrowTo<T extends HTMLElement>(
  node: T,
  direction: 'up-right' | 'right' = 'up-right'
): T {
  node.append(buildArrowSvg(direction));
  return node;
}

function textInput(
  id: string,
  value: string,
  placeholder: string,
  className = 'input'
): HTMLInputElement {
  const input = el('input', className);
  input.id = id;
  input.type = 'text';
  input.value = value;
  input.placeholder = placeholder;
  return input;
}

function field(labelText: string, control: HTMLElement, hintText?: string, full = false): HTMLDivElement {
  const wrap = el('div', full ? 'field field-full' : 'field');
  const label = el('label', undefined, labelText);
  if (control.id) label.htmlFor = control.id;
  wrap.append(label, control);
  if (hintText) wrap.append(el('div', 'hint', hintText));
  return wrap;
}

function selectInput(id: string, options: Array<{ value: string; label: string }>, value: string): HTMLSelectElement {
  const select = el('select', 'select');
  select.id = id;
  for (const option of options) {
    const opt = el('option', undefined, option.label);
    opt.value = option.value;
    select.append(opt);
  }
  select.value = value;
  return select;
}

async function copyText(text: string): Promise<boolean> {
  try {
    const clipboard = navigator.clipboard;
    if (clipboard && typeof clipboard.writeText === 'function') {
      await clipboard.writeText(text);
      return true;
    }
  } catch {
    // Clipboard can be unavailable in insecure contexts or restricted frames.
  }
  return false;
}

function copyButton(label: string, getText: () => string, id?: string): HTMLButtonElement {
  const baseLabel = label === 'Copy' ? t('copy') : label;
  const b = button(baseLabel, 'copy-btn', id);
  b.addEventListener('click', () => {
    void copyText(getText()).then((ok) => {
      b.textContent = ok ? ui('Скопировано', 'Copied') : ui('Ошибка копирования', 'Copy failed');
      showToast(ok ? t('toast_copied') : t('toast_copy_failed'));
      setTimeout(() => {
        b.textContent = baseLabel;
      }, 1200);
    });
  });
  return b;
}

function nowMs(): number {
  if (typeof performance !== 'undefined' && typeof performance.now === 'function') {
    return performance.now();
  }
  return Date.now();
}

function errorMessage(err: unknown, fallback: string): string {
  if (err instanceof Error && err.message) return err.message;
  if (typeof err === 'string' && err) return err;
  return fallback;
}

// ---------------------------------------------------------------------------
// Formatting / numeric helpers
// ---------------------------------------------------------------------------

function compactNumber(value: number): string {
  if (!Number.isFinite(value)) return '—';
  const abs = Math.abs(value);
  if (abs >= 1_000_000_000) return `${(value / 1_000_000_000).toFixed(2)}B`;
  if (abs >= 1_000_000) return `${(value / 1_000_000).toFixed(2)}M`;
  if (abs >= 1_000) return `${(value / 1_000).toFixed(1)}K`;
  if (abs >= 1) return value.toFixed(2);
  if (abs === 0) return '0';
  return value.toFixed(4);
}

function formatUsd(value: number): string {
  if (!Number.isFinite(value)) return '—';
  return `$${compactNumber(value)}`;
}

function formatCompactUsd(value: number): string {
  return formatUsd(value);
}

function formatGuardAmount(raw: string): string {
  if (!/^[0-9]+$/.test(raw)) return raw.slice(0, 24);
  const trimmed = raw.replace(/^0+(?=\d)/, '');
  if (trimmed.length > 24) return `${trimmed.slice(0, 12)}… (${trimmed.length} digits)`;
  return trimmed.replace(/\B(?=(\d{3})+(?!\d))/g, ',');
}

function formatUnitsCompact(units: bigint, decimals: number): string {
  if (units === 0n) return '0';
  const full = formatUnitsDisplay(units, decimals);
  const parts = full.split('.');
  const whole = parts[0] ?? '0';
  const frac = parts[1] ?? '';
  const fracTrunc = frac.slice(0, 4).replace(/0+$/, '');
  if (whole.length > 15) {
    const numeric = Number(units) / 10 ** decimals;
    if (Number.isFinite(numeric)) return compactNumber(numeric);
  }
  const wholeGrouped = whole.replace(/\B(?=(\d{3})+(?!\d))/g, ',');
  if (fracTrunc.length === 0) {
    if (units > 0n && whole === '0') return '<0.0001';
    return wholeGrouped;
  }
  return `${wholeGrouped}.${fracTrunc}`;
}

function formatHfNumber(hf: number): string {
  if (!Number.isFinite(hf) || hf >= 1_000_000_000) return '∞';
  const fixed = hf.toFixed(4).replace(/0+$/, '').replace(/\.$/, '');
  return fixed;
}

function formatWad(wad: bigint, digits = 4): string {
  if (wad >= 10n ** 27n) return '∞';
  const negative = wad < 0n;
  const abs = negative ? -wad : wad;
  const base = 10n ** 18n;
  const scale = 10n ** BigInt(digits);
  const whole = abs / base;
  const frac = ((abs % base) * scale) / base;
  const fracText = frac.toString().padStart(digits, '0').replace(/0+$/, '');
  const body = fracText.length > 0 ? `${whole}.${fracText}` : whole.toString();
  return negative ? `-${body}` : body;
}

function formatSignedWad(delta: bigint): string {
  if (delta === 0n) return '0';
  const abs = delta < 0n ? -delta : delta;
  const sign = delta > 0n ? '+' : '-';
  if (abs >= 10n ** 27n) return `${sign}∞`;
  return `${sign}${formatWad(abs, 4)}`;
}

function parseDecimalUnits(raw: string, decimals: number): bigint | null {
  const trimmed = raw.trim();
  if (!/^[0-9]+(\.[0-9]+)?$/.test(trimmed)) return null;
  const dot = trimmed.indexOf('.');
  const whole = dot === -1 ? trimmed : trimmed.slice(0, dot);
  const frac = dot === -1 ? '' : trimmed.slice(dot + 1);
  if (whole.length > 30 || frac.length > 64) return null;
  let padded: string;
  if (decimals <= 0) {
    padded = '';
  } else {
    padded = (frac + '0'.repeat(decimals)).slice(0, decimals);
  }
  try {
    return BigInt((whole + padded).replace(/^0+(?=\d)/, ''));
  } catch {
    return null;
  }
}

function parseIntegerString(raw: string): bigint | null {
  const trimmed = raw.trim();
  if (trimmed === '') return 0n;
  if (!/^[0-9]+$/.test(trimmed) || trimmed.length > 40) return null;
  try {
    return BigInt(trimmed);
  } catch {
    return null;
  }
}

function usdToWad(value: number): bigint {
  if (!Number.isFinite(value) || value <= 0) throw new RangeError('price must be positive');
  return BigInt(Math.round(value * 1_000_000)) * 1_000_000_000_000n;
}

function safeBigIntString(value: string): bigint {
  try {
    return BigInt(value);
  } catch {
    return 0n;
  }
}

function shortAddress(raw: string): string {
  if (raw.length <= 20) return raw;
  return `${raw.slice(0, 10)}…${raw.slice(-6)}`;
}

function truncateHex(hex: string, head = 26, tail = 10): string {
  if (hex.length <= head + tail + 1) return hex;
  return `${hex.slice(0, head)}…${hex.slice(-tail)}`;
}

// ---------------------------------------------------------------------------
// Persistent encrypted keystore + monotonic four-slot leaf guard
// ---------------------------------------------------------------------------

function openPersistentStorage(): Storage | null {
  try {
    return window.localStorage;
  } catch {
    return null;
  }
}

const persistentStorage = openPersistentStorage();
// Legacy envelope vault kept for read-only migration detection; the app
// persists only the cli-rs-interoperable `aegis-pq-keystore` v1 JSON format.
const legacyKeystoreVault = persistentStorage
  ? new EncryptedKeystoreVault(persistentStorage, KEYSTORE_STORAGE_KEY)
  : null;
const keystoreVault = persistentStorage
  ? new AegisPqKeystoreVault(persistentStorage, AEGIS_KEYSTORE_STORAGE_KEY)
  : null;

function resolveWasmAssetUrl(): string {
  const base =
    typeof document !== 'undefined' && document.baseURI ? document.baseURI : 'https://localhost/';
  return new URL('aegis_pq_wasm.wasm', base).href;
}

let wasmPromise: Promise<AegisWasmLike> | null = null;

function loadWasmCached(): Promise<AegisWasmLike> {
  if (!wasmPromise) {
    state.wasmStatus = 'Loading aegis_pq_wasm.wasm…';
    wasmPromise = loadAegisWasm(resolveWasmAssetUrl())
      .then((wasm) => {
        state.wasmReady = true;
        state.wasmStatus = 'WASM ready (real aegis_pq_wasm.wasm)';
        return wasm as AegisWasmLike;
      })
      .catch((err: unknown) => {
        wasmPromise = null;
        state.wasmReady = false;
        state.wasmStatus = `WASM load failed: ${errorMessage(err, 'unknown error')}`;
        throw err;
      });
  }
  return wasmPromise;
}

setDefaultAegisWasmLoader(loadWasmCached);

let leafTracker: FourSlotLeafTracker;
let leafTrackerBroken: string | null = null;

function makeEmptyLeafTracker(height = 12): FourSlotLeafTracker {
  return new FourSlotLeafTracker({
    height,
    initialState: makeFourSlotLeafState(height, [0, 0, 0, 0]),
  });
}

// The encrypted keystore vault is the SINGLE source of truth for leaf state.
// `leafTracker` is a read-only in-memory mirror used for UI display only; the
// independent persisted tracker reservation path has been removed so both
// counters can never diverge.
try {
  const storedKeystore = keystoreVault?.loadKeystore() ?? null;
  if (storedKeystore) {
    leafTracker = new FourSlotLeafTracker({
      height: storedKeystore.public.height,
      initialState: makeFourSlotLeafState(
        storedKeystore.public.height,
        storedKeystore.public.slots.map((s) => s.next_leaf) as [number, number, number, number]
      ),
    });
  } else {
    leafTracker = makeEmptyLeafTracker();
  }
} catch (err) {
  // Fail closed: never silently reset a corrupted keystore state.
  leafTrackerBroken = errorMessage(err, 'stored encrypted keystore is invalid');
  leafTracker = makeEmptyLeafTracker();
}

function syncLeafTrackerFromKeystore(ks: AegisPqKeystoreV1): void {
  const offsets = ks.public.slots.map((s) => s.next_leaf) as [number, number, number, number];
  leafTracker = new FourSlotLeafTracker({
    height: ks.public.height,
    initialState: makeFourSlotLeafState(ks.public.height, offsets),
  });
  leafTrackerBroken = null;
}

// ---------------------------------------------------------------------------
// Application state
// ---------------------------------------------------------------------------

type UiMode = 'demo' | 'local' | 'mainnet' | 'testnet' | 'custom';
type HealthState = 'loading' | 'ok' | 'degraded' | 'demo' | 'error';
type StatusKind = 'info' | 'ok' | 'error';
type UiLang = 'ru' | 'en';
type UiRoute = 'home' | 'markets' | 'terminal' | 'vault' | 'security';
type MarketSortKey = 'symbol' | 'tvl' | 'supplyApy' | 'borrowApy' | 'maxLtv' | 'util';
type VaultLeftTab = 'key' | 'backup';
type VaultRightTab = 'devices' | 'signature' | 'dev';
type SecurityOracleTab = 'feed' | 'limits';
type TerminalRiskTab = 'risk' | 'position';

interface SignResultView {
  leafIdx: number;
  slot: number;
  slotOffset: number;
  counter: number;
  msgHashHex: string;
  payloadHashHex: string;
  signatureHex: string;
  signaturePreview: string;
  signatureLength: number;
  verified: boolean;
  latencyMs: number;
  signMs: number;
  verifyMs: number;
  opId: bigint;
  actionLabel: string;
  marketName: string;
  bocHex: string;
  bocBase64: string;
}

interface AppState {
  mode: UiMode;
  customUrl: string;
  customUrlSelected: boolean;
  client: IndexerClient;
  health: HealthResponse | null;
  healthState: HealthState;
  healthError: string | null;
  marketsResp: MarketsResponse | null;
  livePrices: LiveMarketPricesSnapshot | null;
  registry: ProtocolRegistryResponse | null;
  registryConfigured: boolean | null;
  registryError: string | null;
  dataError: string | null;
  loading: boolean;
  demoSimulateUpgrade: boolean;
  migrationMarketId: number | null;
  migrationStep1Asset: MigrationExitAsset;
  migrationStep1Amount: string;
  migrationStep2Asset: MigrationDepositAsset;
  migrationStep2Amount: string;
  migrationStep1: MigrationTxResult | null;
  migrationStep2: MigrationTxResult | null;
  migrationStep1Sent: boolean;
  migrationStep2Sent: boolean;
  migrationError: string | null;
  selectedMarketId: number;
  account: UserAccountRecord | null;
  accountError: string | null;
  walletInput: string;
  walletError: string | null;
  walletNotice: string | null;
  recipientInput: string;
  kytScreening: KytActorScreening | null;
  kytError: string | null;
  action: TxAction;
  amountInput: string;
  guardInput: string;
  exitIsCol: boolean;
  selectedSlot: number;
  poolAddressInput: string;
  userPositionAddressInput: string;
  userJettonWalletAddressInput: string;
  wtonMasterInput: string;
  oneClickDepositCol: boolean;
  claimIsCol: boolean;
  priceDropPct: number;
  built: BuiltTransaction | null;
  buildError: string | null;
  signError: string | null;
  lastSign: SignResultView | null;
  lastTxSent: boolean;
  pendingTradeTx: {
    marketId: number;
    action: TxAction;
    amountInput: string;
    amountLabel: string;
    sentAtMs: number;
    explorerUrl: string | null;
  } | null;
  ksStatus: string;
  ksStatusKind: StatusKind;
  unlockedKeystore: AegisPqKeystoreV1 | null;
  unlockedPassphrase: string;
  unlockedPassphraseKey: CryptoKey | null;
  keystoreExportText: string;
  keystoreImportText: string;
  busy: string | null;
  wasmStatus: string;
  wasmReady: boolean;
  lang: UiLang;
  devModeUnlocked: boolean;
  route: UiRoute;
  irmUtilPct: number | null;
  heroMarketId: number;
  heroAmount: string;
  marketFilter: string;
  marketSearch: string;
  marketSortKey: MarketSortKey;
  marketSortDir: 1 | -1;
  kytCheckInput: string;
  kytCheckNotice: string | null;
  kytCheckError: string | null;
  kytWidgetResult: KytActorScreening | null;
  openPanels: Set<string>;
  walletBalances: WalletTokenBalances | null;
  confirmOverwriteKeystore: boolean;
  confirmOverwriteImport: boolean;
  vaultLeftTab: VaultLeftTab;
  vaultRightTab: VaultRightTab;
  securityOracleTab: SecurityOracleTab;
  terminalRiskTab: TerminalRiskTab;
  navMenuOpen: boolean;
  walletMenuOpen: boolean;
  terminalMoreOpen: boolean;
}

declare const __VITE_APP_URL__: string | undefined;
declare const __VITE_ENABLE_DEV_MODE__: string | undefined;

function canUseDevMode(): boolean {
  try {
    // @ts-ignore -- Vite injects import.meta.env at build time.
    const viteDev = Boolean(import.meta.env?.DEV);
    if (viteDev) return true;
  } catch {
    // Ignore import.meta access outside Vite.
  }
  return (
    typeof __VITE_ENABLE_DEV_MODE__ === 'string' &&
    __VITE_ENABLE_DEV_MODE__ === 'true'
  );
}

function initDevModeUnlocked(): boolean {
  if (!canUseDevMode()) return false;
  if (typeof window === 'undefined') return false;
  try {
    if (window.location.search.includes('dev=1')) return true;
    const hash = window.location.hash;
    const queryAt = hash.indexOf('?');
    if (queryAt !== -1 && new URLSearchParams(hash.slice(queryAt + 1)).get('dev') === '1') {
      return true;
    }
    if (window.localStorage.getItem('aegis_dev_mode') === '1') return true;
  } catch {
    // Storage / location can be unavailable in restricted frames.
  }
  return false;
}

function isRawIndexerErrorMessage(message: string): boolean {
  return /HTTP\s+\d{3}|from\s+\/api\/v1\/|Request timed out|timed out|Malformed JSON|Failed to fetch|NetworkError|ECONNREFUSED|Load failed|Unexpected token/i.test(
    message
  );
}

function indexerErrorForDisplay(message: string): string {
  if (canUseDevMode()) return message;
  return isRawIndexerErrorMessage(message)
    ? ui('Индексер временно недоступен', 'Live indexer temporarily unavailable')
    : message;
}

const CANONICAL_GITHUB_URL = 'https://github.com/tinta-protocol/tinta';
const FORMAL_SPEC_URL = 'https://github.com/tinta-protocol/tinta/tree/main/formal';
const SPEC_DOCS_URL = 'https://github.com/tinta-protocol/tinta/tree/main/spec';
const PQ_SPEC_URL =
  'https://github.com/tinta-protocol/tinta/blob/main/spec/04-full-pq-wotsc256.md';
const UPGRADE_RUNBOOK_URL =
  'https://github.com/tinta-protocol/tinta/blob/main/docs/UPGRADE_AND_MIGRATION_RUNBOOK.md';

function resolveAppHref(subRoute = '/markets'): string {
  const configured =
    typeof __VITE_APP_URL__ === 'string' ? __VITE_APP_URL__.trim() : '';
  if (configured.startsWith('https://') || configured.startsWith('http://')) {
    try {
      const parsed = new URL(configured);
      if (parsed.protocol === 'https:' || parsed.protocol === 'http:') {
        return `${configured.replace(/\/+$/, '')}/#${subRoute}`;
      }
    } catch {
      // Invalid configured URL: fall back to the canonical app origin.
    }
  }
  if (
    typeof window !== 'undefined' &&
    window.location &&
    window.location.hostname === 'tinta.inf-dev.org'
  ) {
    return `https://app-tinta.inf-dev.org/#${subRoute}`;
  }
  return `./app.html#${subRoute}`;
}

function legacyRouteHref(route: UiRoute): string {
  if (route === 'markets') return '#/markets';
  if (route === 'terminal') return '#/terminal';
  if (route === 'vault') return '#/vault';
  if (route === 'security') return '#/security';
  return '#/';
}

function parseRouteFromHash(hash: string): UiRoute {
  const normalizedHash = hash.split(/[?#]/)[0].replace(/\/+$/, '').toLowerCase();
  if (normalizedHash === legacyRouteHref('markets')) return 'markets';
  if (normalizedHash === legacyRouteHref('terminal')) return 'terminal';
  if (normalizedHash === legacyRouteHref('vault')) return 'vault';
  if (normalizedHash === legacyRouteHref('security')) return 'security';
  const cleaned = hash
    .replace(/^#\/?/, '')
    .split(/[?#]/)[0]
    .replace(/\/+$/, '')
    .toLowerCase();
  if (cleaned === 'app' || cleaned === 'app/markets' || cleaned === 'markets' || cleaned === 'market') return 'markets';
  if (cleaned === 'app/terminal' || cleaned === 'terminal') return 'terminal';
  if (cleaned === 'app/keys' || cleaned === 'vault' || cleaned === 'keys' || cleaned === 'pq') return 'vault';
  if (cleaned === 'app/security' || cleaned === 'security' || cleaned === 'safety') return 'security';
  return 'home';
}

function routeHref(route: UiRoute): string {
  if (route === 'markets') return '#/app/markets';
  if (route === 'terminal') return '#/app/terminal';
  if (route === 'vault') return '#/app/keys';
  if (route === 'security') return '#/app/security';
  return '#/';
}

function initialRouteFromLocation(): UiRoute {
  try {
    return parseRouteFromHash(window.location.hash);
  } catch {
    return 'home';
  }
}

let initialKeystoreStatus =
  'No encrypted Tinta PQ Keystore v1 loaded. Enter a password to create or import one.';
let initialKeystoreStatusKind: StatusKind = 'info';
try {
  if (keystoreVault?.loadKeystore()) {
    initialKeystoreStatus =
      'Encrypted Tinta PQ Keystore v1 found in local storage. Enter password to unlock.';
  } else if (legacyKeystoreVault?.loadEncrypted()) {
    initialKeystoreStatus =
      'Legacy keystore envelope found. Import a Tinta PQ Keystore v1 JSON backup to migrate.';
  }
} catch {
  initialKeystoreStatus = 'Stored encrypted keystore is corrupted. Import a valid backup.';
  initialKeystoreStatusKind = 'error';
}

if (leafTrackerBroken) {
  initialKeystoreStatus = `Leaf tracker fail-closed: ${leafTrackerBroken}`;
  initialKeystoreStatusKind = 'error';
}

const walletAdapter = createWalletAdapter({ manifestUrl: './tonconnect-manifest.json' });
// English-only UI: force the official TON Connect modal to English.
walletAdapter.setTonConnectUiLanguage('en');
let walletGeneration = 0;

const initialNetworkMode = resolveDefaultNetworkMode();
const initialNetworkBaseUrl =
  initialNetworkMode === 'testnet'
    ? resolveTestnetApiBaseUrl()
    : resolveMainnetApiBaseUrl();

const state: AppState = {
  mode: initialNetworkMode,
  customUrl: getConfiguredApiBaseUrl() || '',
  customUrlSelected: false,
  client: createIndexerClient({ mode: 'live', baseUrl: initialNetworkBaseUrl }),
  health: null,
  healthState: 'loading',
  healthError: null,
  marketsResp: null,
  livePrices: null,
  registry: null,
  registryConfigured: null,
  registryError: null,
  dataError: null,
  loading: true,
  demoSimulateUpgrade: false,
  migrationMarketId: null,
  migrationStep1Asset: 'col',
  migrationStep1Amount: '100',
  migrationStep2Asset: 'col',
  migrationStep2Amount: '100',
  migrationStep1: null,
  migrationStep2: null,
  migrationStep1Sent: false,
  migrationStep2Sent: false,
  migrationError: null,
  selectedMarketId: 0,
  account: null,
  accountError: null,
  walletInput: '',
  walletError: null,
  walletNotice: null,
  recipientInput: '',
  kytScreening: null,
  kytError: null,
  action: 'borrow',
  amountInput: '100',
  guardInput: '0',
  exitIsCol: true,
  selectedSlot: loadSelectedPqSlot(persistentStorage),
  poolAddressInput: '',
  userPositionAddressInput: '',
  userJettonWalletAddressInput: '',
  wtonMasterInput: '',
  oneClickDepositCol: false,
  claimIsCol: true,
  priceDropPct: 0,
  built: null,
  buildError: null,
  signError: null,
  lastSign: null,
  lastTxSent: false,
  pendingTradeTx: null,
  ksStatus: initialKeystoreStatus,
  ksStatusKind: initialKeystoreStatusKind,
  unlockedKeystore: null,
  unlockedPassphrase: '',
  unlockedPassphraseKey: null,
  keystoreExportText: '',
  keystoreImportText: '',
  busy: null,
  wasmStatus: 'WASM not loaded yet',
  wasmReady: false,
  lang: 'en',
  devModeUnlocked: initDevModeUnlocked(),
  route: initialRouteFromLocation(),
  irmUtilPct: null,
  heroMarketId: 0,
  heroAmount: '1000',
  marketFilter: 'ALL',
  marketSearch: '',
  marketSortKey: 'symbol',
  marketSortDir: 1,
  kytCheckInput: '',
  kytCheckNotice: null,
  kytCheckError: null,
  kytWidgetResult: null,
  openPanels: new Set<string>(),
  walletBalances: null,
  confirmOverwriteKeystore: false,
  confirmOverwriteImport: false,
  vaultLeftTab: 'key',
  vaultRightTab: 'devices',
  securityOracleTab: 'feed',
  terminalRiskTab: 'risk',
  navMenuOpen: false,
  walletMenuOpen: false,
  terminalMoreOpen: false,
};

const issuedOpIds = new Set<bigint>();
function nextOpId(): bigint {
  // 64-bit CSPRNG via crypto.getRandomValues (generateRandomOpId) with
  // in-session deduplication — never timestamp-derived.
  for (let attempt = 0; attempt < 64; attempt++) {
    const candidate = generateRandomOpId(issuedOpIds);
    if (!issuedOpIds.has(candidate)) {
      issuedOpIds.add(candidate);
      // Bound in-session dedup memory while keeping recent ids protected.
      while (issuedOpIds.size > 10_000) {
        const oldest = issuedOpIds.values().next().value;
        if (oldest === undefined) break;
        issuedOpIds.delete(oldest);
      }
      return candidate;
    }
  }
  throw new Error('Unable to allocate a unique CSPRNG opId');
}

function readConfiguredNetworkId(): number | null {
  const raw =
    (globalThis as { __AEGIS_NETWORK_ID__?: unknown; AEGIS_NETWORK_ID?: unknown })
      .__AEGIS_NETWORK_ID__ ??
    (globalThis as { __AEGIS_NETWORK_ID__?: unknown; AEGIS_NETWORK_ID?: unknown })
      .AEGIS_NETWORK_ID;
  if (typeof raw === 'number' && Number.isInteger(raw)) return raw;
  if (typeof raw === 'string' && /^-?[0-9]+$/.test(raw.trim())) {
    const parsed = Number(raw.trim());
    if (Number.isInteger(parsed)) return parsed;
  }
  return null;
}

function currentNetworkId(): number {
  return resolveNetworkId({
    mode: state.mode,
    expectedMode:
      state.mode === 'mainnet' || state.mode === 'testnet' ? state.mode : null,
    onChainNetworkId: state.account?.networkId ?? null,
    configuredNetworkId: readConfiguredNetworkId(),
  });
}

function legacyWalletChainMismatch(): boolean {
  if (state.mode === 'demo') return false;
  return isTonConnectChainMismatch({
    connectedChain: walletAdapter.connectedChain,
    expectedNetworkId: currentNetworkId(),
  });
}

// ---------------------------------------------------------------------------
// Keystore + signing actions
// ---------------------------------------------------------------------------

async function createEncryptedKeystore(password: string): Promise<void> {
  if (!keystoreVault) {
    state.ksStatus = 'Persistent local storage is unavailable.';
    state.ksStatusKind = 'error';
    render();
    return;
  }
  if (!password) {
    state.ksStatus = 'Enter a password (never persisted to storage).';
    state.ksStatusKind = 'error';
    render();
    return;
  }
  if (password.length < 8) {
    state.ksStatus = 'Password must be at least 8 characters';
    state.ksStatusKind = 'error';
    render();
    return;
  }
  let existing: AegisPqKeystoreV1 | null = null;
  try {
    existing = await withAegisKeystoreLock(async () => keystoreVault!.loadKeystore());
  } catch {
    existing = null;
  }
  const storedExists = existing !== null || storedKeystoreExists();
  if (storedExists && state.confirmOverwriteKeystore !== true) {
    state.confirmOverwriteKeystore = true;
    state.ksStatus =
      'A stored PQ keystore already exists. Confirm overwrite to create a new one.';
    state.ksStatusKind = 'info';
    render();
    return;
  }
  const overwriteConfirmed = state.confirmOverwriteKeystore === true;
  state.confirmOverwriteKeystore = false;
  state.busy = 'Deriving XMSS root in real WASM (H=12)…';
  state.ksStatus = 'Deriving XMSS root in real WASM (H=12)…';
  state.ksStatusKind = 'info';
  render();
  try {
    const passphraseKey = await importAegisPqPassphraseKey(password);
    const generated = await generateAegisPqKeystore({ height: 12, passphrase: passphraseKey });
    const ks = await saveAegisPqKeystoreToVaultLocked({
      vault: keystoreVault,
      keystore: generated,
      expectedKeystore: existing,
      allowReplace: overwriteConfirmed,
      // Landing has no mandatory backup modal; its vault export flow marks
      // this flag true once the user actually exports the recovery JSON.
      backupConfirmed: false,
    });
    state.unlockedKeystore = ks;
    state.unlockedPassphrase = '';
    state.unlockedPassphraseKey = passphraseKey;
    syncLeafTrackerFromKeystore(ks);
    state.keystoreExportText = '';
    state.ksStatus = `Encrypted Tinta PQ Keystore v1 stored (root 0x${ks.public.root_hex.slice(0, 12)}…, fingerprint 0x${ks.public.fingerprint_sha256.slice(0, 12)}…).`;
    state.ksStatusKind = 'ok';
    showToast(t('toast_keystore_created'));
  } catch (err) {
    state.ksStatus = `Could not create keystore in WASM: ${errorMessage(err, 'unknown error')}`;
    state.ksStatusKind = 'error';
    showToast(t('toast_error'));
  } finally {
    state.busy = null;
    render();
  }
}

async function unlockKeystore(password: string): Promise<void> {
  if (!keystoreVault) {
    state.ksStatus = 'Persistent local storage is unavailable.';
    state.ksStatusKind = 'error';
    render();
    return;
  }
  state.busy = 'Unlocking encrypted keystore…';
  render();
  try {
    let ks: AegisPqKeystoreV1 | null = null;
    try {
      ks = await withAegisKeystoreLock(async () => keystoreVault.loadKeystore());
    } catch (loadErr) {
      state.unlockedKeystore = null;
      state.unlockedPassphrase = '';
      state.unlockedPassphraseKey = null;
      if (loadErr instanceof KeystoreLockUnavailableError) {
        state.ksStatus =
          'Cross-tab keystore lock is unavailable in this browser; refusing to unlock (fail-closed).';
      } else {
        state.ksStatus = `Stored encrypted keystore could not be read: ${errorMessage(
          loadErr,
          'storage or corruption error'
        )}`;
      }
      state.ksStatusKind = 'error';
      showToast(t('toast_error'));
      return;
    }
    if (!ks) {
      state.ksStatus = 'No encrypted Tinta PQ Keystore v1 stored yet.';
      state.ksStatusKind = 'error';
    } else {
      let passphraseKey: CryptoKey;
      try {
        passphraseKey = await importAegisPqPassphraseKey(password);
        const decrypted = await decryptAegisPqKeystore(ks, passphraseKey);
        decrypted.masterSeed.fill(0);
      } catch (decryptErr) {
        state.unlockedKeystore = null;
        state.unlockedPassphrase = '';
        state.unlockedPassphraseKey = null;
        const decryptMessage = errorMessage(decryptErr, '');
        if (/invalid password or corrupted keystore/i.test(decryptMessage)) {
          state.ksStatus = 'Invalid password or corrupted keystore.';
        } else if (decryptErr instanceof KeystoreLockUnavailableError) {
          state.ksStatus =
            'Cross-tab keystore lock is unavailable in this browser; refusing to unlock (fail-closed).';
        } else {
          state.ksStatus = `Could not unlock keystore: ${
            decryptMessage || 'unexpected decryption error'
          }`;
        }
        state.ksStatusKind = 'error';
        showToast(t('toast_error'));
        return;
      }
      let active = ks;
      if (state.mode !== 'demo') {
        const positions = state.account?.positions ?? [];
        try {
          const reconciled = await reconcileKeystoreAcrossOnchainPositions({
            vault: keystoreVault,
            expectedKeystore: ks,
            passphrase: passphraseKey,
            mode: state.mode,
            network: currentNetworkId() === -3 ? 'testnet' : 'mainnet',
            positions,
            indexerBaseUrl: state.client?.baseUrl ?? null,
            requireComplete: positions.length > 0,
          });
          active = reconciled.keystore;
        } catch (reconcileErr) {
          state.unlockedKeystore = null;
          state.unlockedPassphrase = '';
          state.unlockedPassphraseKey = null;
          if (reconcileErr instanceof KeystoreLockUnavailableError) {
            state.ksStatus =
              'Cross-tab keystore lock is unavailable in this browser; refusing to unlock (fail-closed).';
          } else {
            state.ksStatus = `On-chain PQ slot reconciliation failed: ${errorMessage(
              reconcileErr,
              'unable to reconcile consumed leaf state'
            )}`;
          }
          state.ksStatusKind = 'error';
          showToast(t('toast_error'));
          return;
        }
      }
      state.unlockedKeystore = active;
      state.unlockedPassphrase = '';
      state.unlockedPassphraseKey = passphraseKey;
      syncLeafTrackerFromKeystore(active);
      state.ksStatus = `Unlocked Tinta PQ Keystore v1 (root 0x${active.public.root_hex.slice(0, 12)}…, fingerprint 0x${active.public.fingerprint_sha256.slice(0, 12)}…).`;
      state.ksStatusKind = 'ok';
      showToast(t('toast_keystore_unlocked'));
    }
  } catch (err) {
    state.unlockedKeystore = null;
    state.unlockedPassphrase = '';
    state.unlockedPassphraseKey = null;
    if (err instanceof KeystoreLockUnavailableError) {
      state.ksStatus =
        'Cross-tab keystore lock is unavailable in this browser; refusing to unlock (fail-closed).';
    } else {
      const message = errorMessage(err, '');
      state.ksStatus = /invalid password or corrupted keystore/i.test(message)
        ? 'Invalid password or corrupted keystore.'
        : `Could not unlock keystore: ${message || 'unexpected error'}`;
    }
    state.ksStatusKind = 'error';
    showToast(t('toast_error'));
  } finally {
    state.busy = null;
    render();
  }
}

function adoptVaultKeystoreIfSessionMatches(
  session: {
    unlockedKeystore: AegisPqKeystoreV1 | null;
    unlockedPassphrase: string;
    unlockedPassphraseKey: CryptoKey | null;
    ksStatus: string;
    ksStatusKind: StatusKind;
  },
  latest: AegisPqKeystoreV1,
  syncLeafTracker: (ks: AegisPqKeystoreV1) => void
): AegisPqKeystoreV1 | null {
  if (
    !session.unlockedKeystore ||
    (!session.unlockedPassphraseKey && !session.unlockedPassphrase)
  ) {
    return null;
  }
  if (!sameAegisPqKeyIdentity(session.unlockedKeystore.public, latest.public)) {
    session.unlockedKeystore = null;
    session.unlockedPassphrase = '';
    session.unlockedPassphraseKey = null;
    session.ksStatus =
      'Keystore in browser storage was replaced in another tab; session locked — enter the new key password to unlock.';
    session.ksStatusKind = 'error';
    return null;
  }
  session.unlockedKeystore = latest;
  syncLeafTracker(latest);
  return latest;
}

async function exportKeystore(password: string): Promise<void> {
  if (!keystoreVault) {
    state.ksStatus = 'Persistent local storage is unavailable.';
    state.ksStatusKind = 'error';
    render();
    return;
  }
  if (!state.unlockedKeystore) {
    state.ksStatus = 'Unlock or create a keystore before exporting.';
    state.ksStatusKind = 'error';
    render();
    return;
  }
  state.busy = 'Re-encrypting keystore with fresh salt/IV…';
  render();
  let foreignKeyLocked = false;
  try {
    const exported = await exportAegisPqKeystoreFromVaultLocked({
      vault: keystoreVault,
      passphrase: password,
      fallbackKeystore: state.unlockedKeystore,
      onKeystoreLocked: (latest) => {
        const before = state.unlockedKeystore;
        adoptVaultKeystoreIfSessionMatches(state, latest, syncLeafTrackerFromKeystore);
        if (before !== null && state.unlockedKeystore === null) {
          foreignKeyLocked = true;
        }
      },
    });
    if (foreignKeyLocked || !state.unlockedKeystore) {
      // A different key replaced the vault; helper already locked the session
      // and cleared the old credential — never attach the exported key to it.
      return;
    }
    if (
      !sameAegisPqKeyIdentity(state.unlockedKeystore.public, exported.keystore.public)
    ) {
      state.unlockedKeystore = null;
      state.unlockedPassphrase = '';
      state.unlockedPassphraseKey = null;
      state.ksStatus =
        'Keystore in browser storage was replaced in another tab; session locked — enter the new key password to unlock.';
      state.ksStatusKind = 'error';
      return;
    }
    // Export is read-only: storage keeps the advanced slot counters.
    state.unlockedKeystore = exported.keystore;
    syncLeafTrackerFromKeystore(exported.keystore);
    state.keystoreExportText = exported.json;
    try {
      await setAegisPqKeystoreBackupConfirmedLocked({
        vault: keystoreVault,
        keystore: exported.keystore,
        confirmed: true,
      });
    } catch {
      // If confirmation cannot be persisted, signing remains fail-closed.
    }
    state.ksStatus = 'Exported Tinta PQ Keystore v1 JSON (fresh salt/IV; ciphertext only).';
    state.ksStatusKind = 'ok';
    showToast(t('toast_keystore_exported'));
  } catch {
    if (!foreignKeyLocked) {
      state.ksStatus = 'Export failed: password required and must match the keystore.';
      state.ksStatusKind = 'error';
    }
    showToast(t('toast_error'));
  } finally {
    state.busy = null;
    render();
  }
}

async function importKeystore(password: string): Promise<void> {
  if (!keystoreVault) {
    state.ksStatus = 'Persistent local storage is unavailable.';
    state.ksStatusKind = 'error';
    render();
    return;
  }
  let existing: AegisPqKeystoreV1 | null = null;
  try {
    existing = await withAegisKeystoreLock(async () => keystoreVault!.loadKeystore());
  } catch {
    existing = null;
  }
  const storedExists = existing !== null || storedKeystoreExists();
  if (storedExists && state.confirmOverwriteImport !== true) {
    state.confirmOverwriteImport = true;
    state.ksStatus =
      'A stored PQ keystore already exists. Confirm overwrite on import to continue.';
    state.ksStatusKind = 'info';
    render();
    return;
  }
  const overwriteConfirmed = state.confirmOverwriteImport === true;
  state.confirmOverwriteImport = false;
  state.busy = 'Importing and re-encrypting keystore…';
  render();
  try {
    const decrypted = await importAegisPqKeystoreJson(state.keystoreImportText, password);
    let fresh: AegisPqKeystoreV1;
    try {
      fresh = await reencryptAegisPqKeystore(decrypted.keystore, password);
    } finally {
      decrypted.masterSeed.fill(0);
    }
    const precheck = await precheckRestoredKeystoreAgainstOnchain({
      keystore: fresh,
      mode: state.mode,
      network: currentNetworkId() === -3 ? 'testnet' : 'mainnet',
      positions: state.account?.positions ?? [],
      indexerBaseUrl: state.client?.baseUrl ?? null,
    });
    let saved = await saveAegisPqKeystoreToVaultLocked({
      vault: keystoreVault,
      keystore: fresh,
      expectedKeystore: existing,
      allowReplace: overwriteConfirmed,
      backupConfirmed: true,
    });
    let passphraseKey: CryptoKey;
    try {
      passphraseKey = await importAegisPqPassphraseKey(password);
      if (precheck.trailsOnchain && state.mode !== 'demo') {
        const reconciled = await reconcileKeystoreAcrossOnchainPositions({
          vault: keystoreVault,
          expectedKeystore: saved,
          passphrase: passphraseKey,
          mode: state.mode,
          network: currentNetworkId() === -3 ? 'testnet' : 'mainnet',
          positions: state.account?.positions ?? [],
          indexerBaseUrl: state.client?.baseUrl ?? null,
          requireComplete: true,
        });
        saved = reconciled.keystore;
      }
    } catch (err) {
      state.unlockedKeystore = null;
      state.unlockedPassphraseKey = null;
      state.unlockedPassphrase = '';
      throw err;
    }
    state.unlockedKeystore = saved;
    state.unlockedPassphrase = '';
    state.unlockedPassphraseKey = passphraseKey;
    syncLeafTrackerFromKeystore(saved);
    state.keystoreImportText = '';
    state.ksStatus = 'Imported Tinta PQ Keystore v1 JSON and re-encrypted with fresh salt/IV.';
    state.ksStatusKind = 'ok';
    showToast(t('toast_keystore_imported'));
  } catch {
    state.ksStatus = 'Import failed: malformed JSON, bad schema, wrong password, or on-chain slot reconciliation error.';
    state.ksStatusKind = 'error';
    showToast(t('toast_error'));
  } finally {
    state.busy = null;
    render();
  }
}

function lockKeystore(): void {
  state.unlockedKeystore = null;
  state.unlockedPassphrase = '';
  state.unlockedPassphraseKey = null;
  state.confirmOverwriteKeystore = false;
  state.confirmOverwriteImport = false;
  state.keystoreExportText = '';
  state.lastSign = null;
  state.signError = null;
  state.ksStatus = 'Keystore locked; plaintext seed cleared from memory.';
  state.ksStatusKind = 'info';
  showToast(t('toast_keystore_locked'));
  render();
}

function reconcileKeystoreFromVault(): AegisPqKeystoreV1 | null {
  if (!keystoreVault) {
    state.unlockedKeystore = null;
    state.unlockedPassphraseKey = null;
    state.unlockedPassphrase = '';
    return null;
  }
  try {
    const latest = keystoreVault.loadKeystore();
    if (latest) {
      return adoptVaultKeystoreIfSessionMatches(state, latest, syncLeafTrackerFromKeystore);
    }
    state.unlockedKeystore = null;
    state.unlockedPassphraseKey = null;
    state.unlockedPassphrase = '';
    return null;
  } catch (err) {
    state.unlockedKeystore = null;
    state.unlockedPassphraseKey = null;
    state.unlockedPassphrase = '';
    leafTrackerBroken = errorMessage(err, 'stored encrypted keystore is invalid');
    state.ksStatus = `Stored encrypted keystore is invalid: ${leafTrackerBroken}`;
    state.ksStatusKind = 'error';
    return null;
  }
}

async function reserveDeviceLeaf(slot: number): Promise<void> {
  if (state.busy) return;
  if (!keystoreVault) {
    state.ksStatus = 'Persistent keystore vault is unavailable.';
    state.ksStatusKind = 'error';
    render();
    return;
  }
  const keystore = state.unlockedKeystore;
  const passphrase: PqPassphraseInput | null =
    state.unlockedPassphraseKey ?? (state.unlockedPassphrase || null);
  if (!keystore || !passphrase) {
    state.ksStatus =
      'Unlock the encrypted keystore before reserving a WOTS+C leaf in the vault.';
    state.ksStatusKind = 'error';
    render();
    return;
  }
  state.busy = 'Reserving WOTS+C leaf in the encrypted keystore vault…';
  render();
  try {
    const result = await reserveNextAegisPqKeystoreLeaf({
      vault: keystoreVault,
      expectedKeystore: keystore,
      passphrase,
      slot,
    });
    state.unlockedKeystore = result.keystore;
    syncLeafTrackerFromKeystore(result.keystore);
    state.ksStatus = `Reserved WOTS+C leaf ${result.reservation.leafIdx} (slot ${result.reservation.slot}, offset ${result.reservation.slotOffset}) and committed the updated encrypted keystore.`;
    state.ksStatusKind = 'ok';
    showToast(t('toast_leaf_reserved'));
  } catch (err) {
    const committed = extractCommittedKeystoreFromError(err);
    if (committed) {
      state.unlockedKeystore = committed;
      syncLeafTrackerFromKeystore(committed);
    } else if (err instanceof StaleKeystoreError && err.currentKeystore) {
      adoptVaultKeystoreIfSessionMatches(
        state,
        err.currentKeystore,
        syncLeafTrackerFromKeystore
      );
    }
    if (state.unlockedKeystore !== null) {
      state.ksStatus = `Leaf reservation refused: ${errorMessage(err, 'unknown error')}`;
      state.ksStatusKind = 'error';
    }
    showToast(t('toast_error'));
  } finally {
    reconcileKeystoreFromVault();
    state.busy = null;
    render();
  }
}

// ---------------------------------------------------------------------------
// Indexer loading + mode switching
// ---------------------------------------------------------------------------

function setClientFailure(err: unknown): void {
  state.health = null;
  state.healthState = 'error';
  state.marketsResp = null;
  state.registry = null;
  state.registryConfigured = null;
  state.registryError = null;
  state.account = null;
  state.accountError = null;
  state.kytScreening = null;
  state.kytError = null;
  state.loading = false;
  state.migrationStep1 = null;
  state.migrationStep2 = null;
  state.migrationStep1Sent = false;
  state.migrationStep2Sent = false;
  state.migrationError = null;
  state.dataError = errorMessage(
    err,
    ui('Не удалось настроить клиент индексера', 'Failed to configure indexer client')
  );
  render();
}

async function fetchAccount(): Promise<void> {
  const client = state.client;
  const watched = walletAdapter.address;
  const watchedRaw = watched?.raw ?? null;
  const generation = walletGeneration;
  const isStale = (): boolean =>
    state.client !== client ||
    generation !== walletGeneration ||
    (walletAdapter.address?.raw ?? null) !== watchedRaw;
  if (!watched) {
    if (isStale()) return;
    state.account = null;
    state.accountError = null;
    return;
  }
  try {
    const account = await client.getPositions(watched.raw);
    if (isStale()) return;
    state.account = account;
    state.accountError = null;
  } catch (err) {
    if (isStale()) return;
    state.account = null;
    if (err instanceof IndexerApiError && err.status === 404) {
      state.accountError = ui(
        'Индексированная позиция для этого адреса не найдена.',
        'No indexed position found for this address.'
      );
    } else {
      state.accountError = errorMessage(
        err,
        ui('Не удалось загрузить позиции', 'Failed to load positions')
      );
    }
  }
}

// ---------------------------------------------------------------------------
// KYT screening gate (runs BEFORE any tx build / WOTS+C sign / migration)
// ---------------------------------------------------------------------------

interface KytActionGateOutcome<T> {
  allowed: boolean;
  screening: KytActorScreening;
  result?: T;
  error?: string;
}

function currentActorAddresses(
  extraAddresses: Array<string | null | undefined> = []
): string[] {
  const actors: string[] = [];
  const watched = walletAdapter.address?.raw;
  if (watched) actors.push(watched);
  if (state.mode === 'demo' && actors.length === 0) actors.push(DEMO_ADDRESS.raw);
  for (const extra of extraAddresses) {
    if (typeof extra === 'string' && extra.trim().length > 0) actors.push(extra.trim());
  }
  return actors;
}

function kytRefusalMessage(
  screening: KytActorScreening | null,
  actionLabel: string
): string {
  if (!screening) {
    return ui(
      `KYT-скрининг недоступен (fail-closed): нет корректного результата перед действием «${actionLabel}».`,
      `KYT screening unavailable (fail-closed): no valid screening result before ${actionLabel}.`
    );
  }
  return ui(
    `KYT-скрининг отклонил действие «${actionLabel}»: ${
      screening.reason || 'адрес не прошёл проверку'
    }`,
    `KYT screening refused ${actionLabel}: ${
      screening.reason || 'address is not clear'
    }`
  );
}

async function refreshKytScreening(
  extraAddresses: Array<string | null | undefined> = []
): Promise<KytActorScreening | null> {
  const client = state.client;
  const demoMode = state.mode === 'demo';
  const generation = walletGeneration;
  const actors = currentActorAddresses(extraAddresses);
  if (actors.length === 0) {
    state.kytScreening = null;
    state.kytError = ui(
      'Подключите или укажите Basechain-адрес для KYT-скрининга.',
      'Connect or watch a Basechain address to run KYT screening.'
    );
    return null;
  }
  const screening = await screenTransactionActors(client, actors, demoMode);
  if (state.client !== client || generation !== walletGeneration) return screening;
  state.kytScreening = screening;
  state.kytError = screening.allowed ? null : screening.reason;
  return screening;
}

/**
 * Screens every actor via `/api/v1/kyt/screen/:address` (or deterministic Demo
 * fixtures) and executes `action` ONLY when the result is clear. Blocked or
 * unavailable screens never invoke the action, so no WOTS+C leaf is burned.
 */
async function runKytScreenedAction<T>(
  actorAddresses: Array<string | null | undefined>,
  actionLabel: string,
  action: () => Promise<T> | T
): Promise<KytActionGateOutcome<T>> {
  const client = state.client;
  const demoMode = state.mode === 'demo';
  const generation = walletGeneration;
  const watchedRaw = walletAdapter.address?.raw ?? null;
  const gated = await runKytGatedAction(
    async () => {
      const screening = await screenTransactionActors(client, actorAddresses, demoMode);
      if (
        state.client !== client ||
        generation !== walletGeneration ||
        (walletAdapter.address?.raw ?? null) !== watchedRaw
      ) {
        return {
          allowed: false,
          results: screening.results,
          blockedAddress: screening.blockedAddress,
          reason: 'KYT screening superseded by wallet or indexer change (fail-closed)',
        };
      }
      state.kytScreening = screening;
      state.kytError = screening.allowed ? null : screening.reason;
      return screening;
    },
    action
  );
  if (!gated.allowed) {
    return {
      allowed: false,
      screening: gated.screening,
      error: kytRefusalMessage(gated.screening, actionLabel),
    };
  }
  return { allowed: true, screening: gated.screening, result: gated.result };
}

async function reloadData(): Promise<void> {
  const client = state.client;
  state.loading = true;
  state.healthState = 'loading';
  state.dataError = null;
  state.healthError = null;
  render();
  try {
    const registryOutcome = loadRegistryStatus(client)
      .then((status) => ({ ok: true as const, status }))
      .catch((error: unknown) => ({ ok: false as const, error }));
    const [health, markets, registryResult] = await Promise.all([
      client.getHealth(),
      client.getMarkets(),
      registryOutcome,
    ]);
    if (state.client !== client) return;
    state.health = health;
    state.marketsResp = markets;
    if (registryResult.ok) {
      state.registry = registryResult.status.registry;
      state.registryConfigured = registryResult.status.configured;
      state.registryError = null;
    } else {
      state.registry = null;
      state.registryConfigured = null;
      state.registryError = errorMessage(
        registryResult.error,
        ui('Не удалось загрузить ProtocolRegistry', 'Failed to load ProtocolRegistry')
      );
    }
    state.migrationStep1 = null;
    state.migrationStep2 = null;
    state.migrationStep1Sent = false;
    state.migrationStep2Sent = false;
    state.migrationError = null;
    state.healthState = resolveHealthState(client.mode, health);
    state.healthError = formatHealthErrorSummary(health);
    if (!markets.markets.some((m) => m.marketId === state.selectedMarketId)) {
      state.selectedMarketId = markets.markets[0]?.marketId ?? 0;
    }
    const upgradeMarkets = selectUpgradeRegistryMarkets(state.registry);
    if (
      state.migrationMarketId === null ||
      !upgradeMarkets.some((m) => m.marketId === state.migrationMarketId)
    ) {
      state.migrationMarketId = upgradeMarkets[0]?.marketId ?? null;
    }
    await fetchAccount();
    await refreshKytScreening();
  } catch (err) {
    if (state.client !== client) return;
    state.health = null;
    state.healthState = 'error';
    state.marketsResp = null;
    state.registry = null;
    state.registryConfigured = null;
    state.registryError = null;
    state.account = null;
    state.accountError = null;
    state.kytScreening = null;
    state.kytError = errorMessage(
      err,
      ui('KYT-скрининг недоступен (fail-closed)', 'KYT screening unavailable (fail-closed)')
    );
    state.migrationStep1 = null;
    state.migrationStep2 = null;
    state.migrationError = null;
    state.dataError = errorMessage(
      err,
      ui('Не удалось получить данные индексера', 'Failed to query indexer')
    );
  } finally {
    if (state.client === client) {
      state.loading = false;
      render();
    }
  }
}

const LIVE_POLL_INTERVAL_MS = 12_000;

function isTypingInFormControl(): boolean {
  if (typeof document === 'undefined') return false;
  const active = document.activeElement;
  if (!active) return false;
  if (active instanceof HTMLTextAreaElement) return true;
  if (active instanceof HTMLInputElement) {
    const type = (active.type || 'text').toLowerCase();
    return ![
      'button',
      'submit',
      'reset',
      'checkbox',
      'radio',
      'file',
      'range',
      'color',
      'image',
    ].includes(type);
  }
  return active instanceof HTMLElement && active.isContentEditable;
}

function shouldSkipLivePoll(): boolean {
  if (typeof document !== 'undefined' && document.hidden) return true;
  if (state.busy) return true;
  if (isTypingInFormControl()) return true;
  return false;
}

async function refreshData(): Promise<void> {
  if (shouldSkipLivePoll()) return;
  const client = state.client;
  try {
    const [health, markets] = await Promise.all([client.getHealth(), client.getMarkets()]);
    if (state.client !== client) return;
    state.health = health;
    state.marketsResp = markets;
    state.loading = false;
    state.dataError = null;
    state.healthState = resolveHealthState(client.mode, health);
    state.healthError = formatHealthErrorSummary(health);
    if (!markets.markets.some((m) => m.marketId === state.selectedMarketId)) {
      state.selectedMarketId = markets.markets[0]?.marketId ?? 0;
    }
    render();
  } catch (err) {
    if (state.client !== client) return;
    state.loading = false;
    state.health = null;
    state.healthState = 'error';
    state.healthError = null;
    state.dataError = errorMessage(
      err,
      ui('Не удалось получить данные индексера', 'Failed to query indexer')
    );
    render();
  }
}

let livePricesFetchInFlight = false;

async function refreshLivePrices(): Promise<void> {
  if (livePricesFetchInFlight) return;
  if (typeof document !== 'undefined' && document.hidden) return;
  if (state.busy) return;
  if (isTypingInFormControl()) return;
  livePricesFetchInFlight = true;
  try {
    const snapshot = await fetchLiveMarketPrices();
    if (!snapshot) return;
    if (state.livePrices?.fetchedAtSec === snapshot.fetchedAtSec) return;
    state.livePrices = snapshot;
    render();
  } catch {
    // Keep last-known live prices and fall back to indexer oracle prices.
  } finally {
    livePricesFetchInFlight = false;
  }
}

function selectMode(mode: UiMode): void {
  if (
    (mode === 'demo' || mode === 'local' || mode === 'custom') &&
    !canUseDevMode()
  ) {
    showToast(
      ui(
        'Этот режим доступен только в режиме разработчика.',
        'This mode is only available in developer mode.'
      )
    );
    return;
  }
  state.walletBalances = null;
  state.dataError = null;
  state.buildError = null;
  state.signError = null;
  state.built = null;
  state.lastTxSent = false;
  state.pendingTradeTx = null;
  state.registryConfigured = null;
  state.migrationStep1 = null;
  state.migrationStep2 = null;
  state.migrationStep1Sent = false;
  state.migrationStep2Sent = false;
  state.migrationError = null;
  state.poolAddressInput = '';
  state.userPositionAddressInput = '';
  state.userJettonWalletAddressInput = '';
  state.wtonMasterInput = '';
  state.recipientInput = '';
  state.oneClickDepositCol = false;
  const previousExplicitNetwork =
    state.mode === 'mainnet' || state.mode === 'testnet' ? state.mode : null;
  state.customUrlSelected = mode === 'custom';
  // Custom URL keeps the active explicit network mode (or safe default
  // resolution) so strict -3/-239 chain enforcement never drops away.
  state.mode =
    mode === 'custom'
      ? previousExplicitNetwork ?? resolveDefaultNetworkMode()
      : mode;
  if (mode === 'demo') {
    state.client = createIndexerClient({
      mode: 'demo',
      simulateV1SunsetUpgrade: state.demoSimulateUpgrade,
    });
    try {
      const canonical = walletAdapter.connectWatch(DEMO_ADDRESS.raw);
      state.walletInput = canonical.friendly;
    } catch {
      // Ignore defensive failure; the demo address is statically valid.
    }
    state.walletError = null;
    state.walletNotice = state.demoSimulateUpgrade
      ? ui(
          'Демо-режим · симуляция миграции V1 Sunset → V2 включена (офлайн-фикстуры).',
          'Demo Mode · V1 Sunset → V2 Upgrade simulation ON (offline fixtures).'
        )
      : ui(
          'Демо-режим работает на детерминированных офлайн-фикстурах.',
          'Demo Mode uses deterministic offline fixtures.'
        );
    void reloadData();
    return;
  }
  if (mode === 'local') {
    try {
      state.client = createIndexerClient({
        mode: 'live',
        baseUrl: resolveDefaultApiBaseUrl(),
      });
      state.walletNotice = null;
      void reloadData();
    } catch (err) {
      setClientFailure(err);
    }
    return;
  }
  if (mode === 'mainnet') {
    try {
      state.client = new AegisIndexerClient({ baseUrl: resolveMainnetApiBaseUrl() });
      state.walletNotice = null;
      void reloadData();
    } catch (err) {
      setClientFailure(err);
    }
    return;
  }
  if (mode === 'testnet') {
    try {
      state.client = new AegisIndexerClient({ baseUrl: resolveTestnetApiBaseUrl() });
      state.walletNotice = null;
      void reloadData();
    } catch (err) {
      setClientFailure(err);
    }
    return;
  }
  if (!state.customUrl.trim()) {
    state.customUrl = getConfiguredApiBaseUrl() || resolveTestnetApiBaseUrl();
  }
  applyCustomUrl();
}

function applyCustomUrl(): void {
  const raw = state.customUrl.trim();
  // Keep the selected network/chain so a custom indexer URL never silently
  // masquerades as Mainnet (-239); when leaving demo/local/custom, use the
  // default network resolution (safe Testnet fallback).
  state.mode =
    state.mode === 'mainnet' || state.mode === 'testnet'
      ? state.mode
      : resolveDefaultNetworkMode();
  if (!raw) {
    setClientFailure(
      new Error(
        ui(
          'Укажите базовый URL API (http:// или https://).',
          'Enter an API base URL (http:// or https://).'
        )
      )
    );
    return;
  }
  try {
    state.built = null;
    state.buildError = null;
    state.signError = null;
    state.lastTxSent = false;
    state.pendingTradeTx = null;
    state.migrationStep1 = null;
    state.migrationStep2 = null;
    state.migrationStep1Sent = false;
    state.migrationStep2Sent = false;
    state.migrationError = null;
    state.client = new AegisIndexerClient({ baseUrl: raw });
    state.walletNotice = null;
    state.dataError = null;
    void reloadData();
  } catch (err) {
    setClientFailure(err);
  }
}

async function handleWatchAddress(): Promise<void> {
  if (state.busy) return;
  const raw = state.walletInput;
  let canonical;
  try {
    canonical = walletAdapter.connectWatch(raw);
    saveSessionWalletAddress(canonical.raw);
  } catch (err) {
    state.walletError =
      err instanceof WalletAdapterError
        ? err.message
        : errorMessage(err, ui('Некорректный адрес TON Basechain', 'Invalid TON Basechain address'));
    state.walletNotice = null;
    render();
    showToast(t('toast_error'));
    return;
  }
  state.busy = ui('Загрузка кошелька…', 'Loading wallet…');
  try {
    state.walletMenuOpen = false;
    state.walletInput = canonical.friendly;
    state.walletError = null;
    state.walletNotice = ui(`Наблюдение: ${canonical.raw}`, `Watching ${canonical.raw}`);
    state.built = null;
    state.buildError = null;
    state.signError = null;
    state.walletBalances = null;
    state.account = null;
    state.accountError = null;
    state.kytScreening = null;
    state.kytError = null;
    render();
    // Automatically screen the connected/watched wallet on watch.
    await refreshKytScreening();
    await fetchAccount();
    await refreshLandingWalletBalances(true);
    showToast(t('toast_wallet_watching'));
  } catch (err) {
    state.walletError = errorMessage(err, ui('Не удалось загрузить кошелёк', 'Wallet watch failed'));
    state.walletNotice = null;
    showToast(t('toast_error'));
  } finally {
    state.busy = null;
    render();
  }
}

async function refreshWalletAfterConnect(): Promise<void> {
  try {
    await refreshKytScreening();
    await fetchAccount();
    await refreshLandingWalletBalances(true);
  } catch {
    // Individual fetchers surface their own errors; keep the wallet connected.
  }
  render();
}

async function handleTonConnect(): Promise<void> {
  if (state.busy) return;
  state.busy = ui('Ожидание кошелька TON Connect…', 'Waiting for TON Connect wallet…');
  state.walletError = null;
  render();
  try {
    if (!walletAdapter.tonConnectAvailable) {
      // No injected provider: use the official TON Connect modal so mobile /
      // Telegram WebView users can still connect via QR or deep links.
      await walletAdapter.openOfficialTonConnectModal('en');
      const current = walletAdapter.address;
      if (current) {
        saveSessionWalletAddress(current.raw);
        state.walletInput = current.friendly;
        state.walletNotice = ui(
          `TON Connect подключён: ${current.raw}`,
          `TON Connect connected: ${current.raw}`
        );
        await refreshWalletAfterConnect();
      }
      return;
    }
    const canonical = await walletAdapter.connectTonConnect();
    saveSessionWalletAddress(canonical.raw);
    state.walletInput = canonical.friendly;
    state.walletNotice = ui(
      `TON Connect подключён: ${canonical.raw}`,
      `TON Connect connected: ${canonical.raw}`
    );
    // Wallet connect/switch invalidates any prior wallet's draft, owner,
    // previews, errors, and cached balances.
    state.built = null;
    state.buildError = null;
    state.signError = null;
    state.lastSign = null;
    state.walletBalances = null;
    state.account = null;
    state.accountError = null;
    state.kytScreening = null;
    state.kytError = null;
    // Automatically screen the connected wallet on TON Connect.
    await refreshKytScreening();
    await fetchAccount();
    await refreshLandingWalletBalances(true);
    showToast(t('toast_wallet_connected'));
  } catch (err) {
    state.walletError = errorMessage(err, ui('Ошибка TON Connect', 'TON Connect failed'));
    showToast(t('toast_error'));
  } finally {
    state.busy = null;
    render();
  }
}

function handleDisconnectWallet(): void {
  walletAdapter.disconnect();
  clearSessionWalletAddress();
  state.account = null;
  state.accountError = null;
  state.built = null;
  state.buildError = null;
  state.signError = null;
  state.lastSign = null;
  state.lastTxSent = false;
  state.pendingTradeTx = null;
  state.walletBalances = null;
  state.kytScreening = null;
  state.kytError = null;
  state.migrationStep1 = null;
  state.migrationStep2 = null;
  state.migrationStep1Sent = false;
  state.migrationStep2Sent = false;
  state.migrationError = null;
  state.walletNotice = ui(
    'Кошелёк отключён. Вставьте Basechain-адрес для наблюдения.',
    'Wallet disconnected. Paste a Basechain address to watch.'
  );
  state.walletError = null;
  showToast(t('toast_wallet_disconnected'));
  render();
}

function subscribeWalletChanges(): void {
  let initialized = false;
  let lastRaw: string | null = null;
  let lastChain: string | null = null;
  let lastMode: string | null = null;
  walletAdapter.onWalletChange((walletState) => {
    const nextRaw =
      walletState.connected && walletState.address ? walletState.address.raw : null;
    const nextChain = walletState.connected ? walletAdapter.connectedChain : null;
    const nextMode = walletState.connected ? walletState.mode : null;
    if (
      initialized &&
      nextRaw === lastRaw &&
      nextChain === lastChain &&
      nextMode === lastMode
    ) {
      return;
    }
    const prevRaw = lastRaw;
    const prevChain = lastChain;
    const prevMode = lastMode;
    initialized = true;
    lastRaw = nextRaw;
    lastChain = nextChain;
    lastMode = nextMode;
    if (
      prevRaw !== null &&
      prevRaw === nextRaw &&
      (prevChain !== nextChain || prevMode !== nextMode)
    ) {
      render();
      return;
    }
    walletGeneration += 1;
    if (nextRaw) saveSessionWalletAddress(nextRaw);
    else clearSessionWalletAddress();
    const connectedAddress = walletAdapter.address;
    if (nextRaw && connectedAddress) state.walletInput = connectedAddress.friendly;
    state.account = null;
    state.accountError = null;
    state.kytScreening = null;
    state.kytError = null;
    state.walletBalances = null;
    state.built = null;
    state.buildError = null;
    state.signError = null;
    state.lastSign = null;
    state.lastTxSent = false;
    state.pendingTradeTx = null;
    state.migrationStep1 = null;
    state.migrationStep2 = null;
    state.migrationStep1Sent = false;
    state.migrationStep2Sent = false;
    state.migrationError = null;
    render();
    if (nextRaw && nextMode === 'tonconnect' && state.busy === null) {
      void refreshWalletAfterConnect();
    }
  });
}

async function restoreWalletSessionOnStartup(): Promise<void> {
  if (state.busy) return;
  state.busy = ui('Восстановление кошелька…', 'Restoring wallet…');
  try {
    let tonConnectError: unknown = null;
    try {
      const restored = await walletAdapter.restoreTonConnectSession();
      if (restored) {
        saveSessionWalletAddress(restored.raw);
        state.walletInput = restored.friendly;
        state.walletError = null;
        state.walletNotice = ui(
          `Кошелёк восстановлен: ${restored.raw}`,
          `Wallet restored: ${restored.raw}`
        );
        await refreshWalletAfterConnect();
        return;
      }
    } catch (err) {
      tonConnectError = err;
    }
    const savedWatch = loadSessionWalletAddress();
    if (
      savedWatch &&
      (state.mode === 'demo' ||
        (canUseDevMode() &&
          state.devModeUnlocked &&
          !isLandingDefaultTestWalletAddress(savedWatch)))
    ) {
      try {
        const canonical = walletAdapter.connectWatch(savedWatch);
        saveSessionWalletAddress(canonical.raw);
        state.walletInput = canonical.friendly;
        state.walletError = null;
        state.walletNotice = ui(
          `Кошелёк восстановлен: ${canonical.raw}`,
          `Wallet restored: ${canonical.raw}`
        );
        await refreshWalletAfterConnect();
        return;
      } catch {
        clearSessionWalletAddress();
      }
    } else if (savedWatch) {
      clearSessionWalletAddress();
    }
    if (tonConnectError !== null) {
      state.walletError = errorMessage(
        tonConnectError,
        ui('Ошибка восстановления TON Connect', 'TON Connect restore failed')
      );
    }
  } finally {
    state.busy = null;
    render();
  }
}

async function handleKytWidgetCheck(): Promise<void> {
  if (state.busy) return;
  const raw = state.kytCheckInput.trim();
  state.kytCheckNotice = null;
  state.kytCheckError = null;
  const validation = validateTonAddress(raw);
  if (!validation.ok) {
    state.kytCheckError = ui(
      `Проверка адреса не пройдена: ${validation.error}`,
      `Address check failed: ${validation.error}`
    );
    showToast(t('toast_error'));
    render();
    return;
  }
  const canonical = validation.address;
  state.kytCheckInput = canonical.friendly;
  state.busy = ui('KYT-скрининг адреса…', 'KYT screening address…');
  render();
  try {
    const gated = await runKytGatedAction(
      async () => {
        const screening = await screenTransactionActors(
          state.client,
          [canonical.raw],
          state.mode === 'demo'
        );
        // Keep widget checks isolated from the connected wallet's KYT state.
        state.kytWidgetResult = screening;
        return screening;
      },
      () => canonical.raw
    );
    if (gated.allowed) {
      const provider = gated.screening.results[0]?.provider ?? 'screen';
      state.kytCheckNotice = ui(
        `KYT: адрес чист · ${shortAddress(canonical.raw)} · ${provider}`,
        `KYT clear: ${shortAddress(canonical.raw)} · ${provider}`
      );
      showToast(t('toast_kyt_clear'));
    } else {
      state.kytCheckError = kytRefusalMessage(
        gated.screening,
        ui('проверка адреса KYT', 'KYT address check')
      );
      showToast(t('toast_kyt_refused'));
    }
  } catch (err) {
    state.kytCheckError = ui(
      `KYT-скрининг недоступен: ${errorMessage(err, 'неизвестная ошибка')}`,
      `KYT screening unavailable: ${errorMessage(err, 'unknown error')}`
    );
    showToast(t('toast_error'));
  } finally {
    state.busy = null;
    render();
  }
}

async function handleKytRefresh(): Promise<void> {
  if (state.busy) return;
  state.kytCheckNotice = null;
  state.kytCheckError = null;
  state.busy = ui('KYT-скрининг кошелька…', 'KYT screening wallet…');
  render();
  try {
    const screening = await refreshKytScreening();
    if (!screening) {
      state.kytCheckError = ui(
        'Подключите или укажите Basechain-адрес для KYT-скрининга.',
        'Connect or watch a Basechain address to run KYT screening.'
      );
    } else if (screening.allowed) {
      state.kytCheckNotice = ui(
        `KYT: адрес чист · проверено адресов: ${screening.results.length}.`,
        `KYT clear: ${screening.results.length} address(es) screened.`
      );
      showToast(t('toast_kyt_clear'));
    } else {
      state.kytCheckError = kytRefusalMessage(screening, ui('KYT-скрининг', 'KYT screening'));
      showToast(t('toast_kyt_refused'));
    }
  } catch (err) {
    state.kytCheckError = ui(
      `KYT-скрининг недоступен: ${errorMessage(err, 'неизвестная ошибка')}`,
      `KYT screening unavailable: ${errorMessage(err, 'unknown error')}`
    );
    showToast(t('toast_error'));
  } finally {
    state.busy = null;
    render();
  }
}

// ---------------------------------------------------------------------------
// ProtocolRegistry demo toggle + V1 -> V2 Migration Assistant actions
// ---------------------------------------------------------------------------

function handleToggleDemoUpgrade(): void {
  if (state.mode !== 'demo') return;
  state.demoSimulateUpgrade = !state.demoSimulateUpgrade;
  const client = state.client;
  if (client.mode === 'demo' && typeof client.setSimulateV1SunsetUpgrade === 'function') {
    client.setSimulateV1SunsetUpgrade(state.demoSimulateUpgrade);
  }
  state.migrationStep1 = null;
  state.migrationStep2 = null;
  state.migrationError = null;
  state.migrationMarketId = null;
  state.walletNotice = state.demoSimulateUpgrade
    ? ui(
        'Демо-режим · симуляция миграции V1 Sunset → V2 включена (офлайн-фикстуры).',
        'Demo Mode · V1 Sunset → V2 Upgrade simulation ON (offline fixtures).'
      )
    : ui(
        'Демо-режим работает на детерминированных офлайн-фикстурах.',
        'Demo Mode uses deterministic offline fixtures.'
      );
  showToast(
    state.demoSimulateUpgrade
      ? t('toast_demo_upgrade_on')
      : t('toast_demo_upgrade_off')
  );
  void reloadData();
}

function currentUpgradeMarketRaw(): RegistryMarket | null {
  const upgradeMarkets = selectUpgradeRegistryMarkets(state.registry);
  if (upgradeMarkets.length === 0) return null;
  const byMigration = upgradeMarkets.find((m) => m.marketId === state.migrationMarketId);
  if (byMigration) return byMigration;
  const bySelected = upgradeMarkets.find((m) => m.marketId === state.selectedMarketId);
  if (bySelected) return bySelected;
  return upgradeMarkets[0];
}

function handleSelectMigrationMarket(marketId: number): void {
  if (!Number.isInteger(marketId)) return;
  state.migrationMarketId = marketId;
  state.migrationStep1 = null;
  state.migrationStep2 = null;
  state.migrationStep1Sent = false;
  state.migrationStep2Sent = false;
  state.migrationError = null;
  render();
}

/**
 * Resolves the real V1 UserPosition address for migration exits:
 * explicit user input first, else indexer position telemetry (`positionAddress`)
 * for that market. Live mode never fabricates a placeholder (AUD2-L1).
 */
function resolveV1UserPositionAddress(
  marketId: number,
  v1PoolAddr: string,
  positions: readonly UserPositionRecord[] | null | undefined
): string | undefined {
  const record = selectV1MigrationPosition(positions, marketId, v1PoolAddr);
  if (record && typeof record.positionAddress === 'string' && record.positionAddress.trim()) {
    return record.positionAddress.trim();
  }
  const explicit = state.userPositionAddressInput.trim();
  if (explicit) {
    const v1Key = normalizeAddressKey(v1PoolAddr);
    const conflicting = (positions ?? []).some(
      (p) =>
        p.marketId === marketId &&
        typeof p.positionAddress === 'string' &&
        p.positionAddress.trim() === explicit &&
        !!p.poolAddress &&
        normalizeAddressKey(p.poolAddress) !== v1Key
    );
    if (!conflicting) return explicit;
  }
  return undefined;
}

function migrationJettonMetadata(
  marketId: number,
  isCol: boolean
): {
  jettonMasterAddress?: string;
  jettonWalletCode?: string;
  jettonLayout?: number;
  jettonHasSilentBounceFlag?: boolean;
} {
  const m = state.marketsResp?.markets.find((x) => x.marketId === marketId);
  if (!m) return {};
  const master = isCol
    ? m.colJettonMaster ?? m.jettonMasterAddr ?? m.jettonMasterAddress ?? m.jettonMaster
    : m.loanJettonMaster ?? m.jettonMasterAddr ?? m.jettonMasterAddress ?? m.jettonMaster;
  const code = isCol
    ? m.colJettonWalletCodeBocBase64 ??
      m.colJettonWalletCode ??
      m.jettonWalletCode ??
      m.jettonWalletCodeBase64 ??
      m.jettonWalletCodeBocBase64
    : m.loanJettonWalletCodeBocBase64 ??
      m.loanJettonWalletCode ??
      m.jettonWalletCode ??
      m.jettonWalletCodeBase64 ??
      m.jettonWalletCodeBocBase64;
  const layout = (isCol ? m.colJettonLayout : m.loanJettonLayout) ?? m.jettonLayout ?? 0;
  const silent =
    (isCol ? m.colJettonHasSilentBounceFlag : m.loanJettonHasSilentBounceFlag) ??
    m.jettonHasSilentBounceFlag ??
    false;
  return {
    ...(master ? { jettonMasterAddress: master } : {}),
    ...(code ? { jettonWalletCode: code } : {}),
    jettonLayout: layout,
    jettonHasSilentBounceFlag: silent,
  };
}

function migrationDeadlineRefusal(verified: { migrationDeadline: number }): string | null {
  if (isMigrationDeadlineExpired(verified.migrationDeadline)) {
    return ui(
      'Срок миграции истёк — сборка, подпись и отправка остановлены.',
      'Migration deadline has passed — build, sign and send are blocked.'
    );
  }
  return null;
}

function livePlaceholderErrorMessage(): string {
  return ui(
    'Адрес контракта не настроен в реестре — пул или адрес назначения не сконфигурирован (placeholder). Сборка и отправка в Live Mode остановлены.',
    'Contract address not configured in registry — pool or destination address is a placeholder; build and send are blocked in Live Mode.'
  );
}

function livePlaceholderRefusal(
  addresses: Array<string | null | undefined>
): string | null {
  if (state.mode === 'demo') return null;
  for (const address of addresses) {
    if (isPlaceholderAddress(address ?? '')) {
      return livePlaceholderErrorMessage();
    }
  }
  return null;
}

function builtLivePlaceholderRefusal(built: BuiltTransaction): string | null {
  if (state.mode === 'demo') return null;
  const addresses: Array<string | null | undefined> = [
    built.owner.toRawString(),
    built.recipient.toRawString(),
    built.destinationAddress?.toRawString(),
  ];
  if (built.poolAddress) addresses.push(built.poolAddress.toRawString());
  if (isJettonAction(built.action)) {
    addresses.push(built.userJettonWalletAddress?.toRawString() ?? '');
  }
  if (built.action === 'wton_wrap') {
    addresses.push(built.wtonMasterAddress?.toRawString() ?? '');
  }
  if (actionRequiresPqSignature(built.action)) {
    addresses.push(built.userPositionAddress?.toRawString() ?? '');
  }
  return livePlaceholderRefusal(addresses);
}

function landingLivePlaceholderInputRefusal(
  market: MarketTelemetry,
  action: TxAction
): string | null {
  if (state.mode === 'demo') return null;
  const poolRaw =
    resolveSelectedPoolAddress(market.marketId) ?? state.poolAddressInput.trim();
  const ownerRaw = walletAdapter.address?.raw ?? '';
  const recipientRaw = state.recipientInput.trim() || ownerRaw;
  const addresses: Array<string | null | undefined> = [poolRaw, recipientRaw];
  if (actionRequiresPqSignature(action)) {
    addresses.push(
      state.userPositionAddressInput.trim() ||
        resolveActivePositionRecord(market.marketId)?.positionAddress?.trim() ||
        ''
    );
  }
  if (action === 'wton_wrap') {
    addresses.push(
      state.wtonMasterInput.trim() || state.registry?.wtonMasterAddr?.trim() || ''
    );
  }
  if (state.userJettonWalletAddressInput.trim()) {
    addresses.push(state.userJettonWalletAddressInput.trim());
  }
  return livePlaceholderRefusal(addresses);
}

function isPendingTradeTxDuplicateFor(market: MarketTelemetry): boolean {
  const pending = state.pendingTradeTx;
  if (!pending) return false;
  if (pending.marketId !== market.marketId) return false;
  if (pending.action !== state.action) return false;
  if (pending.amountInput !== state.amountInput) return false;
  return Date.now() - pending.sentAtMs < 15_000;
}

async function handleBuildMigrationStep1(): Promise<void> {
  if (state.busy) return;
  if (legacyWalletChainMismatch()) {
    state.migrationError = ui(
      'Кошелёк подключён к другой сети TON — переключите сеть в кошельке или в настройках',
      'Wallet is connected to a different TON network — switch networks in your wallet or settings'
    );
    render();
    return;
  }
  state.busy = ui('Подготовка миграции (шаг 1)…', 'Preparing migration Step 1…');
  state.migrationStep1Sent = false;
  try {
    state.migrationError = null;
    state.migrationStep1 = null;
    const market = currentUpgradeMarketRaw();
    if (!market) {
      state.migrationError = ui(
        'В ProtocolRegistry нет доступного рынка V1 Sunset → V2 Active.',
        'No V1 Sunset → V2 Active market available in ProtocolRegistry.'
      );
      return;
    }
    const liveMode = state.mode !== 'demo';
    let verified;
    try {
      verified = verifyRegistryMarket(market, { liveMode });
    } catch (err) {
      state.migrationError = errorMessage(
        err,
        ui('Некорректный рынок миграции', 'Invalid migration market')
      );
      return;
    }
    if (verified.marketId > 2) {
      state.migrationError = ui(
        'Исполнение для этого рынка пока недоступно',
        'Execution unavailable for this market yet'
      );
      return;
    }
    const deadlineErr = migrationDeadlineRefusal(verified);
    if (deadlineErr) {
      state.migrationError = deadlineErr;
      return;
    }
    const asset = state.migrationStep1Asset;
    const decimals = asset === 'col' ? marketColDecimals(market.marketId) : marketLoanDecimals(market.marketId);
    const symbol = displayTokenSymbol(marketSymbolForId(market.marketId, asset === 'col' ? 'col' : 'loan'));
    const parsed = parseDecimalUnits(state.migrationStep1Amount, decimals);
    if (parsed === null || parsed <= 0n) {
      state.migrationError = ui(
        `Введите положительную сумму ${symbol} для выхода (шаг 1).`,
        `Enter a positive ${symbol} amount for Step 1 exit.`
      );
      return;
    }
    const owner = walletAdapter.address?.raw ?? (state.mode === 'demo' ? DEMO_ADDRESS.raw : null);
    if (!owner) {
      state.migrationError = ui(
        'Подключите кошелёк перед миграцией V1→V2 (KYT-скрининг недоступен).',
        'Connect a wallet before V1→V2 migration (KYT screening unavailable).'
      );
      return;
    }
    const recipientRaw = state.recipientInput.trim() || owner;
    const actors = [owner, recipientRaw];
    const migrationDraftSnapshot = {
      marketId: market.marketId,
      asset,
      amount: state.migrationStep1Amount,
      recipient: state.recipientInput,
      owner,
    };
    const migrationDraftStillMatches = (): boolean =>
      (walletAdapter.address?.raw ?? (state.mode === 'demo' ? DEMO_ADDRESS.raw : null)) ===
        migrationDraftSnapshot.owner &&
      state.migrationStep1Asset === migrationDraftSnapshot.asset &&
      state.migrationStep1Amount === migrationDraftSnapshot.amount &&
      state.recipientInput === migrationDraftSnapshot.recipient &&
      currentUpgradeMarketRaw()?.marketId === migrationDraftSnapshot.marketId;
    const gate = await runKytScreenedAction(
      actors,
      ui('миграция V1→V2', 'V1→V2 migration'),
      async () => {
        if (!migrationDraftStillMatches()) {
          state.migrationStep1 = null;
          state.migrationError = ui(
            'Черновик миграции изменился во время проверки — действие отменено. Повторите сборку.',
            'Migration draft changed during verification — action aborted. Please rebuild.'
          );
          return;
        }
        const deadlineErrNow = migrationDeadlineRefusal(verified);
        if (deadlineErrNow) {
          state.migrationStep1 = null;
          state.migrationError = deadlineErrNow;
          return;
        }
        if (walletAdapter.address && !state.account) await fetchAccount();
        if (!migrationDraftStillMatches()) {
          state.migrationStep1 = null;
          state.migrationError = ui(
            'Черновик миграции изменился во время проверки — действие отменено. Повторите сборку.',
            'Migration draft changed during verification — action aborted. Please rebuild.'
          );
          return;
        }
        const positions = state.account?.positions ?? [];
        const record = selectV1MigrationPosition(positions, market.marketId, verified.v1PoolAddr);
        const v1UserPos = resolveV1UserPositionAddress(
          market.marketId,
          verified.v1PoolAddr,
          positions
        );
        if (liveMode) {
          if (!v1UserPos) {
            state.migrationError = ui(
              'Не найдена индексированная V1 UserPosition для проверенного V1 sunset-пула — обновите позиции или подключите кошелёк владельца V1; V2 UserPosition никогда не используется.',
              'No indexed V1 UserPosition found for the verified V1 sunset pool — refresh positions or connect the V1 owner wallet; never targeting the V2 UserPosition.'
            );
            return;
          }
          if (
            isDeterministicUserPositionPlaceholder(v1UserPos, market.marketId) ||
            isPlaceholderAddress(v1UserPos)
          ) {
            state.migrationError = ui(
              'Детерминированный placeholder UserPosition 0xb0… запрещён для миграции в Live Mode.',
              'Deterministic UserPosition placeholder 0xb0… is forbidden in Live Mode migration exits.'
            );
            return;
          }
        }

        let shares = parsed;
        let v1TotalAssets = 0n;
        let v1TotalShares = 0n;
        if (asset !== 'repay') {
          if (record) {
            if (asset === 'col') {
              v1TotalAssets = parseIndexedUnits(record.colAmount, marketColDecimals(market.marketId));
              v1TotalShares = parseShareString(record.colShares) ?? 0n;
            } else {
              v1TotalAssets = parseIndexedUnits(record.supAmount, marketLoanDecimals(market.marketId));
              v1TotalShares = parseShareString(record.supplyShares) ?? 0n;
            }
          }
          if (v1TotalAssets > 0n && v1TotalShares > 0n) {
            shares = convertMigrationAssetsToShares(parsed, v1TotalAssets, v1TotalShares);
          } else if (!liveMode) {
            shares = convertAssetsToShares(parsed, 0n, 0n);
          } else {
            state.migrationError = ui(
              'Итоги долей V1-пула недоступны в телеметрии позиций; обновите позиции перед миграцией.',
              'V1 pool share totals are unavailable from indexed position telemetry; refresh positions before migrating.'
            );
            return;
          }
          if (shares <= 0n) {
            state.migrationError = ui(
              'Сумма выхода слишком мала для конвертации в доли V1.',
              'Exit amount is too small to convert to V1 shares.'
            );
            return;
          }
        }

        const hasDebt = asset === 'col' && positionHasDebt(record, marketLoanDecimals(market.marketId));
        const marketTelemetry = state.marketsResp?.markets.find(
          (m) => m.marketId === market.marketId
        );
        let proof: import('./apiClient').OracleDualProof | null = null;
        if (asset === 'col' && hasDebt) {
          const proofResult = await fetchOracleProofIfNeeded(market.marketId, 'withdraw_col', true);
          if (proofResult.error || !proofResult.proof) {
            state.migrationError =
              proofResult.error ??
              ui(
                'Для выхода из залога V1 с долгом требуется двойное доказательство оракула.',
                'Oracle dual proof is required for V1 collateral exit with debt.'
              );
            return;
          }
          const freshnessError = validateOracleProofFreshness(
            { state, tr: (_ru: string, en: string) => ui(_ru, en) } as unknown as TradeViewContext,
            marketTelemetry ?? ({} as MarketTelemetry),
            proofResult.proof,
            'withdraw_col',
            true,
            Math.floor(Date.now() / 1000)
          );
          if (freshnessError) {
            state.migrationStep1 = null;
            state.migrationError = freshnessError;
            return;
          }
          proof = proofResult.proof;
        }

        if (asset === 'repay') {
          const jettonMeta = migrationJettonMetadata(market.marketId, false);
          const explicitJetton = state.userJettonWalletAddressInput.trim();
          try {
            state.migrationStep1 = buildMigrationStep1ExitTx({
              registryMarket: market,
              asset,
              opId: nextOpId(),
              amount: parsed,
              owner,
              recipient: recipientRaw,
              draftSnapshot: migrationDraftSnapshot,
              demoMode: !liveMode,
              liveMode,
              kytAllowed: true,
              ...(explicitJetton ? { userJettonWalletAddress: explicitJetton } : {}),
              ...jettonMeta,
            });
            if (!migrationDraftStillMatches()) {
              state.migrationStep1 = null;
              state.migrationError = ui(
                'Черновик миграции изменился во время сборки — действие отменено. Повторите сборку.',
                'Migration draft changed during build — action aborted. Please rebuild.'
              );
              return;
            }
            state.migrationError = null;
          } catch (err) {
            state.migrationStep1 = null;
            state.migrationError = errorMessage(
              err,
              ui('Не удалось собрать BOC выхода (шаг 1)', 'Failed to build Step 1 exit BOC')
            );
          }
          return;
        }

        const keystore = state.unlockedKeystore;
        const passphrase: PqPassphraseInput | null =
          state.unlockedPassphraseKey ?? (state.unlockedPassphrase || null);
        if (!keystore || !passphrase || !keystoreVault) {
          state.migrationError = ui(
            'Разблокируйте или создайте Tinta PQ Keystore v1 перед подписью выхода из V1.',
            'Unlock or create a Tinta PQ Keystore v1 before signing the V1 migration exit.'
          );
          return;
        }
        if (!migrationDraftStillMatches()) {
          state.migrationStep1 = null;
          state.migrationError = ui(
            'Черновик миграции изменился во время проверки — действие отменено. Повторите сборку.',
            'Migration draft changed during verification — action aborted. Please rebuild.'
          );
          return;
        }
        let slot = state.selectedSlot;
        const networkId = currentNetworkId();
        let workingKeystore = keystore;
        if (liveMode && keystoreVault) {
          try {
            const reconciled = await reconcileKeystoreForOnchainPosition({
              vault: keystoreVault,
              expectedKeystore: workingKeystore,
              passphrase,
              mode: state.mode,
              network: networkId === -3 ? 'testnet' : 'mainnet',
              positionAddress: v1UserPos ?? '',
              indexerBaseUrl: state.client?.baseUrl ?? null,
            });
            workingKeystore = reconciled.keystore;
            if (reconciled.updated) {
              state.unlockedKeystore = reconciled.keystore;
              syncLeafTrackerFromKeystore(reconciled.keystore);
            }
          } catch (err) {
            state.migrationStep1 = null;
            state.migrationError = ui(
              `Ошибка сверки PQ-слотов с цепочкой перед миграцией: ${errorMessage(err, 'неизвестная ошибка')}`,
              `On-chain PQ slot reconciliation failed before migration signing: ${errorMessage(err, 'unknown error')}`
            );
            return;
          }
        }
        if (!migrationDraftStillMatches()) {
          state.migrationStep1 = null;
          state.migrationError = ui(
            'Черновик миграции изменился во время проверки — действие отменено. Повторите сборку.',
            'Migration draft changed during verification — action aborted. Please rebuild.'
          );
          return;
        }
        const slotResolution = resolveAvailableSigningSlot(workingKeystore, slot);
        if (!slotResolution) {
          state.migrationStep1 = null;
          state.migrationError = ui(
            'Все слоты устройства исчерпаны; замените ключ или выберите другой слот.',
            'All device slots are exhausted; rotate or choose another slot.'
          );
          return;
        }
        if (slotResolution.rolledOver) {
          slot = slotResolution.slot;
          state.selectedSlot = slot;
          saveSelectedPqSlot(persistentStorage, slot);
        }
        const height = workingKeystore.public.height;
        const capacity = 1 << (height - 2);
        const slotInfo = workingKeystore.public.slots[slot];
        if (!slotInfo || slotInfo.next_leaf >= capacity) {
          state.migrationError = ui(
            `Слот устройства ${slot} исчерпан; замените ключ или выберите другой слот.`,
            `Device slot ${slot} is exhausted; rotate or choose another slot.`
          );
          return;
        }
        const leafIdx = slot * capacity + slotInfo.next_leaf;
        const validUntil = Math.floor(Date.now() / 1000) + 600;
        const action = asset === 'col' ? 'withdraw_col' : 'withdraw_sup';
        const migrationMinAssetsOut =
          v1TotalAssets > 0n && v1TotalShares > 0n
            ? computeAutoShareWithdrawMinAssetsOut(
                shares,
                asset === 'col'
                  ? { cTotal: v1TotalAssets.toString(), cShares: v1TotalShares.toString() }
                  : { sTotal: v1TotalAssets.toString(), sShares: v1TotalShares.toString() },
                asset === 'col'
              )
            : 0n;
        const preSignNowSec = Math.floor(Date.now() / 1000);
        const preSignPriceDependent = action === 'withdraw_col' && hasDebt;
        let preSignPriceGuard: ReturnType<typeof resolveGuardMarketPricesUsd> | null = null;
        if (preSignPriceDependent) {
          try {
            preSignPriceGuard = resolveGuardMarketPricesUsd(
              landingGuardContext(),
              marketTelemetry ?? ({} as MarketTelemetry),
              proof,
              preSignNowSec
            );
          } catch {
            preSignPriceGuard = null;
          }
        }
        const preErr = validateActionPreSign({
          marketId: market.marketId,
          action,
          amount: parsed,
          owner,
          userPositionAddress: v1UserPos,
          oracleDualProof: proof?.dualProofCell ?? null,
          requiresOracleProof: proof !== null,
          hasDebt,
          validUntil,
          leafIdx,
          liveMode,
          nowSec: preSignNowSec,
          exitIsCol: asset === 'col',
          pricesFresh: preSignPriceDependent
            ? Boolean(preSignPriceGuard?.prices)
            : true,
          priceGuardError: preSignPriceDependent
            ? preSignPriceGuard?.error ?? 'Price guard unavailable'
            : null,
          market: marketTelemetry ?? {
            paused: false,
            haltedInsolvent: false,
            sunsetMode: true,
            securityGuards: null,
          },
        });
        if (preErr) {
          state.migrationError = preErr;
          return;
        }
        const opId = nextOpId();
        state.busy = ui(
          'Подпись миграции V1→V2 (шаг 1) в WASM (commit-before-sign)…',
          'Signing V1→V2 migration Step 1 in WASM (commit-before-sign)…'
        );
        render();
        try {
          const baseParams = {
            registryMarket: market,
            asset,
            opId,
            amount: shares,
            owner,
            recipient: recipientRaw,
            draftSnapshot: migrationDraftSnapshot,
            demoMode: !liveMode,
            liveMode,
            kytAllowed: true,
            minAssetsOut: migrationMinAssetsOut,
            leafIdx,
            validUntil,
            oracleDualProof: proof?.dualProofCell ?? null,
            networkId,
            signatureHeight: workingKeystore.public.height,
            ...(v1UserPos ? { v1UserPositionAddress: v1UserPos } : {}),
            preview: true,
          };
          const preview = buildMigrationStep1ExitTx(baseParams);
          if (!preview.tx.requiresPqSignature || !preview.tx.pqMessage) {
            state.migrationError = ui(
              'Миграция (шаг 1) не сформировала PQ-сообщение.',
              'Migration Step 1 did not produce a PQ message.'
            );
            return;
          }
          const contractAddr = hexToBytesStrict(
            preview.tx.pqMessage.contractAddrHex,
            'contractAddr',
            32
          );
          const result = await signWithAegisPqKeystoreFromVault({
            vault: keystoreVault,
            expectedKeystore: workingKeystore,
            passphrase,
            slot,
            validUntil,
            message: {
              workchain: 0,
              contractAddr,
              networkId: preview.tx.pqMessage.networkId,
              validUntil,
              payloadHash: preview.tx.pqMessage.payloadHash,
            },
            onKeystoreLocked: (current) => {
              adoptVaultKeystoreIfSessionMatches(
                state,
                current,
                syncLeafTrackerFromKeystore
              );
            },
            commit: async (updated) => {
              keystoreVault.saveKeystore(updated);
            },
          });
          const verifiedSig = await verifyAegisPqSignature({
            keystore: result.keystore,
            msgHash: result.msgHash,
            leafIdx: result.reservation.leafIdx,
            signature: result.signature,
          });
          if (!verifiedSig) {
            const verifyErr = new Error('WASM signature self-verification failed') as Error & {
              committedKeystore?: AegisPqKeystoreV1;
            };
            verifyErr.committedKeystore = result.keystore;
            throw verifyErr;
          }
          state.unlockedKeystore = result.keystore;
          syncLeafTrackerFromKeystore(result.keystore);
          if (!migrationDraftStillMatches()) {
            state.migrationStep1 = null;
            state.migrationError = ui(
              'Черновик миграции изменился во время подписи — результат отброшен. Повторите сборку.',
              'Migration draft changed during signing — result discarded. Please rebuild.'
            );
            return;
          }
          const deadlineAfterSign = migrationDeadlineRefusal(verified);
          if (deadlineAfterSign) {
            state.migrationStep1 = null;
            state.migrationError = deadlineAfterSign;
            return;
          }
          state.migrationStep1 = buildMigrationStep1ExitTx({
            ...baseParams,
            preview: false,
            leafIdx: result.reservation.leafIdx,
            validUntil,
            signature: result.signature as WotsSignatureInput,
          });
          state.ksStatus = `Signed V1→V2 migration Step 1 (${asset}) at leaf ${result.reservation.leafIdx}; verified in WASM; slot committed before signing.`;
          state.ksStatusKind = 'ok';
          state.migrationError = null;
        } catch (err) {
          const committed = extractCommittedKeystoreFromError(err);
          if (committed) {
            state.unlockedKeystore = committed;
            syncLeafTrackerFromKeystore(committed);
          } else if (err instanceof StaleKeystoreError && err.currentKeystore) {
            adoptVaultKeystoreIfSessionMatches(
              state,
              err.currentKeystore,
              syncLeafTrackerFromKeystore
            );
          }
          state.migrationStep1 = null;
          state.migrationError = ui(
            `Ошибка подписи миграции (шаг 1): ${errorMessage(err, 'неизвестная ошибка')}`,
            `Migration Step 1 signing failed: ${errorMessage(err, 'unknown error')}`
          );
        } finally {
          reconcileKeystoreFromVault();
        }
      }
    );
    if (!gate.allowed) {
      state.migrationStep1 = null;
      state.migrationError =
        gate.error ??
        ui('KYT-скрининг заблокировал миграцию V1→V2', 'KYT screening blocked V1→V2 migration');
    }
  } finally {
    state.busy = null;
    render();
  }
}

async function handleBuildMigrationStep2(): Promise<void> {
  if (state.busy) return;
  if (legacyWalletChainMismatch()) {
    state.migrationError = ui(
      'Кошелёк подключён к другой сети TON — переключите сеть в кошельке или в настройках',
      'Wallet is connected to a different TON network — switch networks in your wallet or settings'
    );
    render();
    return;
  }
  state.busy = ui('Подготовка миграции (шаг 2)…', 'Preparing migration Step 2…');
  state.migrationStep2Sent = false;
  try {
    state.migrationError = null;
    state.migrationStep2 = null;
    const market = currentUpgradeMarketRaw();
    if (!market) {
      state.migrationError = ui(
        'В ProtocolRegistry нет доступного рынка V1 Sunset → V2 Active.',
        'No V1 Sunset → V2 Active market available in ProtocolRegistry.'
      );
      return;
    }
    const liveMode = state.mode !== 'demo';
    let verified;
    try {
      verified = verifyRegistryMarket(market, { liveMode });
    } catch (err) {
      state.migrationError = errorMessage(
        err,
        ui('Некорректный рынок миграции', 'Invalid migration market')
      );
      return;
    }
    if (verified.marketId > 2) {
      state.migrationError = ui(
        'Исполнение для этого рынка пока недоступно',
        'Execution unavailable for this market yet'
      );
      return;
    }
    const deadlineErr = migrationDeadlineRefusal(verified);
    if (deadlineErr) {
      state.migrationError = deadlineErr;
      return;
    }
    const asset = state.migrationStep2Asset;
    const decimals = asset === 'col' ? marketColDecimals(market.marketId) : marketLoanDecimals(market.marketId);
    const symbol = displayTokenSymbol(marketSymbolForId(market.marketId, asset === 'col' ? 'col' : 'loan'));
    const parsed = parseDecimalUnits(state.migrationStep2Amount, decimals);
    if (parsed === null || parsed <= 0n) {
      state.migrationError = ui(
        `Введите положительную сумму ${symbol} для депозита (шаг 2).`,
        `Enter a positive ${symbol} amount for Step 2 deposit.`
      );
      return;
    }
    const owner = walletAdapter.address?.raw ?? (state.mode === 'demo' ? DEMO_ADDRESS.raw : null);
    if (!owner) {
      state.migrationError = ui(
        'Подключите кошелёк перед миграцией V1→V2 (KYT-скрининг недоступен).',
        'Connect a wallet before V1→V2 migration (KYT screening unavailable).'
      );
      return;
    }
    const recipientRaw = state.recipientInput.trim() || owner;
    const actors = [owner, recipientRaw];
    const migrationDraftSnapshot = {
      marketId: market.marketId,
      asset,
      amount: state.migrationStep2Amount,
      recipient: state.recipientInput,
      owner,
    };
    const migrationDraftStillMatches = (): boolean =>
      (walletAdapter.address?.raw ?? (state.mode === 'demo' ? DEMO_ADDRESS.raw : null)) ===
        migrationDraftSnapshot.owner &&
      state.migrationStep2Asset === migrationDraftSnapshot.asset &&
      state.migrationStep2Amount === migrationDraftSnapshot.amount &&
      state.recipientInput === migrationDraftSnapshot.recipient &&
      currentUpgradeMarketRaw()?.marketId === migrationDraftSnapshot.marketId;
    const gate = await runKytScreenedAction(
      actors,
      ui('миграция V1→V2', 'V1→V2 migration'),
      async () => {
        if (!migrationDraftStillMatches()) {
          state.migrationStep2 = null;
          state.migrationError = ui(
            'Черновик миграции изменился во время проверки — действие отменено. Повторите сборку.',
            'Migration draft changed during verification — action aborted. Please rebuild.'
          );
          return;
        }
        const deadlineErrNow = migrationDeadlineRefusal(verified);
        if (deadlineErrNow) {
          state.migrationStep2 = null;
          state.migrationError = deadlineErrNow;
          return;
        }
        try {
          const jettonMeta = migrationJettonMetadata(market.marketId, asset === 'col');
          const explicitJetton = state.userJettonWalletAddressInput.trim();
          const builtStep2 = buildMigrationStep2DepositTx({
            registryMarket: market,
            asset,
            opId: nextOpId(),
            amount: parsed,
            owner,
            recipient: recipientRaw,
            draftSnapshot: migrationDraftSnapshot,
            demoMode: !liveMode,
            liveMode,
            kytAllowed: true,
            ...(explicitJetton ? { userJettonWalletAddress: explicitJetton } : {}),
            ...jettonMeta,
          });
          if (!migrationDraftStillMatches()) {
            state.migrationStep2 = null;
            state.migrationError = ui(
              'Черновик миграции изменился во время сборки — действие отменено. Повторите сборку.',
              'Migration draft changed during build — action aborted. Please rebuild.'
            );
            return;
          }
          state.migrationStep2 = builtStep2;
          state.migrationError = null;
        } catch (err) {
          state.migrationStep2 = null;
          state.migrationError = errorMessage(
            err,
            ui('Не удалось собрать BOC депозита (шаг 2)', 'Failed to build Step 2 deposit BOC')
          );
        }
      }
    );
    if (!gate.allowed) {
      state.migrationStep2 = null;
      state.migrationError =
        gate.error ??
        ui('KYT-скрининг заблокировал миграцию V1→V2', 'KYT screening blocked V1→V2 migration');
    }
  } finally {
    state.busy = null;
    render();
  }
}

async function handleMigrationTonConnectSend(step: 'step1' | 'step2'): Promise<void> {
  if (state.busy) return;
  state.busy = ui('Отправка миграции через TON Connect…', 'Sending migration via TON Connect…');
  try {
    const result = step === 'step1' ? state.migrationStep1 : state.migrationStep2;
    if (!result) {
      state.migrationError = ui(
        `Сначала соберите миграцию (${step === 'step1' ? 'шаг 1' : 'шаг 2'}).`,
        `Build migration ${step === 'step1' ? 'Step 1' : 'Step 2'} first.`
      );
      return;
    }
    const sendFn = walletAdapter.sendTransaction?.bind(walletAdapter);
    if (walletAdapter.mode !== 'tonconnect' || !sendFn) {
      state.migrationError = ui(
        'Подключите кошелёк перед отправкой через TON Connect.',
        'Connect a wallet before using TON Connect Send.'
      );
      return;
    }
    const owner = walletAdapter.address?.raw ?? null;
    if (!owner) {
      state.migrationError = ui(
        'Подключите кошелёк перед отправкой через TON Connect.',
        'Connect a wallet before using TON Connect Send.'
      );
      return;
    }
    if (result.tx.owner.toRawString().toLowerCase() !== owner.toLowerCase()) {
      state.migrationError = ui(
        'Черновик миграции собран для другого кошелька — пересоберите его перед отправкой.',
        'This migration draft was built for a different wallet — rebuild it before sending.'
      );
      return;
    }
    const deadlineErr = migrationDeadlineRefusal(result.verified);
    if (deadlineErr) {
      state.migrationError = deadlineErr;
      return;
    }
    const draftSnapshot = result.draftSnapshot;
    const migrationDraftStillMatches = (): boolean => {
      if (
        !draftSnapshot ||
        draftSnapshot.marketId !== result.verified.marketId ||
        draftSnapshot.owner.toLowerCase() !== owner.toLowerCase()
      ) {
        return false;
      }
      const currentOwner =
        walletAdapter.address?.raw ?? (state.mode === 'demo' ? DEMO_ADDRESS.raw : null);
      if (
        !currentOwner ||
        currentOwner.toLowerCase() !== draftSnapshot.owner.toLowerCase()
      ) {
        return false;
      }
      if (currentUpgradeMarketRaw()?.marketId !== draftSnapshot.marketId) return false;
      if (state.recipientInput !== draftSnapshot.recipient) {
        const effectiveRecipient = state.recipientInput.trim() || currentOwner;
        const snapshotRecipient = draftSnapshot.recipient.trim() || draftSnapshot.owner;
        try {
          if (
            canonicalizeTonAddress(effectiveRecipient).raw.toLowerCase() !==
            canonicalizeTonAddress(snapshotRecipient).raw.toLowerCase()
          ) {
            return false;
          }
        } catch {
          return false;
        }
      }
      if (step === 'step1') {
        return (
          state.migrationStep1Asset === draftSnapshot.asset &&
          state.migrationStep1Amount === draftSnapshot.amount
        );
      }
      return (
        state.migrationStep2Asset === draftSnapshot.asset &&
        state.migrationStep2Amount === draftSnapshot.amount
      );
    };
    if (!migrationDraftStillMatches()) {
      state.migrationError = ui(
        'Черновик миграции изменился после сборки — пересоберите шаг перед отправкой.',
        'Migration draft changed after build — rebuild this step before sending.'
      );
      return;
    }
    const connectedChain = walletAdapter.connectedChain;
    if (
      isTonConnectChainMismatch({
        connectedChain,
        expectedNetworkId: currentNetworkId(),
      })
    ) {
      state.migrationError = ui(
        'Кошелёк подключён к другой сети TON — переключите сеть в кошельке или в настройках',
        'Wallet is connected to a different TON network — switch networks in your wallet or settings'
      );
      return;
    }
    const liveMode = state.mode !== 'demo';
    if (liveMode) {
      const placeholderErr =
        isPlaceholderAddress(result.targetPoolAddr) ||
        isPlaceholderAddress(result.destinationAddr) ||
        isPlaceholderAddress(result.verified.v1PoolAddr) ||
        isPlaceholderAddress(result.verified.v2PoolAddr) ||
        isPlaceholderAddress(result.tx.owner.toRawString()) ||
        isPlaceholderAddress(result.tx.recipient.toRawString()) ||
        (result.tx.destinationAddress
          ? isPlaceholderAddress(result.tx.destinationAddress.toRawString())
          : false) ||
        (result.tx.poolAddress
          ? isPlaceholderAddress(result.tx.poolAddress.toRawString())
          : false) ||
        (result.tx.userPositionAddress
          ? isPlaceholderAddress(result.tx.userPositionAddress.toRawString())
          : false) ||
        (result.tx.userJettonWalletAddress
          ? isPlaceholderAddress(result.tx.userJettonWalletAddress.toRawString())
          : false) ||
        (result.tx.wtonMasterAddress
          ? isPlaceholderAddress(result.tx.wtonMasterAddress.toRawString())
          : false);
      if (placeholderErr) {
        state.migrationError = livePlaceholderErrorMessage();
        return;
      }
    }
    const actorOwner = result.tx.owner.toRawString();
    const actorRecipient = result.tx.recipient.toRawString();
    const gate = await runKytScreenedAction(
      [actorOwner, actorRecipient],
      ui('отправка миграции через TON Connect', 'migration TON Connect Send'),
      async () => {
        const currentResult = step === 'step1' ? state.migrationStep1 : state.migrationStep2;
        if (currentResult !== result) {
          state.migrationError = ui(
            'Черновик миграции изменился во время проверки — отправка отменена. Пересоберите шаг миграции.',
            'Migration draft changed during verification — send cancelled. Rebuild the migration step.'
          );
          return;
        }
        const built = result.tx;
        const liveOwnerNow = walletAdapter.address?.raw ?? null;
        if (
          !liveOwnerNow ||
          walletAdapter.mode !== 'tonconnect' ||
          built.owner.toRawString().toLowerCase() !== liveOwnerNow.toLowerCase()
        ) {
          state.migrationError = ui(
            'Кошелёк изменился во время подготовки — пересоберите шаг миграции и повторите отправку.',
            'Wallet changed during preparation — rebuild the migration step and send again.'
          );
          return;
        }
        if (!migrationDraftStillMatches()) {
          state.migrationError = ui(
            'Черновик миграции изменился во время проверки — отправка отменена. Пересоберите шаг миграции.',
            'Migration draft changed during verification — send cancelled. Rebuild the migration step.'
          );
          return;
        }
        const deadlineErrNow = migrationDeadlineRefusal(result.verified);
        if (deadlineErrNow) {
          state.migrationError = deadlineErrNow;
          return;
        }
        if (built.requiresPqSignature && !built.signed) {
          state.migrationError = ui(
            'Подпишите этот выход миграции ключом WOTS+C перед отправкой через TON Connect.',
            'Sign this migration exit with the WOTS+C keystore before TON Connect Send.'
          );
          return;
        }
        const dest = resolveTonConnectDestination(built);
        if (!dest.address) {
          state.migrationError =
            dest.error ??
            ui('Некорректный получатель миграции для TON Connect.', 'Invalid migration TON Connect destination.');
          return;
        }
        const liveConnectedChain = walletAdapter.connectedChain;
        if (
          isTonConnectChainMismatch({
            connectedChain: liveConnectedChain,
            expectedNetworkId: currentNetworkId(),
          })
        ) {
          state.migrationError = ui(
            'Кошелёк подключён к другой сети TON — переключите сеть в кошельке или в настройках',
            'Wallet is connected to a different TON network — switch networks in your wallet or settings'
          );
          return;
        }
        if (liveMode) {
          const placeholderErrNow = livePlaceholderRefusal([
            dest.address.toRawString(),
            built.destinationAddress?.toRawString(),
            built.poolAddress?.toRawString(),
            built.userPositionAddress?.toRawString(),
            built.userJettonWalletAddress?.toRawString(),
            built.wtonMasterAddress?.toRawString(),
          ]);
          if (placeholderErrNow) {
            state.migrationError = placeholderErrNow;
            return;
          }
        }
        const liveOwner = walletAdapter.address?.raw ?? null;
        if (liveOwner !== owner || walletAdapter.mode !== 'tonconnect') {
          state.migrationError = ui(
            'Кошелёк изменился во время подготовки — пересоберите шаг миграции и повторите отправку.',
            'Wallet changed during preparation — rebuild the migration step and send again.'
          );
          return;
        }
        if (
          !migrationDraftStillMatches() ||
          migrationDeadlineRefusal(result.verified) !== null
        ) {
          state.migrationError = ui(
            'Черновик миграции или срок изменились непосредственно перед отправкой — действие отменено.',
            'Migration draft or deadline changed immediately before send — action cancelled.'
          );
          return;
        }
        const networkId = built.pqMessage?.networkId ?? currentNetworkId();
        try {
          await sendFn(
            toTonConnectRequest({
              destination: dest.address.toRawString(),
              amountNano: built.attachedTonNano,
              payloadBase64: built.bocBase64,
              network: String(networkId),
            })
          );
          if (step === 'step1') state.migrationStep1Sent = true;
          else state.migrationStep2Sent = true;
          state.walletNotice = ui(
            `Миграция (${step === 'step1' ? 'шаг 1, выход' : 'шаг 2, депозит'}) отправлена через TON Connect (сеть ${networkId}).`,
            `Migration ${step === 'step1' ? 'Step 1 exit' : 'Step 2 deposit'} submitted via TON Connect (network ${networkId}).`
          );
          state.migrationError = null;
        } catch (err) {
          state.migrationError = ui(
            `Ошибка отправки миграции через TON Connect: ${errorMessage(err, 'неизвестная ошибка')}`,
            `Migration TON Connect Send failed: ${errorMessage(err, 'unknown error')}`
          );
        }
      }
    );
    if (!gate.allowed) {
      state.migrationError =
        gate.error ??
        ui(
          'KYT-скрининг отклонил отправку миграции через TON Connect',
          'KYT screening refused migration TON Connect Send'
        );
    }
  } finally {
    state.busy = null;
    render();
  }
}

function buildMigrationSectionElement(): HTMLElement {
  return renderMigrationSection({
    registry: state.registry,
    registryError: state.registryError,
    demoUpgradeSimulated: state.mode === 'demo' && state.demoSimulateUpgrade,
    demoMode: state.mode === 'demo',
    markets: sortedMarkets().map((m) => ({
      marketId: m.marketId,
      name: displayPairLabel(m.colSymbol, m.loanSymbol),
      colSymbol: displayTokenSymbol(m.colSymbol),
      loanSymbol: displayTokenSymbol(m.loanSymbol),
    })),
    selectedMarketId: state.selectedMarketId,
    migrationMarketId: state.migrationMarketId,
    step1Asset: state.migrationStep1Asset,
    step1Amount: state.migrationStep1Amount,
    step2Asset: state.migrationStep2Asset,
    step2Amount: state.migrationStep2Amount,
    step1Result: state.migrationStep1,
    step2Result: state.migrationStep2,
    step1Sent: state.migrationStep1Sent === true,
    step2Sent: state.migrationStep2Sent === true,
    tonConnectReady: walletAdapter.mode === 'tonconnect',
    error: state.migrationError,
    kytScreening: state.kytScreening,
    lang: state.lang,
    nowMs: Date.now(),
    callbacks: {
      onSelectMarket: handleSelectMigrationMarket,
      onStep1AssetChange: (asset) => {
        state.migrationStep1Asset = asset;
        state.migrationStep1 = null;
        state.migrationStep1Sent = false;
        state.migrationError = null;
        render();
      },
      onStep1AmountInput: (value) => {
        state.migrationStep1Amount = sanitizeAmountInput(value);
        state.migrationStep1 = null;
        state.migrationStep1Sent = false;
        state.migrationError = null;
      },
      onBuildStep1: handleBuildMigrationStep1,
      onStep2AssetChange: (asset) => {
        state.migrationStep2Asset = asset;
        state.migrationStep2 = null;
        state.migrationStep2Sent = false;
        state.migrationError = null;
        render();
      },
      onStep2AmountInput: (value) => {
        state.migrationStep2Amount = sanitizeAmountInput(value);
        state.migrationStep2 = null;
        state.migrationStep2Sent = false;
        state.migrationError = null;
      },
      onBuildStep2: handleBuildMigrationStep2,
      onTonConnectSendStep1: () => {
        void handleMigrationTonConnectSend('step1');
      },
      onTonConnectSendStep2: () => {
        void handleMigrationTonConnectSend('step2');
      },
    },
  });
}

// ---------------------------------------------------------------------------
// Market, position, and simulation helpers
// ---------------------------------------------------------------------------

function sortedMarkets(): MarketTelemetry[] {
  const list = state.marketsResp?.markets ?? [];
  return [...list].sort((a, b) => a.marketId - b.marketId);
}

function currentMarket(): MarketTelemetry | null {
  return sortedMarkets().find((m) => m.marketId === state.selectedMarketId) ?? null;
}

function resolveLiveTokenPriceUsd(symbol: string): number | null {
  const snapshot = state.livePrices;
  if (!snapshot) return null;
  const normalized = normalizeMarketTokenSymbol(symbol);
  let price: number | undefined;
  if (normalized === 'TON') price = snapshot.TON?.priceUsd;
  else if (normalized === 'TSTON') price = snapshot.tsTON?.priceUsd;
  else if (normalized === 'USDT') price = snapshot.USDT?.priceUsd;
  else if (normalized === 'STON') price = snapshot.stonUsd ?? snapshot.STON?.priceUsd;
  return typeof price === 'number' && Number.isFinite(price) && price > 0 ? price : null;
}

function currentMetrics(market: MarketTelemetry): MarketMetrics {
  const freshnessMode =
    state.mode === 'demo'
      ? 'demo'
      : market.networkId === -3
        ? 'testnet'
        : state.mode === 'testnet'
          ? 'testnet'
          : 'mainnet';
  const base = computeMarketMetrics(market, freshnessMode);
  const liveColPriceUsd = resolveLiveTokenPriceUsd(market.colSymbol);
  const liveLoanPriceUsd = resolveLiveTokenPriceUsd(market.loanSymbol);
  if (liveColPriceUsd === null && liveLoanPriceUsd === null) return base;
  const oracleColPriceUsd = liveColPriceUsd ?? base.oracleColPriceUsd;
  const oracleLoanPriceUsd = liveLoanPriceUsd ?? base.oracleLoanPriceUsd;
  const oraclePairPrice =
    oracleLoanPriceUsd > 0 ? oracleColPriceUsd / oracleLoanPriceUsd : oracleColPriceUsd;
  const tvlUsd = Number.isFinite(base.tvlTokens * oracleLoanPriceUsd)
    ? base.tvlTokens * oracleLoanPriceUsd
    : base.tvlUsd;
  const cap = base.guardedTvlCapUsd;
  const guardedTvlCapProgressPct =
    cap !== null && cap > 0
      ? Math.max(0, Math.min(100, (tvlUsd / cap) * 100))
      : base.guardedTvlCapProgressPct;
  return {
    ...base,
    tvlUsd,
    oracleColPriceUsd,
    oracleLoanPriceUsd,
    oraclePairPrice,
    guardedTvlCapProgressPct,
  };
}

function normalizeAddressKey(raw: string | undefined | null): string {
  if (typeof raw !== 'string') return '';
  const trimmed = raw.trim();
  if (!trimmed) return '';
  try {
    return canonicalizeTonAddress(trimmed).raw.toLowerCase();
  } catch {
    return trimmed.toLowerCase();
  }
}

function parseIndexedUnits(raw: string | undefined, decimals: number): bigint {
  const trimmed = (raw ?? '').trim();
  if (!trimmed) return 0n;
  if (/^[0-9]+$/.test(trimmed)) {
    try {
      return BigInt(trimmed);
    } catch {
      return 0n;
    }
  }
  return parseDecimalUnits(trimmed, decimals) ?? 0n;
}

function resolveSelectedPoolAddress(marketId: number): string | null {
  const explicit = state.poolAddressInput.trim();
  if (explicit) return explicit;
  const registryPool = state.registry?.markets.find((m) => m.marketId === marketId)?.activePoolAddr;
  if (typeof registryPool === 'string' && registryPool.trim()) return registryPool.trim();
  return null;
}

function resolveActivePositionRecord(marketId: number): UserPositionRecord | null {
  const positions = state.account?.positions ?? [];
  const candidates = positions.filter((p) => p.marketId === marketId);
  const activePoolKey = normalizeAddressKey(resolveSelectedPoolAddress(marketId));
  if (activePoolKey) {
    const exact = candidates.find((p) => normalizeAddressKey(p.poolAddress) === activePoolKey);
    if (exact) return exact;
  }
  return candidates.find((p) => p.isSunset !== true) ?? null;
}

function resolveActiveUserPositionAddress(marketId: number): string | null {
  const record = resolveActivePositionRecord(marketId);
  if (record && typeof record.positionAddress === 'string' && record.positionAddress.trim()) {
    return record.positionAddress.trim();
  }
  const explicit = state.userPositionAddressInput.trim();
  if (explicit) return explicit;
  return null;
}

function currentPositionRecord(): UserPositionRecord | null {
  return resolveActivePositionRecord(state.selectedMarketId);
}

function positionHasDebt(record: UserPositionRecord | null, loanDecimals: number): boolean {
  if (!record) return false;
  const debtShares = parseShareString(record.debtShares);
  if (debtShares !== null && debtShares > 0n) return true;
  return parseIndexedUnits(record.debtAmount, loanDecimals) > 0n;
}

function actionDecimalsFor(market: MarketTelemetry, action: TxAction, isCol: boolean): number {
  if (action === 'wton_wrap') return 9;
  if (action === 'withdraw_col' || action === 'deposit_col') return marketColDecimals(market.marketId);
  if (action === 'emergency_exit') {
    return isCol ? marketColDecimals(market.marketId) : marketLoanDecimals(market.marketId);
  }
  return marketLoanDecimals(market.marketId);
}

function actionSymbolFor(market: MarketTelemetry, action: TxAction, isCol: boolean): string {
  if (action === 'wton_wrap') return displayTokenSymbol('TON');
  if (action === 'withdraw_col' || action === 'deposit_col') {
    return displayTokenSymbol(market.colSymbol);
  }
  if (action === 'emergency_exit') {
    return displayTokenSymbol(isCol ? market.colSymbol : market.loanSymbol);
  }
  return displayTokenSymbol(market.loanSymbol);
}

async function fetchOracleProofIfNeeded(
  marketId: number,
  action: TxAction,
  hasDebt: boolean
): Promise<{ proof: import('./apiClient').OracleDualProof | null; error: string | null }> {
  const needsProof =
    action === 'borrow' ||
    ((action === 'withdraw_col' || action === 'emergency_exit') && hasDebt);
  if (!needsProof) return { proof: null, error: null };
  try {
    const proof = await state.client.fetchOracleDualProof(marketId);
    return { proof, error: null };
  } catch (err) {
    return {
      proof: null,
      error: ui(
        `Двойное Merkle-доказательство оракула недоступно для рынка #${marketId}: ${errorMessage(err, 'ошибка запроса')}`,
        `Oracle dual Merkle proof unavailable for market #${marketId}: ${errorMessage(err, 'request failed')}`
      ),
    };
  }
}

interface PreparedActionParams {
  params?: Parameters<typeof buildTransaction>[0];
  proof?: import('./apiClient').OracleDualProof | null;
  position?: UserPositionRecord | null;
  error?: string;
}

function landingGuardContext(): TradeViewContext {
  return {
    state: state as unknown as TradeViewContext['state'],
    t,
    tr: (_ru: string, en: string) => ui(_ru, en),
    sortedMarkets: () => sortedMarkets(),
    currentMarket: () => currentMarket(),
    currentMetrics: (market: MarketTelemetry) => currentMetrics(market),
    resolveActivePositionRecord: (marketId: number) => resolveActivePositionRecord(marketId),
    resolveSelectedPoolAddress: (marketId: number) => resolveSelectedPoolAddress(marketId),
    ownerRaw: () => walletAdapter.address?.raw ?? (state.mode === 'demo' ? DEMO_ADDRESS.raw : null),
    walletAddressRaw: () => walletAdapter.address?.raw ?? null,
    devModeAvailable: canUseDevMode,
  } as unknown as TradeViewContext;
}

async function makeBuildParams(opts: {
  market: MarketTelemetry;
  opId: bigint;
  leafIdx: number;
  validUntil: number;
  preview: boolean;
  action?: TxAction;
}): Promise<PreparedActionParams> {
  const action = opts.action ?? state.action;
  const market = opts.market;
  const owner = walletAdapter.address?.raw ?? (state.mode === 'demo' ? DEMO_ADDRESS.raw : null);
  if (!owner) {
    return {
      error: ui(
        'Подключите кошелёк перед сборкой транзакции.',
        'Connect a wallet before building a transaction.'
      ),
    };
  }
  const recipientRaw = state.recipientInput.trim();
  const recipient = recipientRaw.length > 0 ? recipientRaw : owner;
  const isCol = action === 'claim_refund' ? state.claimIsCol : state.exitIsCol;
  const decimals = actionDecimalsFor(market, action, isCol);
  const symbol = actionSymbolFor(market, action, isCol);
  let amount = 0n;
  if (action !== 'claim_refund') {
    const parsed = parseDecimalUnits(state.amountInput, decimals);
    if (parsed === null || parsed <= 0n) {
      return { error: ui(`Введите положительную сумму ${symbol}.`, `Enter a positive ${symbol} amount.`) };
    }
    amount = parsed;
  }

  let shares: bigint | undefined;
  if (isShareAction(action)) {
    const totals = resolveMarketShareTotals(
      market,
      action === 'emergency_exit' ? state.exitIsCol : action === 'withdraw_col'
    );
    shares = convertAssetsToShares(amount, totals.totalAssets, totals.totalShares);
    if (shares <= 0n) {
      return {
        error: ui(
          'Сумма слишком мала для конвертации в доли пула.',
          'Amount is too small to convert to pool shares.'
        ),
      };
    }
  }

  let minAssetsOut = 0n;
  let maxDebtShares = 0n;
  if (action === 'borrow') {
    const guard = parseIntegerString(state.guardInput);
    if (guard === null) {
      return {
        error: ui(
          'Защита от проскальзывания (макс. доли долга) должна быть неотрицательным целым числом.',
          'Max debt shares guard must be a non-negative integer.'
        ),
      };
    }
    maxDebtShares =
      guard > 0n ? guard : computeAutoBorrowMaxDebtShares(amount, market);
  } else if (isShareAction(action)) {
    const guardRaw = state.guardInput.trim();
    let explicitGuard = 0n;
    if (guardRaw !== '') {
      const guard = parseDecimalUnits(guardRaw, decimals);
      if (guard === null) {
        return {
          error: ui(
            'Защита от проскальзывания (мин. сумма на выходе) должна быть неотрицательной суммой.',
            'Slippage guard (min assets out) must be a non-negative amount.'
          ),
        };
      }
      explicitGuard = guard;
    }
    if (explicitGuard > 0n) {
      minAssetsOut = explicitGuard;
    } else if (shares !== undefined && shares > 0n) {
      const isColSide =
        action === 'withdraw_col' ||
        (action === 'emergency_exit' && state.exitIsCol);
      minAssetsOut = computeAutoShareWithdrawMinAssetsOut(shares, market, isColSide);
    }
  }

  const position = resolveActivePositionRecord(market.marketId);
  const hasDebt = positionHasDebt(position, marketLoanDecimals(market.marketId));
  const { proof, error: proofError } = await fetchOracleProofIfNeeded(
    market.marketId,
    action,
    hasDebt
  );
  if (proofError) return { error: proofError };
  const nowSec = Math.floor(Date.now() / 1000);
  const guardCtx = landingGuardContext();
  const proofFreshnessError = validateOracleProofFreshness(
    guardCtx,
    market,
    proof,
    action,
    hasDebt,
    nowSec
  );
  if (proofFreshnessError) return { error: proofFreshnessError };
  const priceDependent =
    action === 'borrow' || (action === 'withdraw_col' && hasDebt);
  const priceGuardResult = priceDependent
    ? resolveGuardMarketPricesUsd(guardCtx, market, proof, nowSec)
    : null;
  if (priceDependent && (!priceGuardResult || !priceGuardResult.prices)) {
    return {
      error:
        priceGuardResult?.error ??
        ui(
          'Цены недоступны или устарели — обновите цены перед подписанием.',
          'Prices are unavailable or stale — refresh prices before signing.'
        ),
    };
  }

  let userPositionRaw =
    state.userPositionAddressInput.trim() ||
    (position?.positionAddress ? position.positionAddress.trim() : '');
  if (state.mode === 'demo' && !userPositionRaw) {
    userPositionRaw = '';
  }
  if (!actionRequiresPqSignature(action)) {
    // Non-PQ actions may still pass an explicit user position; keep it out.
    userPositionRaw = state.userPositionAddressInput.trim();
  } else if (!userPositionRaw && state.mode !== 'demo') {
    return {
      error: ui(
        'Нет индексированного адреса UserPosition для этого рынка — подключите кошелёк, обновите позиции или укажите реальный адрес UserPosition.',
        'No indexed UserPosition address for this market — Connect a wallet, refresh positions, or enter the real UserPosition address.'
      ),
    };
  }

  const preSignError = validateActionPreSign({
    marketId: market.marketId,
    action,
    amount,
    owner,
    userPositionAddress: userPositionRaw || undefined,
    oracleDualProof: proof?.dualProofCell ?? null,
    requiresOracleProof: proof !== null,
    validUntil: actionRequiresPqSignature(action) ? opts.validUntil : undefined,
    leafIdx: actionRequiresPqSignature(action) ? opts.leafIdx : undefined,
    liveMode: state.mode !== 'demo',
    nowSec,
    hasDebt,
    exitIsCol: state.exitIsCol,
    pricesFresh: priceDependent ? Boolean(priceGuardResult?.prices) : true,
    priceGuardError: priceDependent ? priceGuardResult?.error ?? null : null,
    market,
  });
  if (preSignError) return { error: preSignError };

  const explicitJettonWallet = state.userJettonWalletAddressInput.trim();
  let jettonMasterAddress: string | undefined;
  let jettonWalletCode: string | undefined;
  let jettonLayout: number | undefined;
  let jettonHasSilentBounceFlag: boolean | undefined;
  if (action === 'deposit_col') {
    jettonMasterAddress =
      market.colJettonMaster ?? market.jettonMasterAddr ?? market.jettonMasterAddress ?? market.jettonMaster;
    jettonWalletCode =
      market.colJettonWalletCodeBocBase64 ??
      market.colJettonWalletCode ??
      market.jettonWalletCode ??
      market.jettonWalletCodeBase64 ??
      market.jettonWalletCodeBocBase64;
    jettonLayout = market.colJettonLayout ?? market.jettonLayout ?? 0;
    jettonHasSilentBounceFlag = market.colJettonHasSilentBounceFlag ?? market.jettonHasSilentBounceFlag ?? false;
  } else if (action === 'supply' || action === 'repay') {
    jettonMasterAddress =
      market.loanJettonMaster ?? market.jettonMasterAddr ?? market.jettonMasterAddress ?? market.jettonMaster;
    jettonWalletCode =
      market.loanJettonWalletCodeBocBase64 ??
      market.loanJettonWalletCode ??
      market.jettonWalletCode ??
      market.jettonWalletCodeBase64 ??
      market.jettonWalletCodeBocBase64;
    jettonLayout = market.loanJettonLayout ?? market.jettonLayout ?? 0;
    jettonHasSilentBounceFlag =
      market.loanJettonHasSilentBounceFlag ?? market.jettonHasSilentBounceFlag ?? false;
  }

  const wtonMasterAddress =
    action === 'wton_wrap'
      ? state.wtonMasterInput.trim() || state.registry?.wtonMasterAddr?.trim() || undefined
      : undefined;
  if (action === 'wton_wrap' && !wtonMasterAddress) {
    return {
      error: ui(
        'Адрес wTON master недоступен — настройте ProtocolRegistry или укажите явный wtonMasterAddress.',
        'wTON master address is unavailable — configure ProtocolRegistry or enter an explicit wtonMasterAddress.'
      ),
    };
  }

  const poolRaw = resolveSelectedPoolAddress(market.marketId) ?? state.poolAddressInput.trim();
  return {
    proof,
    position,
    params: {
      marketId: market.marketId,
      action,
      opId: opts.opId,
      amount,
      shares,
      owner,
      recipient,
      poolAddress: poolRaw || undefined,
      userPositionAddress: userPositionRaw || undefined,
      minAssetsOut,
      maxDebtShares,
      leafIdx: opts.leafIdx,
      validUntil: opts.validUntil,
      signature: null,
      oracleDualProof: proof?.dualProofCell ?? null,
      isCol,
      networkId: currentNetworkId(),
      preview: opts.preview,
      userJettonWalletAddress: explicitJettonWallet || undefined,
      ...(jettonMasterAddress
        ? {
            jettonMasterAddress,
            jettonWalletCode,
            jettonLayout,
            jettonHasSilentBounceFlag,
          }
        : {}),
      ...(wtonMasterAddress ? { wtonMasterAddress } : {}),
      oneClickDepositCol:
        action === 'wton_wrap' && state.oneClickDepositCol && isNativeGramMarketSymbol(market.colSymbol),
    },
  };
}

function marketColDecimals(marketId: number): number {
  const market = sortedMarkets().find((m) => m.marketId === marketId);
  if (market) return resolveMarketColDecimals(market);
  try {
    return getTxMarketConfig(marketId).colDecimals;
  } catch {
    return 9;
  }
}

function marketLoanDecimals(marketId: number): number {
  const market = sortedMarkets().find((m) => m.marketId === marketId);
  if (market) return resolveMarketLoanDecimals(market);
  try {
    return getTxMarketConfig(marketId).loanDecimals;
  } catch {
    return 9;
  }
}

function marketSymbolForId(marketId: number, side: 'col' | 'loan'): string {
  const market = sortedMarkets().find((m) => m.marketId === marketId);
  if (market) return side === 'col' ? market.colSymbol : market.loanSymbol;
  try {
    const cfg = getTxMarketConfig(marketId);
    return side === 'col' ? cfg.colSymbol : cfg.loanSymbol;
  } catch {
    return side === 'col' ? 'COLLATERAL' : 'LOAN';
  }
}

function marketHfTargetWadFor(marketId: number): bigint | null {
  try {
    return getTxMarketConfig(marketId).hfTargetWad;
  } catch {
    return null;
  }
}

function safeDefaultPoolAddressRaw(marketId: number): string {
  if (!Number.isInteger(marketId) || marketId < 0 || marketId > 2) return '';
  try {
    return getDefaultPoolAddress(marketId).toRawString();
  } catch {
    return '';
  }
}

function safeDefaultUserPositionAddressRaw(marketId: number): string {
  if (!Number.isInteger(marketId) || marketId < 0 || marketId > 2) return '';
  try {
    return getDefaultUserPositionAddress(marketId).toRawString();
  } catch {
    return '';
  }
}

function isNativeGramMarketSymbol(symbol: unknown): boolean {
  const normalized = typeof symbol === 'string' ? symbol.trim().toUpperCase() : '';
  return normalized === 'TON' || normalized === 'GRAM';
}

function actionAsset(action: TxAction, isCol: boolean): 'col' | 'loan' {
  if (action === 'deposit_col' || action === 'withdraw_col') return 'col';
  if (action === 'emergency_exit') return isCol ? 'col' : 'loan';
  return 'loan';
}

function actionDecimals(market: MarketTelemetry): number {
  return actionDecimalsFor(market, state.action, state.exitIsCol);
}

function actionSymbol(market: MarketTelemetry): string {
  return actionSymbolFor(market, state.action, state.exitIsCol);
}

interface UiSnapshot {
  pool: SimPoolState;
  position: SimPositionState;
  prices: SimPrices;
  record: UserPositionRecord | null;
  /** Indexer/on-chain authoritative healthFactorWad when present. */
  authoritativeHfWad: bigint | null;
  /** Identifies simulator inputs as a preview when indexer prices are absent. */
  simulatorPreview: boolean;
}

function parseShareString(raw: string | undefined): bigint | null {
  if (raw === undefined) return null;
  if (!/^[0-9]+$/.test(raw) || raw.length > 80) return null;
  try {
    return BigInt(raw);
  } catch {
    return null;
  }
}

function buildUiSnapshot(market: MarketTelemetry): UiSnapshot {
  const colDecimals = resolveMarketColDecimals(market);
  const loanDecimals = resolveMarketLoanDecimals(market);
  const metrics = currentMetrics(market);
  const record = currentPositionRecord();
  const sTotal = safeBigIntString(market.sTotal);
  const bTotal = safeBigIntString(market.bTotal);
  const sShares =
    parseShareString(market.sShares) ??
    (sTotal > 0n ? convertAssetsToShares(sTotal, 0n, 0n) : 0n);
  const bShares =
    parseShareString(market.bShares) ??
    (bTotal > 0n ? convertAssetsToShares(bTotal, 0n, 0n) : 0n);
  const parsedCTotal = parseShareString(market.cTotal);
  const cTotal =
    parsedCTotal !== null && parsedCTotal > 0n
      ? parsedCTotal
      : sTotal > 0n
        ? sTotal
        : convertAssetsToShares(10n ** BigInt(colDecimals), 0n, 0n);
  const cShares =
    parseShareString(market.cShares) ??
    (cTotal > 0n ? convertAssetsToShares(cTotal, 0n, 0n) : 0n);
  const pool: SimPoolState = {
    marketId: market.marketId,
    cTotal,
    cShares,
    bTotal,
    bShares,
    sTotal,
    sShares,
  };
  const colUnits = record ? parseIndexedUnits(record.colAmount, colDecimals) : 0n;
  const pendingColUnits = record
    ? parseIndexedUnits(record.pendingWdCol, colDecimals)
    : 0n;
  const supUnits = record ? parseIndexedUnits(record.supAmount, loanDecimals) : 0n;
  const pendingSupUnits = record
    ? parseIndexedUnits(record.pendingWdSup, loanDecimals)
    : 0n;
  const debtUnits = record ? parseIndexedUnits(record.debtAmount, loanDecimals) : 0n;
  // Prefer the indexer's real share counts (AUD2-L5); fall back to synthetic
  // 1e6 share scaling only for demo fixtures / older indexers without fields.
  const position: SimPositionState = {
    marketId: market.marketId,
    colShares:
      parseShareString(record?.colShares) ??
      convertAssetsToShares(colUnits, pool.cTotal, pool.cShares),
    supShares:
      parseShareString(record?.supplyShares) ??
      convertAssetsToShares(supUnits, pool.sTotal ?? 0n, pool.sShares ?? 0n),
    debtShares:
      parseShareString(record?.debtShares) ??
      convertAssetsToShares(debtUnits, pool.bTotal, pool.bShares),
    pendingWdCol:
      parseShareString(record?.pendingWdCol) ??
      convertAssetsToShares(pendingColUnits, pool.cTotal, pool.cShares),
    pendingWdSup:
      parseShareString(record?.pendingWdSup) ??
      convertAssetsToShares(pendingSupUnits, pool.sTotal ?? 0n, pool.sShares ?? 0n),
  };
  const prices: SimPrices = {
    colPriceWad: usdToWad(metrics.oracleColPriceUsd),
    loanPriceWad: usdToWad(metrics.oracleLoanPriceUsd),
  };
  const authoritativeHfWad = parseShareString(record?.healthFactorWad);
  return {
    pool,
    position,
    prices,
    record,
    authoritativeHfWad,
    simulatorPreview: market.oraclePriceUsd === undefined,
  };
}

function simulateForState(
  market: MarketTelemetry,
  snapshot: UiSnapshot
): { result: HfSimulationResult | null; actionError: string | null; actionApplied: string | null } {
  const decimals = actionDecimals(market);
  const symbol = actionSymbol(market);
  const amount = parseDecimalUnits(state.amountInput, decimals);
  let action: HfSimAction = { type: 'none' };
  let actionApplied: string | null = null;
  let actionError: string | null = null;
  const priceDropPct = Math.max(0, Math.min(100, state.priceDropPct));

  if (amount !== null && amount > 0n) {
    if (state.action === 'borrow') {
      action = { type: 'borrow', amount };
      actionApplied = `Borrow ${formatUnitsCompact(amount, decimals)} ${symbol}`;
    } else if (state.action === 'repay') {
      action = { type: 'repay', amount };
      actionApplied = `Repay ${formatUnitsCompact(amount, decimals)} ${symbol}`;
    } else if (state.action === 'deposit_col') {
      action = { type: 'deposit_col', amount };
      actionApplied = `Deposit ${formatUnitsCompact(amount, decimals)} ${symbol}`;
    } else if (state.action === 'withdraw_col') {
      const shares = convertAssetsToShares(amount, snapshot.pool.cTotal, snapshot.pool.cShares);
      action = { type: 'withdraw_col', shares };
      actionApplied = `Withdraw ${formatUnitsCompact(amount, decimals)} ${symbol}`;
    } else if (state.action === 'withdraw_sup') {
      const shares =
        snapshot.pool.sTotal !== undefined && snapshot.pool.sShares !== undefined
          ? convertAssetsToShares(amount, snapshot.pool.sTotal, snapshot.pool.sShares)
          : convertAssetsToShares(amount, snapshot.pool.cTotal, snapshot.pool.cShares);
      action = { type: 'withdraw_sup', shares };
      actionApplied = `Withdraw supply ${formatUnitsCompact(amount, decimals)} ${symbol}`;
    } else if (state.action === 'emergency_exit') {
      const totals = resolveMarketShareTotals(market, state.exitIsCol);
      const shares = convertAssetsToShares(amount, totals.totalAssets, totals.totalShares);
      action = { type: 'emergency_exit', isCol: state.exitIsCol, shares };
      actionApplied = `Emergency exit ${formatUnitsCompact(amount, decimals)} ${symbol}`;
    }
  }

  try {
    const result = simulateHealthFactor({
      marketId: market.marketId,
      pool: snapshot.pool,
      position: snapshot.position,
      prices: snapshot.prices,
      action,
      priceDropPct,
    });
    return { result, actionError, actionApplied };
  } catch (err) {
    actionError = errorMessage(err, 'action simulation unavailable');
    try {
      const fallback = simulateHealthFactor({
        marketId: market.marketId,
        pool: snapshot.pool,
        position: snapshot.position,
        prices: snapshot.prices,
        action: { type: 'none' },
        priceDropPct,
      });
      return { result: fallback, actionError, actionApplied: null };
    } catch {
      return { result: null, actionError, actionApplied: null };
    }
  }
}

function hfClassFromWad(hfWad: bigint, hfTargetWad: bigint | null): string {
  if (hfWad >= HF_INFINITY_WAD / 2n) return 'ok';
  if (hfWad < WAD) return 'danger';
  if (hfTargetWad === null) return '';
  if (hfWad < hfTargetWad) return 'warn';
  return 'ok';
}

function hfClassFromNumber(hf: number, hfTarget: number): string {
  if (!Number.isFinite(hf)) return 'ok';
  if (hf < 1) return 'danger';
  if (hf < hfTarget) return 'warn';
  return 'ok';
}

// ---------------------------------------------------------------------------
// Transaction build + WASM signing actions
// ---------------------------------------------------------------------------

interface BuildParamsResult {
  params?: Parameters<typeof buildTransaction>[0];
  error?: string;
}

function previewLeafIdx(): number {
  const ks = state.unlockedKeystore;
  if (ks) {
    const capacity = ks.public.slot_capacity;
    const slotInfo = ks.public.slots[state.selectedSlot];
    const next = slotInfo ? slotInfo.next_leaf : 0;
    return state.selectedSlot * capacity + Math.min(next, capacity - 1);
  }
  try {
    return leafTracker.getNextLeafIndex(state.selectedSlot);
  } catch {
    return 0;
  }
}

function invalidateDraft(): void {
  state.built = null;
  state.buildError = null;
  state.signError = null;
  state.lastTxSent = false;
  state.pendingTradeTx = null;
  refreshOutputPanel();
}

function refreshOutputPanel(): void {
  const host = document.getElementById('output-panel-body');
  if (!host) return;
  host.replaceChildren(buildOutputBody());
}

function refreshSimulatorReadout(): void {
  const host = document.getElementById('sim-readout');
  if (!host) return;
  const market = currentMarket();
  if (!market) {
    host.replaceChildren();
    return;
  }
  host.replaceChildren(buildSimulatorReadout(market, buildUiSnapshot(market)));
}

interface LandingDraftSnapshot {
  marketId: number;
  action: TxAction;
  amountInput: string;
  recipientInput: string;
  guardInput: string;
  exitIsCol: boolean;
  claimIsCol: boolean;
  oneClickDepositCol: boolean;
  ownerRaw: string | null;
}

function currentLandingOwnerRaw(): string | null {
  return walletAdapter.address?.raw ?? (state.mode === 'demo' ? DEMO_ADDRESS.raw : null);
}

function captureLandingDraftSnapshot(): LandingDraftSnapshot {
  return {
    marketId: state.selectedMarketId,
    action: state.action,
    amountInput: state.amountInput,
    recipientInput: state.recipientInput,
    guardInput: state.guardInput,
    exitIsCol: state.exitIsCol,
    claimIsCol: state.claimIsCol,
    oneClickDepositCol: state.oneClickDepositCol,
    ownerRaw: currentLandingOwnerRaw(),
  };
}

function landingDraftMatches(snapshot: LandingDraftSnapshot): boolean {
  return (
    state.selectedMarketId === snapshot.marketId &&
    state.action === snapshot.action &&
    state.amountInput === snapshot.amountInput &&
    state.recipientInput === snapshot.recipientInput &&
    state.guardInput === snapshot.guardInput &&
    state.exitIsCol === snapshot.exitIsCol &&
    state.claimIsCol === snapshot.claimIsCol &&
    state.oneClickDepositCol === snapshot.oneClickDepositCol &&
    currentLandingOwnerRaw() === snapshot.ownerRaw
  );
}

function abortLandingStaleDraft(): void {
  state.built = null;
  const message = ui(
    'Черновик транзакции изменился во время проверки — действие отменено. Повторите сборку.',
    'Transaction draft changed during verification — action aborted. Please rebuild.'
  );
  state.buildError = message;
  state.signError = message;
}

function isLandingDefaultTestWalletAddress(address: string | null | undefined): boolean {
  if (!address) return false;
  try {
    const expected = canonicalizeTonAddress(DEFAULT_TEST_WALLET_ADDRESS).raw.toLowerCase();
    return canonicalizeTonAddress(address).raw.toLowerCase() === expected;
  } catch {
    return address.trim().toLowerCase() === DEFAULT_TEST_WALLET_ADDRESS.trim().toLowerCase();
  }
}

async function refreshLandingWalletBalances(forceRefresh = false): Promise<void> {
  const watched = walletAdapter.address;
  const client = state.client;
  const generation = walletGeneration;
  if (!watched) {
    state.walletBalances = null;
    return;
  }
  if (isLandingDefaultTestWalletAddress(watched.raw)) {
    state.walletBalances = null;
    return;
  }
  try {
    const network = state.mode === 'testnet' ? 'testnet' : 'mainnet';
    const masters = resolveWalletJettonMasters(state.marketsResp?.markets);
    const balances = await fetchWalletTokenBalances(watched.raw, {
      network,
      indexerBaseUrl: client?.baseUrl ?? null,
      usdtMaster: masters.usdtMaster,
      tstonMaster: masters.tstonMaster,
      ...(masters.stonMaster ? { stonMaster: masters.stonMaster } : {}),
      ...(forceRefresh ? { forceRefresh: true } : {}),
    });
    if (
      state.client === client &&
      generation === walletGeneration &&
      walletAdapter.address?.raw === watched.raw
    ) {
      state.walletBalances = balances;
    }
  } catch {
    // Keep last-known balances; guards fail closed on stale/missing prices.
  }
}

async function handleBuild(): Promise<void> {
  if (state.busy) return;
  const buildMarketCheck = currentMarket();
  if (buildMarketCheck && isPendingTradeTxDuplicateFor(buildMarketCheck)) {
    return;
  }
  const lastSentBeforeBuild = state.lastTxSent;
  const snapshot = captureLandingDraftSnapshot();
  state.busy = ui('Сборка payload…', 'Building payload…');
  try {
    state.signError = null;
    state.buildError = null;
    state.lastTxSent = false;
    const market = currentMarket();
    if (!market) {
      state.buildError = ui('Рынок не выбран.', 'No market selected.');
      return;
    }
    if (
      state.mode !== 'demo' &&
      isPlaceholderAddress(
        resolveSelectedPoolAddress(market.marketId) ?? state.poolAddressInput.trim()
      )
    ) {
      state.built = null;
      state.buildError = livePlaceholderErrorMessage();
      return;
    }
    const owner = snapshot.ownerRaw;
    const recipientRaw = snapshot.recipientInput.trim();
    const actors: string[] = [];
    if (owner) actors.push(owner);
    if (recipientRaw) actors.push(recipientRaw);
    else if (owner) actors.push(owner);
    // Re-check KYT before building any payload (blocked/unavailable refuses build).
    const gate = await runKytScreenedAction(
      actors,
      ui('сборка транзакции', 'transaction build'),
      async () => {
        if (!landingDraftMatches(snapshot)) return;
        if (walletAdapter.address && !state.account) await fetchAccount();
        if (!landingDraftMatches(snapshot)) return;
        if (state.mode !== 'demo' && walletAdapter.address) {
          await refreshLandingWalletBalances();
          if (!landingDraftMatches(snapshot)) return;
        }
        if (legacyWalletChainMismatch()) {
          state.built = null;
          state.buildError = ui(
            'Кошелёк подключён к другой сети TON — переключите сеть в кошельке или в настройках',
            'Wallet is connected to a different TON network — switch networks in your wallet or settings'
          );
          return;
        }
        const placeholderErr = landingLivePlaceholderInputRefusal(market, state.action);
        if (placeholderErr) {
          state.built = null;
          state.buildError = placeholderErr;
          return;
        }
        const guard = evaluateUnsafeActionGuard(landingGuardContext(), market);
        if (guard) {
          state.built = null;
          state.buildError = guard.message;
          return;
        }
        const balanceCheck = checkAmountAgainstAvailableBalance(landingGuardContext(), market);
        if (balanceCheck.insufficient) {
          state.built = null;
          state.buildError = balanceCheck.message;
          return;
        }
        const opId =
          state.built && !state.built.signed && !lastSentBeforeBuild
            ? state.built.opId
            : nextOpId();
        const validUntil = Math.floor(Date.now() / 1000) + 600;
        const prepared = await makeBuildParams({
          market,
          opId,
          leafIdx: previewLeafIdx(),
          validUntil,
          preview: true,
        });
        if (!landingDraftMatches(snapshot)) return;
        if (!prepared.params || prepared.error) {
          state.buildError =
            prepared.error ?? ui('Некорректные параметры сборки', 'Invalid build parameters');
          state.built = null;
          return;
        }
        try {
          const builtCandidate = buildTransaction(prepared.params);
          const builtPlaceholderErr = builtLivePlaceholderRefusal(builtCandidate);
          if (builtPlaceholderErr) {
            state.built = null;
            state.buildError = builtPlaceholderErr;
            return;
          }
          state.built = builtCandidate;
          state.buildError = null;
          state.openPanels.add('output');
        } catch (err) {
          state.built = null;
          state.buildError = errorMessage(
            err,
            ui('Не удалось собрать payload транзакции', 'Failed to build transaction payload')
          );
        }
      }
    );
    if (!landingDraftMatches(snapshot)) {
      abortLandingStaleDraft();
    } else if (!gate.allowed) {
      state.built = null;
      state.buildError =
        gate.error ??
        ui('KYT-скрининг отклонил сборку транзакции', 'KYT screening refused transaction build');
    }
    if (state.buildError) showToast(t('toast_error'));
    else if (state.built) showToast(t('toast_payload_built'));
  } finally {
    state.busy = null;
    render();
  }
}

async function handleSignAndBuild(): Promise<void> {
  if (state.busy) return;
  const pendingMarketForSign = currentMarket();
  if (pendingMarketForSign && isPendingTradeTxDuplicateFor(pendingMarketForSign)) {
    return;
  }
  if (state.built?.signed === true) {
    state.signError = ui(
      'Эта транзакция уже подписана. Сбросьте черновик или измените параметры перед новой подписью.',
      'This transaction is already signed. Reset the draft or change parameters before signing again.'
    );
    render();
    return;
  }
  if (legacyWalletChainMismatch()) {
    state.signError = ui(
      'Кошелёк подключён к другой сети TON — переключите сеть в кошельке или в настройках',
      'Wallet is connected to a different TON network — switch networks in your wallet or settings'
    );
    render();
    return;
  }
  const draftSnapshot = captureLandingDraftSnapshot();
  state.busy = ui('Проверка KYT…', 'Screening KYT…');
  try {
    state.signError = null;
    state.buildError = null;
    state.lastTxSent = false;
    const keystore = state.unlockedKeystore;
    const passphrase: PqPassphraseInput | null =
      state.unlockedPassphraseKey ?? (state.unlockedPassphrase || null);
    if (!keystore || !passphrase) {
      state.signError = ui(
        'Разблокируйте или создайте Tinta PQ Keystore v1 перед подписью PQ.',
        'Unlock or create a Tinta PQ Keystore v1 before PQ signing.'
      );
      return;
    }
    if (keystoreVault && !keystoreVault.isBackupConfirmed(keystore)) {
      state.signError = ui(
        'Сначала сохраните резервную копию Quantum Key и подтвердите её — подпись заблокирована до подтверждения.',
        'Back up your Quantum Key recovery kit and confirm it before signing.'
      );
      return;
    }
    const market = currentMarket();
    if (!market) {
      state.signError = ui('Рынок не выбран.', 'No market selected.');
      return;
    }
    let slot = state.selectedSlot;
    const owner = draftSnapshot.ownerRaw;
    const recipientRaw = draftSnapshot.recipientInput.trim();
    const actors: string[] = [];
    if (owner) actors.push(owner);
    if (recipientRaw) actors.push(recipientRaw);
    else if (owner) actors.push(owner);

    // CRITICAL: KYT screening, oracle proof fetch, guard/cap pre-validation and
    // UserPosition resolution all run BEFORE any vault WOTS+C signing call; a
    // blocked/unavailable/invalid action never reserves a one-time leaf.
    const gate = await runKytScreenedAction(actors, ui('подпись PQ', 'PQ signing'), async () => {
      if (!landingDraftMatches(draftSnapshot)) return;
      if (state.built?.signed === true) return;
      if (walletAdapter.address && !state.account) await fetchAccount();
      if (!landingDraftMatches(draftSnapshot)) return;
      if (legacyWalletChainMismatch()) {
        state.built = null;
        state.buildError = ui(
          'Кошелёк подключён к другой сети TON — переключите сеть в кошельке или в настройках',
          'Wallet is connected to a different TON network — switch networks in your wallet or settings'
        );
        state.signError = state.buildError;
        return;
      }
      if (
        state.mode !== 'demo' &&
        isPlaceholderAddress(
          resolveSelectedPoolAddress(market.marketId) ?? state.poolAddressInput.trim()
        )
      ) {
        state.built = null;
        state.buildError = livePlaceholderErrorMessage();
        state.signError = livePlaceholderErrorMessage();
        return;
      }
      const placeholderErr = landingLivePlaceholderInputRefusal(market, state.action);
      if (placeholderErr) {
        state.built = null;
        state.buildError = placeholderErr;
        state.signError = placeholderErr;
        return;
      }
      if (state.mode !== 'demo' && walletAdapter.address) {
        await refreshLandingWalletBalances();
        if (!landingDraftMatches(draftSnapshot)) return;
      }
      const healthGuard = evaluateUnsafeActionGuard(landingGuardContext(), market);
      if (healthGuard) {
        state.built = null;
        state.buildError = healthGuard.message;
        state.signError = healthGuard.message;
        return;
      }
      const balanceCheck = checkAmountAgainstAvailableBalance(landingGuardContext(), market);
      if (balanceCheck.insufficient) {
        state.built = null;
        state.buildError = balanceCheck.message;
        state.signError = balanceCheck.message;
        return;
      }
      const keyVault = keystoreVault;
      let workingKeystore = keystore;
      if (state.mode !== 'demo') {
        if (!keyVault) {
          const vaultErr = ui(
            'Хранилище ключей недоступно — невозможно сверить PQ-слоты с цепочкой.',
            'Persistent keystore vault is unavailable — cannot reconcile PQ slots with the chain.'
          );
          state.built = null;
          state.buildError = vaultErr;
          state.signError = vaultErr;
          return;
        }
        try {
          const reconciled = await reconcileKeystoreForOnchainPosition({
            vault: keyVault,
            expectedKeystore: workingKeystore,
            passphrase,
            mode: state.mode,
            network: currentNetworkId() === -3 ? 'testnet' : 'mainnet',
            positionAddress:
              resolveActiveUserPositionAddress(market.marketId) ??
              state.userPositionAddressInput.trim(),
            indexerBaseUrl: state.client?.baseUrl ?? null,
          });
          if (!reconciled.onchain.initialized) {
            // The live UserPosition is not PQ-initialized: signing would burn
            // the first WOTS+C leaf. Fail closed with the activation prompt
            // before assigning the keystore, reserving a slot or burning a leaf.
            const posInitGate = evaluatePosInitRequirement(landingGuardContext(), market);
            const posInitMsg = posInitRequiredMessage(landingGuardContext(), posInitGate);
            state.built = null;
            state.buildError = posInitMsg;
            state.signError = posInitMsg;
            return;
          }
          workingKeystore = reconciled.keystore;
          if (reconciled.updated) {
            state.unlockedKeystore = reconciled.keystore;
            syncLeafTrackerFromKeystore(reconciled.keystore);
          }
        } catch (err) {
          const msg = ui(
            `Не удалось сверить PQ-слоты с ончейн-состоянием: ${errorMessage(err, 'неизвестная ошибка')}`,
            `Failed to reconcile PQ slots with on-chain state: ${errorMessage(err, 'unknown error')}`
          );
          state.built = null;
          state.buildError = msg;
          state.signError = msg;
          return;
        }
      }
      if (!landingDraftMatches(draftSnapshot)) return;
      const slotResolution = resolveAvailableSigningSlot(workingKeystore, slot);
      if (!slotResolution) {
        const slotErr = ui(
          'Все слоты устройства исчерпаны; замените ключ или выберите другой слот.',
          'All device slots are exhausted; rotate or choose another slot.'
        );
        state.built = null;
        state.buildError = slotErr;
        state.signError = slotErr;
        return;
      }
      if (slotResolution.rolledOver) {
        slot = slotResolution.slot;
        state.selectedSlot = slot;
        saveSelectedPqSlot(persistentStorage, slot);
      }
      const height = workingKeystore.public.height;
      const capacity = 1 << (height - 2);
      const slotInfo = workingKeystore.public.slots[slot];
      if (!slotInfo || slotInfo.next_leaf >= capacity) {
        const slotErr = ui(
          `Слот устройства ${slot} исчерпан; замените ключ или выберите другой слот.`,
          `Device slot ${slot} is exhausted; rotate or choose another slot.`
        );
        state.built = null;
        state.buildError = slotErr;
        state.signError = slotErr;
        return;
      }
      const leafIdx = slot * capacity + slotInfo.next_leaf;
      const validUntil = Math.floor(Date.now() / 1000) + 600;
      const opId = state.built && !state.built.signed ? state.built.opId : nextOpId();
      const prepared = await makeBuildParams({
        market,
        opId,
        leafIdx,
        validUntil,
        preview: true,
      });
      if (!landingDraftMatches(draftSnapshot)) return;
      if (!prepared.params || prepared.error) {
        state.buildError =
          prepared.error ?? ui('Некорректные параметры сборки', 'Invalid build parameters');
        state.signError = prepared.error ?? null;
        state.built = null;
        return;
      }
      // Final pre-sign validation gate: guarantees proof/cap/pause/placeholder
      // refusals happen BEFORE signWithAegisPqKeystoreFromVault consumes a leaf.
      const signHasDebt = positionHasDebt(
        resolveActivePositionRecord(market.marketId),
        marketLoanDecimals(market.marketId)
      );
      const signNowSec = Math.floor(Date.now() / 1000);
      const signPriceDependent =
        state.action === 'borrow' ||
        (state.action === 'withdraw_col' && signHasDebt);
      let signPriceGuard: ReturnType<typeof resolveGuardMarketPricesUsd> | null = null;
      if (signPriceDependent) {
        try {
          signPriceGuard = resolveGuardMarketPricesUsd(
            landingGuardContext(),
            market,
            prepared.proof ?? null,
            signNowSec
          );
        } catch {
          signPriceGuard = null;
        }
      }
      const preSignRefusal = validateActionPreSign({
        marketId: market.marketId,
        action: state.action,
        amount: prepared.params.amount ?? 0n,
        owner,
        userPositionAddress: prepared.params.userPositionAddress,
        oracleDualProof: prepared.proof?.dualProofCell ?? null,
        requiresOracleProof: prepared.proof !== null,
        hasDebt: signHasDebt,
        validUntil,
        leafIdx,
        liveMode: state.mode !== 'demo',
        nowSec: signNowSec,
        exitIsCol: state.exitIsCol,
        pricesFresh: signPriceDependent ? Boolean(signPriceGuard?.prices) : true,
        priceGuardError: signPriceDependent
          ? signPriceGuard?.error ?? 'Price guard unavailable'
          : null,
        market,
      });
      if (preSignRefusal) {
        state.signError = preSignRefusal;
        state.buildError = preSignRefusal;
        state.built = null;
        return;
      }
      if (!actionRequiresPqSignature(state.action)) {
        try {
          const built = buildTransaction({ ...prepared.params, preview: false });
          const builtPlaceholderErr = builtLivePlaceholderRefusal(built);
          if (builtPlaceholderErr) {
            state.built = null;
            state.buildError = builtPlaceholderErr;
            state.signError = builtPlaceholderErr;
            return;
          }
          state.built = built;
          state.buildError = null;
          state.openPanels.add('output');
          state.signError = ui(
            'Это действие авторизуется напрямую (подпись WOTS не требуется). Используйте «Отправить через TON Connect», либо выберите «Занять», «Вывести» или «Экстренный выход» для подписи в WASM.',
            'This action is authorized directly (no WOTS signature required). Use TON Connect Send to broadcast it, or switch to Borrow, Withdraw, or Emergency Exit to exercise WASM signing.'
          );
        } catch (err) {
          state.buildError = errorMessage(
            err,
            ui('Не удалось собрать payload транзакции', 'Failed to build transaction payload')
          );
          state.built = null;
        }
        return;
      }
      let preview: BuiltTransaction;
      try {
        preview = buildTransaction({
          ...prepared.params,
          signatureHeight: workingKeystore.public.height,
        });
      } catch (err) {
        state.buildError = errorMessage(
          err,
          ui('Не удалось собрать payload транзакции', 'Failed to build transaction payload')
        );
        state.signError = state.buildError;
        state.built = null;
        return;
      }
      const previewPlaceholderErr = builtLivePlaceholderRefusal(preview);
      if (previewPlaceholderErr) {
        state.built = null;
        state.buildError = previewPlaceholderErr;
        state.signError = previewPlaceholderErr;
        return;
      }
      if (!preview.requiresPqSignature || !preview.pqMessage) {
        state.buildError = ui(
          'PQ-действие не сформировало PQ-сообщение.',
          'PQ action did not produce a PQ message.'
        );
        return;
      }
      const freshProofError = validateOracleProofFreshness(
        { state, tr: (_ru: string, en: string) => ui(_ru, en) } as unknown as TradeViewContext,
        market,
        prepared.proof ?? null,
        state.action,
        signHasDebt,
        signNowSec
      );
      if (freshProofError) {
        state.built = null;
        state.buildError = freshProofError;
        state.signError = freshProofError;
        return;
      }
      state.busy = ui(
        'Подпись WOTS+C-256-Fast в WASM (commit-before-sign)…',
        'Signing WOTS+C-256-Fast in WASM (commit-before-sign)…'
      );
      render();

      const contractAddr = hexToBytesStrict(preview.pqMessage.contractAddrHex, 'contractAddr', 32);
      const payloadHash = preview.pqMessage.payloadHash;
      const networkId = preview.pqMessage.networkId;
      const started = nowMs();
      try {
        if (!keyVault) {
          throw new Error(
            ui('Хранилище ключей недоступно.', 'Persistent keystore vault is unavailable')
          );
        }
        // Cross-tab Web Lock + vault CAS + commit-before-sign live in
        // `signWithAegisPqKeystoreFromVault`; the callback below persists the
        // updated keystore (fresh salt/IV + AAD) before WASM signing.
        const result = await signWithAegisPqKeystoreFromVault({
          vault: keyVault,
          expectedKeystore: workingKeystore,
          passphrase,
          slot,
          validUntil,
          message: {
            workchain: 0,
            contractAddr,
            networkId,
            validUntil,
            payloadHash,
          },
          onKeystoreLocked: (current) => {
            adoptVaultKeystoreIfSessionMatches(
              state,
              current,
              syncLeafTrackerFromKeystore
            );
          },
          commit: async (updated) => {
            keyVault.saveKeystore(updated);
          },
        });
        const signedAt = nowMs();
        const verified = await verifyAegisPqSignature({
          keystore: result.keystore,
          msgHash: result.msgHash,
          leafIdx: result.reservation.leafIdx,
          signature: result.signature,
        });
        const finishedAt = nowMs();
        if (!verified) {
          const verifyErr = new Error('WASM signature self-verification failed') as Error & {
            committedKeystore?: AegisPqKeystoreV1;
          };
          verifyErr.committedKeystore = result.keystore;
          throw verifyErr;
        }
        state.unlockedKeystore = result.keystore;
        syncLeafTrackerFromKeystore(result.keystore);
        if (!landingDraftMatches(draftSnapshot)) {
          abortLandingStaleDraft();
          return;
        }
        const signedParams = {
          ...prepared.params,
          preview: false,
          signatureHeight: workingKeystore.public.height,
          signature: result.signature as WotsSignatureInput,
          leafIdx: result.reservation.leafIdx,
          validUntil,
        };
        const signedBuild = buildTransaction(signedParams);
        state.built = signedBuild;
        state.openPanels.add('output');
        const signatureHex = bytesToHexLowerLocal(result.signature.signature);
        const signaturePreview =
          signatureHex.length > 96
            ? `${signatureHex.slice(0, 96)}… (${result.signature.signature.length} bytes)`
            : signatureHex;
        const displayMarket = displayPairLabel(market.colSymbol, market.loanSymbol);
        state.lastSign = {
          leafIdx: result.reservation.leafIdx,
          slot: result.reservation.slot,
          slotOffset: result.reservation.slotOffset,
          counter: result.signature.counter,
          msgHashHex: bytesToHexLowerLocal(result.msgHash),
          payloadHashHex: preview.payloadHashHex,
          signatureHex,
          signaturePreview,
          signatureLength: result.signature.signature.length,
          verified,
          latencyMs: finishedAt - started,
          signMs: signedAt - started,
          verifyMs: finishedAt - signedAt,
          opId,
          actionLabel: signedBuild.actionLabel,
          marketName: displayMarket,
          bocHex: signedBuild.bocHex,
          bocBase64: signedBuild.bocBase64,
        };
        state.ksStatus = `Signed ${signedBuild.actionLabel} on ${displayMarket} at leaf ${result.reservation.leafIdx} (slot ${result.reservation.slot}, offset ${result.reservation.slotOffset}, counter ${result.signature.counter}); verified in WASM; slot state committed before signing.`;
        state.ksStatusKind = 'ok';
        state.signError = null;
        state.buildError = null;
        showToast(t('toast_signed_verified'));
      } catch (err) {
        const committed = extractCommittedKeystoreFromError(err);
        if (committed) {
          state.unlockedKeystore = committed;
          syncLeafTrackerFromKeystore(committed);
        } else if (err instanceof StaleKeystoreError && err.currentKeystore) {
          adoptVaultKeystoreIfSessionMatches(
            state,
            err.currentKeystore,
            syncLeafTrackerFromKeystore
          );
        }
        if (!landingDraftMatches(draftSnapshot)) {
          abortLandingStaleDraft();
          showToast(t('toast_error'));
          return;
        }
        state.signError = ui(
          `Ошибка подписи PQ: ${errorMessage(err, 'неизвестная ошибка')}`,
          `PQ signing failed: ${errorMessage(err, 'unknown error')}`
        );
        showToast(t('toast_error'));
      } finally {
        // Unconditionally reconcile with the encrypted vault: a post-commit error
        // (WASM init, grinding, self-verify false) must NEVER leave a stale
        // in-memory `next_leaf` that could reuse a consumed WOTS+C leaf.
        reconcileKeystoreFromVault();
      }
    });
    if (!landingDraftMatches(draftSnapshot)) {
      abortLandingStaleDraft();
      showToast(t('toast_error'));
    } else if (!gate.allowed) {
      state.built = null;
      state.signError =
        gate.error ?? ui('KYT-скрининг отклонил подпись PQ', 'KYT screening refused PQ signing');
      state.buildError = state.signError;
    }
  } finally {
    state.busy = null;
    render();
  }
}

async function handleClaimRefund(isCol: boolean): Promise<void> {
  if (state.busy) return;
  state.action = 'claim_refund';
  state.claimIsCol = isCol;
  state.built = null;
  state.buildError = null;
  state.signError = null;
  await handleBuild();
  if (state.built && walletAdapter.mode === 'tonconnect') {
    await handleTonConnectSend();
  }
  render();
}

function resolveTonConnectDestination(built: BuiltTransaction): { address: Address | null; error: string | null } {
  if (
    state.mode !== 'demo' &&
    built.destinationAddress &&
    isPlaceholderAddress(built.destinationAddress.toRawString())
  ) {
    return { address: null, error: livePlaceholderErrorMessage() };
  }
  if (isJettonAction(built.action)) {
    if (!built.userJettonWalletAddress) {
      return {
        address: null,
        error: ui(
          'Не задан userJettonWalletAddress — настройте метаданные jetton рынка (master/walletCode/layout) или укажите userJettonWalletAddress перед TON Connect Send; переводы jetton никогда не отправляются на контракт пула.',
          'userJettonWalletAddress is missing — configure market jetton metadata (master/walletCode/layout) or provide an explicit userJettonWalletAddress before TON Connect Send; jetton transfers must never be sent to the Pool contract.'
        ),
      };
    }
    if (
      state.mode !== 'demo' &&
      isPlaceholderAddress(built.userJettonWalletAddress.toRawString())
    ) {
      return { address: null, error: livePlaceholderErrorMessage() };
    }
    if (
      state.mode !== 'demo' &&
      built.poolAddress &&
      isPlaceholderAddress(built.poolAddress.toRawString())
    ) {
      return { address: null, error: livePlaceholderErrorMessage() };
    }
    return { address: built.userJettonWalletAddress, error: null };
  }
  if (isDirectPoolAction(built.action)) {
    if (!built.poolAddress) {
      return {
        address: null,
        error: ui(
          'Не указан адрес IsolatedPool для claim_refund.',
          'IsolatedPool address is missing for claim_refund.'
        ),
      };
    }
    if (
      state.mode !== 'demo' &&
      isPlaceholderAddress(built.poolAddress.toRawString())
    ) {
      return { address: null, error: livePlaceholderErrorMessage() };
    }
    return { address: built.poolAddress, error: null };
  }
  if (built.action === 'wton_wrap') {
    if (!built.wtonMasterAddress) {
      return {
        address: null,
        error: ui(
          'Не указан адрес wTON master для wton_wrap.',
          'wTON master address is missing for wton_wrap.'
        ),
      };
    }
    if (
      state.mode !== 'demo' &&
      isPlaceholderAddress(built.wtonMasterAddress.toRawString())
    ) {
      return { address: null, error: livePlaceholderErrorMessage() };
    }
    if (
      built.oneClickWtonSubOp !== null &&
      (!built.poolAddress ||
        (state.mode !== 'demo' &&
          isPlaceholderAddress(built.poolAddress.toRawString())))
    ) {
      return { address: null, error: livePlaceholderErrorMessage() };
    }
    if (
      state.mode !== 'demo' &&
      built.destinationAddress &&
      isPlaceholderAddress(built.destinationAddress.toRawString())
    ) {
      return { address: null, error: livePlaceholderErrorMessage() };
    }
    return { address: built.wtonMasterAddress, error: null };
  }
  if (!built.userPositionAddress) {
    return {
      address: null,
      error: ui(
        'Не указан адрес UserPosition для PQ-действия.',
        'UserPosition address is missing for PQ action.'
      ),
    };
  }
  if (
    state.mode !== 'demo' &&
    (isDeterministicUserPositionPlaceholder(built.userPositionAddress, built.marketId) ||
      isPlaceholderAddress(built.userPositionAddress.toRawString()))
  ) {
    return {
      address: null,
      error: ui(
        'Детерминированный placeholder UserPosition 0xb0… запрещён в Live Mode; загрузите реальный индексированный адрес UserPosition перед TON Connect Send.',
        'Deterministic UserPosition placeholder 0xb0… is forbidden in Live Mode; load the real indexed UserPosition address before TON Connect Send.'
      ),
    };
  }
  return { address: built.userPositionAddress, error: null };
}

async function handleTonConnectSend(): Promise<void> {
  if (state.busy) return;
  const pendingMarketForSend = currentMarket();
  if (pendingMarketForSend && isPendingTradeTxDuplicateFor(pendingMarketForSend)) {
    return;
  }
  const draftSnapshot = captureLandingDraftSnapshot();
  state.busy = ui('Отправка через TON Connect…', 'Sending via TON Connect…');
  try {
    state.signError = null;
    state.buildError = null;
    state.lastTxSent = false;
    const sendFn = walletAdapter.sendTransaction?.bind(walletAdapter);
    if (walletAdapter.mode !== 'tonconnect' || !sendFn) {
      state.signError = ui(
        'Подключите кошелёк перед отправкой через TON Connect.',
        'Connect a wallet before using TON Connect Send.'
      );
      return;
    }
    const owner = walletAdapter.address?.raw ?? null;
    if (!owner) {
      state.signError = ui(
        'Подключите кошелёк перед отправкой через TON Connect.',
        'Connect a wallet before using TON Connect Send.'
      );
      return;
    }
    const market = currentMarket();
    if (!market) {
      state.signError = ui('Рынок не выбран.', 'No market selected.');
      return;
    }
    const connectedChain = walletAdapter.connectedChain;
    if (
      isTonConnectChainMismatch({
        connectedChain,
        expectedNetworkId: currentNetworkId(),
      })
    ) {
      state.signError = ui(
        'Кошелёк подключён к другой сети TON — переключите сеть в кошельке или в настройках',
        'Wallet is connected to a different TON network — switch networks in your wallet or settings'
      );
      return;
    }
    const recipientRaw = state.recipientInput.trim() || owner;
    const actors = [owner, recipientRaw];
    // Re-check KYT before TON Connect Send; blocked/unavailable never signs or
    // submits the request to the wallet provider.
    const gate = await runKytScreenedAction(
      actors,
      'TON Connect Send',
      async () => {
        if (!landingDraftMatches(draftSnapshot)) return;
        if (!state.account) await fetchAccount();
        if (!landingDraftMatches(draftSnapshot)) return;
        if (state.mode !== 'demo' && walletAdapter.address) {
          await refreshLandingWalletBalances();
          if (!landingDraftMatches(draftSnapshot)) return;
        }
        const guard = evaluateUnsafeActionGuard(landingGuardContext(), market);
        if (guard) {
          state.built = null;
          state.signError = guard.message;
          return;
        }
        const balanceCheck = checkAmountAgainstAvailableBalance(landingGuardContext(), market);
        if (balanceCheck.insufficient) {
          state.built = null;
          state.signError = balanceCheck.message;
          return;
        }
        let built =
          state.built && (state.built.signed || !state.built.requiresPqSignature)
            ? state.built
            : null;
        if (built && built.owner.toRawString().toLowerCase() !== owner.toLowerCase()) {
          state.built = null;
          state.signError = ui(
            'Черновик собран для другого кошелька — пересоберите его перед отправкой.',
            'This draft was built for a different wallet — rebuild it before sending.'
          );
          return;
        }
        if (!built) {
          const opId = nextOpId();
          const validUntil = Math.floor(Date.now() / 1000) + 600;
          const prepared = await makeBuildParams({
            market,
            opId,
            leafIdx: previewLeafIdx(),
            validUntil,
            preview: true,
          });
          if (!landingDraftMatches(draftSnapshot)) return;
          if (!prepared.params || prepared.error) {
            state.signError =
              prepared.error ?? ui('Некорректные параметры отправки', 'Invalid send parameters');
            return;
          }
          try {
            const preview = buildTransaction(prepared.params);
            if (preview.requiresPqSignature && !preview.signed) {
              state.signError = ui(
                'Подпишите это PQ-действие ключом WOTS+C перед отправкой через TON Connect.',
                'Sign this PQ action with the WOTS+C keystore before TON Connect Send.'
              );
              return;
            }
            built = preview;
          } catch (err) {
            state.signError = errorMessage(
              err,
              ui('Не удалось собрать payload TON Connect', 'Failed to build TON Connect payload')
            );
            return;
          }
        }
        if (built.owner.toRawString().toLowerCase() !== owner.toLowerCase()) {
          state.built = null;
          state.signError = ui(
            'Черновик собран для другого кошелька — пересоберите его перед отправкой.',
            'This draft was built for a different wallet — rebuild it before sending.'
          );
          return;
        }
        if (isJettonAction(built.action) && !built.userJettonWalletAddress) {
          state.signError = ui(
            (state.mode !== 'demo' ? 'Live Mode: отправка через TON Connect отклонена: ' : '') +
              'не задан userJettonWalletAddress — настройте метаданные jetton рынка (master/walletCode/layout) или укажите userJettonWalletAddress; переводы jetton никогда не отправляются на контракт пула.',
            (state.mode !== 'demo' ? 'Live Mode TON Connect Send refused: ' : '') +
              'userJettonWalletAddress is missing — configure market jetton metadata (master/walletCode/layout) or provide an explicit userJettonWalletAddress; jetton transfers must never be sent to the Pool contract.'
          );
          return;
        }
        const builtPlaceholderErr = builtLivePlaceholderRefusal(built);
        if (builtPlaceholderErr) {
          state.signError = builtPlaceholderErr;
          return;
        }
        if (
          state.mode !== 'demo' &&
          ((built.poolAddress &&
            isPlaceholderAddress(built.poolAddress.toRawString())) ||
            (built.destinationAddress &&
              isPlaceholderAddress(built.destinationAddress.toRawString())) ||
            (built.action === 'wton_wrap' &&
              (!built.wtonMasterAddress ||
                isPlaceholderAddress(built.wtonMasterAddress.toRawString()))))
        ) {
          state.signError = livePlaceholderErrorMessage();
          return;
        }
        const dest = resolveTonConnectDestination(built);
        if (!dest.address) {
          state.signError =
            dest.error ??
            ui('Некорректный получатель для TON Connect Send.', 'Invalid TON Connect Send destination.');
          return;
        }
        const liveConnectedChain = walletAdapter.connectedChain;
        if (
          isTonConnectChainMismatch({
            connectedChain: liveConnectedChain,
            expectedNetworkId: currentNetworkId(),
          })
        ) {
          state.signError = ui(
            'Кошелёк подключён к другой сети TON — переключите сеть в кошельке или в настройках',
            'Wallet is connected to a different TON network — switch networks in your wallet or settings'
          );
          return;
        }
        if (!landingDraftMatches(draftSnapshot)) return;
        const liveOwner = walletAdapter.address?.raw ?? null;
        if (liveOwner !== owner || walletAdapter.mode !== 'tonconnect') {
          state.built = null;
          state.signError = ui(
            'Кошелёк изменился во время подготовки — пересоберите черновик и повторите отправку.',
            'Wallet changed during preparation — rebuild the draft and send again.'
          );
          return;
        }
        if (built.owner.toRawString().toLowerCase() !== owner.toLowerCase()) {
          state.built = null;
          state.signError = ui(
            'Черновик собран для другого кошелька — пересоберите его перед отправкой.',
            'This draft was built for a different wallet — rebuild it before sending.'
          );
          return;
        }
        if (state.mode !== 'demo') {
          const destPlaceholderErr = livePlaceholderRefusal([
            dest.address.toRawString(),
            built.poolAddress?.toRawString(),
            built.userPositionAddress?.toRawString(),
            built.userJettonWalletAddress?.toRawString(),
            built.wtonMasterAddress?.toRawString(),
          ]);
          if (destPlaceholderErr) {
            state.signError = destPlaceholderErr;
            return;
          }
        }
        const networkId = built.pqMessage?.networkId ?? currentNetworkId();
        const request = toTonConnectRequest({
          destination: dest.address.toRawString(),
          amountNano: built.attachedTonNano,
          payloadBase64: built.bocBase64,
          network: String(networkId),
        });
        // Bind pending/last-sent metadata to the draft that produced the
        // submitted request, not a mid-confirmation input edit.
        const sentAmountInput = draftSnapshot.amountInput;
        const sentExitIsCol = draftSnapshot.exitIsCol;
        try {
          await sendFn(request);
          const sentAction = built.action;
          const sentAmountLabel = `${sentAmountInput} ${actionSymbolFor(
            market,
            sentAction,
            built.isCol ?? sentExitIsCol
          )}`;
          state.pendingTradeTx = {
            marketId: market.marketId,
            action: sentAction,
            amountInput: sentAmountInput,
            amountLabel: sentAmountLabel,
            sentAtMs: Date.now(),
            explorerUrl: null,
          };
          state.lastTxSent = true;
          state.built = null;
          state.buildError = null;
          state.walletNotice = ui(
            `TON Connect Send отправлен (${built.actionLabel}, рынок #${built.marketId}, сеть ${networkId}).`,
            `TON Connect Send submitted (${built.actionLabel}, market #${built.marketId}, network ${networkId}).`
          );
          showToast(t('toast_tx_sent'));
        } catch (err) {
          state.signError = ui(
            `Ошибка TON Connect Send: ${errorMessage(err, 'неизвестная ошибка')}`,
            `TON Connect Send failed: ${errorMessage(err, 'unknown error')}`
          );
          showToast(t('toast_error'));
        }
      }
    );
    if (!landingDraftMatches(draftSnapshot)) {
      abortLandingStaleDraft();
    } else if (!gate.allowed) {
      state.signError =
        gate.error ??
        ui('KYT-скрининг отклонил отправку через TON Connect', 'KYT screening refused TON Connect Send');
      showToast(t('toast_error'));
    }
  } finally {
    state.busy = null;
    render();
  }
}

function bytesToHexLowerLocal(bytes: Uint8Array): string {
  let out = '';
  for (let i = 0; i < bytes.length; i++) out += bytes[i].toString(16).padStart(2, '0');
  return out;
}

// ---------------------------------------------------------------------------
// Rendering: Optical Liquid Glass + Swiss Bento UI (RU default / EN toggle)
// ---------------------------------------------------------------------------

const I18N: Record<UiLang, Record<string, string>> = {
  ru: {
    nav_markets: 'Рынки',
    nav_terminal: 'Операции',
    nav_vault: 'Ключи',
    nav_security: 'Защита',
    nav_cta: 'Открыть приложение',
    nav_cta_app: 'Открыть приложение',
    nav_products: 'Продукты',
    nav_yield: 'Доходность',
    nav_developers: 'Разработчикам',
    nav_wallet_connect: 'Подключить кошелёк',
    nav_popover_title: 'НАСТРОЙКИ ИНДЕКСЕРА',
    nav_popover_mode: 'РЕЖИМ ИНДЕКСЕРА',
    nav_popover_kyt: 'KYT СТАТУС',
    nav_popover_wallet: 'КОШЕЛЁК',
    nav_popover_wallet_manage: 'Открыть терминал',
    apply: 'Применить',
    toast_mode: 'РЕЖИМ',
    loading_indexer: 'Загрузка телеметрии индексера…',
    hero_eyebrow: 'TINTA · TON · ПОСТКВАНТ',
    hero_h1_1: 'ЛИКВИДНОСТЬ',
    hero_h1_2: 'НОВОГО',
    hero_h1_3: 'ПОКОЛЕНИЯ НА TON',
    hero_sub_1: 'Займы и доходность на TON без кастодиана.',
    hero_sub_2: 'Постквантовая подпись прямо в браузере.',
    hero_cta_terminal: 'Открыть терминал',
    hero_cta_github: 'GitHub',
    metric_tvl: 'TVL протокола',
    metric_borrowed: 'В ЗАЙМАХ',
    metric_markets: 'Рынков',
    metric_best_supply: 'Лучшая ставка вклада (APR)',
    hero_ticker_supply: 'Ставка вклада (APR)',
    hero_supply_apy: 'Ставка вклада (APR)',
    hero_diluted_note: 'APR с учётом разводнения при новой загрузке',
    hero_prices_loading: 'Загрузка котировок…',
    term_per_year: '/ год',
    copy: 'Копировать',
    home_modules_eyebrow: 'МОДУЛИ',
    home_modules_title: 'Три модуля, один протокол',
    home_modules_sub:
      'Изолированные рынки, кредитный терминал и постквантовая защита — в одном приложении.',
    module_num_markets: '01 // РЫНКИ',
    module_num_terminal: '02 // ТЕРМИНАЛ',
    module_num_vault: '03 // ПОСТКВАНТ',
    module_markets_title: 'Изолированные рынки',
    module_markets_body:
      'GRAM/USDT, tsTON/USDT и tsTON/GRAM с независимыми пулами, лимитами и адаптивной кривой ставок.',
    module_markets_cta: 'Открыть рынки',
    module_terminal_title: 'Кредитный терминал',
    module_terminal_body:
      'Внести, занять, погасить или выйти. Точный Health Factor и цена ликвидации до подписи.',
    module_terminal_cta: 'Открыть терминал',
    module_vault_title: 'Постквантовая защита',
    module_vault_body:
      'Подпись WOTS+C в браузере, шифрованный сейф ключей, KYT-скрининг и формально проверенное ядро.',
    module_vault_cta: 'Как это работает',
    yield_eyebrow: 'ДОХОДНОСТЬ',
    yield_title: 'Доходность по текущим ставкам',
    yield_sub:
      'Посчитайте доход по текущей загрузке пула и сразу перейдите в терминал с готовыми параметрами.',
    yield_bullet_1: 'Три изолированных рынка со своими LLTV и кривой ставок.',
    yield_bullet_2: 'Доходность считается по фактической загрузке пула; резерв пула учитывается в формуле.',
    yield_bullet_3: 'Переход в терминал с выбранным рынком и суммой в один клик.',
    api_eyebrow: 'API ЛИКВИДНОСТИ',
    api_title: 'Данные рынков в одном API',
    api_sub:
      'Открытые метрики пулов, позиций и оракулов. Каждый запрос и подпись проверяются до отправки.',
    api_stat_theorems: 'Lean 4 теорем',
    api_stat_pq: 'Постквантовая подпись',
    api_status_connecting: 'Подключение к API…',
    api_status_unavailable: 'API недоступен',
    api_preview_connecting: '// Подключение к API…',
    api_preview_unavailable: '// API недоступен',
    footer_product: 'Продукт',
    footer_security: 'Безопасность',
    footer_resources: 'Ресурсы',
    footer_kyt: 'KYT',
    footer_migration: 'Миграция V1→V2',
    footer_api: 'API',
    footer_docs: 'Документация',
    footer_about: 'О протоколе',
    footer_terms: 'Условия использования',
    footer_privacy: 'Политика конфиденциальности',
    footer_risk: 'Данные и симуляции не являются инвестиционной рекомендацией.',
    term_title: 'ДОХОДНОСТЬ',
    term_sub: 'Простая годовая доходность (APR) по загрузке пула',
    term_deposit: 'СУММА ДЕПОЗИТА',
    term_yearly: 'ДОХОД / ГОД',
    term_util: 'Утилизация пула',
    term_hf: 'HEALTH FACTOR (C1)',
    hero_supply_cta: 'ВНЕСТИ',
    hero_market_loading: 'Загрузка рынков…',
    markets_eyebrow: 'РЫНКИ TON',
    markets_title: 'Живые изолированные рынки',
    markets_sub:
      'Три изолированных рынка на TON Basechain: живые ставки, LLTV, утилизация и график кривой ставок.',
    markets_search: 'Поиск актива…',
    markets_empty: 'Нет рынков, удовлетворяющих фильтру.',
    markets_table_label: 'Три изолированных пула',
    filter_all: 'Все',
    filter_usdt: 'USDT',
    filter_ton: 'GRAM',
    filter_lst: 'LST',
    th_asset: 'Актив',
    th_supplied: 'Объём',
    th_supply_apy: 'Доходность (APR)',
    th_borrow_apy: 'Ставка займа (APR)',
    th_max_ltv: 'Макс. LTV',
    th_util: 'Загрузка',
    th_status: 'Статус',
    th_action: 'Действие',
    row_supply: 'Внести',
    fig01_eyebrow: 'СТАВКИ ПУЛА',
    fig01_title: 'Кривая ставок',
    fig01_kink: 'Излом',
    fig01_drag: 'Двигайте ползунок',
    fig01_util: 'УТИЛ.:',
    fig01_supply: 'ВКЛАД:',
    fig01_borrow: 'ЗАЁМ:',
    terminal_eyebrow: 'КРЕДИТНЫЙ ТЕРМИНАЛ',
    terminal_title: 'Кредитный терминал',
    terminal_sub:
      'Соберите payload, проверьте Health Factor и подпишите транзакцию в браузере.',
    builder_eyebrow: 'СДЕЛКА',
    builder_title: 'Новая операция',
    builder_keys_locked: 'Ключи не открыты',
    builder_keys_ready: 'Ключи активны',
    market_paused: 'Пауза',
    market_sunset: 'Sunset',
    risk_tab_risk: 'Риск и HF',
    risk_tab_position: 'Позиция и рефанды',
    fig03_card_eyebrow: 'ПОЗИЦИЯ',
    fig03_card_title: 'Позиция и риск',
    fig03_hf_label: 'HEALTH FACTOR (C1)',
    fig03_ltv: 'LTV',
    fig03_buf: 'БУФЕР',
    fig03_stress: 'Падение цены обеспечения',
    fig03_col: 'Залог',
    fig03_debt: 'Долг',
    fig03_deposit: 'Депозит',
    fig03_refund: 'Рефанд',
    fig03_claim_c: 'Забрать refundC',
    fig03_claim_l: 'Забрать refundL',
    fig03_no_market: 'Загрузите данные рынка для просмотра позиции и симулятора.',
    fig03_no_position: 'Нет загруженной позиции.',
    fig03_watch_hint:
      'Смотрите Basechain-адрес, чтобы загрузить позиции. Симулятор ниже всё равно работает с нулевой позицией.',
    fig03_no_position_for: 'Нет индексированной позиции для',
    wallet_demo_title: 'Тестовый кошелёк',
    wallet_watch_title: 'Кошелёк',
    wallet_mode_demo: 'Демо-режим',
    wallet_mode_watch: 'Режим наблюдения',
    wallet_watch_summary: 'Адрес наблюдения',
    wallet_kyt_clear: 'KYT пройден',
    wallet_kyt_blocked: 'KYT: отказ',
    wallet_kyt_unavailable: 'KYT: недоступен',
    wallet_kyt_pending: 'KYT: ожидает проверки',
    modal_more_actions: 'Ещё операции',
    modal_max: 'MAX',
    modal_apy: 'ПРОГНОЗ ДОХОДНОСТИ (APR)',
    modal_kyt: 'KYT',
    modal_no_wallet: 'Кошелёк не подключён',
    modal_wallet_input_ph: 'Вставьте Basechain-адрес (0:... или UQ.../EQ...)',
    modal_watch_btn: 'Смотреть',
    modal_disconnect: 'Отключить',
    modal_amount: 'Сумма',
    modal_amount_disabled_ph: 'Не требуется для claim_refund',
    modal_guard_borrow: 'Защита от проскальзывания (макс. доли долга)',
    modal_guard_share: 'Защита от проскальзывания (мин. сумма на выходе)',
    modal_guard_unused: 'Защита от проскальзывания (не используется)',
    modal_exit_asset: 'Актив Emergency Exit',
    modal_claim_asset: 'Актив claim_refund',
    modal_oneclick:
      'В один клик: обернуть wTON и внести в рынок 0 как обеспечение (SUBOP_DEPOSIT_COL)',
    modal_hint_share: 'Конвертируется в точные доли пула по живым итогам.',
    modal_hint_wrap: 'Нативная сумма GRAM для обёртки 1:1 в wTON (плюс запас на gas).',
    modal_advanced: 'Расширенные параметры',
    modal_output: 'Payload и BOC',
    modal_build: 'Собрать payload + BOC',
    modal_sign: 'Подписать и собрать',
    modal_send: 'Отправить через TON Connect',
    modal_reset: 'Сбросить черновик',
    modal_preview: 'ЖИВОЙ ПРОГНОЗ HF',
    modal_unlocked: 'Ключ разблокирован',
    modal_locked: 'Ключ заблокирован',
    modal_no_market: 'Нет выбранного рынка. Загрузите телеметрию рынков.',
    modal_recipient: 'Адрес получателя / onBehalf (необязательно — KYT-скрининг)',
    modal_recipient_hint:
      'Пусто = подключённый кошелёк. Отдельный получатель или onBehalf адрес проходит KYT-скрининг до сборки, подписи и отправки.',
    modal_pool: 'Адрес IsolatedPool (внести / залог / погасить / возврат)',
    modal_pool_hint: 'Пусто = активный пул из ProtocolRegistry / метаданных рынка.',
    modal_userpos: 'Адрес UserPosition (заём / вывод / выход)',
    modal_userpos_hint:
      'Пусто = автоматический выбор реального UserPosition из позиций кошелька (placeholder запрещён в Live Mode).',
    modal_userjetton: 'Адрес user jetton wallet (переопределение для TON Connect Send)',
    modal_userjetton_hint:
      'Пусто = выводится из метаданных jetton рынка; переводы идут на user jetton wallet, никогда в Pool-контракт.',
    modal_wton: 'Адрес wTON master (wton_wrap)',
    modal_wton_hint: 'Пусто = ProtocolRegistry.wtonMasterAddr; обязателен для TON → wTON wrap.',
    modal_slot: 'Устройство для подписи',
    output_empty:
      'Настройте действие и нажмите «Собрать payload + BOC» (или «Подписать и собрать» для PQ-действий), чтобы получить payload hash, breakdown и BOC.',
    output_raw: 'Сырые payload hash / BOC / PQ msg_hash и копирование',
    action_supply: 'Внести',
    action_deposit_col: 'Внести обеспечение',
    action_borrow: 'Занять',
    action_repay: 'Погасить',
    action_withdraw_col: 'Вывести обеспечение',
    action_withdraw_sup: 'Вывести поставку',
    action_emergency_exit: 'Экстренный выход',
    action_claim_refund: 'Забрать возврат',
    action_wton_wrap: 'Обернуть TON → wTON',
    toast_keystore_created: 'КЛЮЧ СОЗДАН ✓',
    toast_keystore_exported: 'КЛЮЧ ЭКСПОРТИРОВАН ✓',
    toast_keystore_unlocked: 'КЛЮЧ РАЗБЛОКИРОВАН ✓',
    toast_keystore_imported: 'КЛЮЧ ИМПОРТИРОВАН ✓',
    toast_keystore_locked: 'КЛЮЧ ЗАБЛОКИРОВАН',
    toast_leaf_reserved: 'ЛИСТ ЗАРЕЗЕРВИРОВАН ✓',
    toast_wallet_watching: 'РЕЖИМ НАБЛЮДЕНИЯ АКТИВЕН ✓',
    toast_wallet_connected: 'TON CONNECT ПОДКЛЮЧЁН ✓',
    toast_wallet_disconnected: 'КОШЕЛЁК ОТКЛЮЧЁН',
    toast_demo_upgrade_on: 'ДЕМО V1 SUNSET → V2: ВКЛ',
    toast_demo_upgrade_off: 'ДЕМО V1 SUNSET → V2: ВЫКЛ',
    toast_payload_built: 'PAYLOAD + BOC СОБРАНЫ ✓',
    toast_payload_signed: 'PQ ПОДПИСЬ ГОТОВА ✓',
    toast_signed_verified: 'ПОДПИСЬ ПРОВЕРЕНА ✓',
    toast_tx_sent: 'ТРАНЗАКЦИЯ ОТПРАВЛЕНА ✓',
    toast_kyt_clear: 'KYT: АДРЕС ЧИСТ ✓',
    toast_kyt_refused: 'KYT: ОТКАЗ ✕',
    toast_error: 'ОШИБКА — СМ. ДЕТАЛИ',
    toast_copied: 'СКОПИРОВАНО ✓',
    toast_copy_failed: 'НЕ УДАЛОСЬ СКОПИРОВАТЬ',
    vault_eyebrow: 'ЛОКАЛЬНЫЙ КЛЮЧ',
    vault_title: 'Ключи',
    vault_sub:
      'Локальный ключ в браузере для подписи займов и вывода. Пароль никуда не отправляется.',
    vault_keystore_title: 'Ключ подписи',
    vault_status_unlocked: 'разблокирован',
    vault_status_locked: 'заблокирован',
    vault_status_ready: 'готов',
    vault_key_active: 'Ключ активен',
    vault_key_found: 'Ключ найден в браузере',
    vault_key_none: 'Ключ ещё не создан',
    vault_tab_key: 'Ключ',
    vault_tab_backup: 'Бэкап',
    vault_tab_devices: 'Устройства',
    vault_tab_signature: 'Подпись',
    vault_tab_dev: 'Для разработчиков',
    vault_devices_note: 'До 4 устройств, по 1 024 подписи на каждое.',
    vault_device_name: 'Устройство',
    vault_device_active: 'Активное устройство для подписи',
    vault_no_signatures: 'Подписей пока не было',
    vault_no_key_dev: 'Разблокируйте ключ, чтобы увидеть публичные данные.',
    vault_recreate: 'Создать заново',
    vault_restore: 'Восстановить из бэкапа',
    fig02_password: 'Пароль',
    fig02_password_ph: 'пароль — не сохраняется',
    fig02_create: 'Создать ключ',
    fig02_unlock: 'Разблокировать',
    fig02_lock: 'Заблокировать',
    fig02_export: 'Экспорт зашифрованного JSON',
    fig02_import: 'Импорт и перешифровка',
    fig02_export_ph: 'Зашифрованный Tinta PQ Keystore v1 JSON появится здесь.',
    fig02_import_ph: 'Вставьте Tinta PQ Keystore v1 JSON сюда.',
    fig02_slots_eyebrow: 'СЛОТЫ ПОДПИСИ',
    fig02_slots_title: 'Устройства и подпись',
    fig02_sign_result: 'Последняя подпись WASM',
    fig02_reserve: 'Резерв листа',
    fig02_rotation: 'Мало подписей на устройстве:',
    fig02_rotation_tail: 'Пора заменить ключ.',
    fig02_no_keystore: 'Нет разблокированного ключа.',
    fig02_no_sign: 'Подпишите операцию, чтобы увидеть результат проверки.',
    fig02_wasm: 'WASM',
    vault_ks_none:
      'Зашифрованный ключ ещё не создан. Введите пароль, чтобы создать или импортировать его.',
    vault_ks_found: 'Ключ найден в браузере. Введите пароль для разблокировки.',
    vault_ks_legacy:
      'Найден устаревший конверт ключа. Импортируйте резервную копию JSON для миграции.',
    vault_ks_corrupt: 'Сохранённый ключ повреждён. Импортируйте корректную резервную копию.',
    vault_ks_storage_unavailable: 'Локальное хранилище недоступно.',
    vault_ks_password_required: 'Введите пароль (он не сохраняется в хранилище).',
    vault_ks_deriving: 'Создание ключа…',
    vault_ks_none_stored: 'Ключ ещё не сохранён.',
    vault_ks_invalid_password: 'Неверный пароль или повреждённый ключ.',
    vault_ks_unlock_first: 'Разблокируйте ключ перед экспортом.',
    vault_ks_exported: 'Зашифрованный JSON экспортирован.',
    vault_ks_export_failed: 'Ошибка экспорта: проверьте пароль и разблокируйте ключ.',
    vault_ks_imported: 'Резервная копия импортирована и перешифрована.',
    vault_ks_import_failed: 'Ошибка импорта: некорректный JSON или пароль.',
    vault_ks_locked: 'Ключ заблокирован; открытый seed удалён из памяти.',
    vault_ks_vault_unavailable: 'Хранилище ключа недоступно.',
    vault_ks_unlock_before_reserve: 'Разблокируйте ключ перед резервированием листа.',
    vault_ks_unlocking: 'Разблокировка ключа…',
    vault_ks_exporting: 'Перешифровка ключа…',
    vault_ks_importing: 'Импорт ключа…',
    vault_ks_reserving: 'Резервирование листа…',
    vault_wasm_idle: 'ещё не загружен',
    vault_wasm_loading: 'загрузка aegis_pq_wasm.wasm…',
    vault_wasm_ready: 'готов',
    vault_wasm_failed: 'ошибка загрузки: ',
    sec_eyebrow: 'БЕЗОПАСНОСТЬ',
    sec_page_title: 'Защита и верификация',
    sec_sub:
      'Живой оракул, KYT-скрининг, переключение сетей, миграция V1→V2 и честные гарантии протокола.',
    oracle_card_eyebrow: 'ОРАКУЛ · ЛИМИТЫ',
    oracle_card_title: 'Оракулы и лимиты',
    oracle_tab_feed: 'Поток оракула',
    oracle_tab_limits: 'Лимиты пула',
    fig04_oracle_sub: 'ДВОЙНОЕ ПОДТВЕРЖДЕНИЕ MERKLE',
    fig04_kyt: 'KYT-СКРИНИНГ',
    fig04_kyt_ph: '0:... или UQ.../EQ...',
    fig04_kyt_check: 'Проверить адрес',
    fig04_kyt_refresh: 'Перепроверить кошелёк',
    fig04_migration: 'Миграция V1 → V2',
    fig04_migration_demo: 'Демо: V1 Sunset → V2',
    fig04_migration_on: 'ВКЛ',
    fig04_migration_off: 'ВЫКЛ',
    fig04_migration_hint:
      'ProtocolRegistry не сообщает о пулах V1 Sunset → V2 Active. В демо-режиме включите симуляцию V1 Sunset, чтобы отрепетировать миграцию.',
    fig04_no_guards: 'SecurityGuards телеметрия не предоставлена индексером.',
    fig04_oracle_wait: '> ожидание телеметрии индексера…',
    fig04_registry: 'На основе ProtocolRegistry',
    fig04_feeds: 'Фиды по рынкам',
    fig03_net_eyebrow: 'СЕТЬ · ИНДЕКСЕР',
    fig03_net_title: 'Сеть и KYT',
    sec_network_mode: 'Режим индексера',
    sec_custom_url: 'Свой URL API',
    verify_eyebrow: 'ГАРАНТИИ',
    verify_title: 'Четыре честных гарантии',
  },
  en: {
    nav_markets: 'Markets',
    nav_terminal: 'Trade',
    nav_vault: 'Keys',
    nav_security: 'Security',
    nav_cta: 'Open App',
    nav_cta_app: 'Open App',
    nav_products: 'Products',
    nav_yield: 'Yield',
    nav_developers: 'Developers',
    nav_wallet_connect: 'Connect Wallet',
    nav_popover_title: 'INDEXER SETTINGS',
    nav_popover_mode: 'INDEXER MODE',
    nav_popover_kyt: 'KYT STATUS',
    nav_popover_wallet: 'WALLET',
    nav_popover_wallet_manage: 'Open terminal',
    apply: 'Apply',
    toast_mode: 'MODE',
    loading_indexer: 'Loading indexer telemetry…',
    hero_eyebrow: 'TINTA · TON · POST-QUANTUM',
    hero_h1_1: 'NEXT-GEN',
    hero_h1_2: 'LIQUIDITY',
    hero_h1_3: 'ENGINE ON TON',
    hero_sub_1: 'Non-custodial lending and yield on TON.',
    hero_sub_2: 'Post-quantum signing right in your browser.',
    hero_cta_terminal: 'Open Terminal',
    hero_cta_github: 'GitHub',
    metric_tvl: 'Protocol TVL',
    metric_borrowed: 'TOTAL BORROWED',
    metric_markets: 'Markets',
    metric_best_supply: 'Best Supply APR',
    hero_ticker_supply: 'Supply APR',
    hero_supply_apy: 'Supply APR',
    hero_diluted_note: 'Diluted APR at post-deposit utilization',
    hero_prices_loading: 'Loading live prices…',
    term_per_year: '/ yr',
    copy: 'Copy',
    home_modules_eyebrow: 'MODULES',
    home_modules_title: 'Three modules, one protocol',
    home_modules_sub:
      'Isolated markets, a lending terminal and post-quantum security — in one app.',
    module_num_markets: '01 // MARKETS',
    module_num_terminal: '02 // TERMINAL',
    module_num_vault: '03 // POST-QUANTUM',
    module_markets_title: 'Isolated markets',
    module_markets_body:
      'GRAM/USDT, tsTON/USDT and tsTON/GRAM with independent pools, caps and an adaptive rate curve.',
    module_markets_cta: 'Open markets',
    module_terminal_title: 'Lending terminal',
    module_terminal_body:
      'Supply, borrow, repay or exit. Exact Health Factor and liquidation price before signing.',
    module_terminal_cta: 'Open terminal',
    module_vault_title: 'Post-Quantum Security',
    module_vault_body:
      'In-browser WOTS+C signing, an encrypted key vault, KYT screening and a formally verified core.',
    module_vault_cta: 'How it works',
    yield_eyebrow: 'YIELD',
    yield_title: 'Yield at current rates',
    yield_sub:
      'Estimate supply yield from live pool utilization and jump into the terminal with parameters ready.',
    yield_bullet_1: 'Three isolated markets with their own LLTV and rate curve.',
    yield_bullet_2: 'Yield is computed from real utilization and the reserve factor.',
    yield_bullet_3: 'Jump to the terminal with the market and amount pre-filled in one click.',
    api_eyebrow: 'LIQUIDITY API',
    api_title: 'Market data in one API',
    api_sub:
      'Open metrics for pools, positions and oracles. Every call and signature is verified before broadcast.',
    api_stat_theorems: 'Lean 4 theorems',
    api_stat_pq: 'Post-quantum signing',
    api_status_connecting: 'Connecting to API…',
    api_status_unavailable: 'API unavailable',
    api_preview_connecting: '// Connecting to API…',
    api_preview_unavailable: '// API unavailable',
    footer_product: 'Product',
    footer_security: 'Security',
    footer_resources: 'Resources',
    footer_kyt: 'KYT',
    footer_migration: 'V1→V2 migration',
    footer_api: 'API',
    footer_docs: 'Documentation',
    footer_about: 'About',
    footer_terms: 'Terms of Use',
    footer_privacy: 'Privacy Policy',
    footer_risk: 'Data and simulations are not investment advice.',
    term_title: 'YIELD',
    term_sub: 'Simple annual yield (APR) at post-deposit utilization',
    term_deposit: 'DEPOSIT AMOUNT',
    term_yearly: 'EST. YEARLY',
    term_util: 'Pool utilization',
    term_hf: 'HEALTH FACTOR (C1)',
    hero_supply_cta: 'SUPPLY',
    hero_market_loading: 'Loading markets…',
    markets_eyebrow: 'TON MARKETS',
    markets_title: 'Live isolated markets',
    markets_sub:
      'Three isolated markets on TON Basechain: live rates, LLTV, utilization and the rate curve.',
    markets_search: 'Search asset…',
    markets_empty: 'No markets match this filter.',
    markets_table_label: 'Three isolated pools',
    filter_all: 'All',
    filter_usdt: 'USDT',
    filter_ton: 'GRAM',
    filter_lst: 'LST',
    th_asset: 'Asset',
    th_supplied: 'Total Supplied',
    th_supply_apy: 'Supply APR',
    th_borrow_apy: 'Borrow APR',
    th_max_ltv: 'Max LTV',
    th_util: 'Utilization',
    th_status: 'Status',
    th_action: 'Action',
    row_supply: 'Supply',
    fig01_eyebrow: 'POOL RATES',
    fig01_title: 'Interest Rate Curve',
    fig01_kink: 'Kink',
    fig01_drag: 'Drag slider',
    fig01_util: 'UTIL:',
    fig01_supply: 'SUPPLY:',
    fig01_borrow: 'BORROW:',
    terminal_eyebrow: 'LENDING TERMINAL',
    terminal_title: 'Lending terminal',
    terminal_sub: 'Build the payload, check Health Factor and sign the transaction in your browser.',
    builder_eyebrow: 'TRANSACTION',
    builder_title: 'New action',
    builder_keys_locked: 'Unlock keys',
    builder_keys_ready: 'Keys ready',
    market_paused: 'Paused',
    market_sunset: 'Sunset',
    risk_tab_risk: 'Risk & HF',
    risk_tab_position: 'Position & Refunds',
    fig03_card_eyebrow: 'POSITION',
    fig03_card_title: 'Position & risk',
    fig03_hf_label: 'HEALTH FACTOR (C1)',
    fig03_ltv: 'LTV',
    fig03_buf: 'BUFFER',
    fig03_stress: 'Collateral price drop',
    fig03_col: 'Collateral',
    fig03_debt: 'Debt',
    fig03_deposit: 'Deposit',
    fig03_refund: 'Refund',
    fig03_claim_c: 'Claim refundC',
    fig03_claim_l: 'Claim refundL',
    fig03_no_market: 'Load market telemetry to inspect positions and simulate health factor.',
    fig03_no_position: 'No position loaded.',
    fig03_watch_hint:
      'Watch a Basechain address to load positions. The simulator below still works with a zero position.',
    fig03_no_position_for: 'No indexed position for',
    wallet_demo_title: 'Test wallet',
    wallet_watch_title: 'Wallet',
    wallet_mode_demo: 'Demo mode',
    wallet_mode_watch: 'Watch mode',
    wallet_watch_summary: 'Watch address',
    wallet_kyt_clear: 'KYT cleared',
    wallet_kyt_blocked: 'KYT blocked',
    wallet_kyt_unavailable: 'KYT unavailable',
    wallet_kyt_pending: 'KYT pending',
    modal_more_actions: 'More actions',
    modal_max: 'MAX',
    modal_apy: 'PROJECTED APR',
    modal_kyt: 'KYT',
    modal_no_wallet: 'No wallet connected',
    modal_wallet_input_ph: 'Paste TON Basechain address (0:... or UQ.../EQ...)',
    modal_watch_btn: 'Watch',
    modal_disconnect: 'Disconnect',
    modal_amount: 'Amount',
    modal_amount_disabled_ph: 'Not required for claim_refund',
    modal_guard_borrow: 'Slippage guard (max debt shares)',
    modal_guard_share: 'Slippage guard (min assets out)',
    modal_guard_unused: 'Slippage guard (unused for this action)',
    modal_exit_asset: 'Emergency Exit asset',
    modal_claim_asset: 'Claim refund asset',
    modal_oneclick:
      '1-click forward payload: wrap into Market 0 collateral deposit (SUBOP_DEPOSIT_COL)',
    modal_hint_share: 'Converted to exact pool shares using live totals.',
    modal_hint_wrap: 'Native GRAM amount to wrap 1:1 into wTON (plus gas reserve).',
    modal_advanced: 'Advanced parameters',
    modal_output: 'Payload & BOC',
    modal_build: 'Build Payload + BOC',
    modal_sign: 'Sign & Build',
    modal_send: 'Send via TON Connect',
    modal_reset: 'Reset draft',
    modal_preview: 'LIVE HF PREVIEW',
    modal_unlocked: 'Key unlocked',
    modal_locked: 'Key locked',
    modal_no_market: 'No market selected. Load market telemetry first.',
    modal_recipient: 'Recipient / onBehalf address (optional — KYT-screened)',
    modal_recipient_hint:
      'Empty = connected wallet. Any distinct recipient or onBehalf address is KYT-screened before build, signing and sending.',
    modal_pool: 'IsolatedPool address (supply/deposit/repay/claim)',
    modal_pool_hint: 'Empty = active pool resolved from ProtocolRegistry / market metadata.',
    modal_userpos: 'UserPosition address (borrow/withdraw/exit)',
    modal_userpos_hint:
      'Empty = auto-resolved real UserPosition from wallet positions (placeholder forbidden in Live Mode).',
    modal_userjetton: 'User jetton wallet address (TON Connect Send override)',
    modal_userjetton_hint:
      'Empty = derived from market jetton metadata; transfers go to the user jetton wallet, never the Pool contract.',
    modal_wton: 'wTON master address (wton_wrap)',
    modal_wton_hint: 'Empty = ProtocolRegistry.wtonMasterAddr; required for TON → wTON wrap.',
    modal_slot: 'Signing device',
    output_empty:
      'Configure an action and click Build Payload + BOC (or Sign & Build for PQ actions) to generate the payload hash, breakdown, and BOC.',
    output_raw: 'Raw payload hash / BOC / PQ msg_hash & Copy',
    action_supply: 'Supply',
    action_deposit_col: 'Deposit Collateral',
    action_borrow: 'Borrow',
    action_repay: 'Repay',
    action_withdraw_col: 'Withdraw Collateral',
    action_withdraw_sup: 'Withdraw Supply',
    action_emergency_exit: 'Emergency Exit',
    action_claim_refund: 'Claim Refund',
    action_wton_wrap: 'Wrap TON → wTON',
    toast_keystore_created: 'KEY CREATED ✓',
    toast_keystore_exported: 'KEY EXPORTED ✓',
    toast_keystore_unlocked: 'KEY UNLOCKED ✓',
    toast_keystore_imported: 'KEY IMPORTED ✓',
    toast_keystore_locked: 'KEY LOCKED',
    toast_leaf_reserved: 'LEAF RESERVED ✓',
    toast_wallet_watching: 'WATCH MODE ACTIVE ✓',
    toast_wallet_connected: 'TON CONNECT CONNECTED ✓',
    toast_wallet_disconnected: 'WALLET DISCONNECTED',
    toast_demo_upgrade_on: 'DEMO V1 SUNSET → V2: ON',
    toast_demo_upgrade_off: 'DEMO V1 SUNSET → V2: OFF',
    toast_payload_built: 'PAYLOAD + BOC BUILT ✓',
    toast_payload_signed: 'PQ SIGNATURE READY ✓',
    toast_signed_verified: 'SIGNATURE VERIFIED ✓',
    toast_tx_sent: 'TRANSACTION SUBMITTED ✓',
    toast_kyt_clear: 'KYT: ADDRESS CLEAR ✓',
    toast_kyt_refused: 'KYT: REFUSED ✕',
    toast_error: 'ERROR — SEE DETAILS',
    toast_copied: 'COPIED ✓',
    toast_copy_failed: 'COPY FAILED',
    vault_eyebrow: 'LOCAL KEY',
    vault_title: 'Keys',
    vault_sub:
      'Local browser signing key for borrows and withdrawals. Your passphrase never leaves this device.',
    vault_keystore_title: 'Signing key',
    vault_status_unlocked: 'unlocked',
    vault_status_locked: 'locked',
    vault_status_ready: 'ready',
    vault_key_active: 'Key active',
    vault_key_found: 'Key found in this browser',
    vault_key_none: 'No key created yet',
    vault_tab_key: 'Key',
    vault_tab_backup: 'Backup',
    vault_tab_devices: 'Devices',
    vault_tab_signature: 'Signature',
    vault_tab_dev: 'Developer',
    vault_devices_note: 'Up to 4 devices, 1,024 signatures each.',
    vault_device_name: 'Device',
    vault_device_active: 'Active signing device',
    vault_no_signatures: 'No signatures yet',
    vault_no_key_dev: 'Unlock a key to see its public details.',
    vault_recreate: 'Create new',
    vault_restore: 'Restore from backup',
    fig02_password: 'Password',
    fig02_password_ph: 'passphrase — never stored',
    fig02_create: 'Create key',
    fig02_unlock: 'Unlock',
    fig02_lock: 'Lock',
    fig02_export: 'Export encrypted JSON',
    fig02_import: 'Import & re-encrypt',
    fig02_export_ph: 'Encrypted Tinta PQ Keystore v1 JSON appears here.',
    fig02_import_ph: 'Paste Tinta PQ Keystore v1 JSON here.',
    fig02_slots_eyebrow: 'SIGNING SLOTS',
    fig02_slots_title: 'Devices & signing',
    fig02_sign_result: 'Latest WASM signature',
    fig02_reserve: 'Reserve leaf',
    fig02_rotation: 'Low signatures on device:',
    fig02_rotation_tail: 'Consider rotating the key soon.',
    fig02_no_keystore: 'No unlocked key.',
    fig02_no_sign: 'Sign an action to see the verification result.',
    fig02_wasm: 'WASM',
    vault_ks_none:
      'No encrypted key created yet. Enter a password to create or import one.',
    vault_ks_found: 'Key found in this browser. Enter your password to unlock.',
    vault_ks_legacy: 'Legacy key envelope found. Import a JSON backup to migrate.',
    vault_ks_corrupt: 'Stored key is corrupted. Import a valid backup.',
    vault_ks_storage_unavailable: 'Persistent local storage is unavailable.',
    vault_ks_password_required: 'Enter a password (never persisted to storage).',
    vault_ks_deriving: 'Creating key…',
    vault_ks_none_stored: 'No key stored yet.',
    vault_ks_invalid_password: 'Invalid password or corrupted key.',
    vault_ks_unlock_first: 'Unlock the key before exporting.',
    vault_ks_exported: 'Encrypted JSON exported.',
    vault_ks_export_failed: 'Export failed: check the password and unlock the key.',
    vault_ks_imported: 'Backup imported and re-encrypted.',
    vault_ks_import_failed: 'Import failed: malformed JSON or wrong password.',
    vault_ks_locked: 'Key locked; plaintext seed cleared from memory.',
    vault_ks_vault_unavailable: 'Persistent keystore vault is unavailable.',
    vault_ks_unlock_before_reserve: 'Unlock the key before reserving a leaf.',
    vault_ks_unlocking: 'Unlocking key…',
    vault_ks_exporting: 'Re-encrypting key…',
    vault_ks_importing: 'Importing key…',
    vault_ks_reserving: 'Reserving leaf…',
    vault_wasm_idle: 'not loaded yet',
    vault_wasm_loading: 'loading aegis_pq_wasm.wasm…',
    vault_wasm_ready: 'ready',
    vault_wasm_failed: 'load failed: ',
    sec_eyebrow: 'SECURITY',
    sec_page_title: 'Security & verification',
    sec_sub:
      'Live oracle, KYT screening, network switching, V1→V2 migration and honest protocol guarantees.',
    oracle_card_eyebrow: 'ORACLE · LIMITS',
    oracle_card_title: 'Oracles & limits',
    oracle_tab_feed: 'Oracle Feed',
    oracle_tab_limits: 'Pool Limits',
    fig04_oracle_sub: 'DUAL-FEED MERKLE PROOF',
    fig04_kyt: 'KYT SCREENING',
    fig04_kyt_ph: '0:... or UQ.../EQ...',
    fig04_kyt_check: 'Screen address',
    fig04_kyt_refresh: 'Re-screen wallet',
    fig04_migration: 'V1 → V2 Migration',
    fig04_migration_demo: 'Demo V1 Sunset → V2',
    fig04_migration_on: 'ON',
    fig04_migration_off: 'OFF',
    fig04_migration_hint:
      'ProtocolRegistry reports no V1 Sunset → V2 Active pools. In Demo Mode enable the V1 Sunset simulation to rehearse the migration flow.',
    fig04_no_guards: 'SecurityGuards telemetry not provided by indexer.',
    fig04_oracle_wait: '> waiting for indexer telemetry…',
    fig04_registry: 'Registry-driven',
    fig04_feeds: 'Per-market feeds',
    fig03_net_eyebrow: 'NETWORK · INDEXER',
    fig03_net_title: 'Network & KYT',
    sec_network_mode: 'Indexer mode',
    sec_custom_url: 'Custom API URL',
    verify_eyebrow: 'GUARANTEES',
    verify_title: 'Four honest guarantees',
  },
};

function t(key: string): string {
  return I18N.en[key] ?? key;
}

function ui(_ru: string, en: string): string {
  return en;
}

function actionDisplayLabel(action: TxAction): string {
  const key = `action_${action}`;
  return I18N.en[key] ?? TX_ACTION_LABELS[action];
}

const VAULT_STATUS_I18N: Record<string, string> = {
  'No encrypted Tinta PQ Keystore v1 loaded. Enter a password to create or import one.':
    'vault_ks_none',
  'Encrypted Tinta PQ Keystore v1 found in local storage. Enter password to unlock.':
    'vault_ks_found',
  'Legacy keystore envelope found. Import a Tinta PQ Keystore v1 JSON backup to migrate.':
    'vault_ks_legacy',
  'Stored encrypted keystore is corrupted. Import a valid backup.': 'vault_ks_corrupt',
  'Persistent local storage is unavailable.': 'vault_ks_storage_unavailable',
  'Enter a password (never persisted to storage).': 'vault_ks_password_required',
  'Deriving XMSS root in real WASM (H=12)…': 'vault_ks_deriving',
  'Unlocking encrypted keystore…': 'vault_ks_unlocking',
  'No encrypted Tinta PQ Keystore v1 stored yet.': 'vault_ks_none_stored',
  'Invalid password or corrupted keystore.': 'vault_ks_invalid_password',
  'Unlock or create a keystore before exporting.': 'vault_ks_unlock_first',
  'Re-encrypting keystore with fresh salt/IV…': 'vault_ks_exporting',
  'Exported Tinta PQ Keystore v1 JSON (fresh salt/IV; ciphertext only).': 'vault_ks_exported',
  'Export failed: password required and must match the keystore.': 'vault_ks_export_failed',
  'Importing and re-encrypting keystore…': 'vault_ks_importing',
  'Imported Tinta PQ Keystore v1 JSON and re-encrypted with fresh salt/IV.': 'vault_ks_imported',
  'Import failed: malformed JSON, bad schema, or wrong password.': 'vault_ks_import_failed',
  'Keystore locked; plaintext seed cleared from memory.': 'vault_ks_locked',
  'Persistent keystore vault is unavailable.': 'vault_ks_vault_unavailable',
  'Unlock the encrypted keystore before reserving a WOTS+C leaf in the vault.':
    'vault_ks_unlock_before_reserve',
  'Reserving WOTS+C leaf in the encrypted keystore vault…': 'vault_ks_reserving',
};

function localizeVaultStatus(text: string): string {
  const key = VAULT_STATUS_I18N[text];
  if (key) return t(key);
  return text;
}

function localizedWasmStatus(): string {
  const text = state.wasmStatus;
  if (text === 'WASM not loaded yet') return t('vault_wasm_idle');
  if (text === 'Loading aegis_pq_wasm.wasm…') return t('vault_wasm_loading');
  if (text === 'WASM ready (real aegis_pq_wasm.wasm)') return t('vault_wasm_ready');
  const failedPrefix = 'WASM load failed: ';
  if (text.startsWith(failedPrefix)) {
    return `${t('vault_wasm_failed')}${text.slice(failedPrefix.length)}`;
  }
  return text;
}

// ---------------------------------------------------------------------------
// SVG helpers (document.createElementNS only — zero markup strings)
// ---------------------------------------------------------------------------

const SVG_NS = 'http://www.w3.org/2000/svg';

function svgNode<K extends keyof SVGElementTagNameMap>(
  tag: K,
  attrs: Record<string, string> = {}
): SVGElementTagNameMap[K] {
  const node = document.createElementNS(SVG_NS, tag) as SVGElementTagNameMap[K];
  for (const [key, value] of Object.entries(attrs)) node.setAttribute(key, value);
  return node;
}

function buildWalletIconSvg(): SVGSVGElement {
  const svg = svgNode('svg', {
    width: '18',
    height: '18',
    viewBox: '0 0 20 20',
    fill: 'none',
    'aria-hidden': 'true',
  });
  svg.append(
    svgNode('path', {
      d: 'M3.5 6.5C3.5 5.4 4.4 4.5 5.5 4.5H14.5C15.6 4.5 16.5 5.4 16.5 6.5V14C16.5 15.1 15.6 16 14.5 16H5.5C4.4 16 3.5 15.1 3.5 14V6.5Z',
      stroke: '#b8beca',
      'stroke-width': '1.3',
      'stroke-linejoin': 'round',
    }),
    svgNode('path', {
      d: 'M13 9H16.5V12H13C12.17 12 11.5 11.45 11.5 10.5C11.5 9.55 12.17 9 13 9Z',
      stroke: '#b8beca',
      'stroke-width': '1.3',
      'stroke-linejoin': 'round',
    })
  );
  return svg;
}

declare global {
  interface ImportMeta {
    readonly env?: {
      readonly VITE_GITHUB_URL?: string;
    };
  }
}

declare const __VITE_GITHUB_URL__: string | undefined;

function resolveGithubUrl(): string {
  let raw = '';
  try {
    raw = typeof __VITE_GITHUB_URL__ === 'string' ? __VITE_GITHUB_URL__ : '';
  } catch {
    raw = '';
  }
  if (!raw) {
    try {
      // Vite injects import.meta.env at build time; tsc compiles this file as CommonJS.
      // @ts-ignore -- import.meta is only allowed with ES module targets.
      raw = import.meta.env?.VITE_GITHUB_URL ?? '';
    } catch {
      raw = '';
    }
  }
  const trimmed = typeof raw === 'string' ? raw.trim() : '';
  if (trimmed) {
    try {
      const parsed = new URL(trimmed);
      if (parsed.protocol === 'https:' || parsed.protocol === 'http:') {
        return parsed.href;
      }
    } catch {
      // Invalid configured URL: fall back to the canonical public repository.
    }
  }
  return CANONICAL_GITHUB_URL;
}

function buildGithubOctocatSvg(): SVGSVGElement {
  const svg = svgNode('svg', {
    width: '16',
    height: '16',
    viewBox: '0 0 16 16',
    fill: 'currentColor',
    'aria-hidden': 'true',
    focusable: 'false',
  });
  svg.setAttribute('class', 'hero-github-icon');
  svg.append(
    svgNode('path', {
      d: 'M8 0C3.58 0 0 3.58 0 8c0 3.54 2.29 6.53 5.47 7.59.4.07.55-.17.55-.38 0-.19-.01-.82-.01-1.49-2.01.37-2.53-.49-2.69-.94-.09-.23-.48-.94-.82-1.13-.28-.15-.68-.52-.01-.53.63-.01 1.08.58 1.23.82.72 1.21 1.87.87 2.33.66.07-.52.28-.87.51-1.07-1.78-.2-3.64-.89-3.64-3.95 0-.87.31-1.59.82-2.15-.08-.2-.36-1.02.08-2.12 0 0 .67-.21 2.2.82.64-.18 1.32-.27 2-.27s1.36.09 2 .27c1.53-1.04 2.2-.82 2.2-.82.44 1.1.16 1.92.08 2.12.51.56.82 1.27.82 2.15 0 3.07-1.87 3.75-3.65 3.95.29.25.54.73.54 1.48 0 1.07-.01 1.93-.01 2.2 0 .21.15.46.55.38A8.01 8.01 0 0 0 16 8c0-4.42-3.58-8-8-8z',
      fill: 'currentColor',
    })
  );
  return svg;
}

function buildGithubButton(className = 'btn-glass btn-lg github-btn'): HTMLAnchorElement {
  const link = el('a', className);
  link.append(
    buildGithubOctocatSvg(),
    el('span', undefined, t('hero_cta_github')),
    buildArrowSvg('up-right')
  );
  link.href = resolveGithubUrl();
  link.target = '_blank';
  link.rel = 'noopener noreferrer';
  return link;
}

// ---------------------------------------------------------------------------
// Toast pill
// ---------------------------------------------------------------------------

let toastTimer: ReturnType<typeof setTimeout> | null = null;

function showToast(message: string): void {
  if (typeof document === 'undefined') return;
  let pill = document.getElementById('toastPill');
  if (!pill) {
    pill = el('div', 'toast-pill');
    pill.id = 'toastPill';
    pill.setAttribute('role', 'status');
    pill.setAttribute('aria-live', 'polite');
    document.body.appendChild(pill);
  }
  const toastEl = pill;
  toastEl.textContent = message;
  toastEl.classList.add('show');
  if (toastTimer !== null) clearTimeout(toastTimer);
  toastTimer = setTimeout(() => {
    toastEl.classList.remove('show');
  }, 2600);
}

// ---------------------------------------------------------------------------
// Numeric / market derived helpers
// ---------------------------------------------------------------------------

function unitsToNumber(units: bigint, decimals: number): number {
  const scale = 10n ** BigInt(Math.max(0, decimals));
  const whole = units / scale;
  const frac = units % scale;
  return Number(whole) + Number(frac) / 10 ** Math.max(0, decimals);
}

function formatNumberAmount(value: number): string {
  if (!Number.isFinite(value)) return '0';
  if (Math.abs(value) >= 1000) {
    return value.toLocaleString('en-US', { maximumFractionDigits: 2 });
  }
  return value.toLocaleString('en-US', { maximumFractionDigits: 4 });
}

function formatKinkPct(kinkPct: number): string {
  return Number.isInteger(kinkPct) ? String(kinkPct) : kinkPct.toFixed(2);
}

function prefersReducedMotion(): boolean {
  if (typeof window === 'undefined' || typeof window.matchMedia !== 'function') return false;
  try {
    return window.matchMedia('(prefers-reduced-motion: reduce)').matches;
  } catch {
    return false;
  }
}

function resolveLiveHf(
  market: MarketTelemetry,
  snapshot: UiSnapshot
): { value: number | null; authoritative: boolean } {
  if (snapshot.record) {
    if (snapshot.authoritativeHfWad !== null) {
      const authoritative = Number(snapshot.authoritativeHfWad) / 1e18;
      if (Number.isFinite(authoritative)) return { value: authoritative, authoritative: true };
    }
    // Prefer a freshly computed HF from the effective collateral shares
    // (colShares + pendingWdCol) and current oracle/live prices over the
    // potentially stale `record.healthFactor`.
    try {
      const result = simulateHealthFactor({
        marketId: market.marketId,
        pool: snapshot.pool,
        position: snapshot.position,
        prices: snapshot.prices,
        action: { type: 'none' },
        priceDropPct: 0,
      });
      if (result.current.debtAssets > 0n) {
        return { value: Number(result.current.healthFactorWad) / 1e18, authoritative: false };
      }
    } catch {
      // Zero position or preview inputs unavailable.
    }
    if (Number.isFinite(snapshot.record.healthFactor)) {
      return { value: snapshot.record.healthFactor, authoritative: false };
    }
  }
  try {
    const result = simulateHealthFactor({
      marketId: market.marketId,
      pool: snapshot.pool,
      position: snapshot.position,
      prices: snapshot.prices,
      action: { type: 'none' },
      priceDropPct: 0,
    });
    if (result.current.debtAssets > 0n) {
      return { value: Number(result.current.healthFactorWad) / 1e18, authoritative: false };
    }
  } catch {
    // Zero position or preview inputs unavailable.
  }
  return { value: null, authoritative: false };
}

function positionLtvPct(market: MarketTelemetry, snapshot: UiSnapshot): number {
  const record = snapshot.record;
  if (!record) return 0;
  const colDecimals = resolveMarketColDecimals(market);
  const loanDecimals = resolveMarketLoanDecimals(market);
  const freeColTokens = unitsToNumber(
    parseIndexedUnits(record.colAmount, colDecimals),
    colDecimals
  );
  const pendingColTokens = resolvePendingWdColAssetsTokens({
    pendingWdCol: record.pendingWdCol,
    colDecimals,
    cTotal: snapshot.pool.cTotal,
    cShares: snapshot.pool.cShares,
  });
  const colTokens = freeColTokens + pendingColTokens;
  const debtTokens = unitsToNumber(
    parseIndexedUnits(record.debtAmount, loanDecimals),
    loanDecimals
  );
  if (!(colTokens > 0)) return 0;
  const metrics = currentMetrics(market);
  const colValue = colTokens * metrics.oracleColPriceUsd;
  const debtValue = debtTokens * metrics.oracleLoanPriceUsd;
  if (!(colValue > 0)) return 0;
  const ltv = (debtValue / colValue) * 100;
  return Number.isFinite(ltv) ? Math.max(0, Math.min(999, ltv)) : 0;
}

interface AggregateKpis {
  tvlUsd: number;
  borrowedUsd: number;
  markets: number;
  epochId: string | null;
  oracleAgeSec: number | null;
}

function aggregateKpis(): AggregateKpis {
  const markets = sortedMarkets();
  let tvlUsd = 0;
  let borrowedUsd = 0;
  let maxAge = 0;
  let hasAge = false;
  for (const market of markets) {
    const metrics = currentMetrics(market);
    const loanDecimals = resolveMarketLoanDecimals(market);
    tvlUsd += metrics.tvlUsd;
    borrowedUsd += unitsToNumber(metrics.borrowedLoanUnits, loanDecimals) * metrics.oracleLoanPriceUsd;
    if (Number.isFinite(market.oracleAgeSec)) {
      maxAge = Math.max(maxAge, market.oracleAgeSec);
      hasAge = true;
    }
  }
  return {
    tvlUsd,
    borrowedUsd,
    markets: markets.length,
    epochId: state.health?.epochId ?? state.marketsResp?.epochId ?? null,
    oracleAgeSec: hasAge ? maxAge : null,
  };
}

function heroMarket(): MarketTelemetry | null {
  const list = sortedMarkets();
  return (
    list.find((m) => m.marketId === state.heroMarketId) ??
    list.find((m) => m.marketId === state.selectedMarketId) ??
    list[0] ??
    null
  );
}

function matchesMarketFilter(market: MarketTelemetry, filter: string): boolean {
  if (filter === 'ALL') return true;
  if (filter === 'USDT') return market.loanSymbol.toUpperCase() === 'USDT';
  if (filter === 'TON' || filter === 'GRAM') {
    return (
      market.colSymbol.toUpperCase() === 'TON' || market.loanSymbol.toUpperCase() === 'TON'
    );
  }
  if (filter === 'LST') {
    return (
      market.colSymbol.toLowerCase().includes('tston') ||
      market.name.toLowerCase().includes('tston')
    );
  }
  return true;
}

function filteredSortedMarkets(): MarketTelemetry[] {
  const query = state.marketSearch.trim().toLowerCase();
  const list = sortedMarkets()
    .filter((m) => matchesMarketFilter(m, state.marketFilter))
    .filter((m) => {
      if (!query) return true;
      const hay = `${m.name} ${m.colSymbol} ${m.loanSymbol} ${m.colSymbol}/${m.loanSymbol} ${displayPairLabel(m.colSymbol, m.loanSymbol)} #${m.marketId}`;
      return hay.toLowerCase().includes(query);
    });
  const dir = state.marketSortDir;
  const key = state.marketSortKey;
  list.sort((a, b) => {
    if (key === 'symbol') {
      return `${a.colSymbol}/${a.loanSymbol}`.localeCompare(`${b.colSymbol}/${b.loanSymbol}`) * dir;
    }
    const ma = currentMetrics(a);
    const mb = currentMetrics(b);
    const val = (m: MarketTelemetry, mm: MarketMetrics): number => {
      if (key === 'tvl') return mm.tvlUsd;
      if (key === 'supplyApy') return mm.supplyAprPct;
      if (key === 'borrowApy') return mm.borrowAprPct;
      if (key === 'maxLtv') return m.lltvPct;
      return mm.utilizationPct;
    };
    return (val(a, ma) - val(b, mb)) * dir;
  });
  return list;
}

function formatPairPrice(market: MarketTelemetry, metrics: MarketMetrics): string {
  const price = metrics.oraclePairPrice;
  if (!Number.isFinite(price) || price <= 0) return '—';
  const loanSymbol =
    typeof market.loanSymbol === 'string' ? market.loanSymbol.trim().toUpperCase() : '';
  if (loanSymbol.length > 0 && loanSymbol !== 'USDT' && loanSymbol !== 'USD') {
    return `${price.toFixed(4)} ${displayTokenSymbol(market.loanSymbol)}`;
  }
  return price < 10 ? `$${price.toFixed(4)}` : `$${price.toFixed(2)}`;
}

function addKv(parent: HTMLElement, key: string, value: string): void {
  const item = el('div', 'kv-item');
  item.append(el('div', 'kv-key', key), el('div', 'kv-val', value));
  parent.append(item);
}

function addMeta(parent: HTMLElement, key: string, value: string): void {
  const item = el('div', 'meta-item');
  item.append(el('div', 'k', key), el('div', 'v', value));
  parent.append(item);
}

// ---------------------------------------------------------------------------
// Adaptive C1 IRM chart (wired to live market telemetry)
// ---------------------------------------------------------------------------

let irmResizeObserver: ResizeObserver | null = null;

function redrawIrmChart(): void {
  const canvas = document.getElementById('irmChartCanvas');
  if (!(canvas instanceof HTMLCanvasElement)) return;
  const wrap = document.getElementById('irmChartWrap');
  const market = currentMarket();
  if (!market) return;
  const metrics = currentMetrics(market);
  const rawKink = market as unknown as {
    kinkPct?: unknown;
    irmKinkPct?: unknown;
    optimalUtilizationPct?: unknown;
    uStarPct?: unknown;
  };
  const irmParams = resolveMarketIrmParams(market.marketId);
  const kinkPct = resolveMarketKinkPct(market.marketId, rawKink);
  const reserveFactorPct = irmParams.reserveFactorPct;
  const rStarAprPct = deriveRStarAprPct(
    market.utilizationPct,
    metrics.borrowAprPct,
    kinkPct,
    irmParams.kD,
    irmParams.kU
  );
  const utilPct =
    state.irmUtilPct !== null ? state.irmUtilPct : market.utilizationPct;
  const dpr = Math.min(typeof window !== 'undefined' ? window.devicePixelRatio || 1 : 1, 2);
  const rect = wrap ? wrap.getBoundingClientRect() : null;
  const cssW = Math.max(120, Math.round(rect && rect.width > 0 ? rect.width : 560));
  const cssH = Math.max(80, Math.round(rect && rect.height > 0 ? rect.height : 196));
  const targetW = Math.max(1, Math.round(cssW * dpr));
  const targetH = Math.max(1, Math.round(cssH * dpr));
  if (canvas.width !== targetW) canvas.width = targetW;
  if (canvas.height !== targetH) canvas.height = targetH;
  const ctx = canvas.getContext('2d');
  if (!ctx) return;
  ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
  const rates = drawIrmChart(ctx, {
    width: cssW,
    height: cssH,
    utilPct,
    kinkPct,
    reserveFactorPct,
    rStarAprPct,
    anchorUtilPct: market.utilizationPct,
    anchorBorrowAprPct: metrics.borrowAprPct,
    currentUtilPct: market.utilizationPct,
    kD: irmParams.kD,
    kU: irmParams.kU,
    marketId: market.marketId,
    labels: { borrow: 'Borrow', supply: 'Supply', kink: 'Kink' },
  });
  const nearLive = Math.abs(utilPct - market.utilizationPct) < 0.05;
  const displaySupplyAprPct = nearLive ? metrics.supplyAprPct : rates.supplyAprPct;
  const displayBorrowAprPct = nearLive ? metrics.borrowAprPct : rates.borrowAprPct;
  const setText = (id: string, text: string): void => {
    const node = document.getElementById(id);
    if (node) node.textContent = text;
  };
  setText('irmUtilVal', `${rates.utilPct.toFixed(1)}%`);
  setText('irmSupplyVal', `${displaySupplyAprPct.toFixed(2)}%`);
  setText('irmBorrowVal', `${displayBorrowAprPct.toFixed(2)}%`);
  setText('irmKinkLabel', `${t('fig01_kink')}: ${formatKinkPct(kinkPct)}%`);
  const slider = document.getElementById('irmSlider');
  if (slider instanceof HTMLInputElement && state.irmUtilPct === null) {
    slider.value = String(Math.round(rates.utilPct * 10) / 10);
  }
}

// ---------------------------------------------------------------------------
// Oracle terminal typewriter (real telemetry only)
// ---------------------------------------------------------------------------

let oracleTimer: ReturnType<typeof setTimeout> | null = null;

function stopOracleFeed(): void {
  if (oracleTimer !== null) {
    clearTimeout(oracleTimer);
    oracleTimer = null;
  }
}

function oracleLines(): string[] {
  const lines: string[] = [];
  if (state.health) {
    lines.push(
      `> epoch #${state.health.epochId} · root 0x${state.health.epochRootHex.slice(0, 16)}… · ${state.health.pqTlsRecommended}`
    );
    const degradedReasons = state.health.degradedReasons?.filter((reason) => reason.length > 0);
    const degradedSuffix =
      degradedReasons && degradedReasons.length > 0
        ? ` · degraded: ${degradedReasons.join(', ')}`
        : state.health.degraded === true
          ? ' · degraded'
          : '';
    lines.push(
      `> indexer status ${state.health.status}${state.health.ready === false ? ' (syncing)' : ''}${degradedSuffix} · uptime ${state.health.uptimeSec}s · ${state.health.marketsCount} markets`
    );
  }
  for (const market of sortedMarkets()) {
    const metrics = currentMetrics(market);
    lines.push(
      `> oracle: ${displayPairLabel(market.colSymbol, market.loanSymbol)} ${formatPairPrice(market, metrics)} · age ${metrics.oracleAgeSec}s · ${metrics.freshness.toUpperCase()}`
    );
  }
  if (state.registry) {
    lines.push(
      `> registry: v${state.registry.protocolVersion} · min client v${state.registry.minClientVersion} · wton ${shortAddress(state.registry.wtonMasterAddr)}`
    );
  }
  return lines.length > 0 ? lines : [t('fig04_oracle_wait')];
}

function startOracleFeed(): void {
  stopOracleFeed();
  const prev = document.getElementById('oraclePrev');
  const current = document.getElementById('oracleCurrent');
  if (!prev || !current) return;
  const lines = oracleLines();
  prev.textContent = ui(
    '> oracle_quorum: двойное Merkle-доказательство · fail-closed KYT-контроль',
    '> oracle_quorum: dual-feed Merkle proof · fail-closed KYT gate'
  );
  current.textContent = lines[0];
  if (prefersReducedMotion() || lines.length <= 1) return;
  let lineIdx = 0;
  let charIdx = 0;
  const typeNext = (): void => {
    if (typeof document !== 'undefined' && document.hidden) {
      oracleTimer = setTimeout(typeNext, 1200);
      return;
    }
    const line = lines[lineIdx];
    if (charIdx <= line.length) {
      current.textContent = line.slice(0, charIdx);
      charIdx += 1;
      oracleTimer = setTimeout(typeNext, 20);
    } else {
      prev.textContent = line;
      lineIdx = (lineIdx + 1) % lines.length;
      charIdx = 0;
      oracleTimer = setTimeout(typeNext, 2800);
    }
  };
  current.textContent = '';
  typeNext();
}

// ---------------------------------------------------------------------------
// Terminal live preview + stress simulator helpers
// ---------------------------------------------------------------------------

function buildTerminalPreview(): HTMLElement {
  const wrap = el('div', 'modal-preview-body');
  const market = currentMarket();
  if (!market) {
    wrap.append(el('div', 'hint', t('modal_no_market')));
    return wrap;
  }
  const hfTargetWad = marketHfTargetWadFor(market.marketId);
  const metrics = currentMetrics(market);
  const snapshot = buildUiSnapshot(market);
  const sim = simulateForState(market, snapshot);
  const kyt = getKytDisplayStatus(state.kytScreening, state.lang);
  const grid = el('div', 'modal-preview-grid');
  const addItem = (label: string, value: string, kind = ''): void => {
    const item = el('div', 'modal-preview-item');
    item.append(
      el('div', 'micro-label modal-preview-label', label),
      el('div', `modal-preview-value mono${kind ? ` ${kind}` : ''}`, value)
    );
    grid.append(item);
  };
  let apyPct: number | null = null;
  if (state.action === 'borrow') apyPct = metrics.borrowAprPct;
  else if (state.action === 'supply') apyPct = metrics.supplyAprPct;
  addItem(t('modal_apy'), apyPct === null ? '—' : `${apyPct.toFixed(2)}%`);
  if (sim.result) {
    const cur = sim.result.current;
    const simulated = sim.result.simulated;
    addItem(
      ui('Фактор здоровья (HF)', 'Health Factor'),
      `${formatWad(cur.healthFactorWad)} → ${formatWad(simulated.healthFactorWad)}`,
      hfClassFromWad(simulated.healthFactorWad, hfTargetWad)
    );
  } else {
    addItem(ui('Фактор здоровья (HF)', 'Health Factor'), '—');
  }
  addItem(t('modal_kyt'), kyt.label, kyt.kind);
  wrap.append(grid);
  if (!sim.result) {
    wrap.append(
      statusLine(
        sim.actionError ?? ui('Симуляция недоступна', 'Simulation unavailable'),
        'error'
      )
    );
  } else if (sim.actionError) {
    wrap.append(
      statusLine(
        ui(
          `Симуляция действия пропущена: ${sim.actionError}`,
          `Action simulation skipped: ${sim.actionError}`
        ),
        'error'
      )
    );
  }
  return wrap;
}

function updateModalPreview(): void {
  const host = document.getElementById('terminal-preview');
  if (host) host.replaceChildren(buildTerminalPreview());
}

function stressSimResult(market: MarketTelemetry, snapshot: UiSnapshot): HfSimulationResult | null {
  try {
    return simulateHealthFactor({
      marketId: market.marketId,
      pool: snapshot.pool,
      position: snapshot.position,
      prices: snapshot.prices,
      action: { type: 'none' },
      priceDropPct: Math.max(0, Math.min(100, state.priceDropPct)),
    });
  } catch {
    return null;
  }
}

function refreshPriceDropSim(): void {
  const label = document.getElementById('price-drop-label');
  if (label) label.textContent = `${state.priceDropPct}%`;
  refreshSimulatorReadout();
  const market = currentMarket();
  if (market) {
    const result = stressSimResult(market, buildUiSnapshot(market));
    const buf = document.getElementById('hfBufferVal');
    if (buf) {
      const drop = result?.current.liquidationDropBps ?? null;
      buf.textContent = drop === null ? '—' : `-${(drop / 100).toFixed(2)}%`;
    }
    const deltaLine = document.getElementById('hfDeltaLine');
    if (deltaLine) {
      deltaLine.textContent = result
        ? `HF ${formatWad(result.current.healthFactorWad)} → ${formatWad(result.simulated.healthFactorWad)} · Δ ${formatSignedWad(result.hfDeltaWad)}`
        : 'HF —';
    }
  }
  updateModalPreview();
}

// ---------------------------------------------------------------------------
// Hash-based SPA router (5 routes)
// ---------------------------------------------------------------------------

function togglePanel(key: string): void {
  if (state.openPanels.has(key)) state.openPanels.delete(key);
  else state.openPanels.add(key);
  render();
}

function scrollToLandingSection(sectionId: string): void {
  if (typeof document === 'undefined') return;
  const target = document.getElementById(sectionId);
  if (!target) return;
  if (prefersReducedMotion()) {
    target.scrollIntoView({ block: 'start' });
    return;
  }
  target.scrollIntoView({ behavior: 'smooth', block: 'start' });
}

function navigate(route: UiRoute): void {
  state.navMenuOpen = false;
  state.walletMenuOpen = false;
  state.terminalMoreOpen = false;
  state.route = route;
  render();
  if (typeof window !== 'undefined') {
    const target = routeHref(route);
    try {
      if (window.location.hash !== target) {
        window.location.hash = target;
      }
    } catch {
      // Ignore hash update restrictions in sandboxed frames.
    }
    try {
      window.scrollTo(0, 0);
    } catch {
      // Ignore scroll failures in non-visual environments.
    }
  }
}

function syncRouteFromHash(): void {
  const next = parseRouteFromHash(window.location.hash);
  const changed = next !== state.route;
  state.route = next;
  state.navMenuOpen = false;
  state.walletMenuOpen = false;
  state.terminalMoreOpen = false;
  if (changed) render();
  try {
    window.scrollTo(0, 0);
  } catch {
    // Ignore scroll failures in non-visual environments.
  }
}

// ---------------------------------------------------------------------------
// Rendering: floating compact centered glass navbar + settings popover
// ---------------------------------------------------------------------------

function navStatusInfo(): { label: string; kind: string; detail: string } {
  const baseLabel = state.mode === 'demo' ? 'DEMO' : state.mode === 'testnet' ? 'TESTNET' : 'LIVE';
  let label = baseLabel;
  let kind = '';
  let detail = state.health?.pqTlsRecommended ?? 'Tinta indexer telemetry';
  if (state.healthState === 'demo') {
    label = 'DEMO';
  } else if (state.healthState === 'ok') {
    label = state.mode === 'testnet' ? 'TESTNET' : 'LIVE';
    kind = 'ok';
  } else if (state.healthState === 'degraded') {
    label = `${baseLabel} · DEGRADED`;
    kind = 'warn';
  } else if (state.healthState === 'error') {
    label = 'OFFLINE';
    kind = 'danger';
  }
  if (state.dataError) detail = indexerErrorForDisplay(state.dataError);
  else if (state.healthError) detail = state.healthError;
  return { label, kind, detail };
}

function buildNavPopover(): HTMLElement {
  const pop = el('div', 'glass-card nav-popover');
  pop.id = 'navSettingsPopover';
  pop.setAttribute('role', 'dialog');
  pop.setAttribute('aria-label', ui('Настройки индексера', 'Indexer settings'));

  const head = el('div', 'popover-head');
  const headLeft = el('span', 'micro-label', t('nav_popover_title'));
  const endpointFallback = ui('офлайн-фикстуры', 'offline fixtures');
  const endpoint = el(
    'span',
    'small muted popover-detail',
    state.client.baseUrl ?? endpointFallback
  );
  endpoint.title = state.client.baseUrl ?? endpointFallback;
  head.append(headLeft, endpoint);
  pop.append(head);

  const modeSection = el('div', 'popover-section');
  modeSection.append(el('div', 'micro-label', t('nav_popover_mode')));
  const landingModeOptions: Array<{ value: UiMode; label: string }> = [
    { value: 'mainnet', label: ui('Мейннет', 'Mainnet') },
    { value: 'testnet', label: ui('Тестнет', 'Testnet') },
  ];
  if (canUseDevMode()) {
    landingModeOptions.unshift(
      { value: 'demo', label: ui('Демо', 'Demo') },
      { value: 'local', label: ui('Локальный API', 'Local API') }
    );
    landingModeOptions.push({ value: 'custom', label: ui('Свой URL', 'Custom URL') });
  }
  const modeSelect = selectInput(
    'nav-mode-select',
    landingModeOptions,
    state.customUrlSelected ? 'custom' : state.mode
  );
  modeSelect.className = 'select nav-select';
  modeSelect.setAttribute('aria-label', ui('Режим индексера', 'Indexer mode'));
  modeSelect.addEventListener('change', () => {
    const next = modeSelect.value as UiMode;
    const currentSelection: UiMode = state.customUrlSelected ? 'custom' : state.mode;
    if (next === currentSelection) return;
    selectMode(next);
    showToast(`${t('toast_mode')}: ${next.toUpperCase()}`);
  });
  modeSection.append(modeSelect);
  if (canUseDevMode() && (state.mode === 'custom' || state.customUrlSelected)) {
    const customRow = el('div', 'nav-custom-row');
    const input = textInput(
      'nav-custom-url-input',
      state.customUrl,
      resolveTestnetApiBaseUrl(),
      'field-input grow mono'
    );
    input.addEventListener('input', () => {
      state.customUrl = input.value;
    });
    input.addEventListener('keydown', (event) => {
      if (event.key === 'Enter') {
        event.preventDefault();
        applyCustomUrl();
      }
    });
    const apply = button(t('apply'), 'btn-glass sm', 'btn-nav-apply-custom-url');
    apply.addEventListener('click', () => applyCustomUrl());
    customRow.append(input, apply);
    modeSection.append(customRow);
  }
  pop.append(modeSection);

  const kytStatus = getKytDisplayStatus(state.kytScreening, state.lang);
  const kytSection = el('div', 'popover-section');
  const kytTop = el('div', 'popover-row between');
  kytTop.append(
    el('span', 'micro-label', t('nav_popover_kyt')),
    cardMeta(kytStatus.label, kytStatus.kind === 'neutral' ? '' : kytStatus.kind)
  );
  kytSection.append(kytTop, el('div', 'small muted popover-detail', kytStatus.detail));
  if (state.kytError) {
    const kytErr = el('div', 'small muted popover-error', state.kytError);
    kytErr.title = state.kytError;
    kytSection.append(kytErr);
  }
  pop.append(kytSection);
  return pop;
}

function walletCtaLabel(): string {
  const watched = walletAdapter.address;
  if (!watched) return t('nav_wallet_connect');
  return shortAddress(watched.friendly);
}

function buildWalletMenuPopover(): HTMLElement {
  const pop = el('div', 'glass-card nav-popover nav-wallet-popover');
  pop.id = 'navWalletMenu';
  pop.setAttribute('role', 'dialog');
  pop.setAttribute('aria-label', t('nav_popover_wallet'));
  const watched = walletAdapter.address;

  const head = el('div', 'popover-head');
  const headLeft = el('span', 'micro-label', t('nav_popover_wallet'));
  const statusLabel = watched ? shortAddress(watched.friendly) : t('modal_no_wallet');
  const status = el('span', 'small muted popover-detail', statusLabel);
  if (watched) status.title = watched.raw;
  head.append(headLeft, status);
  pop.append(head);

  const watchSection = el('div', 'popover-section');
  const watchRow = el('div', 'nav-custom-row');
  const addressInput = textInput(
    'nav-wallet-address-input',
    state.walletInput,
    t('modal_wallet_input_ph'),
    'field-input grow mono'
  );
  addressInput.autocomplete = 'off';
  addressInput.addEventListener('input', () => {
    state.walletInput = addressInput.value;
  });
  addressInput.addEventListener('keydown', (event) => {
    if (event.key === 'Enter') {
      event.preventDefault();
      void handleWatchAddress();
    }
  });
  const watchBtn = button(t('modal_watch_btn'), 'btn-glass sm', 'nav-wallet-watch-btn');
  watchBtn.addEventListener('click', () => {
    void handleWatchAddress();
  });
  watchRow.append(addressInput, watchBtn);
  watchSection.append(watchRow);
  pop.append(watchSection);

  const actions = el('div', 'popover-actions');
  const connectBtn = button('TON Connect', 'btn-ceramic sm', 'nav-wallet-tonconnect-btn');
  connectBtn.disabled = state.busy !== null;
  connectBtn.addEventListener('click', () => {
    state.walletMenuOpen = false;
    void handleTonConnect();
  });
  actions.append(connectBtn);
  if (watched) {
    const disconnectBtn = button(t('modal_disconnect'), 'btn-glass sm', 'nav-wallet-disconnect-btn');
    disconnectBtn.addEventListener('click', () => {
      state.walletMenuOpen = false;
      handleDisconnectWallet();
    });
    actions.append(disconnectBtn);
  }
  const terminalBtn = button(t('nav_popover_wallet_manage'), 'btn ghost sm', 'nav-wallet-open-terminal');
  terminalBtn.addEventListener('click', () => {
    state.walletMenuOpen = false;
    if (!watched) state.openPanels.add('watch');
    navigate('terminal');
  });
  actions.append(terminalBtn);
  pop.append(actions);
  if (state.walletError) {
    pop.append(el('div', 'small muted popover-error', state.walletError));
  } else if (state.walletNotice) {
    const notice = el('div', 'small muted popover-detail', state.walletNotice);
    notice.title = state.walletNotice;
    pop.append(notice);
  }
  return pop;
}

function buildNav(): HTMLElement {
  const wrap = el('div', 'nav-wrap');
  const header = el('header', 'glass-card nav-bar');
  header.id = 'liquidNav';

  const brand = el('a', 'nav-brand');
  brand.href = routeHref('home');
  brand.setAttribute('aria-label', ui('TINTA — главная', 'TINTA — home'));
  brand.addEventListener('click', (event) => {
    event.preventDefault();
    navigate('home');
  });
  const squircle = el('div', 'crystal-squircle');
  squircle.append(buildBrandLogoImg('brand-logo-img'));
  const wordmark = el('div', 'nav-wordmark');
  wordmark.append(el('span', undefined, 'TINTA'));
  brand.append(squircle, wordmark);

  const links = el('nav', 'nav-links');
  links.setAttribute('aria-label', ui('Основная навигация', 'Primary navigation'));
  const controls = el('div', 'nav-controls');
  const isLanding = state.route === 'home';

  if (isLanding) {
    links.classList.add('nav-links-landing');
    const landingLinks: Array<[string, string]> = [
      ['products', t('nav_products')],
      ['yield', t('nav_yield')],
      ['developers', t('nav_developers')],
    ];
    for (const [sectionId, label] of landingLinks) {
      const link = button(label, 'nav-link nav-scroll-link', `nav-scroll-${sectionId}`);
      link.addEventListener('click', () => {
        scrollToLandingSection(sectionId);
      });
      links.append(link);
    }

    const cta = button(t('nav_cta_app'), 'btn-ceramic nav-cta', 'navLaunchBtn');
    cta.append(buildArrowSvg('up-right'));
    cta.addEventListener('click', () => {
      state.navMenuOpen = false;
      state.walletMenuOpen = false;
      if (typeof window !== 'undefined') {
        window.location.assign(resolveAppHref('/markets'));
      }
    });
    controls.append(cta);
  } else {
    links.classList.add('nav-links-app');
    const linkDefs: Array<[UiRoute, string]> = [
      ['markets', t('nav_markets')],
      ['terminal', t('nav_terminal')],
      ['vault', t('nav_vault')],
      ['security', t('nav_security')],
    ];
    for (const [route, label] of linkDefs) {
      const active = state.route === route;
      const link = el('a', `nav-link nav-tab${active ? ' active' : ''}`, label);
      link.href = routeHref(route);
      if (active) link.setAttribute('aria-current', 'page');
      link.addEventListener('click', (event) => {
        event.preventDefault();
        navigate(route);
      });
      links.append(link);
    }

    const status = navStatusInfo();
    const statusBtn = el('button', `nav-status-btn${status.kind ? ` ${status.kind}` : ''}`);
    statusBtn.type = 'button';
    statusBtn.id = 'navStatusBtn';
    statusBtn.title = status.detail;
    statusBtn.setAttribute('aria-expanded', state.navMenuOpen ? 'true' : 'false');
    statusBtn.setAttribute('aria-controls', 'navSettingsPopover');
    statusBtn.append(el('span', 'pulse-dot'), el('span', 'nav-status-label', status.label));
    statusBtn.addEventListener('click', () => {
      state.navMenuOpen = !state.navMenuOpen;
      state.walletMenuOpen = false;
      state.terminalMoreOpen = false;
      render();
    });
    controls.append(statusBtn);

    const walletCta = button(walletCtaLabel(), 'btn-ceramic nav-cta nav-wallet-cta', 'navWalletCta');
    walletCta.title = walletAdapter.address?.friendly ?? t('nav_wallet_connect');
    walletCta.setAttribute('aria-expanded', state.walletMenuOpen ? 'true' : 'false');
    walletCta.setAttribute('aria-controls', 'navWalletMenu');
    walletCta.addEventListener('click', () => {
      state.walletMenuOpen = !state.walletMenuOpen;
      state.navMenuOpen = false;
      state.terminalMoreOpen = false;
      render();
    });
    controls.append(walletCta);
  }

  header.append(brand, links, controls);
  wrap.append(header);
  if (state.navMenuOpen) wrap.append(buildNavPopover());
  if (state.walletMenuOpen) wrap.append(buildWalletMenuPopover());
  return wrap;
}

// ---------------------------------------------------------------------------
// Shared page helpers + footer
// ---------------------------------------------------------------------------

function buildPageHeader(eyebrow: string, title: string, sub?: string): HTMLElement {
  const head = el('div', 'page-head');
  const copy = el('div', 'page-head-copy');
  copy.append(
    el('div', 'micro-label page-eyebrow', eyebrow),
    el('h1', 'page-title display', title)
  );
  if (sub) copy.append(el('p', 'page-sub', sub));
  head.append(copy);
  return head;
}

function buildSectionHead(eyebrow: string, title: string, sub?: string): HTMLElement {
  const head = el('div', 'section-head-block');
  const left = el('div');
  left.append(
    el('div', 'micro-label section-eyebrow', eyebrow),
    el('h2', 'section-h2 display', title)
  );
  if (sub) left.append(el('p', 'section-sub', sub));
  head.append(left);
  return head;
}

function footerLink(label: string, route: UiRoute): HTMLAnchorElement {
  const link = el('a', 'footer-link', label);
  link.href = routeHref(route);
  link.addEventListener('click', (event) => {
    event.preventDefault();
    navigate(route);
  });
  return link;
}

function footerSectionLink(label: string, sectionId: string): HTMLAnchorElement {
  const link = el('a', 'footer-link', label);
  link.href = `#${sectionId}`;
  link.addEventListener('click', (event) => {
    event.preventDefault();
    if (state.route !== 'home') navigate('home');
    scrollToLandingSection(sectionId);
  });
  return link;
}

function footerAppLink(label: string, subRoute: string): HTMLAnchorElement {
  const link = el('a', 'footer-link', label);
  link.href = resolveAppHref(subRoute);
  return link;
}

function footerExternalLink(label: string, href: string): HTMLAnchorElement {
  const link = el('a', 'footer-link', label);
  link.href = href;
  link.target = '_blank';
  link.rel = 'noopener noreferrer';
  return link;
}

function quietRouteLink(label: string, route: UiRoute, id?: string): HTMLAnchorElement {
  const link = el('a', 'quiet-link', label);
  link.href = routeHref(route);
  if (id) link.id = id;
  link.addEventListener('click', (event) => {
    event.preventDefault();
    navigate(route);
  });
  return link;
}

function buildFooter(): HTMLElement {
  const footer = el('footer', 'footer site-footer');
  const grid = el('div', 'footer-grid');

  const colProduct = el('div', 'footer-col');
  colProduct.append(el('div', 'micro-label footer-col-title', t('footer_product')));
  colProduct.append(
    footerAppLink(t('nav_markets'), '/markets'),
    footerAppLink(t('nav_terminal'), '/trade'),
    footerAppLink('Swap', '/swap')
  );

  const colSecurity = el('div', 'footer-col');
  colSecurity.append(el('div', 'micro-label footer-col-title', t('footer_security')));
  colSecurity.append(
    footerExternalLink('Post-quantum WOTS+C', PQ_SPEC_URL),
    footerExternalLink('Lean 4 Proofs', FORMAL_SPEC_URL),
    footerExternalLink('Upgrade Runbook', UPGRADE_RUNBOOK_URL)
  );

  const colResources = el('div', 'footer-col');
  colResources.append(el('div', 'micro-label footer-col-title', t('footer_resources')));
  colResources.append(
    footerSectionLink(t('footer_api'), 'developers'),
    footerExternalLink(t('footer_docs'), SPEC_DOCS_URL),
    footerSectionLink(t('footer_about'), 'top')
  );

  grid.append(colProduct, colSecurity, colResources);
  footer.append(grid);

  const registryExplorer = buildRegistryExplorerLinksRow({
    registryConfigured: state.registryConfigured,
    registry: state.registry,
    mode: state.mode,
  });
  if (registryExplorer) {
    registryExplorer.classList.add('footer-registry-links');
    footer.append(registryExplorer);
  }

  const bottom = el('div', 'footer-bottom');
  const bottomMeta = el('div', 'footer-bottom-meta');
  const termsLink = el('a', 'footer-legal-link', t('footer_terms'));
  termsLink.href = './terms-of-use.html';
  const privacyLink = el('a', 'footer-legal-link', t('footer_privacy'));
  privacyLink.href = './privacy-policy.html';
  bottomMeta.append(
    el('span', undefined, '© 2026 Tinta Protocol'),
    termsLink,
    privacyLink
  );
  bottom.append(
    bottomMeta,
    el('span', 'footer-bottom-note', t('footer_risk'))
  );
  footer.append(bottom);
  return footer;
}

// ---------------------------------------------------------------------------
// Rendering: Quick Yield Terminal (shared by Home + Markets)
// ---------------------------------------------------------------------------

function updateHeroPreview(): void {
  const market = heroMarket();
  if (!market) return;
  const metrics = currentMetrics(market);
  const liveReady = state.livePrices !== null;
  const amt = Math.max(0, parseFloat(sanitizeAmountInput(state.heroAmount)) || 0);
  const projection = projectQuickYield(market, metrics, amt);
  const yearly = projection.yearlyTokens;
  const yearlyUsd = projection.yearlyUsd;
  const setText = (id: string, text: string): void => {
    const node = document.getElementById(id);
    if (node) node.textContent = text;
  };
  const loanSymbol = displayTokenSymbol(market.loanSymbol);
  setText('heroAmountUnit', loanSymbol);
  setText('heroCollateralLtv', `LLTV: ${market.lltvPct}%`);
  setText('heroSupplyApy', `${projection.supplyAprPct.toFixed(2)}%`);
  setText('heroYearlyYield', `+${formatNumberAmount(yearly)} ${loanSymbol}`);
  setText(
    'heroYearlyUsd',
    liveReady ? `≈ ${formatUsd(yearlyUsd)} ${t('term_per_year')}` : '—'
  );
  const displayedUtilPct =
    amt > 0 ? projection.postDepositUtilizationPct : metrics.utilizationPct;
  setText('heroUtilPct', `${displayedUtilPct.toFixed(1)}%`);
  const dilutedNote = document.getElementById('heroDilutedNote');
  if (dilutedNote) dilutedNote.hidden = !projection.diluted;
  const utilBar = document.getElementById('heroUtilBar');
  if (utilBar instanceof HTMLProgressElement) {
    utilBar.max = 100;
    utilBar.value = Math.max(0, Math.min(100, displayedUtilPct));
  }
  const cta = document.getElementById('heroSupplyAssetBtn');
  if (cta instanceof HTMLButtonElement) {
    cta.disabled = !(Number.isFinite(amt) && amt > 0);
    cta.replaceChildren(
      document.createTextNode(
        `${t('hero_supply_cta')} ${formatNumberAmount(amt)} ${loanSymbol}`
      ),
      buildArrowSvg('right')
    );
  }
}

function buildQuickYieldCard(): HTMLElement {
  const card = el('div', 'glass-card quick-terminal app-card');
  const market = heroMarket();
  const head = el('div', 'terminal-head');
  const headLeft = el('div');
  headLeft.append(
    el('div', 'micro-label', t('term_title')),
    el('div', 'terminal-title', t('term_sub'))
  );
  const tabs = el('div', 'hero-market-tabs');
  for (const m of sortedMarkets()) {
    const active = m.marketId === (market?.marketId ?? state.heroMarketId);
    const tab = button(
      displayPairLabel(m.colSymbol, m.loanSymbol),
      `hero-market-btn hero-asset-btn btn-glass${active ? ' active' : ''}`
    );
    tab.dataset.marketId = String(m.marketId);
    tab.id = `quick-market-${m.marketId}`;
    tab.addEventListener('click', () => selectMarket(m.marketId));
    tabs.append(tab);
  }
  head.append(headLeft, tabs);
  card.append(head);

  if (!market) {
    card.append(
      el(
        'div',
        'empty-state',
        heroApiStatus() === 'unavailable' ? t('api_status_unavailable') : t('hero_market_loading')
      )
    );
    return card;
  }

  const metrics = currentMetrics(market);
  const liveReady = state.livePrices !== null;
  const amt = Math.max(0, parseFloat(sanitizeAmountInput(state.heroAmount)) || 0);
  const projection = projectQuickYield(market, metrics, amt);
  const yearly = projection.yearlyTokens;
  const yearlyUsd = projection.yearlyUsd;

  const amountField = el('div', 'amount-field');
  const labelRow = el('div', 'amount-label-row');
  const ltvSpan = el('span', undefined, `LLTV: ${market.lltvPct}%`);
  ltvSpan.id = 'heroCollateralLtv';
  labelRow.append(el('span', undefined, t('term_deposit')), ltvSpan);
  const amountWrap = el('div', 'amount-wrap');
  const amountInput = textInput('heroAmountInput', state.heroAmount, '1000', 'field-input');
  amountInput.type = 'text';
  amountInput.inputMode = 'decimal';
  amountInput.autocomplete = 'off';
  amountInput.setAttribute('aria-label', t('term_deposit'));
  const unit = el('span', 'amount-unit', displayTokenSymbol(market.loanSymbol));
  unit.id = 'heroAmountUnit';
  amountWrap.append(amountInput, unit);
  const presetRow = el('div', 'preset-row');
  const presets: Array<[string, string]> = [
    ['100', '100'],
    ['1000', '1,000'],
    ['10000', '10,000'],
  ];
  const presetButtons: HTMLButtonElement[] = [];
  const syncPresetActive = (): void => {
    for (const b of presetButtons) {
      b.classList.toggle('active', b.dataset.preset === state.heroAmount);
    }
  };
  for (const [value, label] of presets) {
    const presetBtn = button(
      label,
      `hero-preset-btn preset-btn btn-glass${state.heroAmount === value ? ' active' : ''}`
    );
    presetBtn.dataset.preset = value;
    presetButtons.push(presetBtn);
    presetBtn.addEventListener('click', () => {
      state.heroAmount = value;
      amountInput.value = value;
      syncPresetActive();
      updateHeroPreview();
    });
    presetRow.append(presetBtn);
  }
  amountInput.addEventListener('input', () => {
    const sanitized = sanitizeAmountInput(amountInput.value);
    state.heroAmount = sanitized;
    if (amountInput.value !== sanitized) amountInput.value = sanitized;
    syncPresetActive();
    updateHeroPreview();
  });
  amountField.append(labelRow, amountWrap, presetRow);
  card.append(amountField);

  const readouts = el('div', 'glass-pill hero-readouts');
  const leftReadout = el('div', 'hero-readout');
  const apyValue = el('div', 'hero-readout-value', `${projection.supplyAprPct.toFixed(2)}%`);
  apyValue.id = 'heroSupplyApy';
  leftReadout.append(el('div', 'micro-label', t('hero_supply_apy')), apyValue);
  const rightReadout = el('div', 'hero-readout right');
  const yearlyValue = el(
    'div',
    'hero-readout-value emerald',
    `+${formatNumberAmount(yearly)} ${displayTokenSymbol(market.loanSymbol)}`
  );
  yearlyValue.id = 'heroYearlyYield';
  const yearlyUsdValue = el(
    'div',
    'hero-readout-sub',
    liveReady ? `≈ ${formatUsd(yearlyUsd)} ${t('term_per_year')}` : '—'
  );
  yearlyUsdValue.id = 'heroYearlyUsd';
  if (!liveReady) yearlyUsdValue.title = t('hero_prices_loading');
  rightReadout.append(
    el('div', 'micro-label', t('term_yearly')),
    yearlyValue,
    yearlyUsdValue
  );
  readouts.append(leftReadout, rightReadout);
  card.append(readouts);
  const dilutedNote = el(
    'div',
    'hero-diluted-note small muted',
    t('hero_diluted_note')
  );
  dilutedNote.id = 'heroDilutedNote';
  dilutedNote.hidden = !projection.diluted;
  card.append(dilutedNote);

  const displayedUtilPct =
    amt > 0 ? projection.postDepositUtilizationPct : metrics.utilizationPct;
  const utilRow = el('div', 'util-row');
  const utilHead = el('div', 'util-head');
  const utilVal = el('strong', undefined, `${displayedUtilPct.toFixed(1)}%`);
  utilVal.id = 'heroUtilPct';
  utilHead.append(el('span', undefined, t('term_util')), utilVal);
  const utilBar = progressBar(displayedUtilPct, 100, 'white-fill');
  utilBar.id = 'heroUtilBar';
  utilRow.append(utilHead, utilBar);
  card.append(utilRow);

  const cta = button(
    `${t('hero_supply_cta')} ${formatNumberAmount(amt)} ${displayTokenSymbol(market.loanSymbol)}`,
    'btn-ceramic btn-block hero-cta',
    'heroSupplyAssetBtn'
  );
  cta.append(buildArrowSvg('right'));
  cta.disabled = !(Number.isFinite(amt) && amt > 0);
  cta.addEventListener('click', () => {
    const rawAmount = sanitizeAmountInput(state.heroAmount);
    const parsedAmount = parseFloat(rawAmount);
    const hasAmount = Number.isFinite(parsedAmount) && parsedAmount > 0;
    if (!hasAmount) return;
    if (state.route === 'home') {
      if (typeof window !== 'undefined') {
        const amountParam = hasAmount ? `&amount=${encodeURIComponent(rawAmount)}` : '';
        window.location.assign(
          resolveAppHref(
            `/trade?market=${market.marketId}&action=supply${amountParam}`
          )
        );
      }
      return;
    }
    openTerminalModal({
      marketId: market.marketId,
      action: 'supply',
      amount: hasAmount ? rawAmount : undefined,
    });
  });
  card.append(cta);
  return card;
}

// ---------------------------------------------------------------------------
// Page 1 — Home showcase
// ---------------------------------------------------------------------------

function heroApiStatus(): 'ok' | 'connecting' | 'unavailable' {
  if (sortedMarkets().length > 0 && state.healthState !== 'error') return 'ok';
  if (state.healthState === 'error' || state.dataError) return 'unavailable';
  return 'connecting';
}

function buildRateTicker(): HTMLElement {
  const ticker = el('div', 'rate-ticker');
  ticker.setAttribute('role', 'list');
  const markets = sortedMarkets();
  if (markets.length === 0) {
    const status = heroApiStatus();
    const empty = el(
      'span',
      'rate-ticker-empty',
      status === 'unavailable' ? t('api_status_unavailable') : t('api_status_connecting')
    );
    empty.setAttribute('role', 'listitem');
    ticker.append(empty);
    return ticker;
  }
  const liveReady = state.livePrices !== null;
  for (const market of markets) {
    const metrics = currentMetrics(market);
    const pair = displayPairLabel(market.colSymbol, market.loanSymbol);
    const btn = button('', 'rate-ticker-item', `ticker-market-${market.marketId}`);
    const priceText = liveReady ? formatPairPrice(market, metrics) : '—';
    btn.append(
      buildTokenIcon(market.colSymbol, 'token-img ticker-token'),
      el(
        'span',
        undefined,
        `${pair} · ${priceText} · ${t('hero_ticker_supply')} ${metrics.supplyAprPct.toFixed(2)}% · LLTV ${market.lltvPct}%`
      )
    );
    if (!liveReady) btn.title = t('hero_prices_loading');
    btn.setAttribute('role', 'listitem');
    btn.addEventListener('click', () => {
      if (typeof window !== 'undefined') {
        window.location.assign(resolveAppHref(`/trade?market=${market.marketId}&action=supply`));
      }
    });
    ticker.append(btn);
  }
  return ticker;
}

function buildHeroSection(): HTMLElement {
  const kpis = aggregateKpis();
  const hasMarkets = sortedMarkets().length > 0;
  const liveReady = state.livePrices !== null;
  const section = el('section', 'hero');

  const inner = el('div', 'hero-inner');
  const eyebrowRow = el('div', 'hero-eyebrow-row');
  const eyebrow = el('div', 'hero-eyebrow glass-pill');
  eyebrow.append(
    el('span', 'pulse-dot'),
    el('span', undefined, t('hero_eyebrow'))
  );
  eyebrowRow.append(eyebrow);
  if (state.mode === 'testnet' || state.mode === 'demo') {
    const netLabel =
      state.mode === 'testnet' ? ui('ТЕСТНЕТ', 'TON TESTNET') : ui('ДЕМО', 'LOCAL DEMO');
    const netBadge = el('span', `hero-testnet-badge ${state.mode}`);
    netBadge.id = 'heroTestnetBadge';
    netBadge.setAttribute('role', 'status');
    netBadge.append(
      el('span', 'hero-testnet-dot'),
      el('span', undefined, netLabel)
    );
    eyebrowRow.append(netBadge);
  }

  const h1 = el('h1', 'hero-title display');
  const line2 = el('span', 'hero-line');
  line2.append(el('span', 'hero-outline', t('hero_h1_2')));
  h1.append(
    el('span', 'hero-line', t('hero_h1_1')),
    line2,
    el('span', 'hero-line', t('hero_h1_3'))
  );

  const sub = el('p', 'hero-sub');
  sub.append(
    el('span', 'hero-sub-line', t('hero_sub_1')),
    el('span', 'hero-sub-line', t('hero_sub_2'))
  );

  const ctas = el('div', 'hero-ctas');
  const launch = button(t('nav_cta'), 'btn-ceramic btn-lg', 'heroLaunchBtn');
  launch.append(buildArrowSvg('up-right'));
  launch.addEventListener('click', () => {
    if (typeof window !== 'undefined') {
      window.location.assign(resolveAppHref('/markets'));
    }
  });
  ctas.append(launch, buildGithubButton());
  inner.append(eyebrowRow, h1, sub, ctas);

  const status = heroApiStatus();
  if (status !== 'ok') {
    const statusPill = el(
      'div',
      `hero-api-status glass-pill${status === 'unavailable' ? ' error' : ''}`
    );
    statusPill.setAttribute('role', 'status');
    statusPill.append(
      el('span', 'pulse-dot'),
      el(
        'span',
        undefined,
        status === 'unavailable' ? t('api_status_unavailable') : t('api_status_connecting')
      )
    );
    inner.append(statusPill);
  }

  const metrics = el('div', 'hero-metrics');
  const addMetric = (value: string, label: string, id?: string): void => {
    const box = el('div', 'hero-metric');
    const val = el('div', 'metric-value display', value);
    if (id) val.id = id;
    box.append(val, el('div', 'metric-label', label));
    metrics.append(box);
  };
  addMetric(hasMarkets && liveReady ? formatUsd(kpis.tvlUsd) : '—', t('metric_tvl'), 'homeTvlValue');
  addMetric(
    hasMarkets && liveReady ? formatUsd(kpis.borrowedUsd) : '—',
    t('metric_borrowed'),
    'homeBorrowedValue'
  );
  const heroMarkets = sortedMarkets();
  const bestSupply =
    heroMarkets.length > 0
      ? Math.max(...heroMarkets.map((m) => currentMetrics(m).supplyAprPct))
      : null;
  addMetric(hasMarkets ? String(kpis.markets) : '—', t('metric_markets'), 'homeMarketsValue');
  addMetric(
    bestSupply !== null ? `${bestSupply.toFixed(2)}%` : '—',
    t('metric_best_supply'),
    'homeBestSupplyValue'
  );
  inner.append(metrics);
  if (hasMarkets && !liveReady) {
    const pricesStatus = el('div', 'meta-line', t('hero_prices_loading'));
    pricesStatus.id = 'heroLivePricesStatus';
    pricesStatus.setAttribute('role', 'status');
    inner.append(pricesStatus);
  }
  const registryPreview = buildRegistryPreviewNotice({
    registryConfigured: state.registryConfigured,
    registry: state.registry,
    mode: state.mode,
  });
  if (registryPreview) {
    registryPreview.classList.add('hero-registry-notice');
    inner.append(registryPreview);
  }

  section.append(inner, buildRateTicker());
  return section;
}

function buildModulesSection(): HTMLElement {
  const section = el('section', 'section-block');
  section.id = 'products';
  section.append(
    buildSectionHead(
      t('home_modules_eyebrow'),
      t('home_modules_title'),
      t('home_modules_sub')
    )
  );
  const grid = el('div', 'modules-grid');
  const defs: Array<{
    num: string;
    title: string;
    body: string;
    cta: string;
    appHref?: string;
    externalHref?: string;
    scrollTo?: string;
  }> = [
    {
      num: t('module_num_markets'),
      title: t('module_markets_title'),
      body: t('module_markets_body'),
      cta: t('module_markets_cta'),
      appHref: resolveAppHref('/markets'),
    },
    {
      num: t('module_num_terminal'),
      title: t('module_terminal_title'),
      body: t('module_terminal_body'),
      cta: t('module_terminal_cta'),
      appHref: resolveAppHref('/trade'),
    },
    {
      num: t('module_num_vault'),
      title: t('module_vault_title'),
      body: t('module_vault_body'),
      cta: t('module_vault_cta'),
      externalHref: PQ_SPEC_URL,
    },
  ];
  for (const def of defs) {
    const card = el('article', 'glass-card module-card');
    card.append(
      el('div', 'micro-label module-num', def.num),
      el('h3', 'module-title display', def.title),
      el('p', 'module-body', def.body)
    );
    const cta = el('a', 'module-link', def.cta);
    cta.append(buildArrowSvg('right'));
    if (def.externalHref) {
      cta.href = def.externalHref;
      cta.target = '_blank';
      cta.rel = 'noopener noreferrer';
    } else if (def.appHref) {
      cta.href = def.appHref;
    } else {
      cta.href = '#developers';
      cta.addEventListener('click', (event) => {
        event.preventDefault();
        scrollToLandingSection(def.scrollTo ?? 'developers');
      });
    }
    card.append(cta);
    grid.append(card);
  }
  section.append(grid);
  return section;
}

function buildYieldSection(): HTMLElement {
  const section = el('section', 'section-block split-grid split-5-7 yield-section');
  section.id = 'yield';
  const copy = el('div', 'yield-copy');
  copy.append(
    el('div', 'micro-label section-eyebrow', t('yield_eyebrow')),
    el('h2', 'section-h2 display', t('yield_title')),
    el('p', 'section-sub', t('yield_sub'))
  );
  const list = el('ul', 'bullet-list');
  for (const line of [t('yield_bullet_1'), t('yield_bullet_2'), t('yield_bullet_3')]) {
    const li = el('li', 'bullet-item');
    li.append(el('span', 'bullet-mark', '✓'), el('span', undefined, line));
    list.append(li);
  }
  copy.append(list);
  section.append(copy, buildQuickYieldCard());
  return section;
}

function buildApiPreviewCard(): HTMLElement {
  const card = el('div', 'glass-card api-code-card');
  const liveMarkets = state.marketsResp?.markets ?? [];
  const liveMarket = liveMarkets[0] ?? null;
  const apiStatus = heroApiStatus();

  const head = el('div', 'api-code-head');
  const req = el('div', 'row');
  req.append(
    el('span', 'pulse-dot'),
    el('span', 'api-method mono', 'GET'),
    el('span', 'api-endpoint mono', '/api/v1/markets')
  );

  let codeText: string;
  if (!liveMarket) {
    codeText =
      apiStatus === 'unavailable'
        ? t('api_preview_unavailable')
        : t('api_preview_connecting');
    head.append(
      req,
      badge(
        apiStatus === 'unavailable' ? ui('НЕДОСТУПЕН', 'OFFLINE') : ui('ЗАГРУЗКА', 'LOADING'),
        apiStatus === 'unavailable' ? 'danger' : 'neutral'
      )
    );
  } else {
    const m = liveMarket;
    const metrics = currentMetrics(m);
    const pairLabel = displayPairLabel(m.colSymbol, m.loanSymbol);
    const summary = {
      epochId: state.marketsResp?.epochId ?? state.health?.epochId ?? '—',
      marketId: m.marketId,
      name: pairLabel.replace('/', ' / '),
      lltvPct: m.lltvPct,
      utilizationPct: m.utilizationPct,
      sTotal: m.sTotal,
      bTotal: m.bTotal,
      rReserve: m.rReserve,
    };
    codeText = JSON.stringify(summary, null, 2);
    const derived = state.livePrices !== null ? { tvlUsd: formatCompactUsd(metrics.tvlUsd) } : null;
    head.append(req, badge('200 OK', 'ok'));
    if (derived) head.append(badge(`${ui('Рынок #0 TVL', 'Market #0 TVL')} ${derived.tvlUsd}`, 'neutral'));
    if (state.registryConfigured === false) {
      head.append(badge('Preview · Pre-Audit', 'neutral'));
    }
  }

  const code = el('code', undefined, codeText);
  const pre = el('pre', 'api-pre mono');
  pre.append(code);
  card.append(head, pre);
  return card;
}

function buildApiSection(): HTMLElement {
  const section = el('section', 'section-block split-grid split-5-7 api-section');
  section.id = 'developers';
  const copy = el('div', 'api-copy');
  copy.append(
    el('div', 'micro-label section-eyebrow', t('api_eyebrow')),
    el('h2', 'section-h2 display', t('api_title')),
    el('p', 'section-sub', t('api_sub'))
  );
  const statRow = el('div', 'api-stats');
  const addStat = (value: string, label: string): void => {
    const formal = value === '199';
    const box = formal
      ? el('a', 'api-stat api-stat-link')
      : el('div', 'api-stat');
    box.append(
      el('div', 'api-stat-value display', value),
      el('div', 'api-stat-label', label)
    );
    if (box instanceof HTMLAnchorElement) {
      box.href = FORMAL_SPEC_URL;
      box.target = '_blank';
      box.rel = 'noopener noreferrer';
      box.title = 'Lean 4 formal verification (199/199 theorems)';
    }
    statRow.append(box);
  };
  addStat('199', t('api_stat_theorems'));
  addStat('WOTS+C', t('api_stat_pq'));
  copy.append(statRow);
  section.append(copy, buildApiPreviewCard());
  return section;
}

function buildHomePage(): HTMLElement[] {
  return [
    buildHeroSection(),
    buildModulesSection(),
    buildYieldSection(),
    buildApiSection(),
  ];
}

// ---------------------------------------------------------------------------
// Page 2 — Markets (7-col table + C1 IRM curve + quick yield)
// ---------------------------------------------------------------------------

function buildIrmCard(): HTMLElement {
  const card = el('article', 'glass-card app-card irm-card');
  card.id = 'irm-card';
  const market = currentMarket();
  const metrics = market ? currentMetrics(market) : null;
  const rawKink = market
    ? (market as unknown as {
        kinkPct?: unknown;
        irmKinkPct?: unknown;
        optimalUtilizationPct?: unknown;
        uStarPct?: unknown;
      })
    : null;
  const irmMarketId = market?.marketId ?? 0;
  const irmParams = resolveMarketIrmParams(irmMarketId);
  const kinkPct = resolveMarketKinkPct(irmMarketId, rawKink);
  const reserveFactorPct = irmParams.reserveFactorPct;
  const utilPct =
    state.irmUtilPct !== null
      ? state.irmUtilPct
      : market
        ? market.utilizationPct
        : 0;
  const rStarAprPct =
    market && metrics
      ? deriveRStarAprPct(
          market.utilizationPct,
          metrics.borrowAprPct,
          kinkPct,
          irmParams.kD,
          irmParams.kU
        )
      : 10.5;
  const initialRates = computeIrmRates(
    utilPct,
    kinkPct,
    reserveFactorPct,
    rStarAprPct,
    irmParams.kD,
    irmParams.kU
  );

  const head = el('div', 'card-head irm-card-head');
  const titleWrap = el('div');
  titleWrap.append(
    el('div', 'micro-label', t('fig01_eyebrow')),
    el('h2', 'card-title display', t('fig01_title'))
  );
  const tools = el('div', 'irm-head-tools');
  const marketTabs = el('div', 'irm-market-tabs');
  const tabMarkets: Array<{ marketId: number; colSymbol: string; loanSymbol: string }> =
    sortedMarkets().length > 0
      ? sortedMarkets().map((m) => ({
          marketId: m.marketId,
          colSymbol: m.colSymbol,
          loanSymbol: m.loanSymbol,
        }))
      : [
          { marketId: 0, colSymbol: 'TON', loanSymbol: 'USDT' },
          { marketId: 1, colSymbol: 'tsTON', loanSymbol: 'USDT' },
          { marketId: 2, colSymbol: 'tsTON', loanSymbol: 'TON' },
        ];
  for (const m of tabMarkets) {
    const active = m.marketId === (market?.marketId ?? state.selectedMarketId);
    const pillBtn = button(
      displayPairLabel(m.colSymbol, m.loanSymbol),
      `irm-market-pill btn-glass sm${active ? ' active' : ''}`,
      `irm-market-${m.marketId}`
    );
    pillBtn.setAttribute('aria-pressed', active ? 'true' : 'false');
    pillBtn.addEventListener('click', () => selectMarket(m.marketId));
    marketTabs.append(pillBtn);
  }
  const kinkPill = el(
    'div',
    'glass-pill kink-pill',
    `${t('fig01_kink')}: ${formatKinkPct(kinkPct)}%`
  );
  kinkPill.id = 'irmKinkLabel';
  tools.append(marketTabs, kinkPill);
  head.append(titleWrap, tools);
  card.append(head);

  const wrap = el('div', 'canvas-stage irm-stage');
  wrap.id = 'irmChartWrap';
  const canvas = el('canvas', 'canvas-fill pixel-crisp');
  canvas.id = 'irmChartCanvas';
  canvas.setAttribute('aria-hidden', 'true');
  wrap.append(canvas);
  card.append(wrap);

  const readouts = el('div', 'irm-readouts');
  const group = el('div', 'irm-readout-group');
  const addReadout = (labelKey: string, valueId: string, initial: string): void => {
    const box = el('div', 'irm-readout');
    const label = el('span', 'irm-readout-label', `${t(labelKey)} `);
    const value = el('span', 'irm-readout-value', initial);
    value.id = valueId;
    box.append(label, value);
    group.append(box);
  };
  const nearLive = market ? Math.abs(utilPct - market.utilizationPct) < 0.05 : false;
  const displaySupplyAprPct =
    nearLive && metrics ? metrics.supplyAprPct : initialRates.supplyAprPct;
  const displayBorrowAprPct =
    nearLive && metrics ? metrics.borrowAprPct : initialRates.borrowAprPct;
  addReadout('fig01_util', 'irmUtilVal', `${initialRates.utilPct.toFixed(1)}%`);
  addReadout('fig01_supply', 'irmSupplyVal', `${displaySupplyAprPct.toFixed(2)}%`);
  addReadout('fig01_borrow', 'irmBorrowVal', `${displayBorrowAprPct.toFixed(2)}%`);
  readouts.append(group, el('span', 'micro-label', t('fig01_drag')));
  card.append(readouts);

  const slider = el('input', 'aegis-range irm-slider');
  slider.id = 'irmSlider';
  slider.type = 'range';
  slider.min = '0';
  slider.max = '100';
  slider.step = '0.1';
  slider.value = String(Math.round(utilPct * 10) / 10);
  slider.setAttribute('aria-label', ui('Загрузка пула', 'Pool utilization'));
  slider.addEventListener('input', () => {
    const value = Number(slider.value);
    state.irmUtilPct = Number.isFinite(value) ? Math.max(0, Math.min(100, value)) : 0;
    redrawIrmChart();
  });
  card.append(slider);
  return card;
}

function marketHumanSubtitle(market: MarketTelemetry): string {
  return displayTokenSubtitle(market.colSymbol, market.loanSymbol);
}

function buildMarketRow(market: MarketTelemetry): HTMLTableRowElement {
  const metrics = currentMetrics(market);
  const loanDecimals = resolveMarketLoanDecimals(market);
  const tr = el('tr', 'market-row');
  tr.dataset.marketId = String(market.marketId);
  tr.tabIndex = 0;
  const openRow = (): void => {
    openTerminalModal({ marketId: market.marketId, action: 'supply' });
  };
  tr.addEventListener('click', openRow);
  tr.addEventListener('keydown', (event) => {
    if (event.key === 'Enter' || event.key === ' ') {
      event.preventDefault();
      openRow();
    }
  });

  const tooltipBits: string[] = [];
  tooltipBits.push(metrics.paused ? 'PAUSED' : metrics.sunset ? 'SUNSET' : 'ACTIVE');
  tooltipBits.push(
    `CB ${metrics.cbUtilizationPct.toFixed(1)}%${metrics.cbTriggered ? ' (triggered)' : metrics.cbWarning ? ' (warning)' : ''}`
  );
  tooltipBits.push(`Quarantined ${metrics.quarantinedCount}`);
  const guards = metrics.securityGuards;
  if (guards) {
    if (guards.maxPriceJumpBps !== undefined) {
      tooltipBits.push(`maxPriceJumpBps=${guards.maxPriceJumpBps}`);
    }
    if (guards.maxSingleBorrow !== undefined) {
      tooltipBits.push(`maxSingleBorrow=${formatGuardAmount(guards.maxSingleBorrow)}`);
    }
    if (guards.maxSingleWithdraw !== undefined) {
      tooltipBits.push(`maxSingleWithdraw=${formatGuardAmount(guards.maxSingleWithdraw)}`);
    }
    if (guards.badDebtAutoPauseBps !== undefined) {
      tooltipBits.push(`badDebtAutoPauseBps=${guards.badDebtAutoPauseBps}`);
    }
    if (guards.anchorColPriceWad !== undefined) {
      tooltipBits.push(`anchorCol=$${formatWad(safeBigIntString(guards.anchorColPriceWad), 4)}`);
    }
    if (guards.anchorLoanPriceWad !== undefined) {
      tooltipBits.push(`anchorLoan=$${formatWad(safeBigIntString(guards.anchorLoanPriceWad), 4)}`);
    }
  }
  if (metrics.guardedTvlCapProgressPct !== null && metrics.guardedTvlCapUsd !== null) {
    tooltipBits.push(
      `guardedTvlCap=${metrics.guardedTvlCapProgressPct.toFixed(0)}% of ${formatUsd(metrics.guardedTvlCapUsd)}`
    );
  }
  const technicalLine = `Market #${market.marketId} · Basechain wc=0`;
  const tooltip = `${technicalLine} · ${tooltipBits.join(' · ')}`;
  tr.title = tooltip;

  const assetTd = el('td');
  const tokenCell = el('div', 'token-cell');
  const tokenWrap = el('div', 'token-icon-wrap');
  tokenWrap.append(buildTokenPairIcon(market.colSymbol, market.loanSymbol));
  const tokenText = el('div');
  const titleRow = el('div', 'token-title-row');
  const symbol = el('div', 'token-symbol', displayPairLabel(market.colSymbol, market.loanSymbol));
  symbol.title = tooltip;
  titleRow.append(symbol);
  if (metrics.paused || metrics.sunset) {
    titleRow.append(
      el('span', 'market-tag', metrics.paused ? t('market_paused') : t('market_sunset'))
    );
  }
  tokenText.append(titleRow, el('div', 'token-name', marketHumanSubtitle(market)));
  tokenCell.title = tooltip;
  tokenCell.append(tokenWrap, tokenText);
  assetTd.append(tokenCell);

  const suppliedTd = el('td');
  suppliedTd.append(
    el(
      'div',
      'cell-muted',
      `${formatUnitsCompact(metrics.tvlLoanUnits, loanDecimals)} ${displayTokenSymbol(market.loanSymbol)}`
    ),
    el('div', 'token-name', formatUsd(metrics.tvlUsd))
  );

  const supplyTd = el('td');
  supplyTd.append(el('span', 'cell-em', `${metrics.supplyAprPct.toFixed(2)}%`));

  const borrowTd = el('td');
  borrowTd.append(el('span', 'cell-muted', `${metrics.borrowAprPct.toFixed(2)}%`));

  const ltvTd = el('td');
  ltvTd.append(el('span', 'cell-muted', `${market.lltvPct}%`));

  const utilTd = el('td');
  const utilCell = el('div', 'util-cell');
  utilCell.append(
    progressBar(metrics.utilizationPct, 100, 'white-fill'),
    el('span', undefined, `${metrics.utilizationPct.toFixed(1)}%`)
  );
  utilTd.append(utilCell);

  const actionTd = el('td');
  actionTd.className = 'action-cell';
  const supplyBtn = button(t('row_supply'), 'btn-glass sm row-supply-btn');
  supplyBtn.append(buildArrowSvg('up-right'));
  supplyBtn.addEventListener('click', (event) => {
    event.stopPropagation();
    openRow();
  });
  actionTd.append(supplyBtn);

  tr.append(assetTd, suppliedTd, supplyTd, borrowTd, ltvTd, utilTd, actionTd);
  return tr;
}

function appendMarketRows(tbody: HTMLElement): void {
  const rows = filteredSortedMarkets();
  tbody.replaceChildren();
  if (rows.length === 0) {
    const tr = el('tr');
    const td = el('td', 'empty-cell', t('markets_empty'));
    td.colSpan = 7;
    tr.append(td);
    tbody.append(tr);
    return;
  }
  for (const market of rows) tbody.append(buildMarketRow(market));
}

function renderMarketsTableRows(): void {
  const tbody = document.getElementById('marketsTableBody');
  if (tbody) appendMarketRows(tbody);
}

function applyMarketFilter(filter: string): void {
  state.marketFilter = filter;
  const buttons = document.querySelectorAll('.mkt-filter-btn');
  buttons.forEach((node) => {
    if (node instanceof HTMLElement) {
      node.classList.toggle('active', node.dataset.filter === filter);
    }
  });
  renderMarketsTableRows();
}

function syncSortHeaders(): void {
  const headers = document.querySelectorAll<HTMLTableCellElement>('th[data-sort]');
  headers.forEach((th) => {
    const key = th.dataset.sort as MarketSortKey | undefined;
    if (!key) return;
    const label = th.dataset.label ?? '';
    const active = state.marketSortKey === key;
    const arrow = active ? (state.marketSortDir === 1 ? ' ↑' : ' ↓') : ' ↕';
    th.textContent = `${label}${arrow}`;
    th.setAttribute(
      'aria-sort',
      active ? (state.marketSortDir === 1 ? 'ascending' : 'descending') : 'none'
    );
  });
}

function applyMarketSort(key: MarketSortKey): void {
  if (state.marketSortKey === key) {
    state.marketSortDir = state.marketSortDir === 1 ? -1 : 1;
  } else {
    state.marketSortKey = key;
    state.marketSortDir = key === 'symbol' ? 1 : -1;
  }
  syncSortHeaders();
  renderMarketsTableRows();
}

function sortableTh(label: string, key: MarketSortKey): HTMLTableCellElement {
  const active = state.marketSortKey === key;
  const arrow = active ? (state.marketSortDir === 1 ? ' ↑' : ' ↓') : ' ↕';
  const th = el('th', undefined, `${label}${arrow}`);
  th.dataset.sort = key;
  th.dataset.label = label;
  th.setAttribute('tabindex', '0');
  th.setAttribute(
    'aria-sort',
    active ? (state.marketSortDir === 1 ? 'ascending' : 'descending') : 'none'
  );
  th.addEventListener('click', () => applyMarketSort(key));
  th.addEventListener('keydown', (event) => {
    if (event.key === 'Enter' || event.key === ' ') {
      event.preventDefault();
      applyMarketSort(key);
    }
  });
  return th;
}

function buildMarketsTableCard(): HTMLElement {
  const section = el('section', 'glass-card markets-card');
  const head = el('div', 'table-card-head');
  const label = el('div', 'micro-label', t('markets_table_label'));
  const toolbar = el('div', 'markets-toolbar');
  const filterGroup = el('div', 'mkt-filter-group');
  const filters: Array<[string, string]> = [
    ['ALL', 'filter_all'],
    ['USDT', 'filter_usdt'],
    ['TON', 'filter_ton'],
    ['LST', 'filter_lst'],
  ];
  for (const [value, key] of filters) {
    const filterBtn = button(
      t(key),
      `mkt-filter-btn btn-glass${state.marketFilter === value ? ' active' : ''}`
    );
    filterBtn.dataset.filter = value;
    filterBtn.addEventListener('click', () => applyMarketFilter(value));
    filterGroup.append(filterBtn);
  }
  const searchInput = el('input', 'search-input');
  searchInput.id = 'marketSearchInput';
  searchInput.type = 'text';
  searchInput.placeholder = t('markets_search');
  searchInput.value = state.marketSearch;
  searchInput.autocomplete = 'off';
  searchInput.setAttribute('aria-label', t('markets_search'));
  searchInput.addEventListener('input', () => {
    state.marketSearch = searchInput.value;
    renderMarketsTableRows();
  });
  toolbar.append(filterGroup, searchInput);
  head.append(label, toolbar);
  section.append(head);

  const tableWrap = el('div', 'table-wrap');
  const table = el('table', 'markets-table');
  const thead = el('thead');
  const headRow = el('tr');
  headRow.append(
    sortableTh(t('th_asset'), 'symbol'),
    sortableTh(t('th_supplied'), 'tvl'),
    sortableTh(t('th_supply_apy'), 'supplyApy'),
    sortableTh(t('th_borrow_apy'), 'borrowApy'),
    sortableTh(t('th_max_ltv'), 'maxLtv'),
    sortableTh(t('th_util'), 'util')
  );
  const actionTh = el('th', 'no-sort action-head', t('th_action'));
  headRow.append(actionTh);
  thead.append(headRow);
  const tbody = el('tbody');
  tbody.id = 'marketsTableBody';
  appendMarketRows(tbody);
  table.append(thead, tbody);
  tableWrap.append(table);
  section.append(tableWrap);
  return section;
}

function buildMarketsPage(): HTMLElement[] {
  const head = buildPageHeader(t('markets_eyebrow'), t('markets_title'), t('markets_sub'));
  const split = el('div', 'split-grid split-7-5 split-start');
  split.append(buildIrmCard(), buildQuickYieldCard());
  return [head, buildMarketsTableCard(), split];
}

// ---------------------------------------------------------------------------
// Page 3 — Terminal (action builder + live position risk)
// ---------------------------------------------------------------------------

function selectMarket(marketId: number): void {
  if (!Number.isInteger(marketId) || marketId < 0 || marketId > MAX_MARKET_ID) return;
  const list = sortedMarkets();
  if (list.length > 0 && !list.some((m) => m.marketId === marketId)) return;
  state.selectedMarketId = marketId;
  state.heroMarketId = marketId;
  state.terminalMoreOpen = false;
  state.irmUtilPct = null;
  state.poolAddressInput = '';
  state.userPositionAddressInput = '';
  state.userJettonWalletAddressInput = '';
  state.wtonMasterInput = '';
  state.recipientInput = '';
  state.oneClickDepositCol = false;
  state.built = null;
  state.buildError = null;
  state.signError = null;
  render();
}

function openTerminalModal(
  opts: { marketId?: number; action?: TxAction; amount?: string } = {}
): void {
  if (typeof opts.marketId === 'number' && Number.isInteger(opts.marketId)) {
    const list = sortedMarkets();
    const valid = opts.marketId >= 0 && opts.marketId <= MAX_MARKET_ID;
    const loaded = list.length === 0 || list.some((m) => m.marketId === opts.marketId);
    if (valid && loaded) {
      state.selectedMarketId = opts.marketId;
      state.heroMarketId = opts.marketId;
      state.irmUtilPct = null;
      state.poolAddressInput = '';
      state.userPositionAddressInput = '';
      state.userJettonWalletAddressInput = '';
      state.wtonMasterInput = '';
      state.recipientInput = '';
      state.oneClickDepositCol = false;
    }
  }
  if (opts.action && TX_ACTIONS.includes(opts.action)) {
    state.action = opts.action;
    state.guardInput = '0';
  }
  state.terminalMoreOpen = false;
  if (opts.amount !== undefined) {
    const clean = sanitizeAmountInput(opts.amount);
    state.amountInput = clean;
    state.heroAmount = clean;
  }
  state.built = null;
  state.buildError = null;
  state.signError = null;
  navigate('terminal');
}

function buildWalletStrip(): HTMLElement {
  const wrap = el('div', 'wallet-strip');
  const watched = walletAdapter.address;
  const kyt = getKytDisplayStatus(state.kytScreening, state.lang);
  const isDemoWallet = watched !== null && watched.raw === DEMO_ADDRESS.raw;
  const titleText = watched
    ? `${isDemoWallet ? t('wallet_demo_title') : t('wallet_watch_title')} · ${shortAddress(watched.friendly)}`
    : t('modal_no_wallet');
  const modeLabel =
    walletAdapter.mode === 'tonconnect'
      ? 'TON Connect v2'
      : isDemoWallet && state.mode === 'demo'
        ? t('wallet_mode_demo')
        : t('wallet_mode_watch');
  const kytLabel =
    kyt.code === 'clear'
      ? t('wallet_kyt_clear')
      : kyt.code === 'blocked'
        ? t('wallet_kyt_blocked')
        : kyt.code === 'unavailable'
          ? t('wallet_kyt_unavailable')
          : t('wallet_kyt_pending');

  const top = el('div', 'wallet-top');
  const ident = el('div', 'wallet-ident');
  const icon = el('span', 'wallet-icon');
  icon.append(buildWalletIconSvg());
  const identText = el('div', 'wallet-ident-text');
  const titleEl = el('div', 'wallet-title', titleText);
  if (watched) titleEl.title = watched.raw;
  identText.append(titleEl);
  if (watched) {
    const sub = el('div', 'wallet-sub', `${modeLabel} · ${kytLabel}`);
    sub.title = `${kyt.label} — ${kyt.detail}`;
    identText.append(sub);
  }
  ident.append(icon, identText);

  const right = el('div', 'wallet-actions');
  const tcBtn = button('TON Connect v2', 'btn ghost sm', 'btn-tonconnect');
  tcBtn.disabled = state.busy !== null;
  tcBtn.addEventListener('click', () => {
    void handleTonConnect();
  });
  right.append(tcBtn);
  if (watched) {
    const disconnectBtn = button(t('modal_disconnect'), 'btn ghost sm', 'btn-wallet-disconnect');
    disconnectBtn.addEventListener('click', () => handleDisconnectWallet());
    right.append(disconnectBtn);
  }
  top.append(ident, right);
  if (watched) wrap.title = watched.raw;
  wrap.append(top);

  if (state.walletError) {
    wrap.append(el('div', 'banner error compact', `${ui('Кошелёк', 'Wallet')}: ${state.walletError}`));
  } else if (state.walletNotice) {
    const notice = el('div', 'meta-line', state.walletNotice);
    notice.title = state.walletNotice;
    wrap.append(notice);
  }

  const watchOpen = state.openPanels.has('watch');
  const watchToggle = button(
    `${watchOpen ? '−' : '+'} ${t('wallet_watch_summary')}`,
    `text-toggle${watchOpen ? ' open' : ''}`,
    'btn-wallet-watch-toggle'
  );
  watchToggle.setAttribute('aria-expanded', watchOpen ? 'true' : 'false');
  watchToggle.addEventListener('click', () => togglePanel('watch'));
  wrap.append(watchToggle);

  if (watchOpen) {
    const watchPanel = el('div', 'wallet-watch-panel');
    const watchRow = el('div', 'row wallet-watch-row');
    const walletInput = textInput(
      'wallet-address-input',
      state.walletInput,
      t('modal_wallet_input_ph'),
      'field-input grow mono'
    );
    walletInput.addEventListener('input', () => {
      state.walletInput = walletInput.value;
    });
    walletInput.addEventListener('keydown', (event) => {
      if (event.key === 'Enter') {
        event.preventDefault();
        void handleWatchAddress();
      }
    });
    const watchBtn = button(t('modal_watch_btn'), 'btn-glass sm', 'btn-wallet-watch');
    watchBtn.addEventListener('click', () => {
      void handleWatchAddress();
    });
    watchRow.append(walletInput, watchBtn);
    watchPanel.append(watchRow);
    if (watched) {
      const rawLine = el('div', 'meta-line', watched.raw);
      rawLine.title = watched.raw;
      watchPanel.append(rawLine);
    }
    wrap.append(watchPanel);
  }
  return wrap;
}

function buildOutputBody(): HTMLElement {
  const wrap = el('div', 'output-body-inner');
  const built = state.built;
  if (!built) {
    wrap.append(el('div', 'empty-state', t('output_empty')));
    return wrap;
  }
  const badgeRow = el('div', 'badge-row');
  if (!built.requiresPqSignature) {
    badgeRow.append(badge('TEP-74 Jetton transfer body', 'accent'));
  } else if (built.signed) {
    badgeRow.append(badge(ui('Подписанный PQ BOC', 'Signed PQ BOC'), 'ok'));
  } else {
    badgeRow.append(
      badge(
        ui(
          'Черновик · нулевая подпись-заглушка',
          'Unsigned preview · zero placeholder signature'
        ),
        'warn'
      )
    );
  }
  badgeRow.append(
    badge(`${built.actionLabel} · ${ui('Рынок', 'Market')} #${built.marketId}`, 'neutral'),
    badge(`op ${built.opcodeHex}`, 'neutral')
  );
  if (built.subOpHex) badgeRow.append(badge(`subop ${built.subOpHex}`, 'neutral'));
  badgeRow.append(
    badge(
      `${ui('прикреплено', 'attached')} ${built.attachedTon} ${displayTokenSymbol('TON')}`,
      'neutral'
    ),
    badge(
      `${ui('минимум gas', 'gas floor')} ${built.gasFloor} ${displayTokenSymbol('TON')}`,
      'neutral'
    ),
    badge(`opId ${built.opId.toString()}`, 'neutral')
  );
  wrap.append(badgeRow);

  const breakdown = el('div', 'breakdown');
  for (const item of built.breakdown) {
    const row = el('div', 'breakdown-row');
    row.append(el('span', 'k', item.label), el('span', 'v', item.value));
    breakdown.append(row);
  }
  wrap.append(breakdown);

  const rawSection = el('div', 'output-raw');
  rawSection.append(el('div', 'micro-label details-label', t('output_raw')));
  const addCode = (label: string, value: string, id: string, copyId: string): void => {
    const section = el('div', 'output-section');
    const labelRow = el('div', 'output-label-row');
    labelRow.append(
      el('span', 'output-label', label),
      copyButton('Copy', () => value, copyId)
    );
    const block = el('div', 'code-block', value);
    block.id = id;
    section.append(labelRow, block);
    rawSection.append(section);
  };
  addCode(
    ui('Хеш payload (hex)', 'Payload hash (hex)'),
    built.payloadHashHex,
    'payload-hash-value',
    'copy-payload-hash'
  );
  addCode('BOC (hex)', built.bocHex, 'boc-hex-value', 'copy-boc-hex');
  addCode('BOC (base64)', built.bocBase64, 'boc-base64-value', 'copy-boc-base64');
  if (built.pqMessage) {
    const pqSection = el('div', 'output-section');
    const pqRow = el('div', 'output-label-row');
    pqRow.append(
      el('span', 'output-label', ui('Входы PQ msg_hash', 'PQ msg_hash inputs')),
      copyButton(ui('Копировать хеш payload', 'Copy payload hash'), () => built.payloadHashHex)
    );
    const pqBlock = el(
      'div',
      'code-block',
      `DOM_MSG "AEGISMSG" · workchain ${built.pqMessage.workchain} · networkId ${built.pqMessage.networkId}\n` +
        `contractAddr ${built.pqMessage.contractAddrHex}\n` +
        `leafIdx ${built.pqMessage.leafIdx} · validUntil ${built.pqMessage.validUntil}`
    );
    pqSection.append(pqRow, pqBlock);
    rawSection.append(pqSection);
  }
  const copyRow = el('div', 'row wrap');
  copyRow.append(
    copyButton(ui('Копировать хеш payload', 'Copy payload hash'), () => built.payloadHashHex),
    copyButton(ui('Копировать BOC hex', 'Copy BOC hex'), () => built.bocHex),
    copyButton(ui('Копировать BOC base64', 'Copy BOC base64'), () => built.bocBase64)
  );
  rawSection.append(copyRow);
  wrap.append(rawSection);
  return wrap;
}

function modalMaxAmount(market: MarketTelemetry): string {
  const colDecimals = resolveMarketColDecimals(market);
  const loanDecimals = resolveMarketLoanDecimals(market);
  const snapshot = buildUiSnapshot(market);
  const record = snapshot.record;
  const clean = (value: string): string => {
    const sanitized = sanitizeAmountInput(value);
    return sanitized && parseFloat(sanitized) > 0 ? sanitized : '';
  };
  const col = record ? clean(formatUnitsDisplay(parseIndexedUnits(record.colAmount, colDecimals), colDecimals)) : '';
  const sup = record ? clean(formatUnitsDisplay(parseIndexedUnits(record.supAmount, loanDecimals), loanDecimals)) : '';
  const debt = record ? clean(formatUnitsDisplay(parseIndexedUnits(record.debtAmount, loanDecimals), loanDecimals)) : '';
  if (state.action === 'withdraw_col') return col || state.amountInput;
  if (state.action === 'withdraw_sup') return sup || state.amountInput;
  if (state.action === 'emergency_exit') return (state.exitIsCol ? col : sup) || state.amountInput;
  if (state.action === 'repay') return debt || state.amountInput;
  if (state.action === 'borrow') {
    const result = simulateForState(market, snapshot).result;
    if (result) {
      const maxBorrow = clean(
        formatUnitsDisplay(result.current.maxBorrowAtHfTarget, loanDecimals)
      );
      if (maxBorrow) return maxBorrow;
    }
    return state.amountInput;
  }
  if (state.action === 'claim_refund') {
    const refund = state.claimIsCol
      ? record?.refundC
        ? clean(formatUnitsDisplay(parseIndexedUnits(record.refundC, colDecimals), colDecimals))
        : ''
      : record?.refundL
        ? clean(formatUnitsDisplay(parseIndexedUnits(record.refundL, loanDecimals), loanDecimals))
        : '';
    return refund || state.amountInput;
  }
  return state.amountInput || '1000';
}

function buildTerminalBuilderCard(): HTMLElement {
  const card = el('article', 'glass-card app-card terminal-builder');
  card.id = 'terminal-builder';

  const head = el('div', 'card-head');
  const titleWrap = el('div');
  titleWrap.append(el('h2', 'card-title display', t('builder_title')));
  head.append(
    titleWrap,
    state.unlockedKeystore
      ? el('span', 'card-meta mono', t('builder_keys_ready'))
      : appendArrowTo(
          quietRouteLink(t('builder_keys_locked'), 'vault', 'builder-unlock-keys-link'),
          'right'
        )
  );
  card.append(head);

  card.append(buildWalletStrip());

  const market = currentMarket();
  if (!market) {
    card.append(el('div', 'empty-state', t('modal_no_market')));
    return card;
  }

  const controlsSection = el('div', 'modal-section');
  const addActionBtn = (parent: HTMLElement, action: TxAction): void => {
    const actionBtn = button(
      actionDisplayLabel(action),
      `action-tab${state.action === action ? ' active' : ''}`,
      `modal-action-${action}`
    );
    actionBtn.dataset.action = action;
    actionBtn.addEventListener('click', () => {
      if (state.action === action) {
        if (state.terminalMoreOpen) {
          state.terminalMoreOpen = false;
          render();
        }
        return;
      }
      state.action = action;
      state.terminalMoreOpen = false;
      state.guardInput = '0';
      state.built = null;
      state.buildError = null;
      state.signError = null;
      render();
    });
    parent.append(actionBtn);
  };
  const tabsRow = el('div', 'modal-tabs-row');
  const primaryTabs = el('div', 'modal-tabs');
  addActionBtn(primaryTabs, 'supply');
  addActionBtn(primaryTabs, 'deposit_col');
  addActionBtn(primaryTabs, 'borrow');
  const isPrimaryAction =
    state.action === 'supply' ||
    state.action === 'borrow' ||
    state.action === 'deposit_col';
  const showSecondaryActionLabel = !isPrimaryAction && !state.terminalMoreOpen;
  const moreToggle = button(
    showSecondaryActionLabel
      ? actionDisplayLabel(state.action)
      : `${t('modal_more_actions')} ${state.terminalMoreOpen ? '▴' : '▾'}`,
    `action-more-toggle btn ghost sm${state.terminalMoreOpen || showSecondaryActionLabel ? ' active' : ''}`,
    'btn-terminal-more-actions'
  );
  moreToggle.setAttribute('aria-expanded', state.terminalMoreOpen ? 'true' : 'false');
  moreToggle.addEventListener('click', (event) => {
    event.stopPropagation();
    state.terminalMoreOpen = !state.terminalMoreOpen;
    if (state.terminalMoreOpen) {
      state.navMenuOpen = false;
      state.walletMenuOpen = false;
    }
    render();
  });
  tabsRow.append(primaryTabs, moreToggle);
  controlsSection.append(tabsRow);
  if (state.terminalMoreOpen) {
    const secondaryGrid = el('div', 'action-grid secondary-actions');
    for (const action of TX_ACTIONS) {
      if (action === 'supply' || action === 'deposit_col' || action === 'borrow') continue;
      addActionBtn(secondaryGrid, action);
    }
    controlsSection.append(secondaryGrid);
  }

  const form = el('div', 'form-grid');
  const symbol = actionSymbol(market);
  const isClaim = state.action === 'claim_refund';
  const amountWrap = el('div', 'amount-wrap modal-amount-wrap');
  const amountInput = textInput(
    'amount-input',
    state.amountInput,
    isClaim ? t('modal_amount_disabled_ph') : `100 ${symbol}`,
    'field-input mono'
  );
  amountInput.inputMode = 'decimal';
  amountInput.autocomplete = 'off';
  if (isClaim) amountInput.disabled = true;
  amountInput.addEventListener('input', () => {
    const sanitized = sanitizeAmountInput(amountInput.value);
    state.amountInput = sanitized;
    if (amountInput.value !== sanitized) amountInput.value = sanitized;
    invalidateDraft();
    refreshSimulatorReadout();
    updateModalPreview();
  });
  const maxBtn = button(t('modal_max'), 'btn-glass sm modal-max-btn', 'modalMaxBtn');
  maxBtn.disabled = isClaim || state.busy !== null;
  maxBtn.addEventListener('click', () => {
    const maxVal = modalMaxAmount(market);
    if (!maxVal) return;
    state.amountInput = maxVal;
    amountInput.value = maxVal;
    invalidateDraft();
    refreshSimulatorReadout();
    updateModalPreview();
  });
  amountWrap.append(amountInput, maxBtn);
  form.append(
    field(
      `${t('modal_amount')} (${symbol})`,
      amountWrap,
      state.action === 'wton_wrap'
        ? t('modal_hint_wrap')
        : isShareAction(state.action)
          ? t('modal_hint_share')
          : undefined
    )
  );

  if (state.action === 'borrow' || isShareAction(state.action)) {
    const guardLabel =
      state.action === 'borrow' ? t('modal_guard_borrow') : t('modal_guard_share');
    const guardInput = textInput('guard-input', state.guardInput, '0', 'field-input mono');
    guardInput.inputMode = 'decimal';
    guardInput.autocomplete = 'off';
    guardInput.addEventListener('input', () => {
      const sanitized = sanitizeAmountInput(guardInput.value);
      state.guardInput = sanitized;
      if (guardInput.value !== sanitized) guardInput.value = sanitized;
      invalidateDraft();
    });
    form.append(field(guardLabel, guardInput));
  }

  if (state.action === 'emergency_exit') {
    const exitSelect = selectInput(
      'exit-asset-select',
      [
        {
          value: 'col',
          label: ui(
            `Залог (${displayTokenSymbol(market.colSymbol)})`,
            `Collateral (${displayTokenSymbol(market.colSymbol)})`
          ),
        },
        {
          value: 'sup',
          label: ui(
            `Вклад (${displayTokenSymbol(market.loanSymbol)})`,
            `Supply (${displayTokenSymbol(market.loanSymbol)})`
          ),
        },
      ],
      state.exitIsCol ? 'col' : 'sup'
    );
    exitSelect.addEventListener('change', () => {
      state.exitIsCol = exitSelect.value !== 'sup';
      state.built = null;
      state.buildError = null;
      state.signError = null;
      render();
    });
    form.append(field(t('modal_exit_asset'), exitSelect, undefined, true));
  }
  if (state.action === 'claim_refund') {
    const claimSelect = selectInput(
      'claim-asset-select',
      [
        {
          value: 'col',
          label: ui(
            `Возврат залога refundC (${displayTokenSymbol(market.colSymbol)})`,
            `Collateral refundC (${displayTokenSymbol(market.colSymbol)})`
          ),
        },
        {
          value: 'loan',
          label: ui(
            `Возврат займа refundL (${displayTokenSymbol(market.loanSymbol)})`,
            `Loan refundL (${displayTokenSymbol(market.loanSymbol)})`
          ),
        },
      ],
      state.claimIsCol ? 'col' : 'loan'
    );
    claimSelect.addEventListener('change', () => {
      state.claimIsCol = claimSelect.value !== 'loan';
      state.built = null;
      state.buildError = null;
      state.signError = null;
      render();
    });
    form.append(field(t('modal_claim_asset'), claimSelect, undefined, true));
  }
  if (state.action === 'wton_wrap') {
    const oneClickWrap = el('label', 'checkbox-row');
    const oneClickBox = el('input');
    oneClickBox.type = 'checkbox';
    oneClickBox.id = 'oneclick-deposit-col';
    oneClickBox.checked = state.oneClickDepositCol;
    oneClickBox.addEventListener('change', () => {
      state.oneClickDepositCol = oneClickBox.checked;
      invalidateDraft();
    });
    oneClickWrap.append(oneClickBox, el('span', 'small muted', t('modal_oneclick')));
    form.append(oneClickWrap);
  }
  controlsSection.append(form);

  const previewBox = el('div', 'glass-pill modal-preview');
  previewBox.id = 'terminal-preview';
  previewBox.append(buildTerminalPreview());
  controlsSection.append(previewBox);
  card.append(controlsSection);

  const advancedOpen = state.openPanels.has('advanced');
  const advancedToggle = button(
    `${advancedOpen ? '−' : '+'} ${t('modal_advanced')}`,
    `text-toggle${advancedOpen ? ' open' : ''}`,
    'btn-terminal-advanced-toggle'
  );
  advancedToggle.setAttribute('aria-expanded', advancedOpen ? 'true' : 'false');
  advancedToggle.addEventListener('click', () => togglePanel('advanced'));
  card.append(advancedToggle);
  const advanced = el('div', 'terminal-advanced panel-body');
  const credRow = el(
    'div',
    'meta-line',
    `${state.unlockedKeystore ? t('modal_unlocked') : t('modal_locked')} · ${t('fig02_wasm')}: ${localizedWasmStatus()}`
  );
  advanced.append(credRow);
  const advGrid = el('div', 'form-grid');
  const recipientInput = textInput(
    'recipient-address-input',
    state.recipientInput,
    ui(
      'Необязательный отдельный адрес получателя / onBehalf в Basechain',
      'Optional distinct recipient / onBehalf Basechain address'
    ),
    'field-input mono'
  );
  recipientInput.addEventListener('input', () => {
    state.recipientInput = recipientInput.value;
    state.migrationStep1 = null;
    state.migrationStep2 = null;
    state.migrationStep1Sent = false;
    state.migrationStep2Sent = false;
    state.migrationError = null;
    invalidateDraft();
  });
  const defaultPool =
    resolveSelectedPoolAddress(market.marketId) ??
    (state.mode === 'demo' ? safeDefaultPoolAddressRaw(market.marketId) : '');
  const poolInput = textInput(
    'pool-address-input',
    state.poolAddressInput,
    defaultPool || ui(
      'Активный адрес IsolatedPool (из ProtocolRegistry)',
      'Active IsolatedPool address (from ProtocolRegistry)'
    ),
    'field-input mono'
  );
  poolInput.addEventListener('input', () => {
    state.poolAddressInput = poolInput.value;
    invalidateDraft();
  });
  const defaultPos =
    resolveActivePositionRecord(market.marketId)?.positionAddress ??
    (state.mode === 'demo' ? safeDefaultUserPositionAddressRaw(market.marketId) : '');
  const posInput = textInput(
    'userpos-address-input',
    state.userPositionAddressInput,
    defaultPos || ui(
      'Автоматически из подключённого кошелька',
      'Auto-resolved from connected wallet'
    ),
    'field-input mono'
  );
  posInput.addEventListener('input', () => {
    state.userPositionAddressInput = posInput.value;
    invalidateDraft();
  });
  const userJettonInput = textInput(
    'user-jetton-wallet-input',
    state.userJettonWalletAddressInput,
    ui(
      'Необязательный явный адрес user jetton wallet',
      'Optional explicit user jetton wallet address override'
    ),
    'field-input mono'
  );
  userJettonInput.addEventListener('input', () => {
    state.userJettonWalletAddressInput = userJettonInput.value;
    invalidateDraft();
  });
  const wtonMasterInputEl = textInput(
    'wton-master-input',
    state.wtonMasterInput,
    state.registry?.wtonMasterAddr ||
      ui(
        'Адрес wTON master (ProtocolRegistry или явно)',
        'wTON master address (ProtocolRegistry or explicit)'
      ),
    'field-input mono'
  );
  wtonMasterInputEl.addEventListener('input', () => {
    state.wtonMasterInput = wtonMasterInputEl.value;
    invalidateDraft();
  });
  const slotSelect = selectInput(
    'signing-slot-select',
    [0, 1, 2, 3].map((slot) => ({
      value: String(slot),
      label: ui(
        `Слот ${slot} · следующий лист #${leafTracker.getNextLeafIndex(slot)}`,
        `Slot ${slot} · next leaf #${leafTracker.getNextLeafIndex(slot)}`
      ),
    })),
    String(state.selectedSlot)
  );
  slotSelect.addEventListener('change', () => {
    const next = Number(slotSelect.value);
    if (Number.isInteger(next) && next >= 0 && next <= 3) {
      state.selectedSlot = saveSelectedPqSlot(persistentStorage, next);
      invalidateDraft();
    }
  });
  advGrid.append(
    field(t('modal_recipient'), recipientInput, t('modal_recipient_hint'), true),
    field(t('modal_pool'), poolInput, undefined, true),
    field(t('modal_userpos'), posInput, undefined, true),
    field(t('modal_userjetton'), userJettonInput, t('modal_userjetton_hint'), true),
    field(t('modal_wton'), wtonMasterInputEl, t('modal_wton_hint'), true),
    field(t('modal_slot'), slotSelect, undefined, true)
  );
  advanced.append(advGrid);
  if (advancedOpen) card.append(advanced);

  const outputOpen = state.openPanels.has('output');
  const outputHead = el('div', 'output-toggle-row');
  const outputToggle = button(
    `${outputOpen ? '−' : '+'} ${t('modal_output')}`,
    `text-toggle${outputOpen ? ' open' : ''}`,
    'btn-terminal-output-toggle'
  );
  outputToggle.setAttribute('aria-expanded', outputOpen ? 'true' : 'false');
  outputToggle.addEventListener('click', () => togglePanel('output'));
  outputHead.append(
    outputToggle,
    badge(
      state.built?.signed
        ? ui('Подписано', 'Signed')
        : state.built
          ? ui('Черновик', 'Draft')
          : ui('Ожидание', 'Idle'),
      state.built?.signed ? 'ok' : 'neutral'
    )
  );
  card.append(outputHead);
  if (outputOpen) {
    const outputBody = el('div', 'output-body');
    outputBody.id = 'output-panel-body';
    outputBody.append(buildOutputBody());
    card.append(outputBody);
  }

  if (state.busy) card.append(el('div', 'meta-line', state.busy));
  if (state.buildError) card.append(statusLine(state.buildError, 'error'));
  if (state.signError) card.append(statusLine(state.signError, 'error'));

  const actions = el('div', 'form-actions terminal-actions');
  const buildBtn = button(t('modal_build'), 'btn-glass', 'btn-build');
  buildBtn.disabled = state.busy !== null;
  buildBtn.addEventListener('click', () => {
    void handleBuild();
  });
  const signBtn = button(t('modal_sign'), 'btn-ceramic', 'btn-sign');
  signBtn.append(buildArrowSvg('up-right'));
  signBtn.disabled = state.busy !== null || state.built?.signed === true;
  if (state.built?.signed === true) {
    signBtn.title = ui(
      'Транзакция уже подписана — сбросьте черновик для новой подписи',
      'Transaction already signed — reset the draft to sign again'
    );
  }
  signBtn.addEventListener('click', () => {
    void handleSignAndBuild();
  });
  actions.append(buildBtn, signBtn);
  if (walletAdapter.mode === 'tonconnect') {
    const sendBtn = button(t('modal_send'), 'btn-glass', 'btn-tonconnect-send');
    sendBtn.disabled = state.busy !== null;
    sendBtn.addEventListener('click', () => {
      void handleTonConnectSend();
    });
    actions.append(sendBtn);
  }
  const resetBtn = button(t('modal_reset'), 'btn ghost sm', 'btn-reset-draft');
  resetBtn.disabled = state.busy !== null;
  resetBtn.addEventListener('click', () => {
    state.built = null;
    state.buildError = null;
    state.signError = null;
    state.poolAddressInput = '';
    state.userPositionAddressInput = '';
    state.userJettonWalletAddressInput = '';
    state.wtonMasterInput = '';
    state.recipientInput = '';
    state.openPanels.delete('output');
    render();
  });
  actions.append(resetBtn);
  card.append(actions);
  return card;
}

function buildHealthCard(market: MarketTelemetry | null): HTMLElement {
  const card = el('article', 'glass-card app-card health-card');
  card.id = 'health-card';
  const hfTargetWad = market ? marketHfTargetWadFor(market.marketId) : null;
  const hfTarget = hfTargetWad === null ? null : Number(hfTargetWad) / 1e18;
  const snapshot = market ? buildUiSnapshot(market) : null;
  const live =
    market && snapshot ? resolveLiveHf(market, snapshot) : { value: null, authoritative: false };
  const hfKind =
    live.value === null
      ? ''
      : live.value < 1
        ? 'danger'
        : hfTarget === null
          ? ''
          : live.value < hfTarget
            ? 'warn'
            : 'ok';
  const statusLabel =
    live.value === null
      ? ui('НЕТ ПОЗИЦИИ', 'NO POSITION')
      : live.value < 1
        ? ui('РИСК', 'RISK')
        : hfTarget === null
          ? '—'
          : live.value < hfTarget
            ? ui('ВНИМАНИЕ', 'CAUTION')
            : ui('БЕЗОПАСНО', 'SAFE');
  const statusKind =
    live.value === null ? 'neutral' : hfKind === 'ok' ? 'ok' : hfKind === 'warn' ? 'warn' : 'danger';

  const head = el('div', 'card-head');
  const titleWrap = el('div');
  titleWrap.append(
    el('div', 'micro-label', t('fig03_card_eyebrow')),
    el('h2', 'card-title display', t('fig03_card_title'))
  );
  head.append(titleWrap, badge(statusLabel, statusKind));
  card.append(head);

  const tabs = el('div', 'seg-tabs seg-tabs-start');
  const tabDefs: Array<[TerminalRiskTab, string, string]> = [
    ['risk', 'health-tab-risk', t('risk_tab_risk')],
    ['position', 'health-tab-position', t('risk_tab_position')],
  ];
  for (const [tab, id, label] of tabDefs) {
    const active = state.terminalRiskTab === tab;
    const tabBtn = button(label, `seg-tab${active ? ' active' : ''}`, id);
    tabBtn.setAttribute('aria-pressed', active ? 'true' : 'false');
    tabBtn.addEventListener('click', () => {
      state.terminalRiskTab = tab;
      render();
    });
    tabs.append(tabBtn);
  }
  card.append(tabs);

  if (!market || !snapshot) {
    card.append(el('div', 'empty-state', t('fig03_no_market')));
    return card;
  }

  const record = snapshot.record;
  const simNow = simulateForState(market, snapshot);
  const stress = stressSimResult(market, snapshot);
  const drop = stress?.current.liquidationDropBps ?? simNow.result?.current.liquidationDropBps ?? null;
  const ltvPct = positionLtvPct(market, snapshot);
  const colDec = resolveMarketColDecimals(market);
  const loanDec = resolveMarketLoanDecimals(market);
  const colUnits = record ? parseIndexedUnits(record.colAmount, colDec) : 0n;
  const pendingColUnits = record
    ? resolvePendingWdColAssetsUnits({
        pendingWdCol: record.pendingWdCol,
        colDecimals: colDec,
        cTotal: snapshot.pool.cTotal,
        cShares: snapshot.pool.cShares,
      })
    : 0n;
  const effectiveColUnits = colUnits + pendingColUnits;
  const supUnits = record ? parseIndexedUnits(record.supAmount, loanDec) : 0n;
  const debtUnits = record ? parseIndexedUnits(record.debtAmount, loanDec) : 0n;
  const pendingSupUnits = record ? parseIndexedUnits(record.pendingWdSup, loanDec) : 0n;
  const refundLUnits = record ? parseIndexedUnits(record.refundL ?? '0', loanDec) : 0n;
  const refundCUnits = record ? parseIndexedUnits(record.refundC ?? '0', colDec) : 0n;

  if (state.terminalRiskTab === 'risk') {
    const riskBody = el('div', 'risk-tab-body');

    const hfPanel = el('div', 'hf-panel');
    const hfTop = el('div', 'hf-top');
    const hfLeft = el('div', 'hf-left');
    const hfReadout = el(
      'div',
      `hf-big${hfKind ? ` ${hfKind}` : ''}`,
      live.value === null ? '—' : formatHfNumber(live.value)
    );
    hfReadout.id = 'hfReadout';
    hfLeft.append(el('div', 'micro-label', t('fig03_hf_label')), hfReadout);
    const hfSide = el('div', 'hf-side');
    const ltvLine = el('div', 'hf-side-line');
    const ltvVal = el('span', 'hf-side-value', record ? `${ltvPct.toFixed(2)}%` : '—');
    ltvVal.id = 'hfLtvVal';
    ltvLine.append(el('span', 'stat-label', `${t('fig03_ltv')}: `), ltvVal);
    const bufLine = el('div', 'hf-side-line');
    const bufVal = el('span', 'hf-side-value', drop === null ? '—' : `-${(drop / 100).toFixed(2)}%`);
    bufVal.id = 'hfBufferVal';
    bufLine.append(el('span', 'stat-label', `${t('fig03_buf')}: `), bufVal);
    hfSide.append(ltvLine, bufLine);
    hfTop.append(hfLeft, hfSide);
    hfPanel.append(hfTop);
    riskBody.append(hfPanel);

    const simBlock = el('div', 'sim-block');
    const sliderHead = el('div', 'slider-head');
    const sliderLabel = el('span', undefined, t('fig03_stress'));
    const sliderValue = el('strong', undefined, `${state.priceDropPct}%`);
    sliderValue.id = 'price-drop-label';
    sliderHead.append(sliderLabel, sliderValue);
    const slider = el('input', 'aegis-range');
    slider.id = 'price-drop-slider';
    slider.type = 'range';
    slider.min = '0';
    slider.max = '90';
    slider.step = '1';
    slider.value = String(state.priceDropPct);
    slider.setAttribute(
      'aria-label',
      ui('Процент падения цены залога в симуляции', 'Simulated collateral price drop percentage')
    );
    slider.addEventListener('input', () => {
      const value = Number(slider.value);
      state.priceDropPct = Number.isFinite(value) ? Math.max(0, Math.min(90, value)) : 0;
      refreshPriceDropSim();
    });
    const deltaLine = el(
      'div',
      'hf-delta-line mono',
      stress
        ? `HF ${formatWad(stress.current.healthFactorWad)} → ${formatWad(stress.simulated.healthFactorWad)} · Δ ${formatSignedWad(stress.hfDeltaWad)}`
        : 'HF —'
    );
    deltaLine.id = 'hfDeltaLine';
    simBlock.append(sliderHead, slider, deltaLine);
    riskBody.append(simBlock);

    const summaryRow = el('div', 'position-summary-row');
    const addSummary = (label: string, value: string): void => {
      const cell = el('div', 'summary-cell');
      cell.append(el('div', 'micro-label', label), el('div', 'summary-value mono', value));
      summaryRow.append(cell);
    };
    const colSymbol = displayTokenSymbol(market.colSymbol);
    const loanSymbol = displayTokenSymbol(market.loanSymbol);
    addSummary(t('fig03_col'), record ? `${formatUnitsCompact(colUnits, colDec)} ${colSymbol}` : '—');
    addSummary(t('fig03_debt'), record ? `${formatUnitsCompact(debtUnits, loanDec)} ${loanSymbol}` : '—');
    addSummary(t('fig03_deposit'), record ? `${formatUnitsCompact(supUnits, loanDec)} ${loanSymbol}` : '—');
    addSummary(
      t('fig03_refund'),
      record
        ? `${formatUnitsCompact(refundCUnits, colDec)} ${colSymbol} · ${formatUnitsCompact(refundLUnits, loanDec)} ${loanSymbol}`
        : '—'
    );
    riskBody.append(summaryRow);
    card.append(riskBody);
    return card;
  }

  const posBody = el('div', 'position-tab-body');
  posBody.append(
    el(
      'div',
      'meta-line',
      `${displayPairLabel(market.colSymbol, market.loanSymbol)} · ${ui('Рынок', 'Market')} #${market.marketId}`
    )
  );
  if (record) {
    const grid = el('div', 'position-grid');
    const addItem = (label: string, value: string): void => {
      const item = el('div', 'position-item');
      item.append(el('span', 'stat-label', label), el('div', 'stat-value mono', value));
      grid.append(item);
    };
    const colSymbol = displayTokenSymbol(market.colSymbol);
    const loanSymbol = displayTokenSymbol(market.loanSymbol);
    addItem(ui('Залог', 'Collateral'), `${formatUnitsCompact(colUnits, colDec)} ${colSymbol}`);
    addItem(
      ui('Ожидает вывода', 'Pending Withdraw'),
      `${formatUnitsCompact(pendingColUnits, colDec)} ${colSymbol}`
    );
    addItem(
      ui('Эффективный залог', 'Effective Collateral'),
      `${formatUnitsCompact(effectiveColUnits, colDec)} ${colSymbol}`
    );
    addItem(
      ui('Вклад', 'Supply'),
      `${formatUnitsCompact(supUnits, loanDec)} ${loanSymbol}`
    );
    addItem(ui('Долг', 'Debt'), `${formatUnitsCompact(debtUnits, loanDec)} ${loanSymbol}`);
    addItem(
      ui('Ожидает вывода (вклад)', 'Pending Withdraw Sup'),
      `${formatUnitsCompact(pendingSupUnits, loanDec)} ${loanSymbol}`
    );
    addItem(
      ui('Возврат займа (refundL · доступен)', 'Refund Loan (refundL · claimable)'),
      `${formatUnitsCompact(refundLUnits, loanDec)} ${loanSymbol}`
    );
    addItem(
      ui('Возврат залога (refundC · доступен)', 'Refund Collateral (refundC · claimable)'),
      `${formatUnitsCompact(refundCUnits, colDec)} ${colSymbol}`
    );
    posBody.append(grid);

    const refundRow = el('div', 'form-actions');
    const claimCBtn = button(
      `${t('fig03_claim_c')} (${formatUnitsCompact(refundCUnits, colDec)} ${displayTokenSymbol(market.colSymbol)})`,
      'btn-glass sm',
      'btn-claim-refund-c'
    );
    claimCBtn.disabled = state.busy !== null;
    claimCBtn.addEventListener('click', () => {
      void handleClaimRefund(true);
    });
    const claimLBtn = button(
      `${t('fig03_claim_l')} (${formatUnitsCompact(refundLUnits, loanDec)} ${displayTokenSymbol(market.loanSymbol)})`,
      'btn-glass sm',
      'btn-claim-refund-l'
    );
    claimLBtn.disabled = state.busy !== null;
    claimLBtn.addEventListener('click', () => {
      void handleClaimRefund(false);
    });
    refundRow.append(claimCBtn, claimLBtn);
    posBody.append(refundRow);
  } else {
    posBody.append(
      el(
        'div',
        'empty-state',
        state.walletError
          ? t('fig03_no_position')
          : walletAdapter.address
            ? `${t('fig03_no_position_for')} ${shortAddress(walletAdapter.address.raw)} · ${displayPairLabel(market.colSymbol, market.loanSymbol)}.`
            : t('fig03_watch_hint')
      )
    );
    if (state.accountError) posBody.append(statusLine(state.accountError, 'plain'));
  }
  const readout = el('div');
  readout.id = 'sim-readout';
  readout.append(buildSimulatorReadout(market, snapshot));
  posBody.append(readout);
  card.append(posBody);
  return card;
}

function buildTerminalPage(): HTMLElement[] {
  const head = el('div', 'page-head terminal-page-head');
  const copy = el('div', 'page-head-copy');
  copy.append(
    el('div', 'micro-label page-eyebrow', t('terminal_eyebrow')),
    el('h1', 'page-title display', t('terminal_title')),
    el('p', 'page-sub', t('terminal_sub'))
  );

  const aside = el('div', 'page-head-side');
  const marketTabs = el('div', 'terminal-market-tabs');
  const markets = sortedMarkets();
  for (const m of markets) {
    const active = m.marketId === state.selectedMarketId;
    const tab = button(
      displayPairLabel(m.colSymbol, m.loanSymbol),
      `terminal-market-tab btn-glass sm${active ? ' active' : ''}`,
      `terminal-market-${m.marketId}`
    );
    tab.addEventListener('click', () => selectMarket(m.marketId));
    marketTabs.append(tab);
  }
  if (markets.length === 0) {
    marketTabs.append(el('span', 'meta-line', t('hero_market_loading')));
  }
  aside.append(marketTabs);
  head.append(copy, aside);

  const workspace = el('div', 'split-grid split-7-5 terminal-workspace');
  workspace.append(buildTerminalBuilderCard(), buildHealthCard(currentMarket()));
  return [head, workspace];
}

// ---------------------------------------------------------------------------
// Page 4 — PQ Keys (encrypted keystore + 4-slot device tracker)
// ---------------------------------------------------------------------------

function storedKeystoreExists(): boolean {
  if (state.unlockedKeystore) return true;
  try {
    return Boolean(keystoreVault?.loadKeystore());
  } catch {
    return true;
  }
}

function buildVaultPasswordInput(): HTMLInputElement {
  const input = el('input', 'field-input vault-password');
  input.id = 'keystore-password';
  input.type = 'password';
  input.autocomplete = 'off';
  input.placeholder = t('fig02_password_ph');
  input.setAttribute('aria-label', t('fig02_password'));
  // Never retain keystore passwords in JS state; read directly from the input
  // and clear it before awaiting the async action.
  input.value = '';
  return input;
}

function readVaultPasswordAndRun(action: (pw: string) => Promise<void> | void): () => void {
  return () => {
    const input = document.getElementById('keystore-password');
    if (!(input instanceof HTMLInputElement)) return;
    const pw = input.value;
    input.value = '';
    void Promise.resolve(action(pw));
  };
}

function keystoreOverwriteWarningText(): string {
  return ui(
    'В локальном хранилище уже есть PQ-keystore. Перезапись сбросит выделение WOTS-листьев и может заблокировать активные позиции — сначала убедитесь, что резервная копия сохранена.',
    'A stored PQ keystore already exists. Overwriting resets WOTS leaf allocation and may lock out active positions — make sure you have backed it up first.'
  );
}

function buildKeystoreCoreCard(): HTMLElement {
  const card = el('article', 'glass-card app-card keystore-card');
  card.id = 'pq-keystore-card';
  const hasStored = storedKeystoreExists();

  const head = el('div', 'card-head');
  const titleWrap = el('div');
  titleWrap.append(el('h2', 'card-title display', t('vault_keystore_title')));
  head.append(
    titleWrap,
    cardMeta(
      state.unlockedKeystore
        ? t('vault_status_unlocked')
        : hasStored
          ? t('vault_status_locked')
          : t('vault_key_none'),
      state.unlockedKeystore ? 'ok' : ''
    )
  );
  card.append(head);

  const tabs = el('div', 'seg-tabs seg-tabs-start');
  const tabDefs: Array<[VaultLeftTab, string, string]> = [
    ['key', 'vault-tab-key', t('vault_tab_key')],
    ['backup', 'vault-tab-backup', t('vault_tab_backup')],
  ];
  for (const [tab, id, label] of tabDefs) {
    const active = state.vaultLeftTab === tab;
    const tabBtn = button(label, `seg-tab${active ? ' active' : ''}`, id);
    tabBtn.setAttribute('aria-pressed', active ? 'true' : 'false');
    tabBtn.addEventListener('click', () => {
      state.vaultLeftTab = tab;
      render();
    });
    tabs.append(tabBtn);
  }
  card.append(tabs);

  if (state.vaultLeftTab === 'key') {
    const body = el('div', 'vault-tab-body');
    const unlocked = state.unlockedKeystore;
    if (unlocked) {
      body.append(statusLine(t('vault_key_active'), 'ok'));
      const rootHex = `0x${unlocked.public.root_hex}`;
      const rootRow = el('div', 'key-root-row');
      const rootText = el('span', 'mono key-root-text', truncateHex(rootHex, 14, 10));
      rootText.title = rootHex;
      rootRow.append(rootText, copyButton('Copy', () => rootHex, 'btn-copy-root'));
      body.append(rootRow);
      const actions = el('div', 'form-actions');
      const btnLock = button(t('fig02_lock'), 'btn-ceramic sm', 'btn-keystore-lock');
      btnLock.disabled = state.busy !== null;
      btnLock.addEventListener('click', () => lockKeystore());
      actions.append(btnLock);
      body.append(actions);
    } else if (hasStored) {
      body.append(el('div', 'hint', t('vault_key_found')));
      body.append(buildVaultPasswordInput());
      const actions = el('div', 'form-actions');
      const btnUnlock = button(t('fig02_unlock'), 'btn-ceramic sm', 'btn-keystore-unlock');
      btnUnlock.disabled = state.busy !== null;
      btnUnlock.addEventListener('click', readVaultPasswordAndRun((pw) => unlockKeystore(pw)));
      actions.append(btnUnlock);
      body.append(actions);
      if (state.confirmOverwriteKeystore === true) {
        const warning = el(
          'div',
          'status-line error keystore-overwrite-warning',
          keystoreOverwriteWarningText()
        );
        warning.id = 'keystore-overwrite-warning';
        const confirmBtn = button(
          ui('Подтвердить перезапись', 'Confirm overwrite'),
          'btn-glass sm danger',
          'btn-keystore-create-confirm'
        );
        confirmBtn.disabled = state.busy !== null;
        confirmBtn.addEventListener(
          'click',
          readVaultPasswordAndRun((pw) => createEncryptedKeystore(pw))
        );
        const cancelBtn = button(ui('Отмена', 'Cancel'), 'btn ghost sm', 'btn-keystore-create-cancel');
        cancelBtn.disabled = state.busy !== null;
        cancelBtn.addEventListener('click', () => {
          state.confirmOverwriteKeystore = false;
          render();
        });
        actions.append(warning, confirmBtn, cancelBtn);
      } else {
        const recreate = button(t('vault_recreate'), 'text-toggle', 'btn-keystore-create');
        recreate.disabled = state.busy !== null;
        recreate.addEventListener('click', () => {
          state.confirmOverwriteKeystore = true;
          state.ksStatus = ui(
            'Подтвердите перезапись существующего PQ-keystore.',
            'Confirm overwriting the existing PQ keystore.'
          );
          state.ksStatusKind = 'info';
          render();
        });
        body.append(recreate);
      }
      const backupTabBtn = button(t('vault_recreate'), 'text-toggle', 'btn-vault-goto-backup');
      backupTabBtn.addEventListener('click', () => {
        state.vaultLeftTab = 'backup';
        render();
      });
      body.append(backupTabBtn);
    } else {
      body.append(el('div', 'hint', t('vault_key_none')));
      body.append(buildVaultPasswordInput());
      const actions = el('div', 'form-actions');
      const btnCreate = button(t('fig02_create'), 'btn-ceramic sm', 'btn-keystore-create');
      btnCreate.disabled = state.busy !== null;
      btnCreate.addEventListener('click', readVaultPasswordAndRun((pw) => createEncryptedKeystore(pw)));
      actions.append(btnCreate);
      body.append(actions);
      const restore = button(t('vault_restore'), 'text-toggle', 'btn-vault-goto-backup');
      restore.addEventListener('click', () => {
        state.vaultLeftTab = 'backup';
        render();
      });
      body.append(restore);
    }
    card.append(body);
  } else {
    const body = el('div', 'vault-tab-body vault-backup');
    body.append(buildVaultPasswordInput());
    const exportRow = el('div', 'row wrap');
    const btnExport = button(t('fig02_export'), 'btn-glass sm', 'btn-keystore-export');
    btnExport.disabled = state.busy !== null;
    btnExport.addEventListener('click', readVaultPasswordAndRun((pw) => exportKeystore(pw)));
    exportRow.append(btnExport);
    const exportArea = el('textarea', 'textarea');
    exportArea.id = 'keystore-export-json';
    exportArea.readOnly = true;
    exportArea.rows = 3;
    exportArea.value = state.keystoreExportText;
    exportArea.placeholder = t('fig02_export_ph');
    const importRow = el('div', 'row wrap');
    if (hasStored && state.confirmOverwriteImport === true) {
      const warning = el(
        'div',
        'status-line error keystore-overwrite-warning',
        keystoreOverwriteWarningText()
      );
      warning.id = 'keystore-overwrite-import-warning';
      const confirmBtn = button(
        ui('Подтвердить перезапись', 'Confirm overwrite'),
        'btn-glass sm danger',
        'btn-keystore-import-confirm'
      );
      confirmBtn.disabled = state.busy !== null;
      confirmBtn.addEventListener(
        'click',
        readVaultPasswordAndRun((pw) => importKeystore(pw))
      );
      const cancelBtn = button(ui('Отмена', 'Cancel'), 'btn ghost sm', 'btn-keystore-import-cancel');
      cancelBtn.disabled = state.busy !== null;
      cancelBtn.addEventListener('click', () => {
        state.confirmOverwriteImport = false;
        render();
      });
      importRow.append(warning, confirmBtn, cancelBtn);
    } else {
      const btnImport = button(t('fig02_import'), 'btn-glass sm', 'btn-keystore-import');
      btnImport.disabled = state.busy !== null;
      btnImport.addEventListener('click', () => {
        if (hasStored) {
          state.confirmOverwriteImport = true;
          state.ksStatus = ui(
            'Подтвердите перезапись существующего PQ-keystore импортом.',
            'Confirm overwriting the existing PQ keystore with the imported backup.'
          );
          state.ksStatusKind = 'info';
          render();
          return;
        }
        readVaultPasswordAndRun((pw) => importKeystore(pw))();
      });
      importRow.append(btnImport);
    }
    const importArea = el('textarea', 'textarea');
    importArea.id = 'keystore-import-json';
    importArea.rows = 3;
    importArea.value = state.keystoreImportText;
    importArea.placeholder = t('fig02_import_ph');
    importArea.addEventListener('input', () => {
      state.keystoreImportText = importArea.value.slice(0, 32768);
    });
    body.append(exportRow, exportArea, importRow, importArea);
    if (hasStored) {
      if (state.confirmOverwriteKeystore === true) {
        const warning = el(
          'div',
          'status-line error keystore-overwrite-warning',
          keystoreOverwriteWarningText()
        );
        warning.id = 'keystore-overwrite-warning';
        const actionsRow = el('div', 'row wrap');
        const confirmBtn = button(
          ui('Подтвердить перезапись', 'Confirm overwrite'),
          'btn-glass sm danger',
          'btn-keystore-create-confirm'
        );
        confirmBtn.disabled = state.busy !== null;
        confirmBtn.addEventListener(
          'click',
          readVaultPasswordAndRun((pw) => createEncryptedKeystore(pw))
        );
        const cancelBtn = button(ui('Отмена', 'Cancel'), 'btn ghost sm', 'btn-keystore-create-cancel');
        cancelBtn.disabled = state.busy !== null;
        cancelBtn.addEventListener('click', () => {
          state.confirmOverwriteKeystore = false;
          render();
        });
        actionsRow.append(confirmBtn, cancelBtn);
        body.append(warning, actionsRow);
      } else {
        const recreate = button(t('vault_recreate'), 'btn ghost sm', 'btn-keystore-recreate');
        recreate.disabled = state.busy !== null;
        recreate.addEventListener('click', () => {
          state.confirmOverwriteKeystore = true;
          state.ksStatus = ui(
            'Подтвердите перезапись существующего PQ-keystore.',
            'Confirm overwriting the existing PQ keystore.'
          );
          state.ksStatusKind = 'info';
          render();
        });
        body.append(recreate);
      }
    }
    card.append(body);
  }

  if (state.ksStatusKind === 'error' && state.ksStatus) {
    card.append(statusLine(localizeVaultStatus(state.ksStatus), 'error'));
  }
  if (state.busy) card.append(el('div', 'meta-line', localizeVaultStatus(state.busy)));
  if (leafTrackerBroken) {
    card.append(
      statusLine(localizeVaultStatus(`Leaf tracker fail-closed: ${leafTrackerBroken}`), 'error')
    );
  }
  return card;
}

function buildVaultSlotsCard(): HTMLElement {
  const card = el('article', 'glass-card app-card slots-card');
  card.id = 'vault-slots-card';
  const cap = leafTracker.slotCapacity;

  const head = el('div', 'card-head');
  const titleWrap = el('div');
  titleWrap.append(
    el('div', 'micro-label', t('fig02_slots_eyebrow')),
    el('h2', 'card-title display', t('fig02_slots_title'))
  );
  head.append(titleWrap);
  card.append(head);

  const tabs = el('div', 'seg-tabs seg-tabs-start');
  const tabDefs: Array<[VaultRightTab, string, string]> = [
    ['devices', 'vault-tab-devices', t('vault_tab_devices')],
    ['signature', 'vault-tab-signature', t('vault_tab_signature')],
    ['dev', 'vault-tab-dev', t('vault_tab_dev')],
  ];
  for (const [tab, id, label] of tabDefs) {
    const active = state.vaultRightTab === tab;
    const tabBtn = button(label, `seg-tab${active ? ' active' : ''}`, id);
    tabBtn.setAttribute('aria-pressed', active ? 'true' : 'false');
    tabBtn.addEventListener('click', () => {
      state.vaultRightTab = tab;
      render();
    });
    tabs.append(tabBtn);
  }
  card.append(tabs);

  const rotatingSlots: number[] = [];
  const slotRows: Array<{
    slot: number;
    nextOffset: number;
    remaining: number;
    nextLeaf: number;
    exhausted: boolean;
    rotationNeeded: boolean;
  }> = [];
  for (let slot = 0; slot < 4; slot++) {
    const nextOffset = leafTracker.getNextOffset(slot);
    const remaining = leafTracker.remaining(slot);
    const nextLeaf = leafTracker.getNextLeafIndex(slot);
    const exhausted = remaining <= 0;
    const rotationNeeded = !exhausted && remaining * 10 <= cap;
    if (rotationNeeded || exhausted) rotatingSlots.push(slot);
    slotRows.push({ slot, nextOffset, remaining, nextLeaf, exhausted, rotationNeeded });
  }

  if (state.vaultRightTab === 'devices') {
    const body = el('div', 'vault-tab-body');
    body.append(el('p', 'hint', t('vault_devices_note')));
    if (rotatingSlots.length > 0) {
      body.append(
        el(
          'div',
          'banner error compact',
          `${t('fig02_rotation')} ${rotatingSlots.join(', ')} · ${t('fig02_rotation_tail')}`
        )
      );
    }
    const deviceList = el('div', 'device-list');
    for (const row of slotRows) {
      const active = state.selectedSlot === row.slot;
      const deviceBtn = el('button', `device-row${active ? ' active' : ''}`);
      deviceBtn.type = 'button';
      deviceBtn.id = `device-row-${row.slot}`;
      deviceBtn.setAttribute('aria-pressed', active ? 'true' : 'false');
      const rowHead = el('div', 'device-row-head');
      const formatDeviceCount = (value: number): string =>
        String(value).replace(/\B(?=(\d{3})+(?!\d))/g, ' ');
      rowHead.append(
        el('span', 'device-name', `${t('vault_device_name')} ${row.slot + 1}`),
        el(
          'span',
          'device-count mono',
          `${formatDeviceCount(row.remaining)} / ${formatDeviceCount(cap)}`
        )
      );
      deviceBtn.append(rowHead, progressBar(row.remaining, cap, 'white-fill'));
      deviceBtn.title = ui(`Следующий лист #${row.nextLeaf}`, `Next leaf #${row.nextLeaf}`);
      deviceBtn.addEventListener('click', () => {
        state.selectedSlot = saveSelectedPqSlot(persistentStorage, row.slot);
        render();
      });
      deviceList.append(deviceBtn);
    }
    body.append(deviceList);
    body.append(
      el(
        'div',
        'hint',
        `${t('vault_device_active')}: ${t('vault_device_name')} ${state.selectedSlot + 1}`
      )
    );
    card.append(body);
    return card;
  }

  if (state.vaultRightTab === 'signature') {
    const body = el('div', 'vault-tab-body');
    if (state.signError) {
      const errBox = el('div', 'sign-result error');
      errBox.append(statusLine(state.signError, 'error'));
      body.append(errBox);
    }
    if (state.lastSign) {
      const sig = state.lastSign;
      const box = el('div', 'sign-result');
      const headBadges = el('div', 'badge-row');
      headBadges.append(
        badge(
          sig.verified ? ui('Проверено', 'Verified') : ui('Не проверено', 'Unverified'),
          sig.verified ? 'ok' : 'danger'
        ),
        badge(`${sig.actionLabel} · ${sig.marketName}`, 'accent')
      );
      box.append(headBadges);
      const metrics = el('div', 'sign-metrics');
      const addSignMetric = (k: string, v: string): void => {
        const item = el('div', 'sign-metric');
        item.append(el('div', 'k', k), el('div', 'v', v));
        metrics.append(item);
      };
      addSignMetric(
        ui('Лист', 'Leaf'),
        `${sig.leafIdx} · ${ui('слот', 'slot')} ${sig.slot}`
      );
      addSignMetric(ui('Счётчик', 'Counter'), String(sig.counter));
      addSignMetric(ui('Задержка', 'Latency'), `${sig.latencyMs.toFixed(1)} ms`);
      addSignMetric(ui('Подпись', 'Signature'), `${sig.signatureLength} ${ui('байт', 'bytes')}`);
      box.append(metrics);
      body.append(box);
    } else if (!state.signError) {
      body.append(el('div', 'empty-state', t('vault_no_signatures')));
    }
    card.append(body);
    return card;
  }

  const body = el('div', 'vault-tab-body');
  const unlocked = state.unlockedKeystore;
  if (unlocked) {
    const meta = el('div', 'meta-grid');
    addMeta(meta, ui('Корень', 'Root'), `0x${unlocked.public.root_hex}`);
    addMeta(meta, ui('Отпечаток', 'Fingerprint'), `0x${unlocked.public.fingerprint_sha256}`);
    addMeta(
      meta,
      ui('Схема / высота', 'Scheme / Height'),
      `${unlocked.public.scheme} · H=${unlocked.public.height}`
    );
    body.append(meta);
  } else {
    body.append(el('div', 'hint', t('vault_no_key_dev')));
  }

  const manualList = el('div', 'slot-manual-list');
  for (const row of slotRows) {
    const line = el('div', 'slot-manual-row');
    const info = el('div', 'slot-manual-info');
    info.append(
      el(
        'span',
        'slot-manual-text mono',
        ui(
          `Слот ${row.slot} · ${row.nextOffset}/${cap} · следующий лист #${row.nextLeaf}`,
          `Slot ${row.slot} · ${row.nextOffset}/${cap} · next leaf #${row.nextLeaf}`
        )
      ),
      badge(
        row.exhausted
          ? ui('Исчерпан', 'Exhausted')
          : row.rotationNeeded
            ? ui('Скоро замена', 'Rotate soon')
            : 'OK',
        row.exhausted ? 'danger' : row.rotationNeeded ? 'warn' : 'ok'
      )
    );
    const reserveBtn = button(t('fig02_reserve'), 'btn ghost sm', `btn-leaf-slot-${row.slot}`);
    reserveBtn.disabled = leafTrackerBroken !== null || state.busy !== null;
    reserveBtn.addEventListener('click', () => {
      void reserveDeviceLeaf(row.slot);
    });
    line.append(info, reserveBtn);
    manualList.append(line);
  }
  body.append(manualList);

  if (state.lastSign) {
    const sig = state.lastSign;
    const rawWrap = el('div', 'sign-raw');
    rawWrap.append(el('div', 'micro-label details-label', t('fig02_sign_result')));
    const msgRow = el('div', 'output-label-row');
    msgRow.append(
      el('span', 'output-label', 'msg_hash'),
      copyButton('Copy', () => sig.msgHashHex)
    );
    const msgBlock = el('div', 'code-block', sig.msgHashHex);
    msgBlock.id = 'sign-msg-hash';
    rawWrap.append(msgRow, msgBlock);

    const payloadRow = el('div', 'output-label-row');
    payloadRow.append(
      el('span', 'output-label', 'payload_hash'),
      copyButton('Copy', () => sig.payloadHashHex)
    );
    const payloadBlock = el('div', 'code-block', sig.payloadHashHex);
    rawWrap.append(payloadRow, payloadBlock);

    const sigRow = el('div', 'output-label-row');
    sigRow.append(
      el('span', 'output-label', ui('превью подписи', 'signature preview')),
      copyButton(ui('Копировать подпись целиком', 'Copy full signature'), () => sig.signatureHex)
    );
    const sigBlock = el('div', 'code-block', sig.signaturePreview);
    sigBlock.id = 'sign-signature-preview';
    rawWrap.append(sigRow, sigBlock);

    const bocRow = el('div', 'row wrap');
    bocRow.append(
      copyButton(ui('Копировать подписанный BOC hex', 'Copy signed BOC hex'), () => sig.bocHex),
      copyButton(
        ui('Копировать подписанный BOC base64', 'Copy signed BOC base64'),
        () => sig.bocBase64
      )
    );
    rawWrap.append(bocRow);
    body.append(rawWrap);
  }

  body.append(el('div', 'meta-line', `${t('fig02_wasm')}: ${localizedWasmStatus()}`));
  card.append(body);
  return card;
}

function buildVaultPage(): HTMLElement[] {
  const head = buildPageHeader(t('vault_eyebrow'), t('vault_title'), t('vault_sub'));
  const grid = el('div', 'split-grid split-6-6');
  grid.append(buildKeystoreCoreCard(), buildVaultSlotsCard());
  return [head, grid];
}

// ---------------------------------------------------------------------------
// Page 5 — Security (oracle, network/KYT, migration, honest verification)
// ---------------------------------------------------------------------------

function buildOracleTab(market: MarketTelemetry | null, metrics: MarketMetrics | null): HTMLElement {
  const wrap = el('div', 'fig04-tab-body');
  const tabs = el('div', 'seg-tabs seg-tabs-start');
  const tabDefs: Array<[SecurityOracleTab, string, string]> = [
    ['feed', 'oracle-tab-feed', t('oracle_tab_feed')],
    ['limits', 'oracle-tab-limits', t('oracle_tab_limits')],
  ];
  for (const [tab, id, label] of tabDefs) {
    const active = state.securityOracleTab === tab;
    const tabBtn = button(label, `seg-tab${active ? ' active' : ''}`, id);
    tabBtn.setAttribute('aria-pressed', active ? 'true' : 'false');
    tabBtn.addEventListener('click', () => {
      state.securityOracleTab = tab;
      render();
    });
    tabs.append(tabBtn);
  }
  wrap.append(tabs);

  if (state.securityOracleTab === 'feed') {
    const guards = metrics?.securityGuards ?? null;
    const pill = el('div', 'glass-pill metric-pill-row');
    const addMetric = (label: string, value: string): void => {
      const cell = el('div', 'metric-pill');
      cell.append(el('div', 'micro-label', label), el('div', 'metric-value mono', value));
      pill.append(cell);
    };
    addMetric(ui('ВОЗРАСТ ОРАКУЛА', 'ORACLE AGE'), metrics ? `${metrics.oracleAgeSec}s` : '—');
    addMetric(
      ui('МАКС. СКАЧОК', 'MAX JUMP'),
      guards?.maxPriceJumpBps !== undefined ? `${guards.maxPriceJumpBps} bps` : '—'
    );
    addMetric(
      ui('НАГРУЗКА CB', 'CB LOAD'),
      metrics ? `${metrics.cbUtilizationPct.toFixed(1)}%` : '—'
    );
    wrap.append(pill);

    const oracleTerminal = el('div', 'oracle-terminal');
    const oracleTermHead = el('div', 'oracle-head');
    const oracleTermLeft = el('span', 'oracle-head-left');
    oracleTermLeft.append(
      el('span', 'pulse-dot'),
      document.createTextNode(ui('ОРАКУЛ .ПОТОК', 'ORACLE .FEED'))
    );
    oracleTermHead.append(
      oracleTermLeft,
      el('span', 'oracle-head-right', t('fig04_oracle_sub'))
    );
    const oraclePrev = el('div', 'oracle-prev');
    oraclePrev.id = 'oraclePrev';
    const oracleCurrentRow = el('div', 'oracle-current');
    const oracleCurrent = el('span');
    oracleCurrent.id = 'oracleCurrent';
    oracleCurrentRow.append(oracleCurrent, el('span', 'term-cursor'));
    oracleTerminal.append(oracleTermHead, oraclePrev, oracleCurrentRow);
    wrap.append(oracleTerminal);

    const markets = sortedMarkets();
    if (markets.length > 0) {
      wrap.append(el('div', 'micro-label details-label', t('fig04_feeds')));
      const list = el('div', 'oracle-list');
      for (const m of markets) {
        const mm = currentMetrics(m);
        const row = el('div', 'oracle-row');
        const freshKind = mm.freshness === 'fresh' ? 'ok' : mm.freshness === 'aging' ? 'warn' : 'danger';
        row.append(
          el('span', 'oracle-market', displayPairLabel(m.colSymbol, m.loanSymbol)),
          el('span', 'oracle-price mono', formatPairPrice(m, mm)),
          badge(`${mm.freshness.toUpperCase()} · ${mm.oracleAgeSec}s`, freshKind)
        );
        list.append(row);
      }
      wrap.append(list);
    }
    return wrap;
  }

  if (market && metrics) {
    const limitsSection = el('div', 'limits-section');
    limitsSection.append(el('div', 'micro-label', 'SecurityGuards'));
    const guards = metrics.securityGuards;
    if (!guards) limitsSection.append(el('div', 'hint', t('fig04_no_guards')));
    const kv = el('div', 'kv-grid');
    const g = guards;
    if (g) {
      if (g.maxPriceJumpBps !== undefined) addKv(kv, 'maxPriceJumpBps', String(g.maxPriceJumpBps));
      if (g.anchorColPriceWad !== undefined) {
        addKv(kv, 'anchorColPriceWad', `$${formatWad(safeBigIntString(g.anchorColPriceWad), 4)}`);
      }
      if (g.anchorLoanPriceWad !== undefined) {
        addKv(kv, 'anchorLoanPriceWad', `$${formatWad(safeBigIntString(g.anchorLoanPriceWad), 4)}`);
      }
      if (g.maxSingleBorrow !== undefined) {
        addKv(kv, 'maxSingleBorrow', formatGuardAmount(g.maxSingleBorrow));
      }
      if (g.maxSingleWithdraw !== undefined) {
        addKv(kv, 'maxSingleWithdraw', formatGuardAmount(g.maxSingleWithdraw));
      }
      if (g.badDebtAutoPauseBps !== undefined) {
        addKv(kv, 'badDebtAutoPauseBps', String(g.badDebtAutoPauseBps));
      }
    }
    addKv(
      kv,
      ui('пауза / sunset', 'paused / sunset'),
      `${metrics.paused ? ui('да', 'yes') : ui('нет', 'no')} / ${metrics.sunset ? ui('да', 'yes') : ui('нет', 'no')}`
    );
    addKv(
      kv,
      ui('Загрузка CB', 'CB utilization'),
      `${metrics.cbUtilizationPct.toFixed(1)}%${metrics.cbTriggered ? ' · TRIGGERED' : metrics.cbWarning ? ' · WARNING' : ''}`
    );
    addKv(kv, ui('Карантин', 'Quarantined'), String(metrics.quarantinedCount));
    addKv(
      kv,
      ui('Социализированный долг', 'Bad debt socialized'),
      formatGuardAmount(metrics.badDebtSocialized)
    );
    if (metrics.maxSupplyCap) addKv(kv, 'maxSupplyCap', formatGuardAmount(metrics.maxSupplyCap));
    if (metrics.maxColCap) addKv(kv, 'maxColCap', formatGuardAmount(metrics.maxColCap));
    limitsSection.append(kv);
    if (metrics.guardedTvlCapUsd !== null && metrics.guardedTvlCapProgressPct !== null) {
      const capWrap = el('div', 'kv-item tvl-cap');
      capWrap.append(
        el(
          'div',
          'kv-key',
          `${
            ui('Лимит TVL', 'Guarded TVL Cap')
          } · ${formatUsd(metrics.tvlUsd)} / ${formatUsd(metrics.guardedTvlCapUsd)}`
        ),
        progressBar(
          metrics.guardedTvlCapProgressPct,
          100,
          metrics.guardedTvlCapProgressPct >= 100
            ? 'danger'
            : metrics.guardedTvlCapProgressPct >= 80
              ? 'warn'
              : 'ok'
        )
      );
      limitsSection.append(capWrap);
    }
    wrap.append(limitsSection);
  } else {
    wrap.append(el('div', 'empty-state', t('fig03_no_market')));
  }
  if (state.registry) {
    const regKv = el('div', 'kv-grid');
    addKv(
      regKv,
      'ProtocolRegistry',
      `v${state.registry.protocolVersion} · min client v${state.registry.minClientVersion}`
    );
    addKv(regKv, 'wtonMasterAddr', state.registry.wtonMasterAddr);
    wrap.append(regKv);
  }
  return wrap;
}

function buildOracleCard(): HTMLElement {
  const card = el('article', 'glass-card app-card oracle-card');
  const market = currentMarket();
  const metrics = market ? currentMetrics(market) : null;
  const head = el('div', 'card-head');
  const titleWrap = el('div');
  titleWrap.append(
    el('div', 'micro-label', t('oracle_card_eyebrow')),
    el('h2', 'card-title display', t('oracle_card_title'))
  );
  const metaParts: string[] = [
    state.health
      ? `${ui('Эпоха', 'Epoch')} ${state.health.epochId}`
      : ui('Индексер', 'Indexer'),
    market ? displayPairLabel(market.colSymbol, market.loanSymbol) : '—',
  ];
  head.append(titleWrap, cardMeta(metaParts.join(' · '), state.health ? 'ok' : ''));
  card.append(head);
  card.append(buildOracleTab(market, metrics));
  return card;
}

function buildNetworkKytCard(): HTMLElement {
  const card = el('article', 'glass-card app-card network-card');
  const head = el('div', 'card-head');
  const titleWrap = el('div');
  titleWrap.append(
    el('div', 'micro-label', t('fig03_net_eyebrow')),
    el('h2', 'card-title display', t('fig03_net_title'))
  );
  const status = navStatusInfo();
  const statusKind =
    status.kind === 'ok' || status.kind === 'warn' || status.kind === 'danger' ? status.kind : '';
  head.append(titleWrap, cardMeta(status.label, statusKind));
  card.append(head);

  const netGrid = el('div', 'form-grid network-form');
  const landingSecurityModeOptions: Array<{ value: UiMode; label: string }> = [
    { value: 'mainnet', label: ui('Мейннет', 'Mainnet') },
    { value: 'testnet', label: ui('Тестнет', 'Testnet') },
  ];
  if (canUseDevMode()) {
    landingSecurityModeOptions.unshift(
      { value: 'demo', label: ui('Демо', 'Demo') },
      { value: 'local', label: ui('Локальный API', 'Local API') }
    );
    landingSecurityModeOptions.push({ value: 'custom', label: ui('Свой URL', 'Custom URL') });
  }
  const modeSelect = selectInput(
    'mode-select',
    landingSecurityModeOptions,
    state.customUrlSelected ? 'custom' : state.mode
  );
  modeSelect.setAttribute('aria-label', ui('Режим индексера', 'Indexer mode'));
  modeSelect.addEventListener('change', () => {
    const next = modeSelect.value as UiMode;
    const currentSelection: UiMode = state.customUrlSelected ? 'custom' : state.mode;
    if (next === currentSelection) return;
    selectMode(next);
    showToast(`${t('toast_mode')}: ${next.toUpperCase()}`);
  });
  netGrid.append(field(t('sec_network_mode'), modeSelect));

  if (canUseDevMode() && (state.mode === 'custom' || state.customUrlSelected)) {
    const customInput = textInput(
      'security-custom-url-input',
      state.customUrl,
      resolveTestnetApiBaseUrl(),
      'field-input mono'
    );
    customInput.addEventListener('input', () => {
      state.customUrl = customInput.value;
    });
    customInput.addEventListener('keydown', (event) => {
      if (event.key === 'Enter') {
        event.preventDefault();
        state.customUrl = customInput.value;
        applyCustomUrl();
      }
    });
    const applyBtn = button(t('apply'), 'btn-glass sm', 'btn-security-apply-custom-url');
    applyBtn.addEventListener('click', () => {
      state.customUrl = customInput.value;
      applyCustomUrl();
    });
    const urlRow = el('div', 'nav-custom-row');
    urlRow.append(customInput, applyBtn);
    netGrid.append(field(t('sec_custom_url'), urlRow, undefined, true));
  }
  card.append(netGrid);

  const endpointText = state.client.baseUrl ?? ui('офлайн-фикстуры', 'offline fixtures');
  const endpointLine = el(
    'div',
    'meta-line',
    `${ui('Эндпоинт', 'Endpoint')}: ${endpointText}`
  );
  endpointLine.title = endpointText;
  card.append(endpointLine);
  if (state.dataError) {
    card.append(
      statusLine(
        `${ui('Индексер', 'Indexer')}: ${indexerErrorForDisplay(state.dataError)}`,
        'error'
      )
    );
  } else if (state.healthError) {
    card.append(statusLine(`${ui('Состояние', 'Health')}: ${state.healthError}`, 'error'));
  }

  const kytSection = el('div', 'kyt-section');
  const kytStatus = getKytDisplayStatus(state.kytScreening, state.lang);
  const displayedHints = new Set<string>();
  const appendUniqueHint = (text: string | null | undefined, kind: 'ok' | 'error' = 'ok'): void => {
    if (!text) return;
    const normalized = text.trim();
    if (!normalized || displayedHints.has(normalized)) return;
    displayedHints.add(normalized);
    kytSection.append(statusLine(text, kind));
  };
  if (kytStatus.detail.trim()) displayedHints.add(kytStatus.detail.trim());
  const kytHead = el('div', 'subpanel-head');
  const kytBadge = cardMeta(kytStatus.label, kytStatus.kind === 'neutral' ? '' : kytStatus.kind);
  kytBadge.id = 'kyt-status-badge';
  kytHead.append(el('span', 'micro-label', t('fig04_kyt')), kytBadge);
  kytSection.append(kytHead);
  kytSection.append(el('div', 'small muted', kytStatus.detail));
  if (state.kytError) {
    const normalizedError = state.kytError.trim();
    if (normalizedError && !displayedHints.has(normalizedError)) {
      displayedHints.add(normalizedError);
      const kytIssue = el('span', 'small muted kyt-error', state.kytError);
      kytIssue.title = state.kytError;
      kytSection.append(kytIssue);
    }
  }
  const kytCheckRow = el('div', 'kyt-check-row');
  const kytInput = textInput(
    'kyt-check-address',
    state.kytCheckInput,
    t('fig04_kyt_ph'),
    'field-input mono'
  );
  kytInput.autocomplete = 'off';
  kytInput.addEventListener('input', () => {
    state.kytCheckInput = kytInput.value;
  });
  kytInput.addEventListener('keydown', (event) => {
    if (event.key === 'Enter') {
      event.preventDefault();
      void handleKytWidgetCheck();
    }
  });
  const kytCheckBtn = button(t('fig04_kyt_check'), 'btn-glass sm', 'btn-kyt-check');
  kytCheckBtn.disabled = state.busy !== null;
  kytCheckBtn.addEventListener('click', () => {
    void handleKytWidgetCheck();
  });
  const kytRefreshBtn = button(t('fig04_kyt_refresh'), 'btn ghost sm', 'btn-kyt-refresh');
  kytRefreshBtn.disabled = state.busy !== null;
  kytRefreshBtn.addEventListener('click', () => {
    void handleKytRefresh();
  });
  kytCheckRow.append(kytInput, kytCheckBtn, kytRefreshBtn);
  kytSection.append(kytCheckRow);
  appendUniqueHint(state.kytCheckNotice, 'ok');
  appendUniqueHint(state.kytCheckError, 'error');
  const kytDisclaimer = el('div', 'kyt-disclaimer', KYT_DISCLAIMER);
  kytDisclaimer.id = 'kyt-disclaimer';
  kytSection.append(kytDisclaimer);
  card.append(kytSection);
  return card;
}

function buildMigrationTab(): HTMLElement {
  const wrap = el('div', 'migration-tab');
  const head = el('div', 'subpanel-head migration-head');
  const left = el('div', 'row wrap');
  const titleWrap = el('div');
  titleWrap.append(
    el('div', 'micro-label', 'PROTOCOL REGISTRY'),
    el('h3', 'section-title', t('fig04_migration'))
  );
  left.append(titleWrap);
  if (state.registry) {
    left.append(
      cardMeta(`v${state.registry.protocolVersion} · min v${state.registry.minClientVersion}`)
    );
  }
  const right = el('div', 'row wrap');
  if (state.mode === 'demo') {
    const upgradeToggle = button(
      `${t('fig04_migration_demo')}: ${
        state.demoSimulateUpgrade ? t('fig04_migration_on') : t('fig04_migration_off')
      }`,
      `btn-glass sm${state.demoSimulateUpgrade ? ' active' : ''}`,
      'btn-toggle-demo-upgrade'
    );
    upgradeToggle.addEventListener('click', () => handleToggleDemoUpgrade());
    right.append(upgradeToggle);
  } else {
    right.append(cardMeta(t('fig04_registry')));
  }
  head.append(left, right);
  wrap.append(head);
  const demoUpgradeActive = state.mode === 'demo' && state.demoSimulateUpgrade;
  if (hasUpgradeAvailable(state.registry, demoUpgradeActive)) {
    wrap.append(buildMigrationSectionElement());
  } else {
    wrap.append(el('div', 'hint', t('fig04_migration_hint')));
    if (state.registryError) {
      wrap.append(statusLine(`Registry: ${state.registryError}`, 'error'));
    }
  }
  return wrap;
}

function buildSecuritySection(): HTMLElement {
  const section = el('section', 'glass-card app-card security-card');
  section.id = 'security';
  const head = el('div', 'section-head-block security-head');
  const left = el('div');
  left.append(
    el('div', 'micro-label section-eyebrow', t('verify_eyebrow')),
    el('h2', 'section-h2 display', t('verify_title'))
  );
  head.append(left);
  section.append(head);

  const cards: Array<{
    index: string;
    title: string;
    body: string;
    href?: string;
  }> = [
    {
      index: '01 · FORMAL VERIFICATION',
      title: 'Lean 4: 199/199 theorems',
      body: '100% AxiomAudit, 0 sorry, 0 axiom. Formal verification of the protocol core.',
      href: FORMAL_SPEC_URL,
    },
    {
      index: '02 · ZERO SETCODE',
      title: 'Tolk / TVM',
      body: 'Zero SETCODE in contracts. Isolated pools and hard caps; migration only through ProtocolRegistry.',
    },
    {
      index: '03 · TIMELOCK & SENTINEL',
      title: '24–48h Timelock + KYT',
      body: 'Instant pause on anomaly. Repay and Liquidate remain unconditional.',
    },
    {
      index: '04 · POST-QUANTUM SIGNING',
      title: 'WOTS+C in browser',
      body: 'Signing and verification in WASM. The password-protected key stays on device; 3-of-5 oracle quorum.',
    },
  ];
  const grid = el('div', 'security-grid');
  for (const item of cards) {
    const box = el('div', 'glass-pill security-item');
    const titleNode = item.href
      ? el('a', 'security-title security-title-link display', item.title)
      : el('div', 'security-title display', item.title);
    if (item.href && titleNode instanceof HTMLAnchorElement) {
      titleNode.href = item.href;
      titleNode.target = '_blank';
      titleNode.rel = 'noopener noreferrer';
    }
    box.append(
      el('div', 'micro-label security-index', item.index),
      titleNode,
      el('p', 'security-body', item.body)
    );
    grid.append(box);
  }
  section.append(grid);
  return section;
}

function buildSecurityPage(): HTMLElement[] {
  const head = buildPageHeader(t('sec_eyebrow'), t('sec_page_title'), t('sec_sub'));
  const top = el('div', 'split-grid split-6-6 split-start');
  top.append(buildOracleCard(), buildNetworkKytCard());
  const migrationCard = el('section', 'glass-card app-card migration-card');
  migrationCard.append(buildMigrationTab());
  return [head, top, migrationCard, buildSecuritySection()];
}

function buildRouteContent(): HTMLElement[] {
  if (state.route === 'markets') return buildMarketsPage();
  if (state.route === 'terminal') return buildTerminalPage();
  if (state.route === 'vault') return buildVaultPage();
  if (state.route === 'security') return buildSecurityPage();
  return buildHomePage();
}

// ---------------------------------------------------------------------------
// Rendering: Simulator readout (exact C1 HF, preserved from existing logic)
// ---------------------------------------------------------------------------

function buildSimulatorReadout(market: MarketTelemetry, snapshot: UiSnapshot): HTMLElement {
  const wrap = el('div', 'stack');
  const hfTargetWad = marketHfTargetWadFor(market.marketId);
  const { result, actionError, actionApplied } = simulateForState(market, snapshot);
  if (!result) {
    wrap.append(
      statusLine(
        actionError ??
          ui(
            'Симуляция недоступна для текущих параметров.',
            'Simulation unavailable for current inputs.'
          ),
        'error'
      )
    );
    return wrap;
  }
  const current = result.current;
  const simulated = result.simulated;
  const grid = el('div', 'sim-grid');
  const addSim = (label: string, value: string, kind: string): void => {
    const card = el('div', 'sim-card');
    card.append(el('span', 'sim-label', label), el('span', `sim-value ${kind}`, value));
    grid.append(card);
  };
  if (snapshot.authoritativeHfWad !== null) {
    addSim(
      ui('HF индексера (достоверный)', 'Indexer HF (authoritative)'),
      formatWad(snapshot.authoritativeHfWad),
      hfClassFromWad(snapshot.authoritativeHfWad, hfTargetWad)
    );
  }
  addSim(
    ui('HF симулятора (прогноз)', 'Simulator HF (preview)'),
    formatWad(current.healthFactorWad),
    hfClassFromWad(current.healthFactorWad, hfTargetWad)
  );
  addSim(
    ui('HF после действия (прогноз)', 'Simulated HF (preview)'),
    formatWad(simulated.healthFactorWad),
    hfClassFromWad(simulated.healthFactorWad, hfTargetWad)
  );
  const deltaKind = simulated.healthFactorWad >= current.healthFactorWad ? 'ok' : 'danger';
  addSim('Δ HF', formatSignedWad(result.hfDeltaWad), deltaKind);
  wrap.append(grid);

  const colDec = resolveMarketColDecimals(market);
  const loanDec = resolveMarketLoanDecimals(market);
  const note = el('div', 'sim-note');
  const simColSymbol = displayTokenSymbol(market.colSymbol);
  const simLoanSymbol = displayTokenSymbol(market.loanSymbol);
  note.textContent = ui(
    `Эффективный залог C1: ${formatUnitsCompact(current.colAssets, colDec)} → ${formatUnitsCompact(simulated.colAssets, colDec)} ${simColSymbol} · ` +
      `долг: ${formatUnitsCompact(current.debtAssets, loanDec)} → ${formatUnitsCompact(simulated.debtAssets, loanDec)} ${simLoanSymbol} · ` +
      `макс. заём при HF_target ${formatUnitsCompact(current.maxBorrowAtHfTarget, loanDec)} ${simLoanSymbol}`,
    `C1 effective col: ${formatUnitsCompact(current.colAssets, colDec)} → ${formatUnitsCompact(simulated.colAssets, colDec)} ${simColSymbol} · ` +
      `debt: ${formatUnitsCompact(current.debtAssets, loanDec)} → ${formatUnitsCompact(simulated.debtAssets, loanDec)} ${simLoanSymbol} · ` +
      `max borrow @ HF_target ${formatUnitsCompact(current.maxBorrowAtHfTarget, loanDec)} ${simLoanSymbol}`
  );
  wrap.append(note);

  const note2 = el('div', 'sim-note');
  const liqDrop =
    current.liquidationDropBps === null ? '—' : `${(current.liquidationDropBps / 100).toFixed(2)}%`;
  note2.textContent = ui(
    `Падение цены: ${state.priceDropPct}% · падение цены ликвидации: ${liqDrop} · ` +
      (actionApplied ? `действие: ${actionApplied}` : 'действие: только падение цены') +
      (snapshot.simulatorPreview
        ? ' · входы прогноза: реальные доли, если заданы; цены оракула — запасные, если индексер их не передал'
        : ' · входы симулятора: доли индексера + цены оракула'),
    `Price drop applied: ${state.priceDropPct}% · liquidation price drop: ${liqDrop} · ` +
      (actionApplied ? `action: ${actionApplied}` : 'action: price-drop only') +
      (snapshot.simulatorPreview
        ? ' · preview inputs: real share counts when provided; oracle prices are fallback defaults unless supplied by the indexer'
        : ' · simulator inputs: indexer shares + oracle prices')
  );
  wrap.append(note2);

  if (simulated.isLiquidatable) {
    wrap.append(
      statusLine(
        ui(
          'Симулированная позиция ликвидируема (HF < 1.0).',
          'Simulated position is liquidatable (HF < 1.0).'
        ),
        'error'
      )
    );
  } else if (hfTargetWad !== null && simulated.belowHfTarget) {
    wrap.append(
      statusLine(
        ui(
          `Симулированный HF ниже HF_target рынка (${formatWad(hfTargetWad)}).`,
          `Simulated HF is below the market HF_target (${formatWad(hfTargetWad)}).`
        ),
        'plain'
      )
    );
  }
  if (actionError) {
    wrap.append(
      statusLine(
        ui(
          `Симуляция действия пропущена: ${actionError}`,
          `Action simulation skipped: ${actionError}`
        ),
        'error'
      )
    );
  }
  return wrap;
}

// ---------------------------------------------------------------------------
// Main render
// ---------------------------------------------------------------------------

function mountDynamicWidgets(): void {
  if (document.getElementById('irmChartCanvas')) {
    redrawIrmChart();
    const wrap = document.getElementById('irmChartWrap');
    if (wrap && typeof ResizeObserver !== 'undefined') {
      irmResizeObserver = new ResizeObserver(() => {
        redrawIrmChart();
      });
      irmResizeObserver.observe(wrap);
    }
  }
  if (document.getElementById('oracleCurrent')) {
    startOracleFeed();
  }
}

function render(): void {
  document.documentElement.lang = 'en';
  document.title = 'Tinta — Isolated Lending on TON';
  if (irmResizeObserver) {
    irmResizeObserver.disconnect();
    irmResizeObserver = null;
  }
  stopOracleFeed();

  const activeEl = document.activeElement;
  const activeId = activeEl instanceof HTMLElement && activeEl.id ? activeEl.id : '';
  let selStart: number | null = null;
  let selEnd: number | null = null;
  const activeIsTextControl =
    activeEl instanceof HTMLTextAreaElement ||
    (activeEl instanceof HTMLInputElement &&
      (activeEl.type === 'text' ||
        activeEl.type === 'password' ||
        activeEl.type === 'search' ||
        activeEl.type === 'tel'));
  if (activeIsTextControl && activeEl instanceof HTMLInputElement) {
    try {
      selStart = activeEl.selectionStart;
      selEnd = activeEl.selectionEnd;
    } catch {
      selStart = null;
      selEnd = null;
    }
  } else if (activeEl instanceof HTMLTextAreaElement) {
    try {
      selStart = activeEl.selectionStart;
      selEnd = activeEl.selectionEnd;
    } catch {
      selStart = null;
      selEnd = null;
    }
  }

  const root = document.getElementById('app');
  if (!root) return;
  const shell = el('div', 'app-shell');
  shell.append(buildNav());
  const main = el('main', 'page-main');
  main.id = 'top';
  if (state.dataError && state.route !== 'home') {
    main.append(
      el('div', 'banner error', `Indexer error: ${indexerErrorForDisplay(state.dataError)}`)
    );
  }
  if (state.loading) {
    main.append(el('div', 'meta-line loading-line', t('loading_indexer')));
  }
  main.append(...buildRouteContent());
  main.append(buildFooter());
  shell.append(main);
  root.replaceChildren(shell);
  if (activeId) {
    const restored = document.getElementById(activeId);
    if (restored instanceof HTMLElement) {
      restored.focus({ preventScroll: true });
      if (
        (restored instanceof HTMLInputElement || restored instanceof HTMLTextAreaElement) &&
        selStart !== null &&
        selEnd !== null
      ) {
        try {
          restored.setSelectionRange(selStart, selEnd);
        } catch {
          // Selection ranges are unavailable for some input types.
        }
      }
    }
  }
  mountDynamicWidgets();
}

function closeNavMenus(restoreFocus = false): void {
  if (!state.navMenuOpen && !state.walletMenuOpen) return;
  const focusTargetId = state.navMenuOpen
    ? 'navStatusBtn'
    : state.walletMenuOpen
      ? 'navWalletCta'
      : '';
  state.navMenuOpen = false;
  state.walletMenuOpen = false;
  render();
  if (restoreFocus && focusTargetId) {
    const target = document.getElementById(focusTargetId);
    if (target instanceof HTMLElement) {
      try {
        target.focus({ preventScroll: true });
      } catch {
        target.focus();
      }
    }
  }
}

// ---------------------------------------------------------------------------
// App bootstrap
// ---------------------------------------------------------------------------

const shaderHandle = initAsciiShader({
  canvasId: 'asciiBg',
  mapImgId: 'refractMapImg',
  dispMapId: 'refractDispMap',
});

let dataRefreshTimer: number | null = null;
let livePricesTimer: number | null = null;

const keystoreAutoLock: KeystoreAutoLockController = createKeystoreAutoLock({
  win: window,
  doc: document,
  hasUnlocked: () =>
    state.unlockedKeystore !== null ||
    state.unlockedPassphraseKey !== null ||
    state.unlockedPassphrase.length > 0,
  isBusy: () => state.busy !== null,
  lock: () => {
    lockKeystore();
  },
});
window.addEventListener('pagehide', () => {
  if (dataRefreshTimer !== null) {
    clearInterval(dataRefreshTimer);
    dataRefreshTimer = null;
  }
  if (livePricesTimer !== null) {
    clearInterval(livePricesTimer);
    livePricesTimer = null;
  }
  keystoreAutoLock.destroy();
  shaderHandle.destroy();
  const passwordInput = document.getElementById('keystore-password');
  if (passwordInput instanceof HTMLInputElement) passwordInput.value = '';
  state.unlockedKeystore = null;
  state.unlockedPassphrase = '';
  state.unlockedPassphraseKey = null;
  state.keystoreExportText = '';
  state.lastSign = null;
  state.signError = null;
});

window.addEventListener('keydown', (event) => {
  if (event.key !== 'Escape') return;
  if (state.navMenuOpen || state.walletMenuOpen) {
    event.preventDefault();
    closeNavMenus(true);
  }
  if (state.terminalMoreOpen) {
    event.preventDefault();
    state.terminalMoreOpen = false;
    render();
    document.getElementById('btn-terminal-more-actions')?.focus();
  }
});

document.addEventListener('pointerdown', (event) => {
  if (!state.navMenuOpen && !state.walletMenuOpen && !state.terminalMoreOpen) return;
  const target = event.target instanceof Element ? event.target : null;
  if (!target) return;
  if (
    (state.navMenuOpen || state.walletMenuOpen) &&
    !target.closest('#navSettingsPopover, #navWalletMenu, #navStatusBtn, #navWalletCta')
  ) {
    closeNavMenus(false);
  }
  if (
    state.terminalMoreOpen &&
    !target.closest('#btn-terminal-more-actions') &&
    !target.closest('.secondary-actions')
  ) {
    state.terminalMoreOpen = false;
    render();
  }
});

document.addEventListener('click', (event) => {
  if (!state.navMenuOpen && !state.walletMenuOpen && !state.terminalMoreOpen) return;
  const target = event.target instanceof Element ? event.target : null;
  if (!target) return;
  if (
    (state.navMenuOpen || state.walletMenuOpen) &&
    !target.closest('#navSettingsPopover, #navWalletMenu, #navStatusBtn, #navWalletCta')
  ) {
    closeNavMenus(false);
  }
  if (
    state.terminalMoreOpen &&
    !target.closest('#btn-terminal-more-actions') &&
    !target.closest('.secondary-actions')
  ) {
    state.terminalMoreOpen = false;
    render();
  }
});

window.addEventListener('hashchange', () => {
  syncRouteFromHash();
});

window.addEventListener(
  'resize',
  () => {
    redrawIrmChart();
  },
  { passive: true }
);

subscribeWalletChanges();
render();
void reloadData();
void refreshLivePrices();
void restoreWalletSessionOnStartup();
dataRefreshTimer = window.setInterval(() => {
  void refreshData();
}, LIVE_POLL_INTERVAL_MS);
livePricesTimer = window.setInterval(() => {
  void refreshLivePrices();
}, 30_000);
document.addEventListener('visibilitychange', () => {
  if (!document.hidden) {
    void refreshData();
    void refreshLivePrices();
  }
});
