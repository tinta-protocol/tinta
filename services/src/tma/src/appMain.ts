import './bufferShim';
import { Address } from '@ton/core';
import { sanitizeAmountInput } from './sanitize';
import { initAsciiShader } from './asciiShader';
import { buildBrandLogoImg, buildTokenIcon } from './tokenIcons';
import { type PoolChartLineStyle } from './poolChart';
import {
  AEGIS_KEYSTORE_STORAGE_KEY, AegisPqKeystoreV1, AegisWasmLike,
  clearAegisPqKeystoreVaultLocked,
  executePqKeyRenewalWorkflow, exportAegisPqKeystoreJson,
  generateAegisPqKeystore, loadSelectedPqSlot, planPqKeyRenewal, resolveAegisPqSignatureMeters,
  resolveAvailableSigningSlot, saveAegisPqKeystoreToVaultLocked, saveSelectedPqSlot,
  setAegisPqKeystoreBackupConfirmedLocked, setDefaultAegisWasmLoader,
  signWithAegisPqKeystoreFromVault, validateAegisPqKeystore,
  type PqRenewalPlanReason, type PqRenewalPositionCandidate,
} from './pqKeystore';
import {
  precheckRestoredKeystoreAgainstOnchain,
  reconcileKeystoreForOnchainPosition,
} from './app/pqOnchainGate';
import { createKeystoreAutoLock, type KeystoreAutoLockController } from './app/keystoreAutoLock';
import { loadAegisWasm } from './wasm/aegisWasm';
import {
  createIndexerClient, DEMO_ADDRESS, DemoIndexerClient, IndexerApiError, MAX_MARKET_ID,
  resolveDefaultNetworkMode, resolveMainnetApiBaseUrl, resolveTestnetApiBaseUrl,
  type HealthResponse, type IndexerClient, type MarketHistoryPoint, type MarketsResponse,
  type ProtocolRegistryResponse, type UserAccountRecord, type UserPositionRecord,
} from './apiClient';
import {
  clearLivePricesCache, fetchLivePairPriceHistory, fetchSwapPairPriceHistory, fetchWalletTokenBalances, resolveWalletJettonMasters,
  type LiveMarketPricesSnapshot, type LivePriceHistoryResult, type WalletTokenBalances,
} from './livePrices';
import {
  applyLocalTestAction, buildLocalTestAccountRecord, clearSessionWalletAddress,
  computeLiquidationMetrics, getAvailableActionBalance, loadLocalTestLedger,
  loadSessionWalletAddress, NATIVE_TON_GAS_RESERVE, resetLocalTestLedger,
  saveLocalTestLedger, saveSessionWalletAddress,
  type LocalTestLedgerState,
} from './app/localLedger';
import {
  canonicalizeTonAddress, createWalletAdapter, DEFAULT_TEST_WALLET_ADDRESS, WalletAdapterError,
} from './walletAdapter';
import { type KytActorScreening } from './kytClient';
import {
  hasUpgradeAvailable,
  type MigrationDepositAsset, type MigrationExitAsset, type MigrationTxResult,
} from './migrationPanel';
import {
  buildPosRotateRootPayloadHash, buildPosRotateRootTx, generateRandomOpId,
  isPlaceholderAddress, isTonConnectChainMismatch, packWotsSignatureCell,
  resolveNetworkId, TX_ACTIONS, type TxAction, type BuiltTransaction,
  type WotsSignatureInput,
} from './txBuilder';
import {
  el, button, buildArrowSvg, buildChevronSvg, buildCloseSvg,
} from './app/dom';
import { displayPairLabel, displayTokenSymbol, fmtPriceUsd, shortAddr } from './app/format';
import { MIN_KEYSTORE_PASSWORD_LENGTH } from './passwordPolicy';
import {
  localizeActionLabel, translate, type UiLang,
} from './app/i18n';
import {
  APP_UI_TEXT, actionApplyCustomUrl, actionBuildMigrationStep1, actionBuildMigrationStep2,
  actionCreateEncryptedKeystore, actionExportKeystore, actionFetchAccount, actionImportKeystore,
  actionKytRefresh, actionKytWidgetCheck, actionLockKeystore, actionMigrationTonConnectSend,
  actionReconcileKeystoreFromVault, actionRefreshData, actionRefreshKytScreening, actionRefreshLivePrices,
  actionReloadData, actionReserveDeviceLeaf, actionRunKytScreenedAction, actionUnlockKeystore,
  buildMigrationSettingsPanel, buildNetworkSettingsPanel, buildOracleSettingsPanel, buildPqSettingsPanel,
  createKeystoreRuntime, startOracleFeed, stopOracleFeed, type SecurityOracleTab, type SettingsPanelsContext,
  type SettingsTab, type SignResultView, type VaultLeftTab, type VaultRightTab,
} from './app/settingsPanels';
import {
  buildRecoveryModal, decodeRecoveryCode, encodeRecoveryCode, type RecoveryModalMode,
} from './app/recoveryModal';
import { buildPqKeyModal, type PqKeyMarketActivation } from './app/pqKeyModal';
import { buildRegistryExplorerLinksRow } from './app/registryNotice';
import { fetchOnchainPqState, type OnchainPqStateResult } from './app/onchainHistory';
import {
  buildMarketsPage, drawMarketSparklines, type MarketSortKey, type MarketsViewContext,
} from './app/marketsView';
import {
  buildSwapPage, cleanupSwapPairDropdown, clearSwapPostSendTimers, createSwapViewState, maybeScheduleSwapQuote, redrawSwapChart,
  resetSwapHistoryCache, type SwapViewContext,
} from './app/swapView';
import {
  activatePqKeyOnChain, clearOnchainMarketHistoryCache, createMarketDataHelpers, buildPostTradeHfDelta, buildTradePage, buildUiSnapshot, createTradeActions,
  ensureLivePriceHistory, errorMessage, fetchOracleProofIfNeeded, formatUsd, friendlyWalletError, getVisibleSecondaryActions,
  modalMaxAmount, normalizeActionForCurrentMarket, normalizeMarketHistoryPoints, presetAmountFor,
  realPoolHistoryKey,
  redrawExchangeChart, redrawInlineIrmChart, refreshOrderTicketLiveState, refreshOutputPanel,
  resetTradePriceHistoryCaches, resetTradeSessionTracking,
  resolveLiveHf, resolveLiveHfForContext, resolveTonConnectDestinationFor, stopPoolChartPulse,
  type LineChartTimeframe, type TradeActionsController, type TradeChartMode,
  type TradeSessionTx, type TradeViewContext,
} from './app/tradeView';
import {
  isWalletChainMismatch,
  networkMismatchTargetMode,
} from './networkGuard';
import { PREVIEW_BADGE_LABEL, PREVIEW_CAPTION } from './registryStatus';

// ---------------------------------------------------------------------------
// Localization dictionary (extra keys; shared base lives in ./app/i18n)
// ---------------------------------------------------------------------------

const UI_TEXT = APP_UI_TEXT;

declare const __VITE_ENABLE_DEV_MODE__: string | undefined;

function canUseDevMode(): boolean {
  try {
    // @ts-ignore -- Vite injects import.meta.env at build time; tsc compiles as CommonJS.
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

function tr(_ru: string, en: string): string {
  return en;
}

function t(key: string): string {
  const extra = UI_TEXT.en?.[key];
  if (extra !== undefined) return extra;
  return translate('en', key);
}

function actionDisplayLabel(action: TxAction): string {
  return localizeActionLabel('en', action);
}

// ---------------------------------------------------------------------------
// Generic helpers
// ---------------------------------------------------------------------------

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

let toastTimer: ReturnType<typeof setTimeout> | null = null;
let toastClearTimer: ReturnType<typeof setTimeout> | null = null;

function hideToast(): void {
  if (typeof document === 'undefined') return;
  if (toastTimer !== null) {
    clearTimeout(toastTimer);
    toastTimer = null;
  }
  if (toastClearTimer !== null) {
    clearTimeout(toastClearTimer);
    toastClearTimer = null;
  }
  const toastEl = document.getElementById('toastPill');
  if (!toastEl) return;
  toastEl.classList.remove('show');
  toastEl.textContent = '';
}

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
  if (toastTimer !== null) {
    clearTimeout(toastTimer);
    toastTimer = null;
  }
  if (toastClearTimer !== null) {
    clearTimeout(toastClearTimer);
    toastClearTimer = null;
  }
  toastEl.textContent = message;
  toastEl.classList.add('show');
  toastTimer = setTimeout(() => {
    toastTimer = null;
    toastEl.classList.remove('show');
    toastClearTimer = setTimeout(() => {
      toastClearTimer = null;
      if (!toastEl.classList.contains('show')) {
        toastEl.textContent = '';
      }
    }, 300);
  }, 2600);
}

function shortFriendly(friendly: string): string { return shortAddr(friendly, 4, 4); }

type UiMode = 'mainnet' | 'testnet' | 'demo';
type HealthState = 'loading' | 'ok' | 'degraded' | 'demo' | 'error';
type StatusKind = 'info' | 'ok' | 'error';
type AppRoute = 'markets' | 'trade' | 'swap';

interface AppState {
  mode: UiMode; customUrl: string; client: IndexerClient; health: HealthResponse | null;
  healthState: HealthState; healthError: string | null; marketsResp: MarketsResponse | null;
  registry: ProtocolRegistryResponse | null; registryConfigured: boolean | null;
  registryError: string | null; dataError: string | null;
  loading: boolean; demoSimulateUpgrade: boolean; migrationMarketId: number | null;
  migrationStep1Asset: MigrationExitAsset; migrationStep1Amount: string;
  migrationStep2Asset: MigrationDepositAsset; migrationStep2Amount: string;
  migrationStep1: MigrationTxResult | null; migrationStep2: MigrationTxResult | null;
  migrationError: string | null; selectedMarketId: number; account: UserAccountRecord | null;
  accountError: string | null; walletError: string | null; walletNotice: string | null;
  recipientInput: string; kytScreening: KytActorScreening | null; kytWidgetResult: KytActorScreening | null;
  kytError: string | null; action: TxAction; amountInput: string; guardInput: string; exitIsCol: boolean;
  selectedSlot: number; poolAddressInput: string; userPositionAddressInput: string;
  userJettonWalletAddressInput: string; wtonMasterInput: string; oneClickDepositCol: boolean;
  claimIsCol: boolean; priceDropPct: number; built: BuiltTransaction | null; buildError: string | null;
  signError: string | null; lastSign: SignResultView | null; ksStatus: string; ksStatusKind: StatusKind;
  unlockedKeystore: AegisPqKeystoreV1 | null; unlockedPassphrase: string;
  unlockedPassphraseKey: CryptoKey | null; keystoreExportText: string;
  keystoreImportText: string; hasStoredKeystore: boolean; busy: string | null; wasmStatus: string;
  wasmReady: boolean; lang: UiLang; route: AppRoute; irmUtilPct: number | null; marketFilter: string;
  marketSearch: string; marketSortKey: MarketSortKey; marketSortDir: 1 | -1; kytCheckInput: string;
  kytCheckNotice: string | null; kytCheckError: string | null; openPanels: Set<string>;
  pairDropdownOpen: boolean; livePrices: LiveMarketPricesSnapshot | null;
  livePriceHistory: Record<string, LivePriceHistoryResult>;
  realPoolHistory: Record<string, MarketHistoryPoint[] | null>;
  lastTxSent: boolean; vaultLeftTab: VaultLeftTab;
  vaultRightTab: VaultRightTab; securityOracleTab: SecurityOracleTab; settingsOpen: boolean;
  settingsTab: SettingsTab; inlinePqPrompt: boolean; walletMenuOpen: boolean; networkMenuOpen: boolean; terminalMoreOpen: boolean;
  chartMetric: TradeChartMode; tradeChartMode: TradeChartMode; chartTimeframe: LineChartTimeframe;
  chartLineStyle: PoolChartLineStyle; chartLogScale: boolean; chartShowVolume: boolean;
  chartShowGrid: boolean; chartShowLastLine: boolean; chartShowMa7: boolean; chartShowEma20: boolean;
  chartViewStart: number | null; chartViewEnd: number | null;
  chartOpenPopover: 'tf' | 'style' | 'fx' | 'gear' | null;
  chartHoverNormX: number | null; tradeBottomTab: 'position' | 'liquidity' | 'history';
  sessionFlowsUsd: Record<number, number>; sessionTxHistory: TradeSessionTx[];
  walletConnecting: boolean; walletTestAddressInput: string;
  localLedger: LocalTestLedgerState; walletBalances: WalletTokenBalances | null;
  localTestApplied: boolean; devModeUnlocked: boolean;
  swap: ReturnType<typeof createSwapViewState>;
  recoveryModalOpen: boolean; recoveryModalMode: RecoveryModalMode;
  recoverySavedMethod: 'none' | 'file' | 'code'; recoveryConfirmed: boolean;
  recoveryCodeRevealed: boolean; recoveryRestoreInput: string;
  recoveryRestoreError: string | null; recoveryBackupError: string | null;
  recoveryKeystoreJson: string | null;
  confirmOverwriteRestore: boolean;
  pqModalOpen: boolean; pqModalError: string | null; pqModalNotice: string | null;
  pendingPqActionResume: boolean;
  pendingPqInitMarketId: number | null;
  pendingPqReplaceAfterBackup: boolean;
  recoveryClosing: boolean;
  accountNotice: string | null;
  pendingTradeTx: {
    marketId: number; action: TxAction; amountInput: string; amountLabel: string;
    sentAtMs: number; explorerUrl: string | null;
  } | null;
  migrationStep1Sent: boolean; migrationStep2Sent: boolean;
}

function parseRouteFromHash(hash: string): AppRoute {
  const queryAt = hash.indexOf('?');
  const raw = (queryAt === -1 ? hash : hash.slice(0, queryAt))
    .trim()
    .toLowerCase()
    .replace(/\/+$/, '');
  if (['#/swap', '#swap', '#/app/swap'].includes(raw)) return 'swap';
  return ['#/trade', '#trade', '#/terminal', '#/app/trade', '#/app/terminal'].includes(raw)
    ? 'trade' : 'markets';
}

function parseHashQuery(hash: string): URLSearchParams {
  const queryAt = hash.indexOf('?');
  if (queryAt === -1) return new URLSearchParams();
  return new URLSearchParams(hash.slice(queryAt + 1));
}

function applyHashQueryParams(hash: string): void {
  if (state.busy !== null) return;
  const params = parseHashQuery(hash);
  const marketRaw = params.get('market');
  if (marketRaw !== null) {
    const marketId = Number(marketRaw);
    if (Number.isInteger(marketId) && marketId >= 0 && marketId <= MAX_MARKET_ID) {
      const markets = sortedMarkets();
      if (markets.length === 0 || markets.some((m) => m.marketId === marketId)) {
        state.selectedMarketId = marketId;
        state.poolAddressInput = '';
        state.userPositionAddressInput = '';
        state.userJettonWalletAddressInput = '';
        state.wtonMasterInput = '';
        state.recipientInput = '';
        state.oneClickDepositCol = false;
        state.chartHoverNormX = null;
        state.chartViewStart = null;
        state.chartViewEnd = null;
        state.chartOpenPopover = null;
        state.built = null;
        state.buildError = null;
        state.signError = null;
        state.localTestApplied = false;
      }
    }
  }
  const amountRaw = params.get('amount');
  if (amountRaw !== null) {
    const sanitized = sanitizeAmountInput(amountRaw);
    if (sanitized && parseFloat(sanitized) > 0) {
      state.amountInput = sanitized;
      state.built = null;
      state.buildError = null;
      state.signError = null;
      state.localTestApplied = false;
    }
  }
  const actionRaw = params.get('action');
  if (actionRaw && TX_ACTIONS.includes(actionRaw as TxAction)) {
    state.action = actionRaw as TxAction;
    state.guardInput = '0';
    state.terminalMoreOpen = false;
    state.built = null;
    state.buildError = null;
    state.signError = null;
    state.localTestApplied = false;
  }
}

function routeHref(route: AppRoute): string {
  if (route === 'trade') return '#/trade';
  if (route === 'swap') return '#/swap';
  return '#/markets';
}

// ---------------------------------------------------------------------------
// Persistent encrypted keystore + monotonic four-slot leaf guard
// ---------------------------------------------------------------------------

function resolveWasmAssetUrl(): string {
  if (typeof document !== 'undefined' && document.baseURI) {
    return new URL('aegis_pq_wasm.wasm', document.baseURI).href;
  }
  return 'aegis_pq_wasm.wasm';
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

const keystoreRuntime = createKeystoreRuntime();
const keystoreVault = keystoreRuntime.keystoreVault;

function syncLeafTrackerFromKeystore(ks: AegisPqKeystoreV1): void {
  keystoreRuntime.syncLeafTrackerFromKeystore(ks);
}
const walletAdapter = createWalletAdapter({ manifestUrl: './tonconnect-manifest.json' });

const initialHash = typeof window !== 'undefined' ? window.location.hash : '';
const initialRoute = parseRouteFromHash(initialHash);
let lastSyncedHash = initialHash;

const DEMO_FALLBACK_PRICES = { TON: 0.74, tsTON: 0.88, USDT: 1.0, STON: 0.3 } as const;

function initDevModeUnlocked(): boolean {
  if (!canUseDevMode()) return false;
  if (typeof window === 'undefined') return false;
  try {
    if (window.location.search.includes('dev=1')) return true;
    const hashParams = parseHashQuery(window.location.hash);
    if (hashParams.get('dev') === '1') return true;
    if (window.localStorage.getItem('aegis_dev_mode') === '1') return true;
  } catch {
    // Storage / location can be unavailable in restricted frames.
  }
  return false;
}

function resolveTestnetModeBaseUrl(): string {
  return resolveTestnetApiBaseUrl();
}

function buildDemoFallbackPrices(): LiveMarketPricesSnapshot {
  const now = Math.floor(Date.now() / 1000);
  const make = (
    symbol: 'TON' | 'tsTON' | 'USDT',
    priceUsd: number
  ): LiveMarketPricesSnapshot['TON'] => ({
    symbol,
    priceUsd,
    diff24hPct: 0,
    diff7dPct: 0,
    diff30dPct: 0,
    sources: ['demo-fallback'],
    updatedAtSec: now,
  });
  return {
    TON: make('TON', DEMO_FALLBACK_PRICES.TON),
    tsTON: make('tsTON', DEMO_FALLBACK_PRICES.tsTON),
    USDT: make('USDT', DEMO_FALLBACK_PRICES.USDT),
    stonUsd: DEMO_FALLBACK_PRICES.STON,
    tstonPerTon: DEMO_FALLBACK_PRICES.tsTON / DEMO_FALLBACK_PRICES.TON,
    sourcesUsed: ['demo-fallback'],
    fetchedAtSec: now,
  };
}

function resolveModeBaseUrl(mode: 'mainnet' | 'testnet'): string {
  return mode === 'testnet'
    ? resolveTestnetModeBaseUrl()
    : resolveMainnetApiBaseUrl();
}

const NETWORK_MODE_STORAGE_KEY = 'tinta.network.mode.v1';

function isUiModeValue(value: string | null | undefined): value is UiMode {
  return value === 'mainnet' || value === 'testnet' || value === 'demo';
}

function readUrlNetworkModeOverride(): UiMode | null {
  if (typeof window === 'undefined') return null;
  try {
    const search = new URLSearchParams(window.location.search);
    const hashParams = parseHashQuery(window.location.hash);
    const raw = (
      search.get('network') ??
      search.get('mode') ??
      hashParams.get('network') ??
      hashParams.get('mode') ??
      ''
    )
      .trim()
      .toLowerCase();
    return isUiModeValue(raw) ? raw : null;
  } catch {
    return null;
  }
}

function readPersistedNetworkMode(): UiMode | null {
  if (typeof window === 'undefined') return null;
  try {
    const raw = window.localStorage.getItem(NETWORK_MODE_STORAGE_KEY);
    return isUiModeValue(raw) ? raw : null;
  } catch {
    return null;
  }
}

function persistNetworkMode(mode: UiMode): void {
  if (typeof window === 'undefined') return;
  try {
    window.localStorage.setItem(NETWORK_MODE_STORAGE_KEY, mode);
  } catch {
    // Storage may be unavailable in restricted frames; keep in-memory mode.
  }
}

function resolveInitialNetworkMode(): UiMode {
  const urlMode = readUrlNetworkModeOverride();
  if (urlMode === 'demo') {
    if (canUseDevMode() && initDevModeUnlocked()) return 'demo';
  } else if (urlMode) {
    return urlMode;
  }
  const persisted = readPersistedNetworkMode();
  if (persisted === 'demo') {
    if (canUseDevMode() && initDevModeUnlocked()) return 'demo';
  } else if (persisted) {
    return persisted;
  }
  return resolveDefaultNetworkMode();
}

const initialNetworkMode = resolveInitialNetworkMode();
const initialBaseUrl =
  initialNetworkMode === 'demo' ? '' : resolveModeBaseUrl(initialNetworkMode);

const state: AppState = {
  mode: initialNetworkMode, customUrl: initialBaseUrl,
  client:
    initialNetworkMode === 'demo'
      ? createIndexerClient({ mode: 'demo', simulateV1SunsetUpgrade: false })
      : createIndexerClient({ mode: 'live', baseUrl: initialBaseUrl }), health: null,
  healthState: 'loading', healthError: null, marketsResp: null, registry: null, registryConfigured: null,
  registryError: null, dataError: null, loading: true, demoSimulateUpgrade: false, migrationMarketId: null,
  migrationStep1Asset: 'col', migrationStep1Amount: '100', migrationStep2Asset: 'col',
  migrationStep2Amount: '100', migrationStep1: null, migrationStep2: null, migrationError: null,
  selectedMarketId: 0, account: null, accountError: null, walletError: null, walletNotice: null,
  recipientInput: '', kytScreening: null, kytWidgetResult: null, kytError: null, action: 'supply',
  amountInput: '', guardInput: '0', exitIsCol: true,
  selectedSlot: loadSelectedPqSlot(keystoreRuntime.keystoreVault?.backingStorage()),
  poolAddressInput: '',
  userPositionAddressInput: '', userJettonWalletAddressInput: '', wtonMasterInput: '',
  oneClickDepositCol: false, claimIsCol: true, priceDropPct: 0, built: null, buildError: null,
  signError: null, lastSign: null, ksStatus: keystoreRuntime.initialStatus,
  ksStatusKind: keystoreRuntime.initialStatusKind, unlockedKeystore: null, unlockedPassphrase: '',
  unlockedPassphraseKey: null,
  keystoreExportText: '', keystoreImportText: '', hasStoredKeystore: keystoreRuntime.initialStoredKeystore,
  busy: null, wasmStatus: 'WASM not loaded yet', wasmReady: false, lang: 'en', route: initialRoute,
  irmUtilPct: null, marketFilter: 'ALL', marketSearch: '', marketSortKey: 'tvl', marketSortDir: -1,
  kytCheckInput: '', kytCheckNotice: null, kytCheckError: null, openPanels: new Set<string>(),
  pairDropdownOpen: false,
  livePrices: initialNetworkMode === 'demo' ? buildDemoFallbackPrices() : null,
  livePriceHistory: {}, realPoolHistory: {},
  lastTxSent: false, vaultLeftTab: 'key',
  vaultRightTab: 'devices', securityOracleTab: 'feed', settingsOpen: false, settingsTab: 'network',
  inlinePqPrompt: false, walletMenuOpen: false, networkMenuOpen: false, terminalMoreOpen: false, chartMetric: 'price',
  tradeChartMode: 'price', chartTimeframe: '7d', chartLineStyle: 'area', chartLogScale: false,
  chartShowVolume: true, chartShowGrid: true, chartShowLastLine: true, chartShowMa7: false,
  chartShowEma20: false, chartViewStart: null, chartViewEnd: null, chartOpenPopover: null,
  chartHoverNormX: null, tradeBottomTab: 'position', sessionFlowsUsd: {}, sessionTxHistory: [],
  walletConnecting: false,
  walletTestAddressInput: DEFAULT_TEST_WALLET_ADDRESS,
  localLedger:
    initialNetworkMode === 'demo'
      ? loadLocalTestLedger()
      : { ton: 0, usdt: 0, tston: 0, ston: 0, positions: {} },
  walletBalances: null, localTestApplied: false, devModeUnlocked: initDevModeUnlocked(),
  swap: createSwapViewState(),
  recoveryModalOpen: false, recoveryModalMode: 'backup', recoverySavedMethod: 'none',
  recoveryConfirmed: false, recoveryCodeRevealed: false, recoveryRestoreInput: '',
  recoveryRestoreError: null, recoveryBackupError: null, recoveryKeystoreJson: null,
  confirmOverwriteRestore: false,
  pqModalOpen: false, pqModalError: null, pqModalNotice: null,
  pendingPqActionResume: false,
  pendingPqInitMarketId: null,
  pendingPqReplaceAfterBackup: false,
  recoveryClosing: false,
  accountNotice: null, pendingTradeTx: null, migrationStep1Sent: false, migrationStep2Sent: false,
};

const marketData = createMarketDataHelpers(state);
const sortedMarkets = marketData.sortedMarkets;
const currentMarket = marketData.currentMarket;
const currentMetrics = marketData.currentMetrics;
const resolveSelectedPoolAddress = marketData.resolveSelectedPoolAddress;
const resolveActivePositionRecord = marketData.resolveActivePositionRecord;

function applyLegacyHashRoute(hash: string): boolean {
  const raw = hash
    .split('?')[0]
    .trim()
    .toLowerCase()
    .replace(/\/+$/, '');
  if (raw === '#/keys' || raw === '#keys' || raw === '#/app/keys' || raw === '#/vault') {
    state.route = 'markets';
    state.settingsOpen = false;
    state.pqModalOpen = true;
    state.pqModalError = null;
    state.pqModalNotice = null;
    state.walletMenuOpen = false;
    state.terminalMoreOpen = false;
    state.inlinePqPrompt = false;
    return true;
  }
  if (
    raw === '#/security' ||
    raw === '#security' ||
    raw === '#/app/security' ||
    raw === '#/safety'
  ) {
    state.route = 'markets';
    state.settingsOpen = canUseDevMode();
    if (canUseDevMode()) state.settingsTab = 'oracle';
    state.inlinePqPrompt = false;
    return true;
  }
  if (raw === '#/rates' || raw === '#rates' || raw === '#/app/rates') {
    state.route = 'trade';
    state.chartMetric = 'irm';
    state.tradeChartMode = 'irm';
    state.settingsOpen = false;
    state.inlinePqPrompt = false;
    state.chartOpenPopover = null;
    return true;
  }
  if (
    raw === '#/migration' ||
    raw === '#migration' ||
    raw === '#/app/migration' ||
    raw === '#/migration-v2'
  ) {
    state.route = 'markets';
    state.inlinePqPrompt = false;
    state.pqModalOpen = false;
    state.settingsOpen =
      canUseDevMode() ||
      hasUpgradeAvailable(
        state.registry,
        state.mode === 'demo' && state.demoSimulateUpgrade
      );
    if (state.settingsOpen) state.settingsTab = 'migration';
    return true;
  }
  return false;
}

function normalizeActiveTradeAction(): void {
  try {
    normalizeActionForCurrentMarket(tradeCtx());
    if (state.action === 'claim_refund') {
      const market = currentMarket();
      if (market) {
        const allowed = getVisibleSecondaryActions(tradeCtx(), market);
        if (!allowed.includes('claim_refund')) {
          state.action = 'supply';
          state.guardInput = '0';
          state.built = null;
          state.buildError = null;
          state.signError = null;
          state.localTestApplied = false;
        }
      }
    }
  } catch {
    // Market data may not be initialized yet during early bootstrap.
  }
}

applyHashQueryParams(initialHash);
applyLegacyHashRoute(initialHash);
let pendingFocusId: string | null = null;
let walletRequestGen = 0;
let inlinePromptWasOpen = false;

// Delayed post-send refreshes (tracked so disconnect / mode switch cancels them).
let tradeFollowUpTimers: Array<ReturnType<typeof setTimeout>> = [];
let deferredWalletRefreshTimer: ReturnType<typeof setTimeout> | null = null;

function clearTradeFollowUpTimers(): void {
  for (const timer of tradeFollowUpTimers) clearTimeout(timer);
  tradeFollowUpTimers = [];
}

function clearDeferredWalletRefreshTimer(): void {
  if (deferredWalletRefreshTimer !== null) {
    clearTimeout(deferredWalletRefreshTimer);
    deferredWalletRefreshTimer = null;
  }
}

function clearPostSendRefreshTimers(): void {
  clearTradeFollowUpTimers();
  clearDeferredWalletRefreshTimer();
  clearSwapPostSendTimers();
}

function scheduleDeferredWalletRefresh(gen: number, raw: string | null): void {
  clearDeferredWalletRefreshTimer();
  deferredWalletRefreshTimer = setTimeout(() => {
    deferredWalletRefreshTimer = null;
    if (gen !== walletRequestGen) return;
    if (state.busy !== null) {
      scheduleDeferredWalletRefresh(gen, raw);
      return;
    }
    void (async () => {
      await refreshData();
      if (gen !== walletRequestGen) return;
      if (!raw || walletAdapter.address?.raw !== raw) return;
      const balances = await fetchWalletBalancesForAddress(raw, true);
      if (gen === walletRequestGen && walletAdapter.address?.raw === raw) {
        state.walletBalances = balances;
        render();
      }
    })().catch(() => undefined);
  }, 600);
}

function scheduleTradeFollowUpRefresh(): void {
  clearTradeFollowUpTimers();
  const gen = walletRequestGen;
  for (const delayMs of [4000, 10000]) {
    const raw = walletAdapter.address?.raw ?? null;
    const timer = setTimeout(() => {
      tradeFollowUpTimers = tradeFollowUpTimers.filter((candidate) => candidate !== timer);
      if (gen !== walletRequestGen) return;
      void (async () => {
        await refreshData();
        if (gen !== walletRequestGen) return;
        await fetchAccount();
        if (gen !== walletRequestGen || !raw) return;
        const balances = await fetchWalletBalancesForAddress(raw, true);
        if (gen === walletRequestGen && walletAdapter.address?.raw === raw) {
          state.walletBalances = balances;
          render();
        }
      })().catch(() => undefined);
    }, delayMs);
    tradeFollowUpTimers.push(timer);
  }
}

function walletErrorLabel(): string {
  return friendlyWalletError(state.walletError, tr);
}

function showWalletErrorToast(err: unknown): void {
  showToast(friendlyWalletError(err, tr));
}

function isRawIndexerErrorMessage(message: string): boolean {
  return /HTTP\s+\d{3}|from\s+\/api\/v1\/|Request timed out|timed out|Malformed JSON|Failed to fetch|NetworkError|ECONNREFUSED|Load failed|Unexpected token/i.test(
    message
  );
}

function buildProdErrorBanner(id: string, message: string, retry: () => void): HTMLElement {
  const banner = el('div', 'banner error app-error-banner');
  banner.id = id;
  banner.setAttribute('role', 'alert');
  banner.append(el('span', 'banner-copy app-error-copy', message));
  const retryBtn = button(tr('Повторить', 'Retry'), 'btn-glass sm', `${id}RetryBtn`);
  retryBtn.addEventListener('click', () => {
    retry();
  });
  banner.append(retryBtn);
  return banner;
}

const DEFAULT_TEST_WALLET_CANONICAL_RAW = (() => {
  try {
    return canonicalizeTonAddress(DEFAULT_TEST_WALLET_ADDRESS).raw;
  } catch {
    return DEFAULT_TEST_WALLET_ADDRESS;
  }
})();

function isDefaultTestWalletAddress(address: string | null | undefined): boolean {
  if (!address) return false;
  try {
    return canonicalizeTonAddress(address).raw === DEFAULT_TEST_WALLET_CANONICAL_RAW;
  } catch {
    return address.trim().toLowerCase() === DEFAULT_TEST_WALLET_CANONICAL_RAW.toLowerCase();
  }
}

function isLocalLoopbackBaseUrl(baseUrl: string | null | undefined): boolean {
  if (!baseUrl) return false;
  try {
    const host = new URL(baseUrl).hostname.toLowerCase();
    return host === 'localhost' || host === '127.0.0.1' || host === '[::1]' || host === '::1';
  } catch {
    return false;
  }
}

function isLocalLoopbackClient(client: IndexerClient): boolean {
  return client.mode === 'demo' || isLocalLoopbackBaseUrl(client.baseUrl);
}

function walletConnectedChain(): string | null {
  const connectedChain = (walletAdapter as { connectedChain?: string | null }).connectedChain;
  return connectedChain === null || connectedChain === undefined ? null : connectedChain;
}

function addressesCanonicallyMatch(
  left: string | null | undefined,
  right: string | null | undefined
): boolean {
  if (typeof left !== 'string' || typeof right !== 'string') return false;
  const a = left.trim();
  const b = right.trim();
  if (!a || !b) return false;
  try {
    return (
      canonicalizeTonAddress(a).raw.toLowerCase() ===
      canonicalizeTonAddress(b).raw.toLowerCase()
    );
  } catch {
    return false;
  }
}

function isOracleProofUnavailableError(err: unknown): boolean {
  if (err instanceof IndexerApiError) {
    return (
      err.status === 404 ||
      err.code === 'not_found' ||
      err.apiError === 'oracle_proof_unavailable'
    );
  }
  const message = errorMessage(err, '');
  return /(?:^|\b)404\b|oracle_proof_unavailable|not[_\s-]?found/i.test(message);
}

function deterministicLocalPositionAddress(marketId: number): string {
  const suffix = Math.max(0, Math.trunc(marketId)).toString(16).padStart(2, '0').slice(-2);
  return `0:a1e5${'0'.repeat(58)}${suffix}`;
}

function normalizeLocalLedgerAccount(account: UserAccountRecord): UserAccountRecord {
  const decimalize = (raw: string | undefined): string => {
    const text = (raw ?? '0').trim();
    if (!text) return '0.0';
    return /^[0-9]+$/.test(text) ? `${text}.0` : text;
  };
  return {
    ...account,
    positions: account.positions.map((pos) => ({
      ...pos,
      colAmount: decimalize(pos.colAmount),
      supAmount: decimalize(pos.supAmount),
      debtAmount: decimalize(pos.debtAmount),
      pendingWdCol: decimalize(pos.pendingWdCol),
      pendingWdSup: decimalize(pos.pendingWdSup),
      refundL: decimalize(pos.refundL),
      refundC: decimalize(pos.refundC),
      positionAddress:
        typeof pos.positionAddress === 'string' && pos.positionAddress.trim().length > 0
          ? pos.positionAddress
          : deterministicLocalPositionAddress(pos.marketId),
    })),
  };
}

function buildLocalTestAccountIfApplicable(
  address: string | null | undefined
): UserAccountRecord | null {
  if (state.mode !== 'demo') return null;
  if (!address) return null;
  if (!isDefaultTestWalletAddress(address)) return null;
  if (!isLocalLoopbackClient(state.client)) return null;
  let raw = address;
  try {
    raw = canonicalizeTonAddress(address).raw;
  } catch {
    // keep provided address string
  }
  const markets = state.marketsResp?.markets ?? [];
  try {
    return normalizeLocalLedgerAccount(
      buildLocalTestAccountRecord(raw, state.localLedger, markets, state.livePrices)
    );
  } catch {
    return null;
  }
}

function deriveLocalTestWalletBalances(address: string): WalletTokenBalances {
  return {
    address,
    ton: state.localLedger.ton,
    usdt: state.localLedger.usdt,
    tston: state.localLedger.tston,
    ston: state.localLedger.ston,
    source: 'tonapi',
    fetchedAtSec: Math.floor(Date.now() / 1000),
  };
}

function syncLocalTestAccountState(): void {
  if (state.mode !== 'demo') return;
  const watched = walletAdapter.address;
  if (!watched) return;
  if (!isDefaultTestWalletAddress(watched.raw)) return;
  if (!isLocalLoopbackClient(state.client)) return;
  const account = buildLocalTestAccountIfApplicable(watched.raw);
  if (account) {
    state.account = account;
    state.accountError = null;
    state.accountNotice = null;
  }
  state.walletBalances = deriveLocalTestWalletBalances(watched.raw);
}

function fetchWalletBalancesForAddress(raw: string, forceRefresh = false): Promise<WalletTokenBalances | null> {
  const network = state.mode === 'testnet' ? 'testnet' : 'mainnet';
  const masters = resolveWalletJettonMasters(state.marketsResp?.markets);
  return fetchWalletTokenBalances(raw, {
    network,
    indexerBaseUrl: state.client?.baseUrl ?? null,
    usdtMaster: masters.usdtMaster,
    tstonMaster: masters.tstonMaster,
    ...(masters.stonMaster ? { stonMaster: masters.stonMaster } : {}),
    ...(forceRefresh ? { forceRefresh: true } : {}),
  });
}

async function refreshWalletBalances(forceRefresh = false): Promise<boolean> {
  const gen = walletRequestGen;
  const startClient = state.client;
  const watched = walletAdapter.address;
  if (!watched) {
    const changed = state.walletBalances !== null;
    state.walletBalances = null;
    return changed;
  }
  if (isDefaultTestWalletAddress(watched.raw)) {
    if (state.mode !== 'demo') {
      state.walletBalances = null;
      return false;
    }
    const next = deriveLocalTestWalletBalances(watched.raw);
    const prev = state.walletBalances;
    const changed =
      !prev ||
      prev.address !== next.address ||
      prev.ton !== next.ton ||
      prev.usdt !== next.usdt ||
      prev.tston !== next.tston ||
      prev.ston !== next.ston ||
      Boolean(prev.jettonsUnavailable) !== Boolean(next.jettonsUnavailable);
    state.walletBalances = next;
    return changed;
  }
  const previous = state.walletBalances;
  const balances = await fetchWalletBalancesForAddress(watched.raw, forceRefresh);
  if (state.client !== startClient || gen !== walletRequestGen) return false;
  if (!walletAdapter.address || walletAdapter.address.raw !== watched.raw) return false;
  state.walletBalances = balances;
  if (previous === balances) return false;
  if (
    previous &&
    balances &&
    previous.address === balances.address &&
    previous.ton === balances.ton &&
    previous.usdt === balances.usdt &&
    previous.tston === balances.tston &&
    previous.ston === balances.ston &&
    Boolean(previous.jettonsUnavailable) === Boolean(balances.jettonsUnavailable)
  ) {
    return false;
  }
  return true;
}

function isLocalTestModeActive(): boolean {
  return (
    state.mode === 'demo' &&
    isDefaultTestWalletAddress(walletAdapter.address?.raw) &&
    isLocalLoopbackClient(state.client)
  );
}

function resetChartViewState(): void {
  state.chartHoverNormX = null;
  state.chartViewStart = null;
  state.chartViewEnd = null;
  state.chartOpenPopover = null;
}

function normalizeChartMetricForMode(): void {
  // TVL/APY tabs stay selectable in live mode; their /history payload is
  // fetched lazily only after the user actually chooses a pool-history metric.
  // Never force the user back to price while that request is in flight.
  if (state.mode === 'demo') return;
  if (state.chartMetric === 'tvl' || state.chartMetric === 'apy') {
    // Keep the selected metric; ensureRealPoolHistoryFor() handles the fetch
    // (and apiClient caches unsupported 404/405/501 endpoints).
    return;
  }
}

function setChartMode(mode: TradeChartMode): void {
  state.chartMetric = mode;
  state.tradeChartMode = mode;
  resetChartViewState();
}

function hasLiveStoredKeystore(): boolean {
  if (!keystoreVault) return false;
  try { return keystoreVault.loadKeystore() !== null; } catch { return state.hasStoredKeystore; }
}

// ---------------------------------------------------------------------------
// Key recovery / mandatory backup modal state machine
// ---------------------------------------------------------------------------

function readStoredKeystoreJson(): string | null {
  if (keystoreVault) {
    try {
      const raw = keystoreVault.backingStorage().getItem(AEGIS_KEYSTORE_STORAGE_KEY);
      if (typeof raw === 'string' && raw.trim().length > 0) return raw;
    } catch {
      // Fall through to the validated vault view below.
    }
    try {
      const ks = keystoreVault.loadKeystore();
      if (ks) return exportAegisPqKeystoreJson(ks);
    } catch {
      // Corrupted storage is surfaced by the unlock UI.
    }
  }
  if (state.unlockedKeystore) {
    try { return exportAegisPqKeystoreJson(state.unlockedKeystore); } catch { return null; }
  }
  return null;
}

function recoveryRootHex(keystoreJson: string | null): string | null {
  if (state.unlockedKeystore?.public?.root_hex) return state.unlockedKeystore.public.root_hex;
  if (!keystoreJson) return null;
  try {
    const parsed = JSON.parse(keystoreJson) as { public?: { root_hex?: unknown } } | null;
    const root =
      parsed && typeof parsed === 'object' && parsed.public && typeof parsed.public === 'object'
        ? parsed.public.root_hex
        : null;
    return typeof root === 'string' && root.trim().length > 0 ? root.trim() : null;
  } catch {
    return null;
  }
}

function openRecoveryModal(mode: RecoveryModalMode): void {
  if (typeof hideToast === 'function') hideToast();
  state.recoveryModalMode = mode;
  state.recoverySavedMethod = 'none';
  state.recoveryConfirmed = false;
  state.recoveryCodeRevealed = false;
  state.recoveryRestoreInput = '';
  state.recoveryRestoreError = null;
  state.recoveryBackupError = null;
  state.confirmOverwriteRestore = false;
  state.recoveryKeystoreJson = readStoredKeystoreJson();
  state.recoveryModalOpen = true;
  state.walletMenuOpen = false;
  state.terminalMoreOpen = false;
  pendingFocusId = null;
  render();
}

function openMandatoryRecoveryBackup(keystoreJson: string, opts?: { preserveProgress?: boolean; error?: string | null }): void {
  const preserveProgress = opts?.preserveProgress === true;
  state.recoveryModalMode = 'mandatory-backup';
  if (!preserveProgress) {
    state.recoverySavedMethod = 'none';
    state.recoveryConfirmed = false;
  }
  state.recoveryCodeRevealed = false;
  state.recoveryRestoreInput = '';
  state.recoveryRestoreError = null;
  state.confirmOverwriteRestore = false;
  state.recoveryKeystoreJson = keystoreJson || readStoredKeystoreJson();
  state.recoveryBackupError = opts?.error ?? null;
  state.recoveryModalOpen = true;
  state.walletMenuOpen = false;
  state.terminalMoreOpen = false;
  pendingFocusId = null;
}

function closeRecoveryModal(): void {
  if (!state.recoveryModalOpen) return;
  if (state.busy !== null) return;
  const wasMandatory = state.recoveryModalMode === 'mandatory-backup';
  if (!wasMandatory) {
    state.recoveryModalOpen = false;
    state.recoveryBackupError = null;
    state.recoveryRestoreError = null;
    state.recoveryCodeRevealed = false;
    state.confirmOverwriteRestore = false;
    render();
    flushDeferredModalRefresh();
    return;
  }
  if (state.recoverySavedMethod === 'none' || !state.recoveryConfirmed) return;
  if (state.recoveryClosing) return;
  state.recoveryClosing = true;
  render();
  const shouldResume = state.pendingPqActionResume;
  const resumeInitMarketId = state.pendingPqInitMarketId;
  const shouldReplace = state.pendingPqReplaceAfterBackup;
  const resumeIfReady = (): void => {
    if (
      shouldResume &&
      state.unlockedKeystore &&
      (state.unlockedPassphraseKey || state.unlockedPassphrase) &&
      state.route === 'trade' &&
      !state.busy
    ) {
      void handlePrimaryAction();
    } else if (
      resumeInitMarketId !== null &&
      state.unlockedKeystore &&
      state.route === 'trade' &&
      !state.busy
    ) {
      void handlePqActivateMarket(resumeInitMarketId);
    }
  };
  if (keystoreVault) {
    const current = state.unlockedKeystore ?? readStoredKeystoreSafe();
    if (current) {
      // Persist the explicit backup confirmation across reloads via the
      // cross-tab lock before resuming any queued PQ trade action.
      void setAegisPqKeystoreBackupConfirmedLocked({
        vault: keystoreVault,
        keystore: current,
        confirmed: true,
      })
        .then(() => {
          state.recoveryClosing = false;
          if (state.recoverySavedMethod === 'none' || !state.recoveryConfirmed) {
            render();
            return;
          }
          state.pendingPqActionResume = false;
          state.pendingPqInitMarketId = null;
          state.recoveryModalOpen = false;
          state.recoveryBackupError = null;
          state.pqModalError = null;
          state.recoveryRestoreError = null;
          state.recoveryCodeRevealed = false;
          state.confirmOverwriteRestore = false;
          if (shouldReplace) {
            state.pendingPqReplaceAfterBackup = false;
            state.pqModalOpen = true;
            state.terminalMoreOpen = false;
            state.pqModalNotice = null;
            pendingFocusId = 'navWalletCta';
            render();
            void handlePqReplace();
            return;
          }
          if (shouldResume || resumeInitMarketId !== null) {
            state.pqModalOpen = false;
          }
          pendingFocusId = 'navWalletCta';
          render();
          resumeIfReady();
          flushDeferredModalRefresh();
        })
        .catch(() => {
          // Do not swallow confirmation persistence failures or resume signing.
          state.recoveryClosing = false;
          openMandatoryRecoveryBackup(state.recoveryKeystoreJson ?? readStoredKeystoreJson() ?? '', {
            preserveProgress: true,
            error: tr(
              'Не удалось сохранить подтверждение бэкапа. Попробуйте ещё раз.',
              'Could not save backup confirmation. Please try again.'
            ),
          });
          state.pqModalError = state.recoveryBackupError;
          showToast(t('toast_error'));
          render();
        });
      return;
    }
  }
  state.recoveryClosing = false;
  state.pendingPqActionResume = false;
  state.pendingPqInitMarketId = null;
  state.recoveryModalOpen = false;
  state.recoveryBackupError = null;
  state.pqModalError = null;
  state.recoveryRestoreError = null;
  state.recoveryCodeRevealed = false;
  state.confirmOverwriteRestore = false;
  if (shouldResume || resumeInitMarketId !== null) {
    state.pqModalOpen = false;
  }
  pendingFocusId = 'navWalletCta';
  render();
  resumeIfReady();
  flushDeferredModalRefresh();
}

function downloadRecoveryKeystoreFile(): void {
  const json = state.recoveryKeystoreJson ?? readStoredKeystoreJson();
  if (!json) {
    state.recoveryBackupError = tr(
      'Не удалось получить резервную строку для скачивания. Закройте окно и создайте ключ заново.',
      'Could not read the backup data to download. Close this dialog and try again.'
    );
    render();
    showToast(t('toast_error'));
    return;
  }
  state.recoveryKeystoreJson = json;
  try {
    const blob = new Blob([json], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const anchor = el('a');
    anchor.href = url;
    anchor.download = 'tinta-recovery-key.json';
    anchor.rel = 'noopener';
    anchor.hidden = true;
    document.body.appendChild(anchor);
    anchor.click();
    anchor.remove();
    setTimeout(() => {
      try { URL.revokeObjectURL(url); } catch { /* ignore */ }
    }, 1000);
  } catch {
    state.recoveryBackupError = tr(
      'Браузер не смог запустить скачивание. Скопируйте резервную строку вручную.',
      'This browser could not start the download. Copy the backup string instead.'
    );
    render();
    showToast(t('toast_error'));
    return;
  }
  // A synthetic <a download> click is not proof of a completed save on
  // iOS/Telegram WebView. Mark the method as download-started, surface honest
  // copy, and keep Continue gated behind the explicit confirmation checkbox.
  state.recoverySavedMethod = 'file';
  state.recoveryBackupError = null;
  render();
}

async function copyRecoveryKeystoreCode(): Promise<void> {
  const json = state.recoveryKeystoreJson ?? readStoredKeystoreJson();
  if (!json) {
    state.recoveryBackupError = tr(
      'Не удалось получить резервную строку. Закройте окно и попробуйте ещё раз.',
      'Could not read the backup data. Close this dialog and try again.'
    );
    render();
    showToast(t('toast_error'));
    return;
  }
  state.recoveryKeystoreJson = json;
  const code = encodeRecoveryCode(json);
  let ok = false;
  try {
    if (navigator.clipboard && typeof navigator.clipboard.writeText === 'function') {
      await navigator.clipboard.writeText(code);
      ok = true;
    }
  } catch {
    ok = false;
  }
  if (!ok) {
    state.recoveryBackupError = tr(
      'Не удалось скопировать строку восстановления. Откройте её ниже и скопируйте вручную или скачайте .json.',
      'Could not copy the backup string. Reveal it below and copy it manually or download the .json file.'
    );
    state.recoveryCodeRevealed = true;
    render();
    showToast(t('toast_copy_failed'));
    return;
  }
  state.recoverySavedMethod = 'code';
  state.recoveryBackupError = null;
  render();
  showToast(tr('Код восстановления скопирован ✓', 'Recovery code copied ✓'));
}

function importKeystoreJson(keystoreJson: string): AegisPqKeystoreV1 {
  if (!keystoreVault) throw new Error('Persistent keystore vault is unavailable');
  const parsed: unknown = JSON.parse(keystoreJson);
  return validateAegisPqKeystore(parsed);
}

async function submitRecoveryRestore(): Promise<void> {
  if (state.busy) return;
  if (!keystoreVault) {
    state.recoveryRestoreError = tr(
      'Локальное хранилище недоступно.',
      'Persistent local storage is unavailable.'
    );
    render();
    return;
  }
  const decoded = decodeRecoveryCode(state.recoveryRestoreInput);
  if (decoded === null) {
    state.recoveryRestoreError = tr(
      'Не удалось распознать код или JSON. Вставьте код tinta-rk1:… или файл tinta-recovery-key.json целиком.',
      'Could not read that recovery code or JSON. Paste the full tinta-rk1:… code or tinta-recovery-key.json file.'
    );
    render();
    return;
  }
  let existing: AegisPqKeystoreV1 | null = null;
  let hasStored = false;
  try {
    existing = keystoreVault.loadKeystore();
    hasStored = existing !== null;
  } catch {
    hasStored = true;
  }
  if (!hasStored) {
    try {
      const raw = keystoreVault.backingStorage().getItem(AEGIS_KEYSTORE_STORAGE_KEY);
      hasStored = typeof raw === 'string' && raw.trim().length > 0;
    } catch {
      hasStored = false;
    }
  }
  if (hasStored && state.confirmOverwriteRestore !== true) {
    state.confirmOverwriteRestore = true;
    state.recoveryRestoreError = tr(
      'В локальном хранилище уже есть PQ-keystore. Нажмите «Восстановить ключ» ещё раз, чтобы подтвердить его перезапись.',
      'A stored PQ keystore already exists. Press “Restore key” again to confirm overwriting it.'
    );
    render();
    return;
  }
  let restoredCandidate: AegisPqKeystoreV1;
  try {
    restoredCandidate = importKeystoreJson(decoded);
  } catch (err) {
    state.recoveryRestoreError = tr(
      `Не удалось восстановить ключ: ${errorMessage(err, 'некорректный keystore')}`,
      `Could not restore key: ${errorMessage(err, 'invalid keystore')}`
    );
    render();
    return;
  }
  state.busy = tr('Восстановление ключа…', 'Restoring key…');
  state.recoveryRestoreError = null;
  render();
  try {
    // Re-check overwrite confirmation and stored state inside the busy-guarded
    // section before any await/write so concurrent actions cannot silently
    // replace a keystore without explicit confirmation.
    let storedNow = false;
    try {
      existing = keystoreVault.loadKeystore();
      storedNow = existing !== null;
    } catch {
      existing = null;
      storedNow = true;
    }
    if (!storedNow) {
      try {
        const raw = keystoreVault.backingStorage().getItem(AEGIS_KEYSTORE_STORAGE_KEY);
        storedNow = typeof raw === 'string' && raw.trim().length > 0;
      } catch {
        storedNow = false;
      }
    }
    const overwriteConfirmed = state.confirmOverwriteRestore === true;
    if (storedNow && !overwriteConfirmed) {
      state.confirmOverwriteRestore = true;
      state.recoveryRestoreError = tr(
        'В локальном хранилище уже есть PQ-keystore. Нажмите «Восстановить ключ» ещё раз, чтобы подтвердить его перезапись.',
        'A stored PQ keystore already exists. Press “Restore key” again to confirm overwriting it.'
      );
      return;
    }
    state.confirmOverwriteRestore = false;
    // C2: fail closed when a deployed position's on-chain getPqState cannot be
    // fetched or shows incompatible/risky slot state; a trailing backup is
    // fast-forwarded later on unlock/pre-sign under the keystore lock.
    let trailsOnchain = false;
    let verificationPending = false;
    try {
      const precheck = await precheckRestoredKeystoreAgainstOnchain({
        keystore: restoredCandidate,
        mode: state.mode,
        network: currentNetworkId() === -3 ? 'testnet' : 'mainnet',
        positions: state.account?.positions ?? [],
        indexerBaseUrl: state.client?.baseUrl ?? null,
      });
      trailsOnchain = precheck.trailsOnchain;
      verificationPending = precheck.verificationPending === true;
    } catch (err) {
      state.recoveryRestoreError = tr(
        `Не удалось сверить восстановленный ключ с ончейн-состоянием слотов: ${errorMessage(err, 'ошибка проверки')}`,
        `Could not reconcile the restored key with on-chain slot state: ${errorMessage(err, 'verification failed')}`
      );
      return;
    }
    try {
      const restored = await saveAegisPqKeystoreToVaultLocked({
        vault: keystoreVault,
        keystore: restoredCandidate,
        expectedKeystore: existing,
        allowReplace: overwriteConfirmed,
        backupConfirmed: true,
      });
      syncLeafTrackerFromKeystore(restored);
    } catch (err) {
      state.recoveryRestoreError = tr(
        `Не удалось восстановить ключ: ${errorMessage(err, 'некорректный keystore')}`,
        `Could not restore key: ${errorMessage(err, 'invalid keystore')}`
      );
      return;
    }
    state.hasStoredKeystore = true;
    state.unlockedKeystore = null;
    state.unlockedPassphrase = '';
    state.unlockedPassphraseKey = null;
    state.lastSign = null;
    state.signError = null;
    state.keystoreImportText = '';
    state.ksStatus = trailsOnchain
      ? 'Restored encrypted Tinta PQ Keystore v1 from recovery kit (on-chain slots are ahead; unlock will fast-forward counters under lock). Enter password to unlock.'
      : verificationPending
        ? 'Restored encrypted Tinta PQ Keystore v1 from recovery kit (on-chain slot verification pending: no deployed positions were available to check; unlock and pre-sign will verify). Enter password to unlock.'
        : 'Restored encrypted Tinta PQ Keystore v1 from recovery kit. Enter password to unlock.';
    state.ksStatusKind = 'info';
    state.recoveryModalOpen = false;
    state.recoveryRestoreInput = '';
    state.recoveryRestoreError = null;
    state.recoveryBackupError = null;
    state.confirmOverwriteRestore = false;
    state.recoveryKeystoreJson = decoded;
    render();
    flushDeferredModalRefresh();
    showToast(
      tr(
        'Ключ восстановлен ✓ Введите пароль для разблокировки',
        'Signing key restored ✓ Enter your password to unlock'
      )
    );
  } finally {
    state.busy = null;
    render();
  }
}

function buildRecoveryModalNode(): HTMLElement {
  return buildRecoveryModal({
    lang: 'en',
    mode: state.recoveryModalMode,
    keystoreJson: state.recoveryKeystoreJson,
    rootHex: recoveryRootHex(state.recoveryKeystoreJson),
    savedMethod: state.recoverySavedMethod,
    confirmed: state.recoveryConfirmed,
    codeRevealed: state.recoveryCodeRevealed,
    restoreInput: state.recoveryRestoreInput,
    restoreError: state.recoveryRestoreError,
    backupError: state.recoveryBackupError,
    busy: state.busy !== null || state.recoveryClosing,
    onDownloadFile: () => { downloadRecoveryKeystoreFile(); },
    onCopyCode: () => { void copyRecoveryKeystoreCode(); },
    onToggleRevealCode: () => {
      state.recoveryCodeRevealed = !state.recoveryCodeRevealed;
      render();
    },
    onToggleConfirm: (checked) => {
      state.recoveryConfirmed = checked;
      render();
    },
    onRestoreInput: (value) => {
      state.recoveryRestoreInput = value.slice(0, 131_072);
      state.confirmOverwriteRestore = false;
      if (state.recoveryRestoreError !== null) {
        state.recoveryRestoreError = null;
        render();
      }
    },
    onRestoreFileSelected: (jsonText) => {
      state.recoveryRestoreInput = jsonText.slice(0, 131_072);
      state.confirmOverwriteRestore = false;
      state.recoveryRestoreError = null;
      render();
    },
    onRestoreFileError: (message) => {
      state.recoveryRestoreError = message;
      render();
    },
    onSubmitRestore: () => { void submitRecoveryRestore(); },
    onSwitchMode: (mode) => {
      if (state.recoveryModalMode === 'mandatory-backup') return;
      state.recoveryModalMode = mode;
      state.recoveryRestoreError = null;
      if (mode === 'backup' && !state.recoveryKeystoreJson) {
        state.recoveryKeystoreJson = readStoredKeystoreJson();
      }
      render();
    },
    onCompleteOrClose: () => { closeRecoveryModal(); },
  });
}

// ---------------------------------------------------------------------------
// Quantum Key consumer modal (production surface; dev Settings stays gated)
// ---------------------------------------------------------------------------

function readStoredKeystoreSafe(): AegisPqKeystoreV1 | null {
  if (state.unlockedKeystore) return state.unlockedKeystore;
  if (!keystoreVault) return null;
  try {
    return keystoreVault.loadKeystore();
  } catch {
    return null;
  }
}

function isAccountPqInitializedLocal(account: UserAccountRecord | null): boolean {
  if (!account) return false;
  const height = Number(account.xmssHeight ?? 0);
  const rawRoot = typeof account.xmssRootHex === 'string' ? account.xmssRootHex.trim() : '';
  const root = rawRoot.startsWith('0x') || rawRoot.startsWith('0X') ? rawRoot.slice(2) : rawRoot;
  return Number.isFinite(height) && height > 0 && root.length > 0 && !/^0+$/.test(root);
}

// ---------------------------------------------------------------------------
// Instant on-chain OP_POS_INIT confirmation (TON L1 getPqState, no indexer lag)
// ---------------------------------------------------------------------------

const POS_INIT_PROBE_COOLDOWN_MS = 8_000;
const POS_INIT_POLL_INTERVAL_MS = 3_000;
const POS_INIT_POLL_MAX_ATTEMPTS = 15;
const pendingPosInitConfirm = new Set<string>();
interface PendingPosInitPoll {
  address: string;
  attempts: number;
  timer: ReturnType<typeof setTimeout> | null;
  cancelled: boolean;
}
const pendingPosInitPolls = new Map<string, PendingPosInitPoll>();
const posInitProbeLastAt = new Map<string, number>();
let posInitPollGeneration = 0;
let posInitReconcileInFlight: Promise<void> | null = null;
let posInitReconcileInFlightGeneration = -1;
let posInitReconcileInFlightAccount: UserAccountRecord | null = null;
const CONFIRMED_POS_PQ_CACHE_TTL_MS = 60_000;
const confirmedPosPqCache = new Map<
  string,
  { pqInitialized: boolean; xmssRootHex: string | null; cachedAtMs: number }
>();
let posInitReconcileGeneration = 0;

function isDemoMode(): boolean {
  return state.mode === 'demo';
}

function canonicalPosInitKey(address: string | null | undefined): string {
  const trimmed = typeof address === 'string' ? address.trim() : '';
  if (!trimmed) return '';
  try {
    return canonicalizeTonAddress(trimmed).raw.toLowerCase();
  } catch {
    return trimmed.toLowerCase();
  }
}

function isPosInitConfirming(positionAddress: string | null | undefined): boolean {
  const key = canonicalPosInitKey(positionAddress);
  return key.length > 0 && pendingPosInitConfirm.has(key);
}

function stopPosInitConfirmationPoll(key?: string): void {
  if (key !== undefined) {
    const poll = pendingPosInitPolls.get(key);
    if (poll) {
      poll.cancelled = true;
      if (poll.timer !== null) clearTimeout(poll.timer);
      pendingPosInitPolls.delete(key);
    }
    return;
  }
  posInitPollGeneration += 1;
  for (const poll of pendingPosInitPolls.values()) {
    poll.cancelled = true;
    if (poll.timer !== null) clearTimeout(poll.timer);
  }
  pendingPosInitPolls.clear();
}

function clearPendingPosInitConfirmation(): void {
  stopPosInitConfirmationPoll();
  pendingPosInitConfirm.clear();
  posInitProbeLastAt.clear();
  confirmedPosPqCache.clear();
  posInitReconcileGeneration += 1;
  posInitReconcileInFlight = null;
  posInitReconcileInFlightGeneration = -1;
  posInitReconcileInFlightAccount = null;
}

function hydrateAccountWithConfirmedPqCache(account: UserAccountRecord | null): boolean {
  if (!account) return false;
  const now = Date.now();
  const accountRoot = normalizeNonZeroRootHex(account.xmssRootHex) ?? '';
  let changed = false;
  const positions = Array.isArray(account.positions) ? account.positions : [];
  for (const pos of positions) {
    if (!pos) continue;
    const key = canonicalPosInitKey(pos.positionAddress);
    if (!key) continue;
    const cached = confirmedPosPqCache.get(key);
    if (!cached) continue;
    const cachedRoot = normalizeNonZeroRootHex(cached.xmssRootHex) ?? '';
    const positionRoot = normalizeNonZeroRootHex(pos.pqXmssRootHex) ?? '';
    const staleByAge =
      !Number.isFinite(cached.cachedAtMs) ||
      now - cached.cachedAtMs >= CONFIRMED_POS_PQ_CACHE_TTL_MS;
    const staleByRotation =
      (accountRoot.length > 0 && cachedRoot !== accountRoot) ||
      (positionRoot.length > 0 && cachedRoot.length > 0 && positionRoot !== cachedRoot);
    if (staleByAge || staleByRotation) {
      confirmedPosPqCache.delete(key);
      continue;
    }
    if (cached.pqInitialized && pos.pqInitialized !== true) {
      pos.pqInitialized = true;
      changed = true;
    }
    if (cached.xmssRootHex && !positionRoot) {
      pos.pqXmssRootHex = cached.xmssRootHex;
      changed = true;
    }
  }
  return changed;
}

function applyConfirmedPqStateToAccount(key: string, result: OnchainPqStateResult): boolean {
  if (!result.initialized) return false;
  const rootHex = normalizeNonZeroRootHex(result.xmssRootHex);
  let patched = false;
  const account = state.account;
  if (account) {
    const positions = Array.isArray(account.positions) ? account.positions : [];
    for (const pos of positions) {
      if (!pos) continue;
      if (canonicalPosInitKey(pos.positionAddress) !== key) continue;
      if (pos.pqInitialized !== true) {
        pos.pqInitialized = true;
        patched = true;
      }
      if (rootHex && pos.pqXmssRootHex !== rootHex) {
        pos.pqXmssRootHex = rootHex;
        patched = true;
      }
    }
    const rawRoot = typeof account.xmssRootHex === 'string' ? account.xmssRootHex.trim() : '';
    const rootEmpty =
      rawRoot.length === 0 || /^0+$/.test(rawRoot.replace(/^0x/i, ''));
    if (rootHex && rootEmpty) {
      account.xmssRootHex = rootHex;
      patched = true;
    }
    if (result.xmssHeight > 0 && !(Number(account.xmssHeight) > 0)) {
      account.xmssHeight = result.xmssHeight;
      patched = true;
    }
  }
  confirmedPosPqCache.set(key, {
    pqInitialized: true,
    xmssRootHex: rootHex,
    cachedAtMs: Date.now(),
  });
  hydrateAccountWithConfirmedPqCache(state.account);
  pendingPosInitConfirm.delete(key);
  stopPosInitConfirmationPoll(key);
  return patched;
}

function accountPositionPqInitialized(key: string): boolean {
  const account = state.account;
  if (!account) return false;
  const positions = Array.isArray(account.positions) ? account.positions : [];
  for (const pos of positions) {
    if (!pos) continue;
    if (canonicalPosInitKey(pos.positionAddress) === key && pos.pqInitialized === true) return true;
  }
  return false;
}

function reconcileAccountPqStateFromChain(opts?: { force?: boolean }): Promise<void> {
  if (state.mode === 'demo') return Promise.resolve();
  if (!state.account) return Promise.resolve();
  const force = opts?.force === true;
  const generation = posInitReconcileGeneration;
  const account = state.account;
  if (
    posInitReconcileInFlight &&
    !force &&
    posInitReconcileInFlightGeneration === generation &&
    posInitReconcileInFlightAccount === account
  ) {
    return posInitReconcileInFlight;
  }
  const network = state.mode === 'testnet' ? 'testnet' : 'mainnet';
  const now = Date.now();
  const seenKeys = new Set<string>();
  const targets: Array<{ key: string; address: string }> = [];
  const positions = Array.isArray(account.positions) ? account.positions : [];
  for (const pos of positions) {
    if (!pos) continue;
    if (
      !force &&
      pos.pqInitialized === true &&
      Boolean(normalizeNonZeroRootHex(pos.pqXmssRootHex))
    ) {
      continue;
    }
    const address = typeof pos.positionAddress === 'string' ? pos.positionAddress.trim() : '';
    if (!address || isPlaceholderAddress(address)) continue;
    const key = canonicalPosInitKey(address);
    if (!key || seenKeys.has(key)) continue;
    if (!force) {
      const last = posInitProbeLastAt.get(key) ?? 0;
      if (now - last < POS_INIT_PROBE_COOLDOWN_MS) continue;
    }
    seenKeys.add(key);
    targets.push({ key, address });
  }
  if (targets.length === 0) return Promise.resolve();

  let run: Promise<void>;
  run = (async () => {
    let patchedAny = false;
    for (const target of targets) {
      if (isDemoMode() || state.account !== account) break;
      const result = await fetchOnchainPqState({
        network,
        positionAddress: target.address,
        indexerBaseUrl: state.client?.baseUrl ?? null,
      });
      if (isDemoMode() || state.account !== account) break;
      if (!result) continue;
      posInitProbeLastAt.set(target.key, Date.now());
      if (result.initialized) {
        if (applyConfirmedPqStateToAccount(target.key, result)) patchedAny = true;
      }
    }
    if (patchedAny === true) renderFromBackgroundRefresh();
  })()
    .catch(() => undefined)
    .finally(() => {
      if (posInitReconcileInFlight === run) {
        posInitReconcileInFlight = null;
        posInitReconcileInFlightGeneration = -1;
        posInitReconcileInFlightAccount = null;
      }
    });
  posInitReconcileInFlight = run;
  posInitReconcileInFlightGeneration = generation;
  posInitReconcileInFlightAccount = account;
  return run;
}

function notifyPosInitConfirmed(): void {
  state.pqModalError = null;
  state.signError = null;
  state.pqModalNotice = null;
  const message = tr('Quantum Key activated', 'Quantum Key activated');
  state.walletNotice = message;
  showToast(message);
}

function startPosInitConfirmationPoll(positionAddress: string): void {
  const key = canonicalPosInitKey(positionAddress);
  if (!key) return;
  const trimmedAddress = positionAddress.trim();
  pendingPosInitConfirm.add(key);
  render();
  if (state.mode === 'demo') return;
  stopPosInitConfirmationPoll(key);
  const generation = posInitPollGeneration;
  const network = state.mode === 'testnet' ? 'testnet' : 'mainnet';
  const poll: PendingPosInitPoll = {
    address: trimmedAddress,
    attempts: 0,
    timer: null,
    cancelled: false,
  };
  pendingPosInitPolls.set(key, poll);
  const isActive = (): boolean =>
    !poll.cancelled &&
    generation === posInitPollGeneration &&
    pendingPosInitPolls.get(key) === poll;

  const finishConfirmed = (result: OnchainPqStateResult, wasPending: boolean): void => {
    applyConfirmedPqStateToAccount(key, result);
    pendingPosInitConfirm.delete(key);
    stopPosInitConfirmationPoll(key);
    if (wasPending) notifyPosInitConfirmed();
    render();
  };

  const finishFromAccount = (wasPending: boolean): void => {
    pendingPosInitConfirm.delete(key);
    stopPosInitConfirmationPoll(key);
    if (wasPending) notifyPosInitConfirmed();
    render();
  };

  const schedule = (): void => {
    if (!isActive()) return;
    if (poll.attempts >= POS_INIT_POLL_MAX_ATTEMPTS) {
      poll.timer = null;
      pendingPosInitConfirm.delete(key);
      stopPosInitConfirmationPoll(key);
      render();
      return;
    }
    poll.timer = setTimeout(() => {
      poll.timer = null;
      void tick();
    }, POS_INIT_POLL_INTERVAL_MS);
  };

  const tick = async (): Promise<void> => {
    if (!isActive()) return;
    poll.attempts += 1;
    try {
      const result = await fetchOnchainPqState({
        network,
        positionAddress: poll.address,
        indexerBaseUrl: state.client?.baseUrl ?? null,
      });
      if (!isActive() || isDemoMode()) return;
      const wasPending = pendingPosInitConfirm.has(key);
      if (result?.initialized) {
        finishConfirmed(result, wasPending);
        return;
      }
      if (poll.attempts % 3 === 0) {
        try {
          await actionFetchAccount(settingsCtx());
          hydrateAccountWithConfirmedPqCache(state.account);
        } catch {
          // Account refresh is best-effort; the L1 probe above remains authoritative.
        }
        if (!isActive() || isDemoMode()) return;
        if (accountPositionPqInitialized(key)) {
          finishFromAccount(wasPending);
          return;
        }
        if (!pendingPosInitConfirm.has(key)) {
          stopPosInitConfirmationPoll(key);
          render();
          return;
        }
        render();
      }
    } catch {
      // Ignore probe transport errors; the next tick retries until the cap.
    }
    if (!isActive()) return;
    schedule();
  };

  schedule();
}

async function verifyPosInitOnChain(positionAddress: string): Promise<boolean> {
  if (state.mode === 'demo') return false;
  const address = typeof positionAddress === 'string' ? positionAddress.trim() : '';
  if (!address || isPlaceholderAddress(address)) return false;
  const network = state.mode === 'testnet' ? 'testnet' : 'mainnet';
  const key = canonicalPosInitKey(address);
  try {
    const result = await fetchOnchainPqState({
      network,
      positionAddress: address,
      indexerBaseUrl: state.client?.baseUrl ?? null,
    });
    if (!result?.initialized) return false;
    applyConfirmedPqStateToAccount(key, result);
    if (state.pqModalError) state.pqModalError = null;
    if (state.signError) state.signError = null;
    return true;
  } catch {
    return false;
  }
}

function normalizeNonZeroRootHex(value: string | null | undefined): string | null {
  if (typeof value !== 'string') return null;
  const cleaned = value.trim().replace(/^0x/i, '').toLowerCase();
  if (!/^[0-9a-f]{64}$/.test(cleaned) || /^0+$/.test(cleaned)) return null;
  return cleaned;
}

function shortModalKeyId(rootHex: string): string {
  return `${rootHex.slice(0, 6)}…${rootHex.slice(-6)}`;
}

function resolvePositionOnchainRootHex(
  pos: UserPositionRecord | null | undefined,
  account: UserAccountRecord | null | undefined
): string | null {
  const posRoot = normalizeNonZeroRootHex(pos?.pqXmssRootHex);
  if (posRoot) return posRoot;
  const deployedPositions = (account?.positions ?? []).filter((candidate) => {
    if (!candidate) return false;
    const address =
      typeof candidate.positionAddress === 'string' ? candidate.positionAddress.trim() : '';
    return (
      candidate.isSunset !== true &&
      address.length > 0 &&
      !isPlaceholderAddress(address)
    );
  });
  if (deployedPositions.length <= 1) {
    return normalizeNonZeroRootHex(account?.xmssRootHex);
  }
  return null;
}

function buildPqMarketActivations(): PqKeyMarketActivation[] {
  if (state.mode === 'demo') return [];
  if (!walletAdapter.address) return [];
  const account = state.account;
  if (!account) return [];
  const allPositions = Array.isArray(account.positions) ? account.positions : [];
  const deployedByMarket = new Map<number, UserPositionRecord>();
  for (const pos of allPositions) {
    if (!pos || !Number.isInteger(pos.marketId)) continue;
    if (pos.isSunset === true) continue;
    const addr = typeof pos.positionAddress === 'string' ? pos.positionAddress.trim() : '';
    if (!addr || isPlaceholderAddress(addr)) continue;
    if (!deployedByMarket.has(pos.marketId)) deployedByMarket.set(pos.marketId, pos);
  }
  if (deployedByMarket.size === 0) return [];

  const localRoot = normalizeNonZeroRootHex(
    (state.unlockedKeystore ?? readStoredKeystoreSafe())?.public?.root_hex
  );
  const accountInitialized = isAccountPqInitializedLocal(account);
  const allMarkets = sortedMarkets();
  const orderedIds = allMarkets
    .map((market) => market.marketId)
    .filter((marketId) => deployedByMarket.has(marketId));
  for (const marketId of deployedByMarket.keys()) {
    if (!orderedIds.includes(marketId)) orderedIds.push(marketId);
  }

  const items: PqKeyMarketActivation[] = [];
  for (const marketId of orderedIds) {
    const deployed = deployedByMarket.get(marketId);
    if (!deployed) continue;
    const resolved = resolveActivePositionRecord(marketId);
    const resolvedDeployed =
      resolved &&
      resolved.marketId === marketId &&
      resolved.isSunset !== true &&
      typeof resolved.positionAddress === 'string' &&
      !isPlaceholderAddress(resolved.positionAddress);
    const chosen = resolvedDeployed && resolved ? resolved : deployed;
    const market = allMarkets.find((candidate) => candidate.marketId === marketId);
    const label = market
      ? displayPairLabel(market.colSymbol, market.loanSymbol)
      : chosen.marketName?.trim() || `Market ${marketId + 1}`;
    const activated =
      chosen.pqInitialized === true
        ? true
        : chosen.pqInitialized === false
          ? false
          : chosen.pqInitialized === undefined &&
              deployedByMarket.size > 1 &&
              accountInitialized
            ? true
            : deployedByMarket.size <= 1 && accountInitialized;
    const onchainRoot = resolvePositionOnchainRootHex(chosen, account);
    const mismatchedRoot = Boolean(
      activated && onchainRoot && localRoot && onchainRoot !== localRoot
    );
    items.push({
      marketId,
      label,
      activated,
      confirming:
        typeof chosen.positionAddress === 'string' && chosen.positionAddress.trim().length > 0
          ? isPosInitConfirming(chosen.positionAddress)
          : false,
      mismatchedRoot,
      expectedKeyId: mismatchedRoot && onchainRoot ? shortModalKeyId(onchainRoot) : null,
    });
  }
  return items;
}

function pqKeyStateKind(): 'setup' | 'locked' | 'active' {
  if (state.unlockedKeystore) return 'active';
  if (state.hasStoredKeystore || hasLiveStoredKeystore()) return 'locked';
  return 'setup';
}

function openPqKeyModal(): void {
  if (typeof hideToast === 'function') hideToast();
  if (hasLiveStoredKeystore()) state.hasStoredKeystore = true;
  state.pqModalOpen = true;
  state.pqModalError = null;
  state.pqModalNotice = null;
  state.walletMenuOpen = false;
  state.terminalMoreOpen = false;
  state.inlinePqPrompt = false;
  pendingFocusId = null;
  void reconcileAccountPqStateFromChain();
  render();
}

function closePqKeyModal(): void {
  if (!state.pqModalOpen) return;
  if (state.busy !== null) return;
  state.pqModalOpen = false;
  state.pendingPqActionResume = false;
  state.pendingPqInitMarketId = null;
  state.pendingPqReplaceAfterBackup = false;
  state.pqModalError = null;
  state.pqModalNotice = null;
  pendingFocusId = 'navWalletCta';
  render();
  flushDeferredModalRefresh();
}

async function handlePqCreate(password: string): Promise<void> {
  if (state.busy !== null) return;
  const validationError =
    password.length === 0
      ? tr('Введите пароль.', 'Enter a password.')
      : password.length < MIN_KEYSTORE_PASSWORD_LENGTH
        ? tr(
            `Пароль должен содержать минимум ${MIN_KEYSTORE_PASSWORD_LENGTH} символов.`,
            `Use at least ${MIN_KEYSTORE_PASSWORD_LENGTH} characters.`
          )
        : null;
  if (validationError) {
    state.pqModalError = validationError;
    state.pqModalNotice = null;
    render();
    return;
  }
  state.pqModalError = null;
  state.pqModalNotice = null;
  await actionCreateEncryptedKeystore(settingsCtx(), password);
  if (state.recoveryModalOpen) {
    state.pqModalOpen = false;
    render();
    return;
  }
  if (!state.unlockedKeystore || !state.hasStoredKeystore) {
    state.pqModalError = /storage|хранилищ/i.test(state.ksStatus)
      ? tr(
          'Локальное хранилище недоступно в этом браузере.',
          'Local storage is unavailable in this browser.'
        )
      : tr('Не удалось создать ключ. Попробуйте ещё раз.', 'Could not create the key. Try again.');
    state.pqModalNotice = null;
    render();
  }
}

async function handlePqUnlock(password: string): Promise<void> {
  if (state.busy !== null) return;
  if (!password) {
    state.pqModalError = tr('Введите пароль.', 'Enter your password.');
    state.pqModalNotice = null;
    render();
    return;
  }
  state.pqModalError = null;
  state.pqModalNotice = null;
  await actionUnlockKeystore(settingsCtx(), password);
  if (!state.unlockedKeystore) {
    const status = state.ksStatus.trim();
    const isWrongPassword = /^Invalid password or corrupted keystore\.?$/i.test(status);
    state.pqModalError = isWrongPassword
      ? tr('Неверный пароль. Попробуйте ещё раз.', 'Wrong password. Try again.')
      : status ||
        tr(
          'Не удалось разблокировать Quantum Key. Попробуйте ещё раз.',
          'Could not unlock Quantum Key. Please try again.'
        );
    state.pqModalNotice = null;
    render();
    return;
  }
  if (keystoreVault && !keystoreVault.isBackupConfirmed(state.unlockedKeystore)) {
    state.pqModalOpen = false;
    openMandatoryRecoveryBackup(readStoredKeystoreJson() ?? '');
    render();
    return;
  }
  if (state.pendingPqActionResume) {
    state.pendingPqActionResume = false;
    state.pendingPqInitMarketId = null;
    state.pqModalOpen = false;
    render();
    if (state.route === 'trade' && !state.busy) {
      await handlePrimaryAction();
    }
  } else if (state.pendingPqInitMarketId !== null) {
    const initMarketId = state.pendingPqInitMarketId;
    state.pendingPqInitMarketId = null;
    state.pqModalOpen = false;
    render();
    if (state.route === 'trade' && !state.busy) {
      await handlePqActivateMarket(initMarketId);
    }
  }
}

function handlePqLock(): void {
  if (state.busy !== null) return;
  state.pendingPqActionResume = false;
  state.pendingPqInitMarketId = null;
  state.pendingPqReplaceAfterBackup = false;
  state.pqModalError = null;
  state.pqModalNotice = null;
  actionLockKeystore(settingsCtx());
}

function handlePqSaveBackup(): void {
  if (state.busy !== null) return;
  state.pqModalError = null;
  state.pqModalNotice = null;
  if (
    keystoreVault &&
    state.unlockedKeystore &&
    !keystoreVault.isBackupConfirmed(state.unlockedKeystore)
  ) {
    openMandatoryRecoveryBackup(readStoredKeystoreJson() ?? '');
    render();
    return;
  }
  openRecoveryModal('backup');
}

function handlePqRestore(): void {
  if (state.busy !== null) return;
  state.pqModalError = null;
  state.pqModalNotice = null;
  openRecoveryModal('restore');
}

function hasActiveOnchainPqPositions(): boolean {
  return buildPqMarketActivations().some((item) => item.activated && !item.mismatchedRoot);
}

function requiresReplaceKeyProtection(): boolean {
  if (state.mode === 'demo') return false;
  if (
    Boolean(walletAdapter.address) &&
    state.account !== null &&
    !state.accountError &&
    !hasActiveOnchainPqPositions()
  ) {
    return false;
  }
  return true;
}

function handlePqSelectSlot(slot: number): void {
  const persisted = saveSelectedPqSlot(keystoreVault?.backingStorage(), slot);
  const loaded = state.unlockedKeystore ?? readStoredKeystoreSafe();
  if (loaded) syncLeafTrackerFromKeystore(loaded);
  if (state.selectedSlot === persisted) return;
  state.selectedSlot = persisted;
  state.built = null;
  state.buildError = null;
  state.signError = null;
  state.localTestApplied = false;
  render();
}

async function handlePqReplace(): Promise<void> {
  if (state.busy !== null) return;
  try {
    if (!keystoreVault) throw new Error('Persistent keystore vault is unavailable');
    const expectedKeystore = keystoreVault.loadKeystore();
    if (
      state.mode !== 'demo' &&
      expectedKeystore &&
      !keystoreVault.isBackupConfirmed(expectedKeystore)
    ) {
      state.pendingPqReplaceAfterBackup = true;
      state.pendingPqActionResume = false;
      state.pendingPqInitMarketId = null;
      state.pqModalOpen = false;
      state.pqModalError = null;
      state.pqModalNotice = null;
      openMandatoryRecoveryBackup(readStoredKeystoreJson() ?? '', {
        error: tr(
          'Сначала сохраните резервную копию активного ключа перед удалением.',
          'Save a backup of your active key before removing it from this browser.'
        ),
      });
      render();
      return;
    }
    await clearAegisPqKeystoreVaultLocked({
      vault: keystoreVault,
      expectedKeystore,
    });
  } catch {
    state.pendingPqReplaceAfterBackup = false;
    state.pqModalError = tr('Не удалось удалить локальный ключ.', 'Could not remove the local key.');
    state.pqModalNotice = null;
    render();
    return;
  }
  state.hasStoredKeystore = false;
  state.unlockedKeystore = null;
  state.unlockedPassphrase = '';
  state.unlockedPassphraseKey = null;
  state.keystoreExportText = '';
  state.recoveryKeystoreJson = null;
  state.lastSign = null;
  state.signError = null;
  state.pendingPqActionResume = false;
  state.pendingPqInitMarketId = null;
  state.pendingPqReplaceAfterBackup = false;
  state.pqModalError = null;
  state.pqModalNotice = tr(
    'Предыдущий ключ сохранён в резервной копии и удалён.',
    'Previous key backed up and removed.'
  );
  state.ksStatus =
    'No encrypted Tinta PQ Keystore v1 loaded. Enter a password to create or import one.';
  state.ksStatusKind = 'info';
  keystoreRuntime.setLeafTrackerBroken(null);
  render();
}

async function handlePqActivateMarket(marketId: number): Promise<void> {
  if (state.busy !== null) return;
  const market =
    sortedMarkets().find((candidate) => candidate.marketId === marketId) ??
    (currentMarket()?.marketId === marketId ? currentMarket() : null);
  if (!market) {
    state.pqModalError = tr('Рынок не найден.', 'Market not found.');
    state.pqModalNotice = null;
    render();
    return;
  }
  state.pqModalError = null;
  state.pqModalNotice = null;
  state.signError = null;
  state.walletNotice = null;
  await activatePqKeyOnChain(tradeCtx(), market);
  const notice = state.walletNotice ?? '';
  if (state.signError) {
    const cancelled = /cancel|отмен/i.test(state.signError);
    state.pqModalError = cancelled
      ? tr('Транзакция отменена.', 'Transaction request cancelled.')
      : state.signError;
    state.pqModalNotice = null;
  } else if (/cancel|отмен/i.test(notice)) {
    state.pqModalError = tr('Транзакция отменена.', 'Transaction request cancelled.');
    state.pqModalNotice = null;
  } else if (/activati|активац/i.test(notice)) {
    state.pqModalError = null;
    state.pqModalNotice = tr(
      'Активация отправлена. Ключ отметится активным после подтверждения.',
      'Activation submitted. It will show as Activated after confirmation.'
    );
  } else {
    state.pqModalError = null;
    state.pqModalNotice = null;
  }
  render();
}

function pqRenewPlanErrorMessage(reason: PqRenewalPlanReason): string {
  switch (reason) {
    case 'account-unavailable':
      return tr(
        'Данные аккаунта недоступны — обновите страницу и попробуйте ещё раз.',
        'Account data is unavailable — refresh and try again.'
      );
    case 'wallet-disconnected':
      return tr(
        'Подключите кошелёк, чтобы обновить Quantum Key.',
        'Connect your wallet to renew your Quantum Key.'
      );
    case 'chain-mismatch':
      return tr(
        'Кошелёк подключён к другой сети TON — переключите сеть в кошельке или в настройках.',
        'Wallet is connected to a different TON network — switch networks in your wallet or settings.'
      );
    case 'wallet-mismatch':
      return tr(
        'Подключённый кошелёк не совпадает с аккаунтом — переподключите кошелёк.',
        'The connected wallet does not match your account — reconnect your wallet.'
      );
    case 'unresolved-position':
      return tr(
        'Не удалось проверить on-chain ключ одной из активных позиций. Попробуйте ещё раз.',
        'Could not verify the on-chain key for an active position. Try again.'
      );
    case 'root-mismatch':
      return tr(
        'Локальный Quantum Key не совпадает с одной из активных позиций on-chain. Восстановите нужную резервную копию.',
        'This Quantum Key does not match one of your active on-chain positions. Restore the matching backup.'
      );
    case 'too-many-positions':
      return tr(
        'Слишком много активных позиций для одного обновления ключа (максимум 4).',
        'Too many active positions for a single key renewal (maximum 4).'
      );
    case 'insufficient-signatures':
      return tr(
        'Недостаточно оставшихся подписей для обновления всех активных рынков.',
        'Not enough signatures left to renew all active markets.'
      );
    case 'backup-required':
    default:
      return tr(
        'Сначала сохраните резервную копию текущего ключа перед обновлением.',
        'Save a backup of your current key before renewing it.'
      );
  }
}

const PQ_RENEWAL_CONFIRM_POLL_ATTEMPTS = 20;
const PQ_RENEWAL_CONFIRM_POLL_INTERVAL_MS = 3_000;

async function handlePqRenewKey(opts?: { resumeAction?: boolean }): Promise<boolean> {
  if (state.busy !== null) return false;
  const vault = keystoreVault;
  if (!vault) {
    state.pqModalError = tr(
      'Хранилище ключей недоступно в этом браузере.',
      'Key storage is unavailable in this browser.'
    );
    state.pqModalNotice = null;
    render();
    return false;
  }
  const passphraseInput = state.unlockedPassphraseKey ?? (state.unlockedPassphrase || null);
  if (!state.unlockedKeystore || !passphraseInput) {
    openPqKeyModal();
    state.pendingPqActionResume = Boolean(opts?.resumeAction);
    state.pqModalError = tr(
      'Разблокируйте Quantum Key для обновления.',
      'Unlock your Quantum Key to renew it.'
    );
    state.pqModalNotice = null;
    render();
    return false;
  }
  const oldKs = state.unlockedKeystore;
  const account = state.account;
  const localRoot = normalizeNonZeroRootHex(oldKs.public.root_hex);
  const accountInitialized = isAccountPqInitializedLocal(account);
  const positions: PqRenewalPositionCandidate[] = [];
  for (const pos of account?.positions ?? []) {
    if (!pos) continue;
    const addr = typeof pos.positionAddress === 'string' ? pos.positionAddress.trim() : '';
    if (!addr || isPlaceholderAddress(addr)) continue;
    positions.push({
      positionAddress: addr,
      canonicalKey: canonicalPosInitKey(addr),
      pqInitialized: pos.pqInitialized,
      onchainRootHex: resolvePositionOnchainRootHex(pos, account),
      isSunset: pos.isSunset === true,
    });
  }
  const meters = resolveAegisPqSignatureMeters(oldKs, state.selectedSlot);
  const plan = planPqKeyRenewal({
    mode: state.mode === 'demo' ? 'demo' : 'live',
    accountLoaded: account !== null,
    accountError: state.accountError,
    walletConnected:
      walletAdapter.mode === 'tonconnect' &&
      typeof walletAdapter.sendTransaction === 'function' &&
      Boolean(walletAdapter.address),
    chainMismatch: isTonConnectChainMismatch({
      connectedChain: walletConnectedChain(),
      expectedNetworkId: currentNetworkId(),
    }),
    walletAddressMatches: addressesCanonicallyMatch(
      walletAdapter.address?.raw ?? walletAdapter.address?.friendly ?? null,
      account?.address ?? null
    ),
    backupConfirmed: vault.isBackupConfirmed(oldKs),
    accountInitialized,
    localRootHex: localRoot,
    positions,
    remainingSignatures: meters.remaining,
  });
  const liveRotationTargets =
    plan.ok && plan.kind === 'live-rotate'
      ? plan.targets.map((target) => target.positionAddress)
      : [];
  if (!plan.ok) {
    if (plan.reason === 'backup-required') {
      state.pendingPqActionResume = Boolean(opts?.resumeAction);
      state.pqModalOpen = false;
      openMandatoryRecoveryBackup(readStoredKeystoreJson() ?? '', {
        error: tr(
          'Сначала сохраните резервную копию текущего ключа перед обновлением.',
          'Save a backup of your current key before renewing it.'
        ),
      });
      render();
      return false;
    }
    state.pqModalError = pqRenewPlanErrorMessage(plan.reason);
    state.pqModalNotice = null;
    if (opts?.resumeAction && !state.recoveryModalOpen) {
      state.pqModalOpen = true;
      state.walletMenuOpen = false;
      state.terminalMoreOpen = false;
      state.inlinePqPrompt = false;
    }
    render();
    return false;
  }

  state.busy = tr('Обновление Quantum Key…', 'Renewing Quantum Key…');
  state.pqModalError = null;
  state.pqModalNotice = null;
  render();
  try {
    let slot = state.selectedSlot;
    const oldRootHex = oldKs.public.root_hex;
    const oldPkSeedHex = oldKs.public.pk_seed_hex;
    const oldHeight = oldKs.public.height;
    const tep911BackupHash = account?.tep911BackupHash ?? null;
    let freshRootHexForConfirm: string | null = null;
    const result = await executePqKeyRenewalWorkflow({
      plan,
      oldKs,
      generateFreshKeystore: () =>
        generateAegisPqKeystore({
          height: 12,
          passphrase: passphraseInput,
          loadWasm: loadWasmCached,
        }),
      signRotation: async ({ target, freshKs, workingOldKs }) => {
        freshRootHexForConfirm = normalizeNonZeroRootHex(freshKs.public.root_hex);
        const reconciled = await reconcileKeystoreForOnchainPosition({
          vault,
          expectedKeystore: workingOldKs,
          passphrase: passphraseInput,
          mode: state.mode,
          network: currentNetworkId() === -3 ? 'testnet' : 'mainnet',
          positionAddress: target.positionAddress,
          indexerBaseUrl: state.client?.baseUrl ?? null,
        });
        if (!reconciled.onchain.initialized) {
          throw new Error(
            tr(
              'Позиция ещё не инициализирована в сети — обновление ключа отменено.',
              'Position is not PQ-initialized on-chain — key rotation aborted.'
            )
          );
        }
        const liveRootHex = normalizeNonZeroRootHex(reconciled.onchain.xmssRootHex);
        if (!liveRootHex || liveRootHex !== localRoot) {
          throw new Error(
            tr(
              'Корневой ключ позиции в сети не совпадает с текущим ключом — обновление отменено.',
              'On-chain position key root does not match the current key — rotation aborted.'
            )
          );
        }
        const activeOldKs = reconciled.keystore;
        if (reconciled.updated) {
          state.unlockedKeystore = activeOldKs;
          syncLeafTrackerFromKeystore(activeOldKs);
        }
        const slotRes = resolveAvailableSigningSlot(activeOldKs, slot);
        if (!slotRes) {
          throw new Error(
            tr(
              'Все подписи текущего Quantum Key использованы.',
              'All signatures on your current Quantum Key are used.'
            )
          );
        }
        if (slotRes.rolledOver) {
          slot = slotRes.slot;
          state.selectedSlot = slot;
          saveSelectedPqSlot(vault.backingStorage(), slot);
        }
        const opId = nextOpId();
        const validUntil = Math.floor(Date.now() / 1000) + 600;
        const payloadHash = buildPosRotateRootPayloadHash({
          opId,
          newXmssRootHex: freshKs.public.root_hex,
          newPkSeedHex: freshKs.public.pk_seed_hex,
          newHeight: freshKs.public.height,
          newTep911BackupHashHex: tep911BackupHash,
        });
        const positionHash = new Uint8Array(Address.parse(target.positionAddress).hash);
        const signRes = await signWithAegisPqKeystoreFromVault({
          vault,
          expectedKeystore: activeOldKs,
          passphrase: passphraseInput,
          slot: slotRes.slot,
          validUntil,
          message: {
            workchain: 0,
            contractAddr: positionHash,
            networkId: currentNetworkId(),
            validUntil,
            payloadHash,
          },
          loadWasm: loadWasmCached,
        });
        const leafIdx = signRes.reservation.leafIdx;
        const sigCell = packWotsSignatureCell(signRes.signature as WotsSignatureInput);
        const rotateTx = buildPosRotateRootTx({
          userPositionAddress: target.positionAddress,
          currentXmssRootHex: oldRootHex,
          currentPkSeedHex: oldPkSeedHex,
          currentHeight: oldHeight,
          opId,
          newXmssRootHex: freshKs.public.root_hex,
          newPkSeedHex: freshKs.public.pk_seed_hex,
          newHeight: freshKs.public.height,
          newTep911BackupHashHex: tep911BackupHash,
          leafIdx,
          validUntil,
          sigCell,
          signatureMetadata: { leafIdx, validUntil },
        });
        return {
          keystore: signRes.keystore,
          message: {
            address: rotateTx.destinationAddress,
            amount: rotateTx.attachedTonNano.toString(),
            payload: rotateTx.payloadBocBase64,
          },
        };
      },
      confirmRotations: async (): Promise<'confirmed' | 'timeout' | 'mismatch'> => {
        if (plan.kind !== 'live-rotate' || liveRotationTargets.length === 0) {
          return 'confirmed';
        }
        const expectedRoot = normalizeNonZeroRootHex(freshRootHexForConfirm);
        if (!expectedRoot) return 'timeout';
        const oldRootNormalized = normalizeNonZeroRootHex(oldRootHex);
        const network = currentNetworkId() === -3 ? 'testnet' : 'mainnet';
        let sawMismatch = false;
        for (let attempt = 0; attempt < PQ_RENEWAL_CONFIRM_POLL_ATTEMPTS; attempt += 1) {
          let allConfirmed = true;
          for (const address of liveRotationTargets) {
            const onchain = await fetchOnchainPqState({
              network,
              positionAddress: address,
              indexerBaseUrl: state.client?.baseUrl ?? null,
              timeoutMs: PQ_RENEWAL_CONFIRM_POLL_INTERVAL_MS,
            });
            const liveRoot = onchain?.initialized
              ? normalizeNonZeroRootHex(onchain.xmssRootHex)
              : null;
            if (liveRoot === expectedRoot) continue;
            allConfirmed = false;
            if (liveRoot && oldRootNormalized && liveRoot !== oldRootNormalized) {
              sawMismatch = true;
            }
          }
          if (allConfirmed) return 'confirmed';
          if (sawMismatch) return 'mismatch';
          if (attempt + 1 < PQ_RENEWAL_CONFIRM_POLL_ATTEMPTS) {
            await new Promise<void>((resolve) => {
              setTimeout(resolve, PQ_RENEWAL_CONFIRM_POLL_INTERVAL_MS);
            });
          }
        }
        return 'timeout';
      },
      onCommittedKeystore: (committed) => {
        state.unlockedKeystore = committed;
        syncLeafTrackerFromKeystore(committed);
      },
      sendBatch: async (messages) => {
        if (
          walletAdapter.mode !== 'tonconnect' ||
          typeof walletAdapter.sendTransaction !== 'function'
        ) {
          throw new Error('TON Connect wallet is not available');
        }
        await walletAdapter.sendTransaction({
          validUntil: Math.floor(Date.now() / 1000) + 600,
          network: String(currentNetworkId()),
          messages,
        });
      },
      saveNewKeystore: async (freshKs, expectedOldKs) => {
        await saveAegisPqKeystoreToVaultLocked({
          vault,
          keystore: freshKs,
          expectedKeystore: expectedOldKs,
          allowReplace: true,
          backupConfirmed: false,
        });
      },
    });
    if (result.ok) {
      saveSelectedPqSlot(vault.backingStorage(), 0);
      state.selectedSlot = 0;
      syncLeafTrackerFromKeystore(result.freshKs);
      state.hasStoredKeystore = true;
      state.unlockedKeystore = result.freshKs;
      state.built = null;
      state.buildError = null;
      state.signError = null;
      state.lastSign = null;
      state.pqModalOpen = false;
      state.pendingPqActionResume = Boolean(opts?.resumeAction);
      openMandatoryRecoveryBackup(result.freshJson, { error: null });
      if (result.kind === 'live-rotate') {
        void fetchAccount();
      }
      return true;
    }
    if (result.phase === 'post-broadcast-save') {
      state.unlockedKeystore = result.freshKs;
      state.hasStoredKeystore = true;
      state.selectedSlot = 0;
      syncLeafTrackerFromKeystore(result.freshKs);
      state.pqModalOpen = false;
      state.pendingPqActionResume = false;
      openMandatoryRecoveryBackup(result.freshJson, {
        error: tr(
          'Обновление отправлено в кошелёк, но не удалось сохранить ключ в браузере. Немедленно сохраните эту копию и восстановите её, чтобы сохранить доступ к позициям.',
          'Key rotation was sent to your wallet, but saving to browser storage failed. Save this backup immediately and restore it to keep access to your positions.'
        ),
      });
      void fetchAccount();
      return false;
    }
    if (result.phase === 'confirm') {
      // Keep the old key active in the vault: rotation was broadcast but not
      // confirmed on-chain, so surface the fresh key as a recovery backup
      // instead of replacing the key that still opens the positions.
      state.unlockedKeystore = result.workingOldKs;
      state.hasStoredKeystore = true;
      syncLeafTrackerFromKeystore(result.workingOldKs);
      state.pqModalOpen = false;
      state.pendingPqActionResume = false;
      const confirmWarning =
        result.confirmation === 'mismatch'
          ? tr(
              'Сеть сообщила другой корневой ключ для одной из позиций, поэтому новый ключ не заменил текущий. Текущий ключ остаётся активным в хранилище — сохраните резервную копию нового ключа, чтобы не потерять доступ к позициям.',
              'The network reported a different key root for one of your positions, so the new key did not replace the current one. Your current key remains active in storage — save this backup of the new key so access to your positions is never lost.'
            )
          : tr(
              'Сеть ещё не подтвердила новый ключ для всех позиций, поэтому текущий ключ остаётся активным в хранилище. Сохраните резервную копию нового ключа, чтобы не потерять доступ к позициям.',
              'The network has not confirmed the new key on every position yet, so your current key remains active in storage. Save this backup of the new key so access to your positions is never lost.'
            );
      openMandatoryRecoveryBackup(result.freshJson, { error: confirmWarning });
      void fetchAccount();
      return false;
    }
    state.unlockedKeystore = result.workingOldKs;
    syncLeafTrackerFromKeystore(result.workingOldKs);
    const cancelled =
      (result.phase === 'send' && result.cancelled) ||
      /cancel|отмен/i.test(errorMessage(result.error, ''));
    state.pqModalError = cancelled
      ? tr(
          'Обновление ключа отменено — текущий ключ всё ещё активен.',
          'Key renewal cancelled — your current key is still active.'
        )
      : tr(
          'Не удалось обновить Quantum Key — текущий ключ всё ещё активен. Попробуйте ещё раз.',
          'Could not renew your Quantum Key — your current key is still active. Try again.'
        );
    state.pqModalNotice = null;
    if (opts?.resumeAction && !state.recoveryModalOpen) {
      state.pqModalOpen = true;
      state.walletMenuOpen = false;
      state.terminalMoreOpen = false;
      state.inlinePqPrompt = false;
    }
    return false;
  } finally {
    state.busy = null;
    render();
  }
}

function pqModalBusyLabel(busy: string | null): string | null {
  if (!busy) return null;
  if (/renew|обновл/i.test(busy)) {
    return tr('Обновление ключа…', 'Renewing your key…');
  }
  if (/activati|активац/i.test(busy)) {
    return tr('Ожидание подтверждения в кошельке…', 'Waiting for wallet approval…');
  }
  if (/unlock|разблок/i.test(busy)) return tr('Разблокировка…', 'Unlocking…');
  if (/deriv|вывод|xmss/i.test(busy)) return tr('Создание ключа…', 'Creating your key…');
  return tr('Подождите…', 'Working…');
}

function buildPqKeyModalNode(): HTMLElement {
  const liveHasStored = hasLiveStoredKeystore();
  state.hasStoredKeystore = liveHasStored;
  const keystore = liveHasStored ? readStoredKeystoreSafe() : null;
  const busy = state.busy !== null;
  const busyIsActivation = busy && /activati|активац/i.test(state.busy ?? '');
  const status = state.pqModalNotice;
  const markets = buildPqMarketActivations();
  return buildPqKeyModal({
    lang: 'en',
    keystore,
    unlockedKeystore: liveHasStored ? state.unlockedKeystore : null,
    hasStoredKeystore: liveHasStored,
    markets,
    selectedSlot: state.selectedSlot,
    isDemoMode: state.mode === 'demo',
    hasActiveOnchainPositions: requiresReplaceKeyProtection(),
    busy,
    busyLabel: pqModalBusyLabel(state.busy),
    error: state.pqModalError,
    status,
    onClose: () => closePqKeyModal(),
    onCreate: (password) => { void handlePqCreate(password); },
    onUnlock: (password) => { void handlePqUnlock(password); },
    onLock: () => handlePqLock(),
    onSaveBackup: () => handlePqSaveBackup(),
    onRestore: () => handlePqRestore(),
    onReplace: () => { void handlePqReplace(); },
    onActivateMarket: (marketId) => { void handlePqActivateMarket(marketId); },
    onSelectSlot: (slot) => handlePqSelectSlot(slot),
    onRenewKey: () => { void handlePqRenewKey(); },
    onCancelPendingTx: busyIsActivation
      ? () => {
          if (typeof walletAdapter.cancelPendingTransaction === 'function') {
            walletAdapter.cancelPendingTransaction();
          }
        }
      : undefined,
  });
}

const issuedOpIds = new Set<bigint>();
function nextOpId(): bigint {
  // 64-bit CSPRNG via crypto.getRandomValues (generateRandomOpId) — never time.
  for (let attempt = 0; attempt < 64; attempt++) {
    const candidate = generateRandomOpId(issuedOpIds);
    if (!issuedOpIds.has(candidate)) {
      issuedOpIds.add(candidate);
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
    (globalThis as { __AEGIS_NETWORK_ID__?: unknown; AEGIS_NETWORK_ID?: unknown }).AEGIS_NETWORK_ID;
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
    onChainNetworkId: state.account?.networkId ?? null,
    configuredNetworkId: readConfiguredNetworkId(),
  });
}

// ---------------------------------------------------------------------------
// Keystore actions
// ---------------------------------------------------------------------------

function reconcileKeystoreFromVault(): AegisPqKeystoreV1 | null {
  return actionReconcileKeystoreFromVault(settingsCtx());
}

async function handleLoadWasmDev(): Promise<void> {
  if (state.busy) return;
  state.busy = t('wasm_loading_busy');
  render();
  try {
    await loadWasmCached();
    showToast(t('toast_wasm_ready'));
  } catch {
    showToast(t('toast_error'));
  } finally {
    state.busy = null;
    render();
  }
}

// ---------------------------------------------------------------------------
// Indexer loading + live refresh
// ---------------------------------------------------------------------------

async function fetchAccount(): Promise<void> {
  try {
    await actionFetchAccount(settingsCtx());
    hydrateAccountWithConfirmedPqCache(state.account);
  } finally {
    void reconcileAccountPqStateFromChain();
  }
}
function refreshKytScreening(
  extraAddresses: Array<string | null | undefined> = []
): Promise<KytActorScreening | null> {
  return actionRefreshKytScreening(settingsCtx(), extraAddresses);
}
function runKytScreenedAction<T>(
  actorAddresses: Array<string | null | undefined>,
  actionLabel: string,
  action: () => Promise<T> | T
): Promise<{ allowed: boolean; screening: KytActorScreening; result?: T; error?: string }> {
  return actionRunKytScreenedAction(settingsCtx(), actorAddresses, actionLabel, action);
}
const realPoolHistoryInFlight = new Map<string, symbol>();
const realPoolHistoryLastAttempt = new Map<string, number>();
const REAL_POOL_HISTORY_RETRY_MS = 30_000;
let realPoolHistoryGeneration = 0;

function resetRealPoolHistoryCache(): void {
  realPoolHistoryGeneration += 1;
  state.realPoolHistory = {};
  realPoolHistoryLastAttempt.clear();
  realPoolHistoryInFlight.clear();
}

function ensureRealPoolHistoryFor(market: { marketId: number }): void {
  if (state.mode === 'demo') return;
  // TVL/APY pool history is optional on the indexer. Do not issue automatic
  // /history probes on fresh price-chart loads (the indexer has no /history
  // endpoint and each probe logs a 404); only fetch when a pool-history metric
  // is actually active. apiClient.fetchMarketHistory keeps its own 404/405/501
  // negative cache for indexers that expose the endpoint.
  if (state.route !== 'trade') return;
  if (state.chartMetric !== 'tvl' && state.chartMetric !== 'apy') return;
  const marketId = market.marketId;
  if (!Number.isInteger(marketId) || marketId < 0 || marketId > MAX_MARKET_ID) return;
  const timeframe = state.chartTimeframe;
  const key = realPoolHistoryKey(marketId, timeframe);
  const existing = state.realPoolHistory[key];
  if (Array.isArray(existing) && existing.length >= 2) return;
  if (realPoolHistoryInFlight.has(key)) return;
  const now = Date.now();
  const lastAttempt = realPoolHistoryLastAttempt.get(key) ?? 0;
  if (now - lastAttempt < REAL_POOL_HISTORY_RETRY_MS) return;
  const client = state.client;
  const generation = realPoolHistoryGeneration;
  const historyClient = client as {
    fetchMarketHistory?: (id: number, tf: string) => Promise<unknown>;
  };
  if (typeof historyClient.fetchMarketHistory !== 'function') return;
  realPoolHistoryLastAttempt.set(key, now);
  const token = Symbol(key);
  realPoolHistoryInFlight.set(key, token);
  let request: Promise<unknown>;
  try {
    const pending = (state.client as {
      fetchMarketHistory?: (id: number, tf: string) => Promise<unknown>;
    }).fetchMarketHistory?.(market.marketId, state.chartTimeframe);
    if (!pending) {
      if (realPoolHistoryInFlight.get(key) === token) realPoolHistoryInFlight.delete(key);
      state.realPoolHistory[key] = null;
      return;
    }
    request = Promise.resolve(pending);
  } catch {
    if (realPoolHistoryInFlight.get(key) === token) realPoolHistoryInFlight.delete(key);
    state.realPoolHistory[key] = null;
    return;
  }
  void request
    .then((raw) => {
      if (
        state.client !== client ||
        generation !== realPoolHistoryGeneration
      ) {
        return;
      }
      const points = normalizeMarketHistoryPoints(raw);
      if (points.length >= 2) {
        state.realPoolHistory[key] = points;
        if (
          state.route === 'trade' &&
          state.selectedMarketId === market.marketId &&
          state.chartTimeframe === timeframe
        ) {
          render();
        }
      } else {
        state.realPoolHistory[key] = null;
      }
    })
    .catch(() => {
      if (
        state.client === client &&
        generation === realPoolHistoryGeneration
      ) {
        state.realPoolHistory[key] = null;
      }
    })
    .finally(() => {
      if (realPoolHistoryInFlight.get(key) === token) realPoolHistoryInFlight.delete(key);
    });
}

function ensureSelectedMarketRealPoolHistory(): void {
  const market = currentMarket();
  if (market) ensureRealPoolHistoryFor(market);
}

async function reloadData(): Promise<void> {
  const gen = walletRequestGen;
  await actionReloadData(settingsCtx());
  if (gen !== walletRequestGen) return;
  normalizeActiveTradeAction();
  ensureSelectedMarketRealPoolHistory();
  const balancesChanged = await refreshWalletBalances();
  if (gen !== walletRequestGen) return;
  if (balancesChanged) render();
}
let deferredModalRefreshPending = false;
let deferredBackgroundRenderPending = false;
let backgroundRefreshDepth = 0;
let backgroundRenderActive = false;
let refreshDataInFlight = false;

function hasBlockingKeystoreModal(): boolean {
  return state.pqModalOpen || state.recoveryModalOpen;
}

function flushDeferredModalRefresh(): void {
  if (!deferredModalRefreshPending || hasBlockingKeystoreModal()) return;
  deferredModalRefreshPending = false;
  void refreshData();
}

function renderFromBackgroundRefresh(): void {
  const previous = backgroundRenderActive;
  backgroundRenderActive = true;
  try {
    render();
  } finally {
    backgroundRenderActive = previous;
  }
}

function flushDeferredBackgroundRender(): void {
  if (
    backgroundRefreshDepth > 0 ||
    !deferredBackgroundRenderPending
  ) {
    return;
  }
  if (hasBlockingKeystoreModal()) {
    deferredBackgroundRenderPending = false;
    deferredModalRefreshPending = true;
    return;
  }
  if (state.settingsOpen) return;
  deferredBackgroundRenderPending = false;
  render();
}

async function refreshData(): Promise<void> {
  if (state.pqModalOpen || state.recoveryModalOpen) {
    deferredModalRefreshPending = true;
    return;
  }
  // Demo fixtures never change on a background timer; skip live polling.
  if (state.mode === 'demo') return;
  if (refreshDataInFlight) return;
  refreshDataInFlight = true;
  backgroundRefreshDepth += 1;
  try {
    const gen = walletRequestGen;
    await actionRefreshData(
      settingsCtx(() => {
        hydrateAccountWithConfirmedPqCache(state.account);
        renderFromBackgroundRefresh();
      })
    );
    if (gen !== walletRequestGen) return;
    hydrateAccountWithConfirmedPqCache(state.account);
    void reconcileAccountPqStateFromChain();
    normalizeActiveTradeAction();
    ensureSelectedMarketRealPoolHistory();
    const balancesChanged = await refreshWalletBalances();
    if (gen !== walletRequestGen) return;
    if (balancesChanged) renderFromBackgroundRefresh();
  } finally {
    backgroundRefreshDepth -= 1;
    refreshDataInFlight = false;
    if (backgroundRefreshDepth === 0) flushDeferredBackgroundRender();
  }
}
async function refreshLivePrices(): Promise<void> {
  if (state.pqModalOpen || state.recoveryModalOpen) {
    deferredModalRefreshPending = true;
    return;
  }
  backgroundRefreshDepth += 1;
  try {
    if (state.mode === 'demo') {
      const changed = state.livePrices === null;
      if (changed) state.livePrices = buildDemoFallbackPrices();
      syncLocalTestAccountState();
      if (changed) renderFromBackgroundRefresh();
      return;
    }
    await actionRefreshLivePrices(settingsCtx(renderFromBackgroundRefresh));
    syncLocalTestAccountState();
  } finally {
    backgroundRefreshDepth -= 1;
    if (backgroundRefreshDepth === 0) flushDeferredBackgroundRender();
  }
}
function applyCustomUrl(): void {
  actionApplyCustomUrl(settingsCtx());
  walletRequestGen++;
  state.walletBalances = null;
  state.livePriceHistory = {};
  clearOnchainMarketHistoryCache();
  resetSparklineHistoryCache();
  resetRealPoolHistoryCache();
  clearLivePricesCache();
  resetTradePriceHistoryCaches();
  resetSwapHistoryCache();
}

let lastWalletSyncRaw: string | null = null;
let lastWalletSyncChain: string | null = null;
let lastWalletSyncMode: string | null = null;
let walletSyncInitialized = false;
let pendingWalletConnectToast: string | null = null;
let pendingWalletNotice: string | null = null;
let suppressNextDisconnectToast = false;

function openWalletModal(): void {
  state.walletMenuOpen = false;
  state.terminalMoreOpen = false;
  if (state.mode === 'demo') {
    connectDemoTestWallet();
    return;
  }
  const gen = walletRequestGen;
  state.walletError = null;
  void walletAdapter.openOfficialTonConnectModal('en').catch((err: unknown) => {
    if (gen !== walletRequestGen) return;
    state.walletError = errorMessage(
      err,
      tr('Ошибка подключения кошелька', 'Wallet connection failed')
    );
    showWalletErrorToast(state.walletError);
    render();
  });
}

function clearWalletAsyncState(): void {
  state.account = null;
  state.accountError = null;
  state.accountNotice = null;
  state.kytScreening = null;
  state.kytWidgetResult = null;
  state.kytError = null;
  state.walletBalances = null;
  state.built = null;
  state.buildError = null;
  state.signError = null;
  state.lastSign = null;
  state.sessionTxHistory = [];
  state.sessionFlowsUsd = {};
  state.migrationStep1 = null;
  state.migrationStep2 = null;
  state.migrationStep1Sent = false;
  state.migrationStep2Sent = false;
  state.migrationError = null;
  resetTradeSessionTracking();
  state.localTestApplied = false;
  state.lastTxSent = false;
  state.pendingTradeTx = null;
}

function resetWalletSessionState(): void {
  walletRequestGen++;
  clearWalletAsyncState();
  clearPendingPosInitConfirmation();
  clearPostSendRefreshTimers();
  state.walletMenuOpen = false;
  state.walletConnecting = false;
  state.pendingPqActionResume = false;
  state.pendingPqInitMarketId = null;
  state.pendingPqReplaceAfterBackup = false;
  state.recoveryClosing = false;
}

async function refreshWalletAccountAndKyt(): Promise<void> {
  const gen = ++walletRequestGen;
  clearWalletAsyncState();
  try {
    await refreshKytScreening();
    if (gen !== walletRequestGen) return;
    await fetchAccount();
    if (gen !== walletRequestGen) return;
    normalizeActiveTradeAction();
    if (gen !== walletRequestGen) return;
    await refreshWalletBalances(true);
    if (gen !== walletRequestGen) return;
    render();
  } catch (err) {
    if (gen !== walletRequestGen) return;
    state.walletError = errorMessage(
      err,
      tr('Ошибка проверки адреса', 'Address check failed')
    );
    showWalletErrorToast(state.walletError);
    render();
  }
}

function connectDemoTestWallet(): void {
  if (state.mode !== 'demo' || !canUseDevMode()) {
    state.walletError = tr(
      'Тестовый кошелёк доступен только в демо-режиме разработчика.',
      'Test wallet is available only in developer demo mode.'
    );
    showWalletErrorToast(state.walletError);
    render();
    return;
  }
  try {
    pendingWalletConnectToast = tr('Тестовый кошелёк подключён ✓', 'Test wallet connected ✓');
    pendingWalletNotice = tr(
      'Тестовый кошелёк подключён (локальные данные).',
      'Test wallet connected (local data).'
    );
    lastWalletSyncRaw = null;
    lastWalletSyncChain = null;
    lastWalletSyncMode = null;
    walletRequestGen++;
    clearWalletAsyncState();
    const canonical = walletAdapter.connectWatch(DEFAULT_TEST_WALLET_ADDRESS);
    saveSessionWalletAddress(canonical.raw);
    state.walletTestAddressInput = canonical.friendly;
    state.walletError = null;
    state.walletMenuOpen = false;
    state.localTestApplied = false;
    if (lastWalletSyncRaw !== canonical.raw) {
      pendingWalletConnectToast = null;
      pendingWalletNotice = null;
      lastWalletSyncRaw = canonical.raw;
      lastWalletSyncChain = walletAdapter.connectedChain;
      lastWalletSyncMode = walletAdapter.mode;
      walletSyncInitialized = true;
      resetWalletSessionState();
      state.walletNotice = tr(
        'Тестовый кошелёк подключён (локальные данные).',
        'Test wallet connected (local data).'
      );
      showToast(tr('Тестовый кошелёк подключён ✓', 'Test wallet connected ✓'));
      render();
      void refreshWalletAccountAndKyt();
    }
  } catch (err) {
    pendingWalletConnectToast = null;
    pendingWalletNotice = null;
    state.walletError =
      err instanceof WalletAdapterError
        ? err.message
        : errorMessage(err, tr('Некорректный адрес TON Basechain', 'Invalid TON Basechain address'));
    showWalletErrorToast(state.walletError);
    render();
  }
}

function syncWalletStateFromAdapter(nextState: {
  connected: boolean;
  address: { raw: string } | null;
}): void {
  const nextRaw = nextState.connected && nextState.address ? nextState.address.raw : null;
  const nextChain = nextState.connected ? walletAdapter.connectedChain : null;
  const nextMode = nextState.connected ? walletAdapter.mode : null;
  if (
    walletSyncInitialized &&
    nextRaw === lastWalletSyncRaw &&
    nextChain === lastWalletSyncChain &&
    nextMode === lastWalletSyncMode
  ) {
    return;
  }
  const prevRaw = lastWalletSyncRaw;
  const prevChain = lastWalletSyncChain;
  const prevMode = lastWalletSyncMode;
  lastWalletSyncRaw = nextRaw;
  lastWalletSyncChain = nextChain;
  lastWalletSyncMode = nextMode;
  walletSyncInitialized = true;
  if (!nextRaw) {
    if (!prevRaw) return;
    clearSessionWalletAddress();
    resetWalletSessionState();
    state.walletNotice = tr('Кошелёк отключён.', 'Wallet disconnected.');
    state.walletError = null;
    state.chartOpenPopover = null;
    if (suppressNextDisconnectToast) {
      suppressNextDisconnectToast = false;
    } else {
      showToast(t('toast_wallet_disconnected'));
    }
    render();
    return;
  }
  if (prevRaw === nextRaw && (prevChain !== nextChain || prevMode !== nextMode)) {
    // Same address but the wallet switched chain/mode: re-render immediately so
    // the mismatch banner and CTA gating update without a stale early return.
    state.chartOpenPopover = null;
    render();
    return;
  }
  saveSessionWalletAddress(nextRaw);
  const toastMessage = pendingWalletConnectToast;
  const noticeMessage = pendingWalletNotice;
  pendingWalletConnectToast = null;
  pendingWalletNotice = null;
  resetWalletSessionState();
  state.walletNotice = noticeMessage;
  state.walletError = null;
  state.chartOpenPopover = null;
  render();
  if (toastMessage !== '') {
    showToast(toastMessage ?? t('toast_wallet_connected'));
  }
  void refreshWalletAccountAndKyt();
}

function subscribeWalletChanges(): void {
  walletAdapter.onWalletChange((wState) => {
    syncWalletStateFromAdapter(wState);
  });
}

async function restoreWalletSessionOnStartup(): Promise<void> {
  const restoreGen = ++walletRequestGen;
  let tonConnectError: unknown = null;
  try {
    pendingWalletConnectToast = '';
    pendingWalletNotice = null;
    const restored = await walletAdapter.restoreTonConnectSession();
    pendingWalletConnectToast = null;
    pendingWalletNotice = null;
    if (restoreGen !== walletRequestGen) return;
    if (restored) {
      saveSessionWalletAddress(restored.raw);
      state.walletError = null;
      if (!walletSyncInitialized || lastWalletSyncRaw !== restored.raw) {
        lastWalletSyncRaw = restored.raw;
        lastWalletSyncChain = walletAdapter.connectedChain;
        lastWalletSyncMode = walletAdapter.mode;
        walletSyncInitialized = true;
        resetWalletSessionState();
        state.walletNotice = tr(
          `Кошелёк восстановлен: ${restored.raw}`,
          `Wallet restored: ${restored.raw}`
        );
        await refreshWalletAccountAndKyt();
      }
      return;
    }
  } catch (err) {
    pendingWalletConnectToast = null;
    pendingWalletNotice = null;
    if (restoreGen !== walletRequestGen) return;
    tonConnectError = err;
  }
  if (restoreGen !== walletRequestGen) return;
  const savedWatch = loadSessionWalletAddress();
  if (
    savedWatch &&
    (state.mode === 'demo' ||
      (canUseDevMode() && state.devModeUnlocked && !isDefaultTestWalletAddress(savedWatch)))
  ) {
    try {
      pendingWalletConnectToast = '';
      pendingWalletNotice = tr(
        `Кошелёк восстановлен: ${savedWatch}`,
        `Wallet restored: ${savedWatch}`
      );
      lastWalletSyncRaw = null;
      lastWalletSyncChain = null;
      lastWalletSyncMode = null;
      const canonical = walletAdapter.connectWatch(savedWatch);
      pendingWalletConnectToast = null;
      pendingWalletNotice = null;
      state.walletTestAddressInput = canonical.friendly;
      state.walletError = null;
      if (lastWalletSyncRaw !== canonical.raw) {
        lastWalletSyncRaw = canonical.raw;
        lastWalletSyncChain = walletAdapter.connectedChain;
        lastWalletSyncMode = walletAdapter.mode;
        walletSyncInitialized = true;
        resetWalletSessionState();
        state.walletNotice = tr(
          `Кошелёк восстановлен: ${canonical.raw}`,
          `Wallet restored: ${canonical.raw}`
        );
        await refreshWalletAccountAndKyt();
      }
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
      tr('Ошибка восстановления TON Connect', 'TON Connect restore failed')
    );
    render();
  }
}

function handleDisconnectWallet(): void {
  walletRequestGen++;
  clearWalletAsyncState();
  clearPendingPosInitConfirmation();
  clearPostSendRefreshTimers();
  const wasConnected = walletAdapter.address !== null;
  walletAdapter.disconnect();
  if (!wasConnected) {
    clearSessionWalletAddress();
    resetWalletSessionState();
    state.walletNotice = tr('Кошелёк отключён.', 'Wallet disconnected.');
    state.walletError = null;
    state.chartOpenPopover = null;
    showToast(t('toast_wallet_disconnected'));
    render();
  }
}

function resetTestBalances(): void {
  if (state.mode !== 'demo') return;
  state.localLedger = resetLocalTestLedger();
  saveLocalTestLedger(state.localLedger);
  state.built = null;
  state.buildError = null;
  state.signError = null;
  state.localTestApplied = false;
  state.lastTxSent = false;
  syncLocalTestAccountState();
  normalizeActiveTradeAction();
  state.walletNotice = tr('Тестовый баланс сброшен.', 'Test balance reset.');
  showToast(tr('Тестовый баланс сброшен ✓', 'Test balance reset ✓'));
  render();
}

function setDevModeUnlocked(unlocked: boolean): void {
  if (unlocked && !canUseDevMode()) return;
  state.devModeUnlocked = unlocked;
  if (typeof window !== 'undefined') {
    try {
      if (unlocked) window.localStorage.setItem('aegis_dev_mode', '1');
      else window.localStorage.removeItem('aegis_dev_mode');
    } catch {
      // Ignore storage restrictions; in-memory state still toggles.
    }
  }
  if (!unlocked && state.mode === 'demo') {
    selectMode('mainnet');
    return;
  }
  render();
}

function selectMode(mode: UiMode): void {
  state.networkMenuOpen = false;
  if (state.busy !== null) {
    showToast(
      tr('Занято — дождитесь завершения текущей операции', 'Busy — wait for current action to finish')
    );
    return;
  }
  if (mode === 'demo' && (!canUseDevMode() || !state.devModeUnlocked)) {
    showToast(tr('Демо-режим доступен только в режиме разработчика.', 'Demo mode is dev-only.'));
    return;
  }
  const previousMode = state.mode;
  state.pendingPqActionResume = false;
  state.pendingPqInitMarketId = null;
  state.pendingPqReplaceAfterBackup = false;
  state.recoveryClosing = false;
  clearPendingPosInitConfirmation();
  clearPostSendRefreshTimers();
  persistNetworkMode(mode);
  walletRequestGen++;
  state.mode = mode;
  state.swap.quoteGeneration += 1;
  state.swap.simulation = null;
  state.swap.simulationError = null;
  state.swap.simulationLoading = false;
  state.swap.receipt = null;
  state.swap.busy = false;
  state.swap.quoteStatusNotice = null;
  state.swap.quoteRefreshPending = false;
  resetRealPoolHistoryCache();
  resetSparklineHistoryCache();
  clearOnchainMarketHistoryCache();
  clearLivePricesCache();
  state.livePriceHistory = {};
  resetTradePriceHistoryCaches();
  resetSwapHistoryCache();
  normalizeChartMetricForMode();
  if (mode !== 'demo') {
    state.localLedger = { ton: 0, usdt: 0, tston: 0, ston: 0, positions: {} };
  }
  state.dataError = null;
  state.health = null;
  state.healthState = 'loading';
  state.healthError = null;
  state.marketsResp = null;
  state.registry = null;
  state.registryConfigured = null;
  state.registryError = null;
  state.loading = true;
  state.account = null;
  state.accountError = null;
  state.accountNotice = null;
  state.kytScreening = null;
  state.kytWidgetResult = null;
  state.kytError = null;
  state.built = null;
  state.buildError = null;
  state.signError = null;
  state.lastSign = null;
  state.localTestApplied = false;
  state.lastTxSent = false;
  state.pendingTradeTx = null;
  state.poolAddressInput = '';
  state.userPositionAddressInput = '';
  state.userJettonWalletAddressInput = '';
  state.wtonMasterInput = '';
  state.recipientInput = '';
  state.oneClickDepositCol = false;
  state.sessionTxHistory = [];
  state.sessionFlowsUsd = {};
  state.kytCheckInput = '';
  state.kytCheckNotice = null;
  state.kytCheckError = null;
  state.migrationStep1 = null;
  state.migrationStep2 = null;
  state.migrationStep1Sent = false;
  state.migrationStep2Sent = false;
  state.migrationError = null;
  state.walletBalances = null;
  state.chartOpenPopover = null;
  if (mode === 'demo') {
    state.localLedger = loadLocalTestLedger();
    state.client = createIndexerClient({
      mode: 'demo',
      simulateV1SunsetUpgrade: state.demoSimulateUpgrade,
    });
    state.customUrl = '';
    state.livePrices = buildDemoFallbackPrices();
    render();
    if (!isDefaultTestWalletAddress(walletAdapter.address?.raw)) {
      state.devModeUnlocked = true;
      connectDemoTestWallet();
    }
    void reloadData();
    return;
  }
  if (state.livePrices && previousMode === 'demo') state.livePrices = null;
  if (previousMode === 'demo' && walletAdapter.mode === 'watch') {
    suppressNextDisconnectToast = true;
    walletAdapter.disconnect();
  } else if (isDefaultTestWalletAddress(walletAdapter.address?.raw)) {
    suppressNextDisconnectToast = true;
    walletAdapter.disconnect();
  }
  const baseUrl = resolveModeBaseUrl(mode);
  state.client = createIndexerClient({ mode: 'live', baseUrl });
  state.customUrl = baseUrl;
  normalizeActiveTradeAction();
  render();
  void reloadData();
  void refreshLivePrices();
}

function buildWalletPopover(): HTMLElement {
  const watched = walletAdapter.address;
  const pop = el('div', 'glass-card wallet-popover popover-wallet');
  pop.id = 'walletPopover';
  pop.setAttribute('role', 'dialog');
  pop.setAttribute('aria-label', t('nav_wallet_title'));
  if (!watched) return pop;

  const walletName =
    walletAdapter.connectedWalletName ??
    (state.mode === 'demo' ? tr('Тестовый кошелёк', 'Test wallet') : tr('Кошелёк', 'Wallet'));
  const head = el('div', 'popover-head');
  head.append(el('span', 'micro-label', walletName));
  pop.append(head);

  const addrLine = el('div', 'small muted popover-detail mono', watched.friendly);
  addrLine.title = watched.raw;
  pop.append(addrLine);

  if (state.walletError) {
    const errRow = el('div', 'wallet-popover-error');
    errRow.setAttribute('role', 'alert');
    errRow.append(el('span', 'wallet-popover-error-text', walletErrorLabel()));
    const dismissErr = button('', 'wallet-popover-error-dismiss', 'walletErrorDismissBtn');
    dismissErr.append(buildCloseSvg());
    dismissErr.setAttribute('aria-label', tr('Скрыть', 'Dismiss'));
    dismissErr.addEventListener('click', () => {
      state.walletError = null;
      render();
    });
    errRow.append(dismissErr);
    pop.append(errRow);
  }

  const copyBtn = button(t('wallet_copy'), 'btn sm wallet-action-btn', 'walletCopyAddressBtn');
  copyBtn.addEventListener('click', () => {
    void copyText(watched.friendly).then((ok) => {
      copyBtn.textContent = ok ? t('wallet_copied') : t('copy_failed');
      showToast(ok ? t('toast_copied') : t('toast_copy_failed'));
      setTimeout(() => {
        copyBtn.textContent = t('wallet_copy');
      }, 1200);
    });
  });
  const switchBtn = button(t('wallet_switch'), 'btn sm wallet-action-btn', 'walletSwitchBtn');
  switchBtn.addEventListener('click', () => {
    state.walletMenuOpen = false;
    if (state.mode === 'demo') {
      connectDemoTestWallet();
      return;
    }
    if (walletAdapter.address) {
      suppressNextDisconnectToast = true;
      walletAdapter.disconnect();
    }
    const gen = walletRequestGen;
    void walletAdapter.openOfficialTonConnectModal('en').catch((err: unknown) => {
      suppressNextDisconnectToast = false;
      if (gen !== walletRequestGen) return;
      state.walletError = errorMessage(
        err,
        tr('Ошибка подключения кошелька', 'Wallet connection failed')
      );
      showWalletErrorToast(state.walletError);
      render();
    });
  });
  const disconnectBtn = button(t('wallet_disconnect'), 'btn sm wallet-action-btn', 'walletDisconnectBtn');
  disconnectBtn.addEventListener('click', () => handleDisconnectWallet());
  const actions = el('div', 'popover-actions');
  actions.append(copyBtn, switchBtn);
  if (state.mode === 'demo' && isDefaultTestWalletAddress(watched.raw)) {
    const resetLedgerBtn = button(
      tr('Сбросить тестовый баланс', 'Reset test balance'),
      'btn sm wallet-action-btn',
      'walletResetLedgerBtn'
    );
    resetLedgerBtn.addEventListener('click', () => resetTestBalances());
    actions.append(resetLedgerBtn);
  }
  actions.append(disconnectBtn);
  pop.append(actions);

  // Always available once a wallet is connected (production included): opens
  // the consumer Quantum Key modal and shows its live state indicator.
  // Kept as the single entry point instead of calling openSettings('pq') here
  // (settings stays dev-gated; the modal owns backup/restore/replace).
  const pqState = pqKeyStateKind();
  const pqStateLabel =
    pqState === 'active'
      ? tr('Активен', 'Active')
      : pqState === 'locked'
        ? tr('Заблокирован', 'Locked')
        : tr('Настроить', 'Set up');
  const pqLink = button('', 'text-toggle wallet-pq-link', 'wallet-pq-settings-link');
  pqLink.append(
    el('span', 'wallet-pq-link-title', 'Quantum Key'),
    el('span', 'wallet-pq-link-sep muted', ' · '),
    el('span', `wallet-pq-link-state muted ${pqState}`, pqStateLabel)
  );
  pqLink.title = `Quantum Key — ${pqStateLabel}`;
  pqLink.setAttribute('aria-label', `Quantum Key — ${pqStateLabel}`);
  pqLink.addEventListener('click', () => {
    state.walletMenuOpen = false;
    // Always open the consumer Quantum Key modal directly (not openSettings('pq')).
    openPqKeyModal();
  });
  pop.append(pqLink);
  return pop;
}

// ---------------------------------------------------------------------------
// KYT widget actions
// ---------------------------------------------------------------------------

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

let tradeActionsInstance: TradeActionsController | null = null;

function tradeActions(): TradeActionsController {
  if (!tradeActionsInstance) tradeActionsInstance = createTradeActions(tradeCtx());
  return tradeActionsInstance;
}

async function handlePrimaryAction(): Promise<void> {
  if (state.busy) return;
  await tradeActions().handlePrimaryAction();
}

function invalidateDraft(): void {
  state.built = null;
  state.buildError = null;
  state.signError = null;
  state.lastTxSent = false;
  state.localTestApplied = false;
  state.pendingPqActionResume = false;
  const ctx = tradeCtx();
  refreshOutputPanel(ctx);
  refreshOrderTicketLiveState(ctx);
}

// ---------------------------------------------------------------------------
// Oracle terminal typewriter + market value helpers
// ---------------------------------------------------------------------------

function tonPriceUsd(): number | null {
  const live = state.livePrices?.TON?.priceUsd;
  if (typeof live === 'number' && Number.isFinite(live) && live > 0) return live;
  if (state.mode === 'demo') return DEMO_FALLBACK_PRICES.TON;
  return null;
}

function totalTvlUsd(): number | null {
  if (!state.livePrices && state.mode !== 'demo') return null;
  return sortedMarkets().reduce((sum, market) => sum + currentMetrics(market).tvlUsd, 0);
}

function bottomNetworkLabel(): string {
  if (state.mode === 'testnet') {
    if (state.healthState === 'loading') return tr('Тестнет · подключение…', 'Testnet · connecting…');
    if (state.healthState === 'error') return tr('Тестнет · офлайн', 'Testnet · offline');
    return tr('Тестнет', 'Testnet');
  }
  if (state.healthState === 'error') return tr('Нет связи', 'Offline');
  if (state.healthState === 'loading') return tr('Подключение…', 'Connecting…');
  if (state.mode === 'demo') return tr('Демо', 'Demo');
  return tr('Сеть активна', 'Network online');
}

function buildNetworkMismatchBanner(): HTMLElement | null {
  if (state.mode === 'demo') return null;
  if (!walletAdapter.address) return null;
  const connectedChain = walletConnectedChain();
  if (!isWalletChainMismatch(state.mode, connectedChain)) return null;
  const expectedLabel = canUseDevMode()
    ? state.mode === 'testnet'
      ? 'Testnet (-3)'
      : 'Mainnet (-239)'
    : state.mode === 'testnet'
      ? 'Testnet'
      : 'Mainnet';
  const actualLabel = canUseDevMode()
    ? connectedChain === '-239'
      ? 'Mainnet (-239)'
      : connectedChain === '-3'
        ? 'Testnet (-3)'
        : tr('неизвестна', 'unknown')
    : connectedChain === '-239'
      ? 'Mainnet'
      : connectedChain === '-3'
        ? 'Testnet'
        : tr('неизвестна', 'unknown');
  const targetMode = networkMismatchTargetMode(state.mode, connectedChain);
  const banner = el('div', 'banner error network-mismatch-banner');
  banner.id = 'networkMismatchBanner';
  banner.setAttribute('role', 'alert');
  banner.append(
    el(
      'div',
      'banner-title',
      tr(
        'Сеть кошелька не совпадает с сетью приложения',
        'Wallet network does not match app network'
      )
    ),
    el(
      'div',
      'banner-copy',
      tr(
        `Кошелёк подключён к сети ${actualLabel}, а приложение работает в ${expectedLabel}. Переключите сеть, чтобы отправлять операции.`,
        `Wallet is connected to ${actualLabel}, while the app is on ${expectedLabel}. Switch networks to send transactions.`
      )
    )
  );
  const switchBtn = button(
    targetMode === 'testnet'
      ? tr('Переключить на Testnet', 'Switch to Testnet')
      : tr('Переключить на Mainnet', 'Switch to Mainnet'),
    'btn-glass sm',
    'networkMismatchSwitchBtn'
  );
  switchBtn.addEventListener('click', () => {
    if (targetMode === 'testnet') selectMode('testnet');
    else selectMode('mainnet');
  });
  banner.append(switchBtn);
  return banner;
}

// ---------------------------------------------------------------------------
// Navigation / settings / popover helpers
// ---------------------------------------------------------------------------

function openSettings(tab?: SettingsTab): void {
  if (tab) state.settingsTab = tab;
  state.walletMenuOpen = false;
  state.networkMenuOpen = false;
  state.terminalMoreOpen = false;
  state.inlinePqPrompt = false;
  if (!canUseDevMode()) {
    if (
      tab === 'migration' &&
      hasUpgradeAvailable(state.registry, state.mode === 'demo' && state.demoSimulateUpgrade)
    ) {
      state.settingsOpen = true;
      state.settingsTab = 'migration';
      pendingFocusId = 'settingsCloseBtn';
      render();
      return;
    }
    if (tab === undefined || tab === 'pq') {
      openPqKeyModal();
    }
    return;
  }
  state.settingsOpen = true;
  pendingFocusId = 'settingsCloseBtn';
  render();
}

function closeSettings(): void {
  if (!state.settingsOpen) return;
  state.settingsOpen = false;
  pendingFocusId = canUseDevMode() ? 'bottomSettingsBtn' : 'navWalletCta';
  if (
    deferredBackgroundRenderPending &&
    backgroundRefreshDepth === 0 &&
    !hasBlockingKeystoreModal()
  ) {
    flushDeferredBackgroundRender();
  } else {
    render();
  }
}

function closeWalletMenu(restoreFocus = true): void {
  if (!state.walletMenuOpen) return;
  state.walletMenuOpen = false;
  if (restoreFocus) pendingFocusId = 'navWalletCta';
  render();
}

function trapSettingsFocus(event: KeyboardEvent): void {
  const drawer = document.getElementById('settingsDrawer');
  if (!drawer) return;
  const focusables = Array.from(
    drawer.querySelectorAll<HTMLElement>(
      'button:not([disabled]), a[href], input:not([disabled]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])'
    )
  ).filter((node) => node.tabIndex >= 0);
  if (focusables.length === 0) {
    event.preventDefault();
    return;
  }
  const first = focusables[0];
  const last = focusables[focusables.length - 1];
  const active = document.activeElement;
  const outside = !(active instanceof Node) || !drawer.contains(active);
  if (event.shiftKey) {
    if (outside || active === first) {
      event.preventDefault();
      last.focus();
    }
  } else if (outside || active === last) {
    event.preventDefault();
    first.focus();
  }
}

const FOCUSABLE_SELECTOR =
  'button:not([disabled]), a[href], input:not([disabled]):not([type="hidden"]), select:not([disabled]), textarea:not([disabled]), summary, [tabindex]:not([tabindex="-1"])';

function isModalFocusableNode(node: HTMLElement): boolean {
  if (node.tabIndex < 0) return false;
  if (node.hasAttribute('hidden') || node.hidden === true) return false;
  if (node.closest('[hidden], [aria-hidden="true"]')) return false;
  const closedDetails = node.closest('details:not([open])');
  if (closedDetails) {
    const isClosedDetailsSummary =
      node.tagName === 'SUMMARY' && node.parentElement === closedDetails;
    if (!isClosedDetailsSummary) return false;
  }
  if (typeof getComputedStyle === 'function') {
    try {
      const style = getComputedStyle(node);
      if (style.display === 'none' || style.visibility === 'hidden') return false;
    } catch {
      // Ignore computed-style restrictions in non-visual environments.
    }
  }
  if (typeof node.getClientRects === 'function') {
    try {
      if (node.getClientRects().length === 0) return false;
    } catch {
      // Ignore layout restrictions in non-visual environments.
    }
  }
  return true;
}

function modalFocusables(card: HTMLElement): HTMLElement[] {
  return Array.from(card.querySelectorAll<HTMLElement>(FOCUSABLE_SELECTOR)).filter(
    (node) => isModalFocusableNode(node)
  );
}

function getRecoveryModalCard(): HTMLElement | null {
  return document.querySelector<HTMLElement>(
    '.recovery-modal-card, .recovery-modal'
  );
}

function recoveryFocusables(card: HTMLElement): HTMLElement[] {
  return modalFocusables(card);
}

function focusFirstRecoveryControl(): void {
  const card = getRecoveryModalCard();
  if (!card) return;
  const first = recoveryFocusables(card)[0];
  if (!first) return;
  try {
    first.focus({ preventScroll: true });
  } catch {
    try {
      first.focus();
    } catch {
      // Focus can be unavailable in restricted frames.
    }
  }
}

function trapRecoveryFocus(event: KeyboardEvent): void {
  const card = getRecoveryModalCard();
  if (!card) return;
  const focusables = recoveryFocusables(card);
  if (focusables.length === 0) {
    event.preventDefault();
    return;
  }
  const first = focusables[0];
  const last = focusables[focusables.length - 1];
  const active = document.activeElement;
  const outside = !(active instanceof Node) || !card.contains(active);
  if (event.shiftKey) {
    if (outside || active === first) {
      event.preventDefault();
      last.focus();
    }
  } else if (outside || active === last) {
    event.preventDefault();
    first.focus();
  }
}

function getPqKeyModalCard(): HTMLElement | null {
  return document.querySelector<HTMLElement>('.pq-modal-card');
}

function pqKeyModalFocusables(card: HTMLElement): HTMLElement[] {
  return modalFocusables(card);
}

function focusFirstPqKeyModalControl(): void {
  const card = getPqKeyModalCard();
  if (!card) return;
  const first = pqKeyModalFocusables(card)[0] ?? card;
  try {
    first.focus({ preventScroll: true });
  } catch {
    try {
      first.focus();
    } catch {
      // Focus can be unavailable in restricted frames.
    }
  }
}

function trapPqKeyModalFocus(event: KeyboardEvent): void {
  const card = getPqKeyModalCard();
  if (!card) return;
  const focusables = pqKeyModalFocusables(card);
  if (focusables.length === 0) {
    event.preventDefault();
    return;
  }
  const first = focusables[0];
  const last = focusables[focusables.length - 1];
  const active = document.activeElement;
  const outside = !(active instanceof Node) || !card.contains(active);
  if (event.shiftKey) {
    if (outside || active === first) {
      event.preventDefault();
      last.focus();
    }
  } else if (outside || active === last) {
    event.preventDefault();
    first.focus();
  }
}

function navigate(route: AppRoute): void {
  state.walletConnecting = false;
  state.walletError = null;
  state.walletMenuOpen = false;
  state.terminalMoreOpen = false;
  state.settingsOpen = false;
  state.inlinePqPrompt = false;
  state.pendingPqActionResume = false;
  state.pendingPqInitMarketId = null;
  state.pendingPqReplaceAfterBackup = false;
  state.pairDropdownOpen = false;
  resetChartViewState();
  state.route = route;
  normalizeActiveTradeAction();
  render();
  if (typeof window !== 'undefined') {
    try {
      const target = routeHref(route);
      lastSyncedHash = target;
      if (window.location.hash !== target) window.location.hash = target;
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
  if (typeof window === 'undefined') return;
  const hash = window.location.hash;
  if (hash === lastSyncedHash) return;
  lastSyncedHash = hash;
  state.route = parseRouteFromHash(hash);
  state.walletMenuOpen = false;
  state.terminalMoreOpen = false;
  state.inlinePqPrompt = false;
  state.pendingPqActionResume = false;
  state.pendingPqInitMarketId = null;
  state.pendingPqReplaceAfterBackup = false;
  state.pairDropdownOpen = false;
  resetChartViewState();
  state.settingsOpen = false;
  applyHashQueryParams(hash);
  applyLegacyHashRoute(hash);
  normalizeActiveTradeAction();
  ensureSelectedMarketRealPoolHistory();
  render();
  try {
    window.scrollTo(0, 0);
  } catch {
    // Ignore scroll failures in non-visual environments.
  }
}

function openTradeForMarket(
  marketId?: number,
  opts: { action?: TxAction; amount?: string } = {}
): void {
  if (state.busy !== null) {
    showToast(
      tr('Дождитесь завершения текущей операции…', 'Wait for the current operation to finish…')
    );
    return;
  }
  let targetMarketId: number | null = null;
  if (
    typeof marketId === 'number' &&
    Number.isInteger(marketId) &&
    marketId >= 0 &&
    marketId <= MAX_MARKET_ID
  ) {
    const list = sortedMarkets();
    const valid = list.length === 0 || list.some((m) => m.marketId === marketId);
    if (valid) {
      state.selectedMarketId = marketId;
      state.irmUtilPct = null;
      state.poolAddressInput = '';
      state.userPositionAddressInput = '';
      state.inlinePqPrompt = false;
      state.pendingPqActionResume = false;
      targetMarketId = marketId;
    }
  }
  if (opts.action && TX_ACTIONS.includes(opts.action)) {
    state.action = opts.action;
    state.guardInput = '0';
    state.inlinePqPrompt = false;
    state.pendingPqActionResume = false;
  }
  state.terminalMoreOpen = false;
  state.poolAddressInput = '';
  state.userPositionAddressInput = '';
  state.userJettonWalletAddressInput = '';
  state.wtonMasterInput = '';
  state.recipientInput = '';
  state.oneClickDepositCol = false;
  if (opts.amount !== undefined) state.amountInput = sanitizeAmountInput(opts.amount);
  resetChartViewState();
  state.pairDropdownOpen = false;
  state.built = null;
  state.lastTxSent = false;
  state.localTestApplied = false;
  state.buildError = null;
  state.signError = null;
  state.walletMenuOpen = false;
  state.settingsOpen = false;
  state.route = 'trade';
  normalizeActiveTradeAction();
  ensureSelectedMarketRealPoolHistory();
  render();
  if (typeof window !== 'undefined') {
    try {
      const targetHash = targetMarketId !== null ? `#/trade?market=${targetMarketId}` : '#/trade';
      lastSyncedHash = targetHash;
      if (window.location.hash !== targetHash) window.location.hash = targetHash;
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

function handleActionSelect(action: TxAction): void {
  if (state.action === action) {
    state.terminalMoreOpen = false;
    render();
    return;
  }
  if (state.busy !== null) return;
  const market = currentMarket();
  if (market && action !== 'supply' && action !== 'borrow' && action !== 'deposit_col') {
    const allowed = getVisibleSecondaryActions(tradeCtx(), market);
    if (!allowed.includes(action)) return;
  }
  state.action = action;
  state.terminalMoreOpen = false;
  state.inlinePqPrompt = false;
  state.pendingPqActionResume = false;
  state.guardInput = '0';
  state.built = null;
  state.lastTxSent = false;
  state.localTestApplied = false;
  state.buildError = null;
  state.signError = null;
  normalizeActiveTradeAction();
  render();
}

// ---------------------------------------------------------------------------
// Rendering: top bar, bottom bar, settings drawer shell, route content
// ---------------------------------------------------------------------------

function resolveCanonicalSiteHref(): string {
  if (
    typeof window !== 'undefined' &&
    window.location &&
    window.location.hostname === 'app-tinta.inf-dev.org'
  ) {
    return 'https://tinta.inf-dev.org/';
  }
  return './';
}

function buildTopBar(): HTMLElement {
  const header = el('header', 'app-topbar');
  header.id = 'liquidNav';
  const inner = el('div', 'topbar-inner');

  const brand = el('a', 'nav-brand');
  brand.href = resolveCanonicalSiteHref();
  brand.setAttribute('aria-label', tr('TINTA — на главную', 'TINTA — main site'));
  const squircle = el('div', 'crystal-squircle');
  squircle.append(buildBrandLogoImg('brand-logo-img'));
  const wordmark = el('span', 'nav-wordmark', 'TINTA');
  brand.append(squircle, wordmark);

  const nav = el('nav', 'topbar-nav');
  nav.setAttribute('aria-label', tr('Разделы приложения', 'App views'));
  const navItems: Array<[AppRoute, string, string]> = [
    ['markets', t('nav_markets'), 'top-nav-markets'],
    ['trade', t('nav_trade'), 'top-nav-trade'],
    ['swap', t('nav_swap'), 'top-nav-swap'],
  ];
  for (const [route, label, id] of navItems) {
    const active = state.route === route;
    const link = el('a', `topbar-tab${active ? ' active' : ''}`, label);
    link.id = id;
    link.href = routeHref(route);
    if (active) link.setAttribute('aria-current', 'page');
    link.addEventListener('click', (event) => {
      event.preventDefault();
      navigate(route);
    });
    nav.append(link);
  }

  const left = el('div', 'topbar-left');
  left.append(brand, nav);

  const right = el('div', 'topbar-right');
  if (state.mode === 'testnet' || state.mode === 'demo') {
    const netPill = el('span', `topbar-network-pill ${state.mode}`);
    netPill.id = 'topbarNetworkBadge';
    netPill.setAttribute('role', 'status');
    netPill.append(
      el('span', 'topbar-network-dot'),
      el('span', undefined, state.mode === 'testnet' ? 'Testnet' : 'Demo')
    );
    right.append(netPill);
  }

  const watched = walletAdapter.address;
  const walletText = watched ? shortFriendly(watched.friendly) : t('nav_connect_wallet');
  const walletCta = button(walletText, 'btn-ceramic nav-wallet-cta', 'navWalletCta');
  walletCta.title = watched ? watched.raw : t('nav_connect_wallet');
  const expanded = watched ? state.walletMenuOpen : false;
  walletCta.setAttribute('aria-expanded', expanded ? 'true' : 'false');
  walletCta.setAttribute('aria-haspopup', 'dialog');
  if (watched) walletCta.setAttribute('aria-controls', 'walletPopover');
  walletCta.addEventListener('click', (event) => {
    event.stopPropagation();
    state.terminalMoreOpen = false;
    if (!walletAdapter.address) {
      openWalletModal();
      return;
    }
    state.networkMenuOpen = false;
    state.walletMenuOpen = !state.walletMenuOpen;
    state.pairDropdownOpen = false;
    state.chartOpenPopover = null;
    render();
  });
  right.append(walletCta);

  inner.append(left, right);
  header.append(inner);
  if (state.walletMenuOpen && watched) header.append(buildWalletPopover());
  return header;
}

function buildNetworkPopover(): HTMLElement {
  const pop = el('div', 'network-popover');
  pop.id = 'networkPopover';
  pop.setAttribute('role', 'menu');
  pop.setAttribute('aria-label', t('settings_tab_network'));
  const options: Array<[UiMode, string]> = [
    ['testnet', 'Testnet'],
    ['mainnet', 'Mainnet'],
  ];
  for (const [mode, label] of options) {
    const active = state.mode === mode;
    const item = button(label, `network-option${active ? ' active' : ''}`, `networkOption${mode}`);
    item.setAttribute('role', 'menuitemradio');
    item.setAttribute('aria-checked', active ? 'true' : 'false');
    item.addEventListener('click', (event) => {
      event.stopPropagation();
      state.networkMenuOpen = false;
      if (state.mode !== mode) selectMode(mode);
      else render();
    });
    pop.append(item);
  }
  return pop;
}

function buildBottomBar(): HTMLElement {
  const bar = el('footer', 'bottom-bar');
  bar.id = 'bottomBar';
  const left = el('div', 'bottom-bar-group');
  const tonWrap = el('span', 'bottom-bar-item bottom-ton');
  tonWrap.append(buildTokenIcon('TON', 'bar-token-icon'));
  tonWrap.append(el('span', 'bottom-ton-label mono', displayTokenSymbol('TON')));
  const price = tonPriceUsd();
  tonWrap.append(el('span', 'mono', price === null ? '—' : fmtPriceUsd(price)));
  left.append(tonWrap);

  const tvl = totalTvlUsd();
  left.append(el('span', 'bottom-bar-item bottom-tvl', `TVL ${tvl === null ? '—' : formatUsd(tvl)}`));
  if (state.registryConfigured === false) {
    const previewPill = el('span', 'bottom-bar-item bottom-preview-pill', PREVIEW_BADGE_LABEL);
    previewPill.id = 'bottomPreviewPill';
    previewPill.title = PREVIEW_CAPTION;
    left.append(previewPill);
  }

  const epoch = state.health?.epochId ?? state.marketsResp?.epochId ?? '—';
  left.append(el('span', 'bottom-bar-item bottom-epoch', `${t('era_epoch')} #${epoch}`));

  const networkWrap = el('div', 'bottom-network-wrap');
  const networkBtn = button(`● ${bottomNetworkLabel()}`, 'bottom-bar-btn bottom-network-btn', 'bottomNetworkBtn');
  networkBtn.title = t('settings_tab_network');
  if (canUseDevMode()) {
    networkBtn.addEventListener('click', () => openSettings('network'));
  } else {
    networkBtn.setAttribute('aria-haspopup', 'menu');
    networkBtn.setAttribute('aria-controls', 'networkPopover');
    networkBtn.setAttribute('aria-expanded', state.networkMenuOpen ? 'true' : 'false');
    networkBtn.append(buildChevronSvg('ink-chevron'));
    networkBtn.addEventListener('click', (event) => {
      event.stopPropagation();
      state.networkMenuOpen = !state.networkMenuOpen;
      state.walletMenuOpen = false;
      state.pairDropdownOpen = false;
      state.chartOpenPopover = null;
      state.terminalMoreOpen = false;
      render();
    });
  }
  networkWrap.append(networkBtn);
  if (!canUseDevMode() && state.networkMenuOpen) {
    networkWrap.append(buildNetworkPopover());
  }
  left.append(networkWrap);

  const right = el('div', 'bottom-bar-group');
  if (canUseDevMode()) {
    const settingsBtn = button(t('settings_button'), 'bottom-settings-btn', 'bottomSettingsBtn');
    settingsBtn.setAttribute('aria-haspopup', 'dialog');
    settingsBtn.setAttribute('aria-expanded', state.settingsOpen ? 'true' : 'false');
    settingsBtn.setAttribute('aria-controls', 'settingsDrawer');
    settingsBtn.addEventListener('click', () => openSettings());
    right.append(settingsBtn);
  }
  const legalBase = resolveCanonicalSiteHref();
  const termsLink = el('a', 'bottom-bar-link bottom-legal-link', 'Terms');
  termsLink.href = `${legalBase}terms-of-use.html`;
  const privacyLink = el('a', 'bottom-bar-link bottom-legal-link', 'Privacy');
  privacyLink.href = `${legalBase}privacy-policy.html`;
  right.append(termsLink, privacyLink);

  const siteLink = el('a', 'bottom-bar-link', t('bottom_site_link'));
  siteLink.append(buildArrowSvg('up-right'));
  siteLink.href = legalBase;
  right.append(siteLink);

  bar.append(left, right);
  return bar;
}

function buildSettingsDrawer(): HTMLElement {
  const backdrop = el('div', 'settings-backdrop');
  backdrop.id = 'settingsBackdrop';
  backdrop.addEventListener('click', (event) => {
    if (event.target === backdrop) closeSettings();
  });
  const drawer = el('aside', 'settings-drawer');
  drawer.id = 'settingsDrawer';
  drawer.setAttribute('role', 'dialog');
  drawer.setAttribute('aria-modal', 'true');
  drawer.setAttribute('aria-label', t('settings_title'));
  drawer.addEventListener('click', (event) => event.stopPropagation());

  const head = el('div', 'settings-head');
  const titleWrap = el('div');
  titleWrap.append(
    el('h2', 'card-title display', t('settings_title')),
    el('p', 'card-sub', t('settings_drawer_sub'))
  );
  const closeBtn = button('', 'btn ghost sm', 'settingsCloseBtn');
  closeBtn.append(buildCloseSvg());
  closeBtn.setAttribute('aria-label', t('settings_close'));
  closeBtn.addEventListener('click', () => closeSettings());
  head.append(titleWrap, closeBtn);
  drawer.append(head);

  const tabs = el('div', 'seg-tabs settings-tabs');
  tabs.setAttribute('role', 'tablist');
  tabs.setAttribute('aria-label', t('settings_title'));
  const showMigrationTab =
    canUseDevMode() ||
    hasUpgradeAvailable(state.registry, state.mode === 'demo' && state.demoSimulateUpgrade);
  const activeTab: SettingsTab =
    !showMigrationTab && state.settingsTab === 'migration' ? 'network' : state.settingsTab;
  const tabDefs: Array<[SettingsTab, string]> = canUseDevMode()
    ? [
        ['network', t('settings_tab_network')],
        ['pq', t('settings_tab_pq')],
        ['oracle', t('settings_tab_oracle')],
      ]
    : [];
  if (showMigrationTab) {
    tabDefs.push(['migration', t('settings_tab_migration')]);
  }
  for (const [tab, label] of tabDefs) {
    const btn = button(
      label,
      `seg-tab${activeTab === tab ? ' active' : ''}`,
      `settings-tab-${tab}`
    );
    btn.setAttribute('role', 'tab');
    btn.setAttribute('aria-selected', String(activeTab === tab));
    btn.setAttribute('aria-controls', 'settingsBody');
    btn.addEventListener('click', () => {
      if (activeTab === tab) return;
      state.settingsTab = tab;
      render();
    });
    tabs.append(btn);
  }
  drawer.append(tabs);

  const body = el('div', 'settings-body');
  body.id = 'settingsBody';
  body.setAttribute('role', 'tabpanel');
  body.setAttribute('aria-labelledby', `settings-tab-${activeTab}`);
  const ctx = settingsCtx();
  if (activeTab === 'network') body.append(...buildNetworkSettingsPanel(ctx));
  else if (activeTab === 'pq') body.append(...buildPqSettingsPanel(ctx));
  else if (activeTab === 'oracle') body.append(...buildOracleSettingsPanel(ctx));
  else body.append(...buildMigrationSettingsPanel(ctx));
  drawer.append(body);

  drawer.addEventListener('keydown', (event) => {
    if (event.key === 'Tab') trapSettingsFocus(event);
  });

  backdrop.append(drawer);
  return backdrop;
}

function buildRouteContent(): HTMLElement[] {
  if (state.route === 'trade') return buildTradePage(tradeCtx());
  if (state.route === 'swap') return buildSwapPage(swapCtx());
  return buildMarketsPage(marketsCtx());
}

// ---------------------------------------------------------------------------
// Typed context factories delegated to ./app view modules
// ---------------------------------------------------------------------------

let cachedTradeCtx: TradeViewContext | null = null;

function tradeCtx(): TradeViewContext {
  if (cachedTradeCtx) return cachedTradeCtx;
  cachedTradeCtx = {
    state, t, tr, sortedMarkets, currentMarket, currentMetrics,
    resolveActivePositionRecord, resolveSelectedPoolAddress,
    ownerRaw: () => walletAdapter.address?.raw ?? (state.mode === 'demo' ? DEMO_ADDRESS.raw : null),
    fetchOracleDualProof: async (marketId) => {
      try {
        return await state.client.fetchOracleDualProof(marketId);
      } catch (err) {
        if (
          isOracleProofUnavailableError(err) &&
          state.mode === 'demo' &&
          isLocalLoopbackClient(state.client) &&
          isDefaultTestWalletAddress(walletAdapter.address?.raw)
        ) {
          return new DemoIndexerClient().fetchOracleDualProof(marketId);
        }
        throw err;
      }
    },
    isTestWallet: () =>
      state.mode === 'demo' && isDefaultTestWalletAddress(walletAdapter.address?.raw),
    isLocalLoopback: () => state.mode === 'demo' && isLocalLoopbackClient(state.client),
    isLocalTestMode: () => isLocalTestModeActive(),
    applyLocalTestAction: (market, action, amount, colPriceUsd, loanPriceUsd, exitIsCol) => {
      if (state.mode !== 'demo') {
        return {
          ok: false,
          nextState: state.localLedger,
          flowUsdDelta: 0,
          errorRu: 'Локальный тест-леджер доступен только в демо-режиме.',
          errorEn: 'Local test ledger is available only in demo mode.',
        };
      }
      const result = applyLocalTestAction(state.localLedger, {
        market,
        action,
        amount,
        colPriceUsd,
        loanPriceUsd,
        ...(exitIsCol !== undefined ? { exitIsCol } : {}),
      });
      if (result.ok) {
        state.localLedger = result.nextState;
        saveLocalTestLedger(state.localLedger);
        syncLocalTestAccountState();
      }
      return result;
    },
    refreshWalletAfterSend: async () => {
      const gen = walletRequestGen;
      const raw = walletAdapter.address?.raw ?? null;
      if (state.busy !== null) {
        scheduleDeferredWalletRefresh(gen, raw);
        return;
      }
      await refreshData();
      if (gen !== walletRequestGen || !raw) return;
      if (state.busy !== null) {
        scheduleDeferredWalletRefresh(gen, raw);
        return;
      }
      const balances = await fetchWalletBalancesForAddress(raw, true);
      if (gen === walletRequestGen && walletAdapter.address?.raw === raw) {
        state.walletBalances = balances;
      }
    },
    currentNetworkId, hasLiveStoredKeystore, copyText, showToast, rerender: render,
    invalidateDraft, actionDisplayLabel, onActionSelect: handleActionSelect,
    devModeAvailable: canUseDevMode,
    onMoreToggle: () => {
      state.terminalMoreOpen = !state.terminalMoreOpen;
      if (state.terminalMoreOpen) {
        state.walletMenuOpen = false;
        state.networkMenuOpen = false;
        state.pairDropdownOpen = false;
        state.chartOpenPopover = null;
      }
      render();
    },
    onPanelToggle: (key) => {
      if (state.openPanels.has(key)) state.openPanels.delete(key);
      else state.openPanels.add(key);
      render();
    },
    onPrimaryAction: () => { void handlePrimaryAction(); },
    onInlinePqSubmit: (mode, password) => { void tradeActions().handleInlinePqSubmit(mode, password); },
    onCancelInlinePq: () => {
      state.inlinePqPrompt = false;
      state.ksStatusKind = 'info';
      pendingFocusId = 'orderPrimaryCta';
      render();
    },
    onClaimRefund: (isCol) => { void tradeActions().handleClaimRefund(isCol); },
    onResetDraft: () => {
      state.built = null; state.lastTxSent = false; state.localTestApplied = false;
      state.buildError = null; state.signError = null;
      state.poolAddressInput = ''; state.userPositionAddressInput = '';
      state.userJettonWalletAddressInput = ''; state.wtonMasterInput = ''; state.recipientInput = '';
      render();
    },
    onTxHistoryLink: () => { state.tradeBottomTab = 'history'; render(); },
    onOpenTrade: (marketId) => openTradeForMarket(marketId),
    onPairDropdownToggle: () => {
      if (state.busy !== null) return;
      state.pairDropdownOpen = !state.pairDropdownOpen;
      state.chartOpenPopover = null;
      state.walletMenuOpen = false;
      state.terminalMoreOpen = false;
      render();
    },
    onChartModeSelect: (mode) => { setChartMode(mode); state.irmUtilPct = null; render(); },
    onTimeframeSelect: (tf) => {
      state.chartTimeframe = tf;
      resetChartViewState();
      const market = currentMarket();
      if (market) ensureRealPoolHistoryFor(market);
      normalizeChartMetricForMode();
      render();
    },
    onChartPopoverToggle: (kind) => {
      state.chartOpenPopover = state.chartOpenPopover === kind ? null : kind;
      if (state.chartOpenPopover !== null) {
        state.pairDropdownOpen = false;
        state.walletMenuOpen = false;
        state.terminalMoreOpen = false;
      }
      render();
    },
    onChartLineStyleSelect: (style) => {
      state.chartLineStyle = style;
      state.chartOpenPopover = null;
      render();
    },
    onChartOptionToggle: (key) => {
      switch (key) {
        case 'logScale':
          state.chartLogScale = !state.chartLogScale;
          break;
        case 'showVolume':
          state.chartShowVolume = !state.chartShowVolume;
          break;
        case 'showGrid':
          state.chartShowGrid = !state.chartShowGrid;
          break;
        case 'showLastLine':
          state.chartShowLastLine = !state.chartShowLastLine;
          break;
        case 'showMa7':
          state.chartShowMa7 = !state.chartShowMa7;
          break;
        case 'showEma20':
          state.chartShowEma20 = !state.chartShowEma20;
          break;
      }
      render();
    },
    onChartResetView: () => {
      state.chartViewStart = null;
      state.chartViewEnd = null;
      render();
    },
    onBottomTabSelect: (tab) => { state.tradeBottomTab = tab; render(); },
    onSelectSlot: (slot) => handlePqSelectSlot(slot),
    slotLeafNext: (slot) => {
      try { return keystoreRuntime.getLeafTracker().getNextLeafIndex(slot); } catch { return 0; }
    },
    modalMaxAmount: (market) => modalMaxAmount(tradeCtx(), market),
    presetAmountFor: (market, pct) => presetAmountFor(tradeCtx(), market, pct),
    primaryActionLabel: (market) => tradeActions().primaryActionLabel(market),
    buildPostTradeHfDelta: (market, snapshot) => buildPostTradeHfDelta(tradeCtx(), market, snapshot),
    onOpenSettings: (tab) => openSettings(tab ?? 'pq'),
    onOpenPqModal: () => openPqKeyModal(),
    onAutoRenewPqKey: (opts) => handlePqRenewKey(opts),
    onRequestPqAuth: () => {
      state.pendingPqActionResume = true;
      openPqKeyModal();
      return true;
    },
    onRequestPqInitSetup: (marketId) => {
      state.pendingPqInitMarketId = marketId;
      openPqKeyModal();
      return true;
    },
    keystoreVault, walletAddressRaw: () => walletAdapter.address?.raw ?? null,
    // Live getters: this context is memoized before TON Connect connects, so
    // plain values would freeze walletMode/sendTransaction to their initial state.
    get walletMode() {
      return walletAdapter.mode;
    },
    get walletSendTransaction() {
      return walletAdapter.sendTransaction
        ? walletAdapter.sendTransaction.bind(walletAdapter)
        : null;
    },
    walletConnectedChain,
    runKytScreenedAction, fetchAccount, nextOpId, syncLeafTrackerFromKeystore, reconcileKeystoreFromVault,
    setPendingFocus: (id) => { pendingFocusId = id; },
    openWalletModal,
    createEncryptedKeystore: (password) => actionCreateEncryptedKeystore(settingsCtx(), password),
    unlockKeystore: (password) => actionUnlockKeystore(settingsCtx(), password),
    cancelPendingWalletTx: () => walletAdapter.cancelPendingTransaction(),
    hasPendingWalletTx: () =>
      typeof walletAdapter.hasPendingTransaction === 'function'
        ? walletAdapter.hasPendingTransaction()
        : false,
    onTradeTxSent: (info) => {
      const existing = state.pendingTradeTx;
      if (
        existing &&
        existing.marketId === info.marketId &&
        existing.action === info.action &&
        existing.amountInput === info.amountInput &&
        existing.amountLabel === info.amountLabel
      ) {
        state.pendingTradeTx = existing;
      } else {
        state.pendingTradeTx = {
          marketId: info.marketId,
          action: info.action,
          amountInput: info.amountInput,
          amountLabel: info.amountLabel,
          sentAtMs: Date.now(),
          explorerUrl: existing?.explorerUrl ?? null,
        };
      }
      state.walletMenuOpen = false;
      state.networkMenuOpen = false;
      scheduleTradeFollowUpRefresh();
      render();
    },
    onDismissPendingTradeTx: () => {
      state.pendingTradeTx = null;
      render();
    },
    isPosInitConfirming: (positionAddress) => isPosInitConfirming(positionAddress),
    onPosInitSubmitted: (positionAddress) => {
      startPosInitConfirmationPoll(positionAddress);
    },
    verifyPosInitOnChain: (positionAddress) => verifyPosInitOnChain(positionAddress),
  };
  return cachedTradeCtx;
}

function marketsCtx(): MarketsViewContext {
  return {
    state, t, tr, sortedMarkets, currentMarket, currentMetrics, resolveActivePositionRecord,
    liveHfValue: (market) => {
      const snapshot = buildUiSnapshot(tradeCtx(), market);
      return resolveLiveHfForContext(tradeCtx(), market, snapshot);
    },
    walletConnected: () => walletAdapter.address !== null,
    ensureSparklineHistory: (marketId) => ensureMarketSparklineHistory(marketId),
    onOpenTrade: (marketId) => openTradeForMarket(marketId),
    onOpenMigration: () => openSettings('migration'),
    onRetryMarkets: () => {
      void reloadData();
    },
  };
}

function swapCtx(): SwapViewContext {
  return {
    state: state.swap,
    lang: () => state.lang,
    mode: () => state.mode,
    tr,
    livePrices: () => state.livePrices,
    walletConnected: () => walletAdapter.address !== null,
    walletAddressRaw: () => walletAdapter.address?.raw ?? null,
    walletMode: () => walletAdapter.mode,
    walletConnectedChain: () => walletAdapter.connectedChain,
    walletSendTransaction: () =>
      walletAdapter.sendTransaction ? walletAdapter.sendTransaction.bind(walletAdapter) : null,
    runKytScreenedAction,
    walletBalances: () => {
      if (state.mode === 'demo' && walletAdapter.address) {
        return (
          state.walletBalances ?? deriveLocalTestWalletBalances(walletAdapter.address.raw)
        );
      }
      return state.walletBalances;
    },
    openWalletModal: () => openWalletModal(),
    refreshWalletBalances: async () => {
      const gen = walletRequestGen;
      await refreshWalletBalances(true);
      if (gen !== walletRequestGen) return;
      syncLocalTestAccountState();
    },
    applyDemoSwap: (params) => {
      if (state.mode !== 'demo') {
        return {
          ok: false,
          error: tr(
            'Локальный обмен доступен только в демо-режиме',
            'Local swap is available only in demo mode'
          ),
        };
      }
      const keyFor = (
        token: string
      ): 'ton' | 'usdt' | 'tston' | 'ston' | null =>
        token === 'GRAM'
          ? 'ton'
          : token === 'USDT'
            ? 'usdt'
            : token === 'tsTON'
              ? 'tston'
              : token === 'STON'
                ? 'ston'
                : null;
      const offerKey = keyFor(params.offerToken);
      const askKey = keyFor(params.askToken);
      if (!offerKey || !askKey || offerKey === askKey) {
        return { ok: false, error: tr('Некорректная пара токенов', 'Invalid token pair') };
      }
      if (
        !Number.isFinite(params.offerAmount) ||
        params.offerAmount <= 0 ||
        !Number.isFinite(params.askAmount) ||
        params.askAmount <= 0
      ) {
        return { ok: false, error: tr('Некорректная сумма обмена', 'Invalid swap amount') };
      }
      const reserve = offerKey === 'ton' ? NATIVE_TON_GAS_RESERVE : 0;
      const available = state.localLedger[offerKey] - reserve;
      if (params.offerAmount > available + 1e-9) {
        return {
          ok: false,
          error: tr(
            `Недостаточно ${displayTokenSymbol(params.offerToken)} на балансе`,
            `Insufficient ${displayTokenSymbol(params.offerToken)} balance`
          ),
        };
      }
      const next: LocalTestLedgerState = {
        ton: state.localLedger.ton,
        usdt: state.localLedger.usdt,
        tston: state.localLedger.tston,
        ston: state.localLedger.ston,
        positions: { ...state.localLedger.positions },
      };
      next[offerKey] = Math.max(0, next[offerKey] - params.offerAmount);
      next[askKey] = next[askKey] + params.askAmount;
      state.localLedger = next;
      saveLocalTestLedger(next);
      syncLocalTestAccountState();
      return { ok: true };
    },
    currentNetworkId,
    switchNetworkMode: (mode) => selectMode(mode),
    showToast,
    rerender: render,
    client: state.client,
    fetchPriceHistory: (pairId, timeframe, options) =>
      state.mode === 'demo'
        ? Promise.resolve(null)
        : fetchSwapPairPriceHistory(pairId, timeframe, {
            ...(options ?? {}),
            indexerBaseUrl: state.client.baseUrl,
          }),
  };
}

function settingsCtx(rerender: () => void = render): SettingsPanelsContext {
  return {
    state, t, tr, rerender, copyText, showToast, keystoreVault, syncLeafTrackerFromKeystore,
    setLeafTrackerBroken: keystoreRuntime.setLeafTrackerBroken,
    reconcileKeystoreFromVault: () => actionReconcileKeystoreFromVault(settingsCtx()),
    applyCustomUrl,
    onKeystoreCreated: (keystoreJson) => { openMandatoryRecoveryBackup(keystoreJson); },
    createEncryptedKeystore: (pw) => actionCreateEncryptedKeystore(settingsCtx(), pw),
    unlockKeystore: (pw) => actionUnlockKeystore(settingsCtx(), pw),
    exportKeystore: (pw) => actionExportKeystore(settingsCtx(), pw),
    importKeystore: (pw) => actionImportKeystore(settingsCtx(), pw),
    lockKeystore: () => actionLockKeystore(settingsCtx()),
    reserveDeviceLeaf: (slot) => actionReserveDeviceLeaf(settingsCtx(), slot),
    handleLoadWasmDev,
    handleKytWidgetCheck: () => actionKytWidgetCheck(settingsCtx()),
    handleKytRefresh: () => actionKytRefresh(settingsCtx()),
    refreshKytScreening,
    handleBuildMigrationStep1: () => actionBuildMigrationStep1(settingsCtx()),
    handleBuildMigrationStep2: () => actionBuildMigrationStep2(settingsCtx()),
    handleMigrationTonConnectSend: (step) => actionMigrationTonConnectSend(settingsCtx(), step),
    handleSelectMigrationMarket,
    onSelectSlot: (slot) => handlePqSelectSlot(slot),
    actionDisplayLabel, currentMarket, currentMetrics, sortedMarkets,
    leafTracker: keystoreRuntime.getLeafTracker(),
    leafTrackerBroken: keystoreRuntime.getLeafTrackerBroken(),
    get tonConnectReady() {
      return walletAdapter.mode === 'tonconnect';
    },
    currentNetworkId, nextOpId, fetchAccount, runKytScreenedAction,
    localTestAccountFor: (address) => buildLocalTestAccountIfApplicable(address),
    fetchOracleProofIfNeeded: (marketId, action, hasDebt) =>
      fetchOracleProofIfNeeded(tradeCtx(), marketId, action, hasDebt),
    walletAddressRaw: () => walletAdapter.address?.raw ?? null,
    get walletMode() {
      return walletAdapter.mode;
    },
    get walletSendTransaction() {
      return walletAdapter.sendTransaction
        ? walletAdapter.sendTransaction.bind(walletAdapter)
        : null;
    },
    walletConnectedChain,
    walletGeneration: () => walletRequestGen,
    resolveTonConnectDestination: (built) => resolveTonConnectDestinationFor(built, state.mode),
    selectNetworkMode: (mode) => selectMode(mode),
    setDevModeUnlocked: (unlocked) => setDevModeUnlocked(unlocked),
    devModeAvailable: canUseDevMode,
    connectDemoWallet: () => connectDemoTestWallet(),
    disconnectDemoWallet: () => {
      if (walletAdapter.mode === 'watch') {
        suppressNextDisconnectToast = true;
        walletAdapter.disconnect();
      }
      state.walletBalances = null;
    },
    resetTestBalances: () => resetTestBalances(),
    refreshNetworkData: () => {
      void reloadData();
    },
  };
}

// ---------------------------------------------------------------------------
// Dynamic widgets + render loop
// ---------------------------------------------------------------------------

const sparklineHistoryInFlight = new Map<number, symbol>();
const sparklineHistoryLastAttempt = new Map<number, number>();
const sparklineHistoryFetchedAt = new Map<number, number>();
const SPARKLINE_HISTORY_TTL_MS = 60_000;
let sparklineHistoryGeneration = 0;

function resetSparklineHistoryCache(): void {
  sparklineHistoryGeneration += 1;
  sparklineHistoryInFlight.clear();
  sparklineHistoryLastAttempt.clear();
  sparklineHistoryFetchedAt.clear();
}

function ensureMarketSparklineHistory(marketId: number, force = false): void {
  // Demo mode is synthetic: never fetch or cache real network price history.
  if (state.mode === 'demo') return;
  if (!Number.isInteger(marketId) || marketId < 0 || marketId > MAX_MARKET_ID) return;
  const now = Date.now();
  const key = `${marketId}:7d`;
  const existing = state.livePriceHistory[key];
  if (existing && existing.points.length > 0) {
    const fetchedAt = sparklineHistoryFetchedAt.get(marketId) ?? 0;
    if (!force && now - fetchedAt < SPARKLINE_HISTORY_TTL_MS) return;
  }
  if (sparklineHistoryInFlight.has(marketId)) return;
  const lastAttempt = sparklineHistoryLastAttempt.get(marketId) ?? 0;
  if (!force && now - lastAttempt < 15_000) return;
  sparklineHistoryLastAttempt.set(marketId, now);
  const token = Symbol(marketId);
  sparklineHistoryInFlight.set(marketId, token);
  const requestMode = state.mode;
  const requestClient = state.client;
  const requestGeneration = sparklineHistoryGeneration;
  void fetchLivePairPriceHistory(marketId, '7d', {
    indexerBaseUrl: requestClient?.baseUrl ?? null,
  })
    .then((result) => {
      if (
        state.mode === 'demo' ||
        state.mode !== requestMode ||
        state.client !== requestClient ||
        requestGeneration !== sparklineHistoryGeneration
      ) {
        return;
      }
      if (!result || result.points.length === 0) return;
      state.livePriceHistory[key] = result;
      sparklineHistoryFetchedAt.set(marketId, Date.now());
      if (state.route === 'markets') {
        drawMarketSparklines(marketsCtx());
      } else if (
        state.route === 'trade' &&
        state.chartMetric === 'price' &&
        state.chartTimeframe === '7d'
      ) {
        redrawExchangeChart(tradeCtx());
      }
    })
    .catch(() => {
      // Leave the calm sparkline placeholder until real history is available.
    })
    .finally(() => {
      if (sparklineHistoryInFlight.get(marketId) === token) {
        sparklineHistoryInFlight.delete(marketId);
      }
    });
}

let irmResizeObserver: ResizeObserver | null = null;
let poolChartResizeObserver: ResizeObserver | null = null;

function mountDynamicWidgets(): void {
  if (document.getElementById('irmCanvas')) {
    redrawInlineIrmChart(tradeCtx());
    const wrap = document.getElementById('irmInlineWrap');
    if (wrap && typeof ResizeObserver !== 'undefined') {
      irmResizeObserver = new ResizeObserver(() => {
        redrawInlineIrmChart(tradeCtx());
      });
      irmResizeObserver.observe(wrap);
    }
  }
  if (document.querySelector('canvas.sparkline-canvas[data-spark-market]')) {
    drawMarketSparklines(marketsCtx());
    for (const market of sortedMarkets()) ensureMarketSparklineHistory(market.marketId);
  }
  if (document.getElementById('poolExchangeCanvas')) {
    redrawExchangeChart(tradeCtx());
    const wrap = document.getElementById('poolChartWrap');
    if (wrap && typeof ResizeObserver !== 'undefined') {
      poolChartResizeObserver = new ResizeObserver(() => {
        redrawExchangeChart(tradeCtx());
      });
      poolChartResizeObserver.observe(wrap);
    }
  }
  if (document.getElementById('swapChartCanvas')) {
    redrawSwapChart(swapCtx());
    maybeScheduleSwapQuote(swapCtx());
  }
  if (state.route === 'trade') {
    ensureSelectedMarketRealPoolHistory();
    if (state.chartMetric === 'price') {
      const market = currentMarket();
      if (market) void ensureLivePriceHistory(tradeCtx(), market, state.chartTimeframe);
    }
  }
  if (document.getElementById('oracleCurrent')) startOracleFeed(settingsCtx());
}

interface FocusSnapshot {
  id: string;
  selectionStart: number | null;
  selectionEnd: number | null;
}

function captureFocusSnapshot(): FocusSnapshot | null {
  if (typeof document === 'undefined') return null;
  const active = document.activeElement;
  if (!(active instanceof HTMLElement) || !active.id) return null;
  let selectionStart: number | null = null;
  let selectionEnd: number | null = null;
  if (active instanceof HTMLInputElement || active instanceof HTMLTextAreaElement) {
    try {
      selectionStart = active.selectionStart;
      selectionEnd = active.selectionEnd;
    } catch {
      // Input types without text selection throw.
    }
  }
  return { id: active.id, selectionStart, selectionEnd };
}

function focusById(targetId: string, snapshot: FocusSnapshot | null): void {
  const node = document.getElementById(targetId);
  if (!(node instanceof HTMLElement)) return;
  try {
    node.focus({ preventScroll: true });
  } catch {
    try {
      node.focus();
    } catch {
      return;
    }
  }
  if (
    snapshot &&
    snapshot.selectionStart !== null &&
    snapshot.selectionEnd !== null &&
    (node instanceof HTMLInputElement || node instanceof HTMLTextAreaElement)
  ) {
    try {
      node.setSelectionRange(snapshot.selectionStart, snapshot.selectionEnd);
    } catch {
      // Ignore non-text inputs.
    }
  }
}

function render(): void {
  if (
    backgroundRenderActive &&
    (state.pqModalOpen || state.recoveryModalOpen || state.settingsOpen)
  ) {
    // Background polling must never destroy/recreate an open PQ key,
    // recovery modal or Settings drawer while the user is typing or scrolling.
    // User-triggered modal/settings renders still render immediately.
    deferredBackgroundRenderPending = true;
    if (state.pqModalOpen || state.recoveryModalOpen) {
      deferredModalRefreshPending = true;
    }
    return;
  }
  const previousSettingsDrawer = document.getElementById('settingsDrawer');
  const previousSettingsScrollTop =
    previousSettingsDrawer && typeof previousSettingsDrawer.scrollTop === 'number'
      ? previousSettingsDrawer.scrollTop
      : null;
  document.documentElement.lang = 'en';
  document.title = 'Tinta App — Lending & Swaps on TON';
  normalizeChartMetricForMode();
  const focusSnapshot = captureFocusSnapshot();
  if (irmResizeObserver) {
    irmResizeObserver.disconnect();
    irmResizeObserver = null;
  }
  if (poolChartResizeObserver) {
    poolChartResizeObserver.disconnect();
    poolChartResizeObserver = null;
  }
  stopPoolChartPulse();
  stopOracleFeed();
  cleanupSwapPairDropdown();

  const root = document.getElementById('app');
  if (!root) return;
  const activeId = focusSnapshot ? focusSnapshot.id : null;
  const selectionSnapshot =
    focusSnapshot &&
    focusSnapshot.selectionStart !== null &&
    focusSnapshot.selectionEnd !== null
      ? focusSnapshot
      : null;
  const shell = el('div', 'app-shell');
  shell.append(buildTopBar());
  const main = el('main', 'app-main');
  main.id = 'top';
  const networkMismatchBanner = buildNetworkMismatchBanner();
  if (networkMismatchBanner) main.append(networkMismatchBanner);
  if (state.walletError && !state.walletMenuOpen) {
    const walletErrorBanner = el('div', 'banner error wallet-error-banner');
    walletErrorBanner.id = 'walletErrorBanner';
    walletErrorBanner.setAttribute('role', 'alert');
    walletErrorBanner.append(
      el('span', 'banner-copy wallet-error-copy', walletErrorLabel())
    );
    const dismissWalletError = button('', 'wallet-error-dismiss', 'walletErrorDismissBtn');
    dismissWalletError.append(buildCloseSvg());
    dismissWalletError.setAttribute('aria-label', tr('Скрыть', 'Dismiss'));
    dismissWalletError.addEventListener('click', () => {
      state.walletError = null;
      render();
    });
    walletErrorBanner.append(dismissWalletError);
    main.append(walletErrorBanner);
  }
  if (state.dataError) {
    if (canUseDevMode()) {
      main.append(el('div', 'banner', `${tr('Индексер:', 'Indexer:')} ${state.dataError}`));
    } else {
      const message = isRawIndexerErrorMessage(state.dataError)
        ? tr('Индексатор временно недоступен', 'Live indexer temporarily unavailable')
        : state.dataError;
      main.append(
        buildProdErrorBanner('dataErrorBanner', message, () => {
          void reloadData();
        })
      );
    }
  }
  if (state.accountError) {
    if (canUseDevMode()) {
      main.append(el('div', 'banner compact', state.accountError));
    } else {
      const message = isRawIndexerErrorMessage(state.accountError)
        ? tr('Индексатор временно недоступен', 'Live indexer temporarily unavailable')
        : state.accountError;
      main.append(
        buildProdErrorBanner('accountErrorBanner', message, () => {
          void fetchAccount();
        })
      );
    }
  }
  if (state.accountNotice && state.route !== 'swap') {
    main.append(el('div', 'banner compact', state.accountNotice));
  }
  if (state.loading) {
    main.append(el('div', 'status-line', t('loading_indexer')));
  }
  main.append(...buildRouteContent());
  const explorerLinks = buildRegistryExplorerLinksRow({
    registryConfigured: state.registryConfigured,
    registry: state.registry,
    mode: state.mode,
  });
  if (explorerLinks) {
    explorerLinks.classList.add('app-contracts-footer');
    main.append(explorerLinks);
  }
  shell.append(main);
  shell.append(buildBottomBar());
  if (state.settingsOpen && canUseDevMode()) shell.append(buildSettingsDrawer());
  else if (
    state.settingsOpen &&
    state.settingsTab === 'migration' &&
    hasUpgradeAvailable(state.registry, state.mode === 'demo' && state.demoSimulateUpgrade)
  ) {
    shell.append(buildSettingsDrawer());
  }
  const stalePqModal = document.getElementById('pqKeyModalBackdrop');
  if (stalePqModal) stalePqModal.remove();
  const staleRecoveryModal = document.getElementById('recoveryModalBackdrop');
  if (staleRecoveryModal) staleRecoveryModal.remove();
  root.replaceChildren(shell);
  if (state.pqModalOpen) {
    const pqModal = buildPqKeyModalNode();
    pqModal.id = 'pqKeyModalBackdrop';
    if (state.recoveryModalOpen) {
      pqModal.setAttribute('aria-hidden', 'true');
      (pqModal as HTMLElement & { inert?: boolean }).inert = true;
    }
    document.body.appendChild(pqModal);
  }
  if (state.recoveryModalOpen) {
    const recoveryModal = buildRecoveryModalNode();
    recoveryModal.id = 'recoveryModalBackdrop';
    document.body.appendChild(recoveryModal);
  }
  if (state.pqModalOpen || state.recoveryModalOpen) {
    root.setAttribute('inert', '');
    root.setAttribute('aria-hidden', 'true');
    (root as HTMLElement & { inert?: boolean }).inert = true;
  } else {
    root.removeAttribute('inert');
    root.removeAttribute('aria-hidden');
    (root as HTMLElement & { inert?: boolean }).inert = false;
  }
  if (previousSettingsScrollTop !== null) {
    const restoredSettingsDrawer = document.getElementById('settingsDrawer');
    if (restoredSettingsDrawer) {
      restoredSettingsDrawer.scrollTop = previousSettingsScrollTop;
    }
  }
  mountDynamicWidgets();

  const promptNowOpen =
    state.inlinePqPrompt &&
    !state.unlockedKeystore &&
    document.getElementById('inline-pq-prompt') !== null;
  const pending = pendingFocusId;
  pendingFocusId = null;
  let targetId: string | null = pending;
  if (!targetId && promptNowOpen && !inlinePromptWasOpen) {
    targetId = 'inline-pq-password';
    document.getElementById('inline-pq-prompt')?.scrollIntoView?.({ block: 'nearest' });
  }
  if (!targetId && state.settingsOpen && canUseDevMode() && !focusSnapshot) {
    targetId = 'settingsCloseBtn';
  }
  if (!targetId && activeId) targetId = activeId;
  if (targetId) {
    const restoreSelection = selectionSnapshot && selectionSnapshot.id === targetId ? selectionSnapshot : null;
    focusById(targetId, restoreSelection);
  }
  if (state.recoveryModalOpen) {
    const card = getRecoveryModalCard();
    const active = document.activeElement;
    if (!card || !(active instanceof Node) || !card.contains(active)) {
      focusFirstRecoveryControl();
    }
  } else if (state.pqModalOpen) {
    const card = getPqKeyModalCard();
    const active = document.activeElement;
    if (!card || !(active instanceof Node) || !card.contains(active)) {
      focusFirstPqKeyModalControl();
    }
  }
  inlinePromptWasOpen = promptNowOpen;
}

// ---------------------------------------------------------------------------
// App bootstrap
// ---------------------------------------------------------------------------

const shaderHandle = initAsciiShader({ canvasId: 'asciiBg', preset: 'app' });

function clearUnlockedKeystoreMemory(): void {
  state.unlockedKeystore = null;
  state.unlockedPassphrase = '';
  state.unlockedPassphraseKey = null;
  state.keystoreExportText = '';
  state.lastSign = null;
  state.signError = null;
}

const keystoreAutoLock: KeystoreAutoLockController = createKeystoreAutoLock({
  win: window,
  doc: document,
  hasUnlocked: () =>
    state.unlockedKeystore !== null ||
    state.unlockedPassphraseKey !== null ||
    state.unlockedPassphrase.length > 0,
  isBusy: () => state.busy !== null || state.recoveryModalOpen,
  lock: () => {
    state.pendingPqActionResume = false;
    state.pendingPqInitMarketId = null;
    state.pendingPqReplaceAfterBackup = false;
    state.pqModalError = null;
    state.pqModalNotice = null;
    actionLockKeystore(settingsCtx());
  },
});

window.addEventListener('keydown', (event) => {
  if (state.recoveryModalOpen) {
    if (event.key === 'Escape') {
      event.preventDefault();
      // Keep Escape blocked while a restore/precheck is in flight; the
      // mandatory first-key backup gate cannot be dismissed with Escape.
      if (state.busy !== null || state.recoveryClosing) return;
      if (state.recoveryModalMode !== 'mandatory-backup') closeRecoveryModal();
      return;
    }
    if (event.key === 'Tab') {
      trapRecoveryFocus(event);
    }
    return;
  }
  if (state.pqModalOpen) {
    if (event.key === 'Escape') {
      if (state.busy !== null) {
        event.preventDefault();
        return;
      }
      event.preventDefault();
      closePqKeyModal();
      return;
    }
    if (event.key === 'Tab') {
      if (!event.defaultPrevented) trapPqKeyModalFocus(event);
    }
    return;
  }
  if (state.settingsOpen && event.key === 'Tab') {
    if (!event.defaultPrevented) trapSettingsFocus(event);
    return;
  }
  if (event.key !== 'Escape') return;
  if (state.settingsOpen) {
    closeSettings();
  } else if (state.chartOpenPopover !== null) {
    state.chartOpenPopover = null;
    render();
  } else if (state.pairDropdownOpen) {
    state.pairDropdownOpen = false;
    pendingFocusId = 'pairDropdownBtn';
    render();
  } else if (state.networkMenuOpen) {
    state.networkMenuOpen = false;
    pendingFocusId = 'bottomNetworkBtn';
    render();
  } else if (state.walletMenuOpen) {
    closeWalletMenu(true);
  } else if (state.terminalMoreOpen) {
    state.terminalMoreOpen = false;
    pendingFocusId = 'btn-terminal-more-actions';
    render();
  }
});

document.addEventListener('click', (event) => {
  const target = event.target instanceof Element ? event.target : null;
  const path = typeof event.composedPath === 'function' ? event.composedPath() : [];
  const pathIncludes = (selector: string): boolean =>
    path.some((node) => node instanceof Element && node.matches(selector)) ||
    (target !== null && target.closest(selector) !== null);
  let needsRender = false;
  if (state.chartOpenPopover !== null && !pathIncludes('.chart-dropdown-wrap')) {
    state.chartOpenPopover = null;
    needsRender = true;
  }
  if (state.pairDropdownOpen && !pathIncludes('.pair-dropdown-wrap')) {
    state.pairDropdownOpen = false;
    needsRender = true;
  }
  if (state.walletMenuOpen && !pathIncludes('#walletPopover') && !pathIncludes('#navWalletCta')) {
    state.walletMenuOpen = false;
    pendingFocusId = 'navWalletCta';
    needsRender = true;
  }
  if (
    state.networkMenuOpen &&
    !pathIncludes('#networkPopover') &&
    !pathIncludes('#bottomNetworkBtn')
  ) {
    state.networkMenuOpen = false;
    needsRender = true;
  }
  if (
    state.terminalMoreOpen &&
    !pathIncludes('#btn-terminal-more-actions') &&
    !pathIncludes('.secondary-actions')
  ) {
    state.terminalMoreOpen = false;
    needsRender = true;
  }
  if (needsRender) render();
});

window.addEventListener('hashchange', () => {
  syncRouteFromHash();
});

window.addEventListener(
  'resize',
  () => {
    redrawInlineIrmChart(tradeCtx());
    redrawExchangeChart(tradeCtx());
    redrawSwapChart(swapCtx());
  },
  { passive: true }
);

walletAdapter.setTonConnectUiLanguage('en');
subscribeWalletChanges();
if (state.mode === 'demo') {
  state.devModeUnlocked = true;
  if (!walletAdapter.address) connectDemoTestWallet();
}
normalizeActiveTradeAction();
render();
void reloadData();
void refreshLivePrices();
void restoreWalletSessionOnStartup();
const dataRefreshTimer = window.setInterval(() => {
  if (state.mode === 'demo') return;
  void refreshData();
}, 12_000);
const livePricesTimer = window.setInterval(() => {
  void refreshLivePrices();
}, 30_000);
window.addEventListener('pagehide', () => {
  clearInterval(dataRefreshTimer);
  clearInterval(livePricesTimer);
  clearPostSendRefreshTimers();
  clearPendingPosInitConfirmation();
  if (toastTimer !== null) {
    clearTimeout(toastTimer);
    toastTimer = null;
  }
  if (toastClearTimer !== null) {
    clearTimeout(toastClearTimer);
    toastClearTimer = null;
  }
  keystoreAutoLock.destroy();
  clearUnlockedKeystoreMemory();
  shaderHandle.destroy();
});
document.addEventListener('visibilitychange', () => {
  if (!document.hidden) {
    if (state.mode !== 'demo') void refreshData();
    void refreshLivePrices();
    if (state.route === 'trade' && document.getElementById('poolExchangeCanvas')) {
      redrawExchangeChart(tradeCtx());
    }
    if (state.route === 'swap' && document.getElementById('swapChartCanvas')) {
      redrawSwapChart(swapCtx());
    }
  }
});
