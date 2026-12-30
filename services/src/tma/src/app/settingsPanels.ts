/**
 * Settings drawer tab panels for the standalone Aegis Exchange App.
 *
 * Typed builders for the four Settings tabs:
 *   network   — API endpoint + indexer health
 *   pq        — local Tinta PQ Keystore v1 + WOTS+C slots/signature/dev
 *   oracle    — live oracle feed + limits + Basechain KYT screener
 *   migration — ProtocolRegistry V1 Sunset → V2 Active assistant
 */

import {
  AegisIndexerClient,
  IndexerApiError,
  formatHealthErrorSummary,
  getConfiguredApiBaseUrl,
  loadRegistryStatus,
  resolveDefaultNetworkMode,
  resolveHealthState,
  resolveMarketColDecimals,
  resolveMarketLoanDecimals,
  resolveTestnetApiBaseUrl,
  DEMO_ADDRESS,
  type HealthResponse,
  type IndexerClient,
  type MarketMetrics,
  type MarketTelemetry,
  type MarketsResponse,
  type OracleDualProof,
  type ProtocolRegistryResponse,
  type RegistryMarket,
  type UserAccountRecord,
  type UserPositionRecord,
} from '../apiClient';
import { newKeystorePasswordError } from '../passwordPolicy';
import {
  clearLivePricesCache,
  fetchLiveMarketPrices,
  type LiveMarketPricesSnapshot,
  type LivePriceHistoryResult,
  type WalletTokenBalances,
} from '../livePrices';
import {
  getKytDisclaimer,
  getKytDisplayStatus,
  runKytGatedAction,
  screenTransactionActors,
  type KytActorScreening,
} from '../kytClient';
import {
  assertMigrationDeadlineOpen,
  buildMigrationStep1ExitTx,
  buildMigrationStep2DepositTx,
  convertMigrationAssetsToShares,
  hasUpgradeAvailable,
  isMigrationDeadlineExpired,
  renderMigrationSection,
  selectUpgradeRegistryMarkets,
  selectV1MigrationPosition,
  verifyRegistryMarket,
  type MigrationDepositAsset,
  type MigrationExitAsset,
  type MigrationTxResult,
} from '../migrationPanel';
import { Address } from '@ton/core';
import {
  AEGIS_KEYSTORE_STORAGE_KEY,
  EncryptedKeystoreVault,
  KEYSTORE_STORAGE_KEY,
  decryptAegisPqKeystore,
  exportAegisPqKeystoreFromVaultLocked,
  exportAegisPqKeystoreJson,
  extractCommittedKeystoreFromError,
  generateAegisPqKeystore,
  hexToBytesStrict,
  importAegisPqKeystoreJson,
  importAegisPqPassphraseKey,
  KeystoreLockUnavailableError,
  makeFourSlotLeafState,
  reencryptAegisPqKeystore,
  reserveNextAegisPqKeystoreLeaf,
  resolveAvailableSigningSlot,
  sameAegisPqKeyIdentity,
  saveAegisPqKeystoreToVaultLocked,
  saveSelectedPqSlot,
  setAegisPqKeystoreBackupConfirmedLocked,
  signWithAegisPqKeystoreFromVault,
  StaleKeystoreError,
  withAegisKeystoreLock,
  verifyAegisPqSignature,
  FourSlotLeafTracker,
  AegisPqKeystoreVault,
  type AegisPqKeystoreV1,
  type PqPassphraseInput,
} from '../pqKeystore';
import { sanitizeAmountInput } from '../sanitize';
import {
  TX_ACTIONS,
  TX_ACTION_LABELS,
  computeAutoShareWithdrawMinAssetsOut,
  convertAssetsToShares,
  getTxMarketConfig,
  isPlaceholderAddress,
  isTonConnectChainMismatch,
  validateActionPreSign,
  type BuiltTransaction,
  type TxAction,
  type WotsSignatureInput,
} from '../txBuilder';
import {
  canonicalizeTonAddress,
  DEFAULT_TEST_WALLET_ADDRESS,
  toTonConnectRequest,
  validateTonAddress,
  type TonConnectRequest,
} from '../walletAdapter';
import { buildLocalTestAccountRecord, type LocalTestLedgerState } from './localLedger';
import {
  buildRecoveryModal,
  decodeRecoveryCode,
  encodeRecoveryCode,
  type RecoveryModalMode,
} from './recoveryModal';
import { el, button } from './dom';
import {
  displayPairLabel,
  displayTokenSymbol,
  parseIndexedUnits,
  shortAddr,
} from './format';
import type { SwapViewState } from './swapView';
import type { UiLang } from './i18n';
import {
  badge,
  clearOnchainMarketHistoryCache,
  copyButton,
  errorMessage,
  field,
  formatGuardAmount,
  formatGroupedInt,
  formatPairPrice,
  formatUnitsCompact,
  formatUsd,
  formatWad,
  localizeVaultStatus,
  localizedWasmStatus,
  makeAddPositionItem,
  parseDecimalUnits,
  parseShareString,
  positionHasDebt,
  progressBar,
  resolveGuardMarketPricesUsd,
  safeBigIntString,
  statusLine,
  textInput,
  validateOracleProofFreshness,
  type TradeViewContext,
} from './tradeView';
import {
  precheckRestoredKeystoreAgainstOnchain,
  reconcileKeystoreAcrossOnchainPositions,
  reconcileKeystoreForOnchainPosition,
} from './pqOnchainGate';

declare const __VITE_ENABLE_DEV_MODE__: string | undefined;

// appMain passes Vite's Boolean(import.meta.env?.DEV) || __VITE_ENABLE_DEV_MODE__
// through ctx.devModeAvailable; production builds default to false here.
function canUseDevMode(): boolean {
  return (
    typeof __VITE_ENABLE_DEV_MODE__ === 'string' &&
    __VITE_ENABLE_DEV_MODE__ === 'true'
  );
}

function isDevModeAllowed(ctx: SettingsPanelsContext): boolean {
  return typeof ctx.devModeAvailable === 'function'
    ? ctx.devModeAvailable()
    : canUseDevMode();
}

function tonConnectChainMismatchMessage(ctx: SettingsPanelsContext): string | null {
  const walletAdapter = {
    connectedChain: ctx.walletConnectedChain ? ctx.walletConnectedChain() : null,
  };
  const connectedChain = (walletAdapter as { connectedChain?: string | null }).connectedChain;
  const expectedChain = String(ctx.currentNetworkId());
  if (!connectedChain || connectedChain !== expectedChain) {
    return ctx.tr(
      'Кошелёк подключён к другой сети TON — переключите сеть в кошельке или в настройках',
      'Wallet is connected to a different TON network — switch networks in your wallet or settings'
    );
  }
  return null;
}

function migrationBuildChainMismatchMessage(ctx: SettingsPanelsContext): string | null {
  if (ctx.state.mode === 'demo') return null;
  const connectedChain = ctx.walletConnectedChain ? ctx.walletConnectedChain() : null;
  if (
    isTonConnectChainMismatch({
      connectedChain,
      expectedNetworkId: ctx.currentNetworkId(),
    })
  ) {
    return ctx.tr(
      'Кошелёк подключён к другой сети TON — переключите сеть в кошельке или в настройках',
      'Wallet is connected to a different TON network — switch networks in your wallet or settings'
    );
  }
  return null;
}

export type SettingsTab = 'network' | 'pq' | 'oracle' | 'migration';
export type VaultLeftTab = 'key' | 'backup';
export type VaultRightTab = 'devices' | 'signature' | 'dev';
export type SecurityOracleTab = 'feed' | 'limits';

export interface SignResultView {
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

export interface SettingsPanelState {
  lang: UiLang;
  mode: 'mainnet' | 'testnet' | 'demo';
  devModeUnlocked: boolean;
  demoSimulateUpgrade: boolean;
  healthState: 'loading' | 'ok' | 'degraded' | 'demo' | 'error';
  healthError: string | null;
  dataError: string | null;
  loading: boolean;
  livePrices: LiveMarketPricesSnapshot | null;
  livePriceHistory?: Record<string, LivePriceHistoryResult>;
  accountError: string | null;
  accountNotice?: string | null;
  walletBalances?: WalletTokenBalances | null;
  customUrl: string;
  client: IndexerClient;
  registry: ProtocolRegistryResponse | null;
  registryConfigured?: boolean | null;
  registryError: string | null;
  health: HealthResponse | null;
  unlockedKeystore: AegisPqKeystoreV1 | null;
  hasStoredKeystore: boolean;
  confirmOverwriteKeystore?: boolean;
  confirmOverwriteImport?: boolean;
  ksStatus: string;
  ksStatusKind: 'info' | 'ok' | 'error';
  busy: string | null;
  wasmStatus: string;
  wasmReady: boolean;
  vaultLeftTab: VaultLeftTab;
  vaultRightTab: VaultRightTab;
  selectedSlot: number;
  lastSign: SignResultView | null;
  signError: string | null;
  buildError: string | null;
  built: BuiltTransaction | null;
  keystoreExportText: string;
  keystoreImportText: string;
  securityOracleTab: SecurityOracleTab;
  kytScreening: KytActorScreening | null;
  kytWidgetResult: KytActorScreening | null;
  kytError: string | null;
  kytCheckInput: string;
  kytCheckNotice: string | null;
  kytCheckError: string | null;
  migrationMarketId: number | null;
  migrationStep1Asset: MigrationExitAsset;
  migrationStep1Amount: string;
  migrationStep2Asset: MigrationDepositAsset;
  migrationStep2Amount: string;
  migrationStep1: MigrationTxResult | null;
  migrationStep2: MigrationTxResult | null;
  migrationStep1Sent?: boolean;
  migrationStep2Sent?: boolean;
  migrationError: string | null;
  recipientInput: string;
  userPositionAddressInput: string;
  userJettonWalletAddressInput: string;
  unlockedPassphrase: string;
  unlockedPassphraseKey?: CryptoKey | null;
  vaultPassword?: string;
  marketsResp: MarketsResponse | null;
  walletNotice: string | null;
  inlinePqPrompt: boolean;
  account: UserAccountRecord | null;
  selectedMarketId: number;
  swap?: SwapViewState;
  localLedger?: LocalTestLedgerState;
  lastTxSent?: boolean;
  localTestApplied?: boolean;
  recoveryModalOpen?: boolean;
  recoveryModalMode?: RecoveryModalMode;
  recoverySavedMethod?: 'none' | 'file' | 'code';
  recoveryConfirmed?: boolean;
  recoveryCodeRevealed?: boolean;
  recoveryRestoreInput?: string;
  recoveryRestoreError?: string | null;
  recoveryKeystoreJson?: string | null;
  pqModalOpen?: boolean;
}

export interface PqSessionAdoptionState {
  unlockedKeystore: AegisPqKeystoreV1 | null;
  unlockedPassphrase: string;
  unlockedPassphraseKey?: CryptoKey | null;
  ksStatus: string;
  ksStatusKind: 'info' | 'ok' | 'error';
  vaultPassword?: string;
}

/**
 * Sticky cross-tab key-identity lock for every vault-adoption path.
 * A locked session is never re-hydrated from storage; an unlocked session whose
 * vault copy was replaced by a different key is locked immediately; a matching
 * unlocked session adopts the latest encrypted counters.
 */
export function adoptVaultKeystoreIfSessionMatches(
  state: PqSessionAdoptionState,
  latest: AegisPqKeystoreV1,
  syncLeafTracker: (ks: AegisPqKeystoreV1) => void
): AegisPqKeystoreV1 | null {
  if (
    !state.unlockedKeystore ||
    (!state.unlockedPassphraseKey && !state.unlockedPassphrase)
  ) {
    return null;
  }
  if (!sameAegisPqKeyIdentity(state.unlockedKeystore.public, latest.public)) {
    state.unlockedKeystore = null;
    state.unlockedPassphrase = '';
    state.unlockedPassphraseKey = null;
    if (typeof state.vaultPassword === 'string') state.vaultPassword = '';
    state.ksStatus =
      'Keystore in browser storage was replaced in another tab; session locked — enter the new key password to unlock.';
    state.ksStatusKind = 'error';
    return null;
  }
  state.unlockedKeystore = latest;
  syncLeafTracker(latest);
  return latest;
}

export interface SettingsPanelsContext {
  state: SettingsPanelState;
  t(key: string): string;
  tr(ru: string, en: string): string;
  rerender(): void;
  copyText(text: string): Promise<boolean>;
  showToast(message: string): void;
  keystoreVault: AegisPqKeystoreVault | null;
  syncLeafTrackerFromKeystore(ks: AegisPqKeystoreV1): void;
  setLeafTrackerBroken(message: string | null): void;
  reconcileKeystoreFromVault(): AegisPqKeystoreV1 | null;
  applyCustomUrl(): void;
  onKeystoreCreated?(keystoreJson: string): void;
  createEncryptedKeystore(password: string): Promise<void>;
  unlockKeystore(password: string): Promise<void>;
  exportKeystore(password: string): Promise<void>;
  importKeystore(password: string): Promise<void>;
  lockKeystore(): void;
  reserveDeviceLeaf(slot: number): Promise<void>;
  handleLoadWasmDev(): Promise<void>;
  handleKytWidgetCheck(): Promise<void>;
  handleKytRefresh(): Promise<void>;
  refreshKytScreening(): Promise<KytActorScreening | null>;
  handleBuildMigrationStep1(): Promise<void>;
  handleBuildMigrationStep2(): Promise<void>;
  handleMigrationTonConnectSend(step: 'step1' | 'step2'): Promise<void>;
  handleSelectMigrationMarket(marketId: number): void;
  onSelectSlot(slot: number): void;
  actionDisplayLabel(action: TxAction): string;
  currentMarket(): MarketTelemetry | null;
  currentMetrics(market: MarketTelemetry): MarketMetrics;
  sortedMarkets(): MarketTelemetry[];
  leafTracker: FourSlotLeafTracker;
  leafTrackerBroken: string | null;
  tonConnectReady: boolean;
  currentNetworkId(): number;
  nextOpId(): bigint;
  fetchAccount(): Promise<void>;
  localTestAccountFor?(address: string): UserAccountRecord | null;
  runKytScreenedAction<T>(
    actorAddresses: Array<string | null | undefined>,
    actionLabel: string,
    action: () => Promise<T> | T
  ): Promise<{ allowed: boolean; result?: T; error?: string }>;
  fetchOracleProofIfNeeded(
    marketId: number,
    action: TxAction,
    hasDebt: boolean
  ): Promise<{ proof: OracleDualProof | null; error: string | null }>;
  walletAddressRaw(): string | null;
  walletMode: 'watch' | 'tonconnect' | null;
  walletSendTransaction: ((tx: TonConnectRequest) => Promise<{ boc?: string } | void>) | null;
  walletConnectedChain?(): string | null;
  walletGeneration?(): number;
  resolveTonConnectDestination(built: BuiltTransaction): { address: Address | null; error: string | null };
  selectNetworkMode?(mode: 'mainnet' | 'testnet' | 'demo'): void;
  setDevModeUnlocked?(unlocked: boolean): void;
  devModeAvailable?(): boolean;
  connectDemoWallet?(): void;
  disconnectDemoWallet?(): void;
  resetTestBalances?(): void;
  refreshNetworkData?(): void;
}

function readPasswordAndRun(
  passwordInput: HTMLInputElement,
  action: (pw: string) => Promise<void> | void
): () => void {
  return () => {
    const pw = passwordInput.value;
    passwordInput.value = '';
    void Promise.resolve(action(pw));
  };
}

function localizeActionLabelText(ctx: SettingsPanelsContext, text: string): string {
  for (const action of TX_ACTIONS) {
    if (TX_ACTION_LABELS[action] === text) return ctx.actionDisplayLabel(action);
  }
  return text;
}

// ---------------------------------------------------------------------------
// Network
// ---------------------------------------------------------------------------

function isLocalDevBrowserHost(): boolean {
  if (typeof window === 'undefined') return false;
  try {
    const host = (window.location?.hostname ?? '').toLowerCase();
    return host === 'localhost' || host === '127.0.0.1' || host === '[::1]' || host === '::1';
  } catch {
    return false;
  }
}

let settingsVersionClickCount = 0;
let settingsVersionClickTimer: ReturnType<typeof setTimeout> | null = null;

function buildNetworkSettingsCard(ctx: SettingsPanelsContext): HTMLElement {
  const { state, t, tr } = ctx;
  const devModeAllowed = isDevModeAllowed(ctx);
  const card = el('article', 'glass-card panel-card network-card');
  card.id = 'network-settings-card';
  const head = el('div', 'card-head');
  const titleWrap = el('div');
  titleWrap.append(el('h2', 'card-title display', t('net_title')));
  const effectiveDemoMode = devModeAllowed && state.mode === 'demo';
  const connected =
    state.healthState === 'ok' ||
    state.healthState === 'degraded' ||
    (devModeAllowed && state.healthState === 'demo') ||
    effectiveDemoMode;
  const statusLabel =
    state.healthState === 'loading'
      ? tr('Подключение…', 'Connecting…')
      : effectiveDemoMode
        ? tr('Демо (локально)', 'Demo (local)')
        : connected
          ? tr('Подключено', 'Connected')
          : tr('API недоступен', 'API unavailable');
  const statusKind: 'ok' | 'danger' | 'neutral' =
    state.healthState === 'loading' ? 'neutral' : connected ? 'ok' : 'danger';
  const statusBadge = badge(statusLabel, statusKind);
  statusBadge.id = 'network-status-badge';
  head.append(titleWrap, statusBadge);
  card.append(head);

  // 3 clean network modes: Mainnet | Testnet (+ Demo (local) only in dev mode).
  const modeRow = el('div', 'seg-tabs network-mode-tabs');
  modeRow.setAttribute('role', 'tablist');
  modeRow.setAttribute('aria-label', tr('Режим сети', 'Network mode'));
  const modeDefs: Array<['mainnet' | 'testnet' | 'demo', string]> = [
    ['mainnet', 'Mainnet'],
    ['testnet', 'Testnet'],
  ];
  if (devModeAllowed && state.devModeUnlocked) {
    modeDefs.push(['demo', tr('Демо (локально)', 'Demo (local)')]);
  }
  for (const [modeValue, label] of modeDefs) {
    const active = state.mode === modeValue;
    const pill = button(
      label,
      `seg-tab network-mode-pill${active ? ' active' : ''}`,
      `network-mode-${modeValue}`
    );
    pill.setAttribute('role', 'tab');
    pill.setAttribute('aria-selected', active ? 'true' : 'false');
    pill.addEventListener('click', () => {
      if (state.mode === modeValue) return;
      ctx.selectNetworkMode?.(modeValue);
    });
    modeRow.append(pill);
  }
  card.append(field(tr('Сеть', 'Network'), modeRow));

  const endpointText =
    state.client.baseUrl ??
    (effectiveDemoMode
      ? tr('Демо-индексер (локально, без сети)', 'Demo indexer (local, offline)')
      : '—');
  const endpointLine = el('div', 'small muted mono', `${tr('API URL:', 'API URL:')} ${endpointText}`);
  endpointLine.id = 'network-endpoint-url';
  endpointLine.title = endpointText;
  card.append(endpointLine);

  const compactStatus = el(
    'div',
    'small muted',
    state.loading
      ? tr('Загрузка данных индексера…', 'Loading indexer data…')
      : connected
        ? tr('Соединение с индексером активно.', 'Indexer connection is live.')
        : tr('Нет ответа от индексера — проверьте сеть или URL.', 'No indexer response — check the network or URL.')
  );
  compactStatus.id = 'network-status-line';
  card.append(compactStatus);

  if (state.dataError) {
    card.append(statusLine(`${tr('Индексер:', 'Indexer:')} ${state.dataError}`, 'error'));
  } else if (state.healthError) {
    card.append(statusLine(`${tr('Здоровье:', 'Health:')} ${state.healthError}`, 'error'));
  }

  const refreshBtn = button(
    tr('Обновить данные', 'Refresh data'),
    'btn-glass sm',
    'network-refresh-btn'
  );
  refreshBtn.disabled = state.loading || state.busy !== null;
  refreshBtn.addEventListener('click', () => ctx.refreshNetworkData?.());
  const statusActions = el('div', 'row wrap');
  statusActions.append(refreshBtn);
  card.append(statusActions);

  // Developer mode: 1-click toggle on loopback hosts, or 5 clicks on the
  // subtle version label anywhere (also unlocked by ?dev=1).
  const localHost = isLocalDevBrowserHost();
  if (devModeAllowed && (localHost || state.devModeUnlocked)) {
    const devRow = el('label', 'checkbox-row');
    const devBox = el('input');
    devBox.type = 'checkbox';
    devBox.id = 'dev-mode-toggle';
    devBox.checked = state.devModeUnlocked;
    devBox.addEventListener('change', () => {
      ctx.setDevModeUnlocked?.(devBox.checked);
    });
    devRow.append(
      devBox,
      el('span', 'small muted', tr('Режим разработчика', 'Developer mode'))
    );
    card.append(devRow);
  }

  if (devModeAllowed && state.devModeUnlocked) {
    const customInput = textInput(
      'security-custom-url-input',
      state.customUrl || endpointText,
      endpointText,
      'field-input mono'
    );
    customInput.autocomplete = 'off';
    customInput.addEventListener('input', () => {
      state.customUrl = customInput.value;
    });
    customInput.addEventListener('keydown', (event) => {
      if (event.key === 'Enter') {
        event.preventDefault();
        state.customUrl = customInput.value;
        ctx.applyCustomUrl();
      }
    });
    const applyBtn = button(t('apply'), 'btn-glass sm', 'btn-security-apply-custom-url');
    applyBtn.addEventListener('click', () => {
      state.customUrl = customInput.value;
      ctx.applyCustomUrl();
    });
    const urlRow = el('div', 'nav-custom-row');
    urlRow.append(customInput, applyBtn);
    card.append(
      field(
        t('sec_custom_url'),
        urlRow,
        tr('URL локального или удалённого индексера', 'Local or remote indexer URL'),
        true
      )
    );

    if (state.mode === 'demo') {
      const demoRow = el('div', 'row wrap');
      const testWalletBtn = button(
        tr('Тестовый кошелёк', 'Test wallet'),
        'btn-glass sm',
        'btn-connect-test-wallet'
      );
      testWalletBtn.addEventListener('click', () => ctx.connectDemoWallet?.());
      const resetBtn = button(
        tr('Сбросить тест-балансы', 'Reset test balances'),
        'btn-glass sm',
        'btn-reset-test-balances'
      );
      resetBtn.addEventListener('click', () => ctx.resetTestBalances?.());
      demoRow.append(testWalletBtn, resetBtn);
      card.append(
        field(
          tr('Демо-песочница', 'Demo sandbox'),
          demoRow,
          tr(
            'Локальные числа: 5 000 GRAM · 10 000 USDT · 1 500 tsTON',
            'Local numbers: 5,000 GRAM · 10,000 USDT · 1,500 tsTON'
          )
        )
      );
    }
  }

  const versionLabel = el('div', 'micro-label muted version-label', 'TINTA APP · v1.0');
  versionLabel.id = 'settingsVersionLabel';
  if (devModeAllowed) {
    versionLabel.title = tr(
      'Нажмите 5 раз для режима разработчика',
      'Click 5 times for developer mode'
    );
    versionLabel.addEventListener('click', () => {
      settingsVersionClickCount += 1;
      if (settingsVersionClickTimer !== null) clearTimeout(settingsVersionClickTimer);
      if (settingsVersionClickCount >= 5) {
        settingsVersionClickCount = 0;
        if (!state.devModeUnlocked) {
          ctx.setDevModeUnlocked?.(true);
          ctx.showToast(tr('Режим разработчика включён', 'Developer mode enabled'));
        }
        return;
      }
      settingsVersionClickTimer = setTimeout(() => {
        settingsVersionClickCount = 0;
        settingsVersionClickTimer = null;
      }, 2500);
    });
  }
  card.append(versionLabel);
  return card;
}

// ---------------------------------------------------------------------------
// PQ key
// ---------------------------------------------------------------------------

function buildKeyTabContent(ctx: SettingsPanelsContext): HTMLElement[] {
  const { state, t } = ctx;
  const parts: HTMLElement[] = [];
  const unlocked = state.unlockedKeystore;
  if (unlocked) {
    const badgeRow = el('div', 'badge-row');
    badgeRow.append(badge(t('vault_status_unlocked'), 'ok'));
    parts.push(badgeRow);
    parts.push(el('div', 'micro-label', t('root_label')));
    parts.push(el('div', 'code-block mono', `0x${unlocked.public.root_hex}`));
    const rootRow = el('div', 'row wrap');
    rootRow.append(copyButton(ctx, t('copy'), () => `0x${unlocked.public.root_hex}`, 'btn-copy-root'));
    parts.push(rootRow);
    parts.push(
      el(
        'div',
        'small muted mono',
        `${t('fingerprint_label')} 0x${unlocked.public.fingerprint_sha256}`
      )
    );
    const vaultActions = el('div', 'keystore-actions');
    const lockBtn = button(t('fig02_lock'), 'btn-glass', 'btn-keystore-lock');
    lockBtn.disabled = state.busy !== null;
    lockBtn.addEventListener('click', () => ctx.lockKeystore());
    vaultActions.append(lockBtn);
    parts.push(vaultActions);
    return parts;
  }

  parts.push(
    el(
      'div',
      'page-sub',
      state.hasStoredKeystore ? t('fig02_locked_hint') : t('fig02_no_keystore_title')
    )
  );
  const passwordInput = el('input', 'field-input');
  passwordInput.id = 'keystore-password';
  passwordInput.type = 'password';
  passwordInput.autocomplete = 'off';
  passwordInput.placeholder = t('fig02_password_ph');
  passwordInput.setAttribute('aria-label', t('vault_password_label'));
  parts.push(field(t('vault_password_label'), passwordInput));

  const vaultActions = el('div', 'keystore-actions');
  if (state.hasStoredKeystore) {
    const btnUnlock = button(t('fig02_unlock'), 'btn-ceramic', 'btn-keystore-unlock');
    btnUnlock.disabled = state.busy !== null;
    btnUnlock.addEventListener(
      'click',
      readPasswordAndRun(passwordInput, (pw) => ctx.unlockKeystore(pw))
    );
    vaultActions.append(btnUnlock);
    if (state.confirmOverwriteKeystore === true) {
      const warning = el(
        'div',
        'status-line error keystore-overwrite-warning',
        ctx.tr(
          'В локальном хранилище уже есть PQ-keystore. Создание нового перезапишет его, сбросит выделение WOTS-листьев и может заблокировать активные позиции — сначала убедитесь, что резервная копия сохранена.',
          'A stored PQ keystore already exists. Creating a new one overwrites it, resets WOTS leaf allocation and may lock out active positions — make sure you have a backup first.'
        )
      );
      warning.id = 'keystore-overwrite-warning';
      const confirmBtn = button(
        ctx.tr('Подтвердить перезапись', 'Confirm overwrite'),
        'btn-glass sm danger',
        'btn-keystore-create-confirm'
      );
      confirmBtn.disabled = state.busy !== null;
      confirmBtn.addEventListener(
        'click',
        readPasswordAndRun(passwordInput, (pw) => {
          void ctx.createEncryptedKeystore(pw);
        })
      );
      const cancelBtn = button(
        ctx.tr('Отмена', 'Cancel'),
        'btn ghost sm',
        'btn-keystore-create-cancel'
      );
      cancelBtn.disabled = state.busy !== null;
      cancelBtn.addEventListener('click', () => {
        state.confirmOverwriteKeystore = false;
        ctx.rerender();
      });
      vaultActions.append(warning, confirmBtn, cancelBtn);
    } else {
      const btnCreate = button(t('fig02_create_again'), 'text-toggle', 'btn-keystore-create');
      btnCreate.disabled = state.busy !== null;
      btnCreate.addEventListener('click', () => {
        state.confirmOverwriteKeystore = true;
        state.ksStatus = ctx.tr(
          'Подтвердите перезапись существующего PQ-keystore.',
          'Confirm overwriting the existing PQ keystore.'
        );
        state.ksStatusKind = 'info';
        ctx.rerender();
      });
      vaultActions.append(btnCreate);
    }
  } else {
    const btnCreate = button(t('fig02_create'), 'btn-ceramic', 'btn-keystore-create');
    btnCreate.disabled = state.busy !== null;
    btnCreate.addEventListener(
      'click',
      readPasswordAndRun(passwordInput, (pw) => ctx.createEncryptedKeystore(pw))
    );
    vaultActions.append(btnCreate);
  }
  parts.push(vaultActions);
  return parts;
}

function buildBackupTabContent(ctx: SettingsPanelsContext): HTMLElement[] {
  const { state, t } = ctx;
  const parts: HTMLElement[] = [];
  parts.push(el('div', 'small muted', t('fig02_backup_hint')));

  const passwordInput = el('input', 'field-input');
  passwordInput.id = 'keystore-password-backup';
  passwordInput.type = 'password';
  passwordInput.autocomplete = 'off';
  passwordInput.placeholder = t('fig02_backup_password_ph');
  passwordInput.setAttribute('aria-label', t('fig02_backup_password_ph'));
  parts.push(field(t('vault_password_label'), passwordInput));

  const exportRow = el('div', 'row wrap');
  const btnExport = button(t('fig02_backup_export'), 'btn-glass sm', 'btn-keystore-export');
  btnExport.disabled = state.busy !== null;
  btnExport.addEventListener(
    'click',
    readPasswordAndRun(passwordInput, (pw) => ctx.exportKeystore(pw))
  );
  exportRow.append(btnExport);
  if (state.keystoreExportText) {
    exportRow.append(
      copyButton(ctx, t('copy'), () => state.keystoreExportText, 'btn-copy-export-json')
    );
  }
  parts.push(exportRow);

  const exportArea = el('textarea', 'textarea');
  exportArea.id = 'keystore-export-json';
  exportArea.readOnly = true;
  exportArea.rows = 4;
  exportArea.value = state.keystoreExportText;
  exportArea.placeholder = t('fig02_export_ph');
  parts.push(exportArea);

  const importArea = el('textarea', 'textarea');
  importArea.id = 'keystore-import-json';
  importArea.rows = 4;
  importArea.value = state.keystoreImportText;
  importArea.placeholder = t('fig02_import_ph');
  importArea.addEventListener('input', () => {
    state.keystoreImportText = importArea.value.slice(0, 32768);
  });
  parts.push(importArea);

  const importRow = el('div', 'row wrap');
  if (state.hasStoredKeystore && state.confirmOverwriteImport === true) {
    const warning = el(
      'div',
      'status-line error keystore-overwrite-warning',
      ctx.tr(
        'В локальном хранилище уже есть PQ-keystore. Импорт перезапишет его, сбросит выделение WOTS-листьев и может заблокировать активные позиции — сначала убедитесь, что резервная копия сохранена.',
        'A stored PQ keystore already exists. Importing will overwrite it, reset WOTS leaf allocation and may lock out active positions — make sure you have a backup first.'
      )
    );
    warning.id = 'keystore-overwrite-import-warning';
    const confirmBtn = button(
      ctx.tr('Подтвердить перезапись', 'Confirm overwrite'),
      'btn-glass sm danger',
      'btn-keystore-import-confirm'
    );
    confirmBtn.disabled = state.busy !== null;
    confirmBtn.addEventListener(
      'click',
      readPasswordAndRun(passwordInput, (pw) => {
        void ctx.importKeystore(pw);
      })
    );
    const cancelBtn = button(
      ctx.tr('Отмена', 'Cancel'),
      'btn ghost sm',
      'btn-keystore-import-cancel'
    );
    cancelBtn.disabled = state.busy !== null;
    cancelBtn.addEventListener('click', () => {
      state.confirmOverwriteImport = false;
      ctx.rerender();
    });
    importRow.append(warning, confirmBtn, cancelBtn);
  } else {
    const btnImport = button(t('fig02_backup_import'), 'btn-glass sm', 'btn-keystore-import');
    btnImport.disabled = state.busy !== null;
    btnImport.addEventListener('click', () => {
      if (state.hasStoredKeystore) {
        state.confirmOverwriteImport = true;
        state.ksStatus = ctx.tr(
          'Подтвердите перезапись существующего PQ-keystore импортом.',
          'Confirm overwriting the existing PQ keystore with the imported backup.'
        );
        state.ksStatusKind = 'info';
        ctx.rerender();
        return;
      }
      readPasswordAndRun(passwordInput, (pw) => ctx.importKeystore(pw))();
    });
    importRow.append(btnImport);
  }
  parts.push(importRow);
  return parts;
}

function buildKeystoreCard(ctx: SettingsPanelsContext): HTMLElement {
  const { state, t } = ctx;
  const card = el('article', 'glass-card panel-card keystore-card');
  card.id = 'pq-keystore-card';

  const head = el('div', 'card-head');
  const titleWrap = el('div');
  titleWrap.append(
    el('div', 'micro-label', 'Tinta PQ Keystore v1'),
    el('h2', 'card-title display', t('keys_local_title'))
  );
  head.append(
    titleWrap,
    state.unlockedKeystore
      ? badge(t('vault_status_unlocked'), 'ok')
      : badge(
          state.hasStoredKeystore ? t('vault_status_locked') : t('vault_status_none'),
          'neutral'
        )
  );
  card.append(head);

  const tabs = el('div', 'seg-tabs');
  const tabKey = button(
    t('keys_tab_key'),
    `seg-tab${state.vaultLeftTab === 'key' ? ' active' : ''}`,
    'keys-tab-key'
  );
  tabKey.addEventListener('click', () => {
    state.vaultLeftTab = 'key';
    ctx.rerender();
  });
  const tabBackup = button(
    t('keys_tab_backup'),
    `seg-tab${state.vaultLeftTab === 'backup' ? ' active' : ''}`,
    'keys-tab-backup'
  );
  tabBackup.addEventListener('click', () => {
    state.vaultLeftTab = 'backup';
    ctx.rerender();
  });
  tabs.append(tabKey, tabBackup);
  card.append(tabs);

  const body = el('div', 'stack');
  body.append(...(state.vaultLeftTab === 'key' ? buildKeyTabContent(ctx) : buildBackupTabContent(ctx)));
  card.append(body);

  card.append(
    statusLine(
      localizeVaultStatus(state.lang, state.ksStatus),
      state.ksStatusKind === 'ok' ? 'ok' : state.ksStatusKind === 'error' ? 'error' : 'plain'
    )
  );
  if (state.busy) card.append(el('div', 'status-line', localizeVaultStatus(state.lang, state.busy)));
  card.append(
    el(
      'div',
      'small muted wasm-status',
      `${t('wasm_label')}: ${localizedWasmStatus(state.lang, state.wasmStatus)}`
    )
  );
  if (ctx.leafTrackerBroken) {
    card.append(
      statusLine(
        localizeVaultStatus(state.lang, `Leaf tracker fail-closed: ${ctx.leafTrackerBroken}`),
        'error'
      )
    );
  }
  return card;
}

function buildDevicesTab(ctx: SettingsPanelsContext): HTMLElement[] {
  const { state, t, tr } = ctx;
  const parts: HTMLElement[] = [];
  const cap = ctx.leafTracker.slotCapacity;
  const list = el('div', 'device-list');
  const rotatingSlots: number[] = [];
  for (let slot = 0; slot < 4; slot++) {
    const remaining = ctx.leafTracker.remaining(slot);
    const nextLeaf = ctx.leafTracker.getNextLeafIndex(slot);
    const nextOffset = ctx.leafTracker.getNextOffset(slot);
    const exhausted = remaining <= 0;
    const rotationNeeded = !exhausted && remaining * 10 <= cap;
    if (rotationNeeded || exhausted) rotatingSlots.push(slot);
    const active = state.selectedSlot === slot;
    const row = el('div', `device-row${active ? ' active' : ''}`);
    row.setAttribute('role', 'button');
    row.tabIndex = 0;
    row.dataset.slot = String(slot);
    const head = el('div', 'device-head');
    head.append(
      el('strong', undefined, `${t('device_n')} ${slot + 1}`),
      el('span', 'mono', `${formatGroupedInt(remaining)} / ${formatGroupedInt(cap)}`)
    );
    const meta = el(
      'div',
      'device-meta',
      `${t('device_slot')} ${slot} · ${t('device_next_leaf')} #${nextLeaf} · ${nextOffset}/${cap}`
    );
    row.append(
      head,
      meta,
      progressBar(remaining, cap, exhausted ? 'danger' : rotationNeeded ? 'warn' : 'white-fill')
    );
    row.title = tr(
      `Слот ${slot}: использовано ${nextOffset}/${cap} · следующий лист #${nextLeaf} · осталось ${remaining}`,
      `Slot ${slot}: consumed ${nextOffset}/${cap} · next leaf #${nextLeaf} · remaining ${remaining}`
    );
    const selectSlot = (): void => {
      if (state.selectedSlot === slot) return;
      ctx.onSelectSlot(slot);
    };
    row.addEventListener('click', selectSlot);
    row.addEventListener('keydown', (event) => {
      if (event.key === 'Enter' || event.key === ' ') {
        event.preventDefault();
        selectSlot();
      }
    });
    list.append(row);
  }
  parts.push(list);
  if (rotatingSlots.length > 0) {
    parts.push(
      el(
        'div',
        'banner',
        `${t('fig02_rotation')} ${rotatingSlots.join(', ')} ${t('fig02_rotation_tail')}`
      )
    );
  }
  return parts;
}

function buildSignatureTab(ctx: SettingsPanelsContext): HTMLElement[] {
  const { state, t, tr } = ctx;
  const parts: HTMLElement[] = [];
  if (state.signError) parts.push(statusLine(state.signError, 'error'));
  const sig = state.lastSign;
  if (!sig) {
    if (!state.signError) parts.push(el('div', 'hint', t('fig02_no_sign')));
    return parts;
  }
  const badges = el('div', 'badge-row');
  badges.append(
    badge(sig.verified ? t('sig_verified') : t('sig_unverified'), sig.verified ? 'ok' : 'danger'),
    badge(`${localizeActionLabelText(ctx, sig.actionLabel)} · ${sig.marketName}`, 'accent'),
    badge(`opId ${sig.opId.toString()}`, 'neutral')
  );
  parts.push(badges);

  const metrics = el('div', 'sim-grid');
  const addMetric = (label: string, value: string): void => {
    const cell = el('div', 'sim-card');
    cell.append(el('span', 'micro-label', label), el('strong', undefined, value));
    metrics.append(cell);
  };
  addMetric(
    t('sig_leaf'),
    `${sig.leafIdx} (${tr('слот', 'slot')} ${sig.slot}, ${tr('смещение', 'offset')} ${sig.slotOffset})`
  );
  addMetric(t('sig_counter'), String(sig.counter));
  addMetric(
    t('sig_latency'),
    tr(
      `${sig.latencyMs.toFixed(1)} мс (подпись ${sig.signMs.toFixed(1)} мс + проверка ${sig.verifyMs.toFixed(1)} мс)`,
      `${sig.latencyMs.toFixed(1)} ms (sign ${sig.signMs.toFixed(1)} ms + verify ${sig.verifyMs.toFixed(1)} ms)`
    )
  );
  addMetric(t('sig_len'), `${sig.signatureLength} ${tr('байт', 'bytes')}`);
  parts.push(metrics);

  const msgRow = el('div', 'output-label-row');
  msgRow.append(
    el('span', 'output-label', t('sig_msg_hash')),
    copyButton(ctx, t('copy'), () => sig.msgHashHex)
  );
  const msgBlock = el('div', 'code-block mono', sig.msgHashHex);
  msgBlock.id = 'sign-msg-hash';
  parts.push(msgRow, msgBlock);

  const payloadRow = el('div', 'output-label-row');
  payloadRow.append(
    el('span', 'output-label', t('sig_payload_hash')),
    copyButton(ctx, t('copy'), () => sig.payloadHashHex)
  );
  parts.push(payloadRow, el('div', 'code-block mono', sig.payloadHashHex));

  const sigRow = el('div', 'output-label-row');
  sigRow.append(
    el('span', 'output-label', t('sig_preview')),
    copyButton(ctx, t('copy_sig_full'), () => sig.signatureHex)
  );
  const sigBlock = el('div', 'code-block mono', sig.signaturePreview);
  sigBlock.id = 'sign-signature-preview';
  parts.push(sigRow, sigBlock);

  const bocRow = el('div', 'row wrap');
  bocRow.append(
    copyButton(ctx, t('copy_boc_hex'), () => sig.bocHex),
    copyButton(ctx, t('copy_boc_b64'), () => sig.bocBase64)
  );
  parts.push(bocRow);
  return parts;
}

function buildDevTab(ctx: SettingsPanelsContext): HTMLElement[] {
  const { state, t, tr } = ctx;
  const parts: HTMLElement[] = [];
  parts.push(el('div', 'micro-label', t('dev_public')));
  if (state.unlockedKeystore) {
    const ks = state.unlockedKeystore;
    const breakdown = el('div', 'breakdown');
    const addRow = (label: string, value: string): void => {
      const row = el('div', 'breakdown-row');
      row.append(el('span', 'k', label), el('span', 'v mono', value));
      breakdown.append(row);
    };
    addRow(t('root_label'), `0x${ks.public.root_hex}`);
    addRow(t('fingerprint_label'), `0x${ks.public.fingerprint_sha256}`);
    addRow(tr('Схема / высота', 'Scheme / Height'), `${ks.public.scheme} · H=${ks.public.height}`);
    addRow(tr('Битовая карта слотов (слот 0)', 'Slot bitmap (slot 0)'), ks.public.slots[0]?.bitmap ?? '—');
    parts.push(breakdown);
  } else {
    parts.push(el('div', 'hint', t('fig02_no_keystore')));
  }

  parts.push(el('div', 'micro-label', t('slot_manual')));
  const reserveRow = el('div', 'row wrap');
  const slotButtonIds = ['btn-leaf-slot-0', 'btn-leaf-slot-1', 'btn-leaf-slot-2', 'btn-leaf-slot-3'];
  for (let slot = 0; slot < 4; slot++) {
    const nextOffset = ctx.leafTracker.getNextOffset(slot);
    const nextLeaf = ctx.leafTracker.getNextLeafIndex(slot);
    const btn = button(
      `${t('fig02_reserve')} · ${t('device_n')} ${slot + 1}`,
      'btn ghost sm',
      slotButtonIds[slot]
    );
    btn.disabled = ctx.leafTrackerBroken !== null || state.busy !== null;
    btn.title = tr(
      `Слот ${slot}: ${nextOffset}/${ctx.leafTracker.slotCapacity} · следующий лист #${nextLeaf}`,
      `Slot ${slot}: ${nextOffset}/${ctx.leafTracker.slotCapacity} · next leaf #${nextLeaf}`
    );
    btn.addEventListener('click', () => {
      void ctx.reserveDeviceLeaf(slot);
    });
    reserveRow.append(btn);
  }
  parts.push(reserveRow);

  parts.push(el('div', 'micro-label', t('dev_raw_copy')));
  const rawRow = el('div', 'row wrap');
  if (state.lastSign) {
    rawRow.append(
      copyButton(ctx, tr('Копировать msg_hash', 'Copy msg_hash'), () => state.lastSign?.msgHashHex ?? ''),
      copyButton(ctx, tr('Копировать payload_hash', 'Copy payload_hash'), () => state.lastSign?.payloadHashHex ?? ''),
      copyButton(ctx, tr('Копировать подпись', 'Copy signature'), () => state.lastSign?.signatureHex ?? ''),
      copyButton(ctx, tr('Копировать подписанный BOC hex', 'Copy signed BOC hex'), () => state.lastSign?.bocHex ?? ''),
      copyButton(
        ctx,
        tr('Копировать подписанный BOC base64', 'Copy signed BOC base64'),
        () => state.lastSign?.bocBase64 ?? ''
      )
    );
  } else if (state.built) {
    rawRow.append(
      copyButton(ctx, tr('Копировать хеш payload', 'Copy payload hash'), () => state.built?.payloadHashHex ?? ''),
      copyButton(ctx, tr('Копировать BOC hex', 'Copy BOC hex'), () => state.built?.bocHex ?? ''),
      copyButton(ctx, tr('Копировать BOC base64', 'Copy BOC base64'), () => state.built?.bocBase64 ?? '')
    );
  } else {
    parts.push(el('div', 'hint', t('dev_no_raw')));
  }
  if (rawRow.childElementCount > 0) parts.push(rawRow);

  parts.push(el('div', 'micro-label', t('dev_wasm_status')));
  const wasmRow = el('div', 'row wrap');
  wasmRow.append(
    el('span', 'status-line', `${t('wasm_label')}: ${localizedWasmStatus(state.lang, state.wasmStatus)}`)
  );
  const wasmBtn = button(t('dev_load_wasm'), 'btn ghost sm', 'btn-wasm-load');
  wasmBtn.disabled = state.busy !== null || state.wasmReady;
  wasmBtn.addEventListener('click', () => {
    void ctx.handleLoadWasmDev();
  });
  wasmRow.append(wasmBtn);
  parts.push(wasmRow);
  return parts;
}

function buildSlotsCard(ctx: SettingsPanelsContext): HTMLElement {
  const { state, t, tr } = ctx;
  const card = el('article', 'glass-card panel-card slots-card');
  card.id = 'vault-slots-card';
  const head = el('div', 'card-head');
  const titleWrap = el('div');
  titleWrap.append(el('h2', 'card-title display', t('keys_slots_title')));
  head.append(
    titleWrap,
    el(
      'span',
      'small muted mono',
      `H=${ctx.leafTracker.height} · ${ctx.leafTracker.slotCapacity} / ${tr('слот', 'slot')}`
    )
  );
  card.append(head);

  const tabs = el('div', 'seg-tabs');
  const tabDevices = button(
    t('keys_tab_devices'),
    `seg-tab${state.vaultRightTab === 'devices' ? ' active' : ''}`,
    'keys-tab-devices'
  );
  tabDevices.addEventListener('click', () => {
    state.vaultRightTab = 'devices';
    ctx.rerender();
  });
  const tabSignature = button(
    t('keys_tab_signature'),
    `seg-tab${state.vaultRightTab === 'signature' ? ' active' : ''}`,
    'keys-tab-signature'
  );
  tabSignature.addEventListener('click', () => {
    state.vaultRightTab = 'signature';
    ctx.rerender();
  });
  const tabDev = button(
    t('keys_tab_dev'),
    `seg-tab${state.vaultRightTab === 'dev' ? ' active' : ''}`,
    'keys-tab-dev'
  );
  tabDev.addEventListener('click', () => {
    state.vaultRightTab = 'dev';
    ctx.rerender();
  });
  tabs.append(tabDevices, tabSignature, tabDev);
  card.append(tabs);

  const body = el('div', 'stack');
  if (state.vaultRightTab === 'devices') body.append(...buildDevicesTab(ctx));
  else if (state.vaultRightTab === 'signature') body.append(...buildSignatureTab(ctx));
  else body.append(...buildDevTab(ctx));
  card.append(body);
  return card;
}

// ---------------------------------------------------------------------------
// Oracle + KYT
// ---------------------------------------------------------------------------

function buildOracleFeedTab(
  ctx: SettingsPanelsContext,
  market: MarketTelemetry | null,
  metrics: MarketMetrics | null
): HTMLElement {
  const { state, t, tr } = ctx;
  const wrap = el('div', 'stack');
  const guards = metrics?.securityGuards ?? null;
  const metricsGrid = el('div', 'sim-grid');
  const addMetric = (label: string, value: string): void => {
    const cell = el('div', 'sim-card');
    cell.append(el('span', 'micro-label', label), el('strong', undefined, value));
    metricsGrid.append(cell);
  };
  addMetric(t('metric_oracle_age'), metrics ? `${metrics.oracleAgeSec}${tr('с', 's')}` : '—');
  addMetric(
    t('metric_max_jump'),
    guards?.maxPriceJumpBps !== undefined ? `${guards.maxPriceJumpBps} bps` : '—'
  );
  addMetric(t('metric_cb_load'), metrics ? `${metrics.cbUtilizationPct.toFixed(1)}%` : '—');
  wrap.append(metricsGrid);

  const oracleTerminal = el('div', 'oracle-terminal');
  const oracleTermHead = el('div', 'oracle-head');
  const oracleTermLeft = el('span', 'oracle-head-left', tr('ПОТОК ОРАКУЛА', 'ORACLE FEED'));
  oracleTermHead.append(oracleTermLeft, el('span', 'oracle-head-right', t('fig04_oracle_sub')));
  const oraclePrev = el('div', 'oracle-prev');
  oraclePrev.id = 'oraclePrev';
  const oracleCurrentRow = el('div', 'oracle-current');
  const oracleCurrent = el('span');
  oracleCurrent.id = 'oracleCurrent';
  oracleCurrentRow.append(oracleCurrent, el('span', 'term-cursor'));
  oracleTerminal.append(oracleTermHead, oraclePrev, oracleCurrentRow);
  wrap.append(oracleTerminal);

  const markets = ctx.sortedMarkets();
  if (markets.length > 0) {
    wrap.append(el('div', 'micro-label', t('fig04_feeds')));
    const feeds = el('div', 'position-grid');
    const seenMarkets = new Set<number>();
    for (const m of markets) {
      if (seenMarkets.has(m.marketId)) continue;
      seenMarkets.add(m.marketId);
      const mm = ctx.currentMetrics(m);
      const item = el('div', 'position-item');
      item.append(
        el('span', 'stat-label', displayPairLabel(m.colSymbol, m.loanSymbol)),
        el('strong', undefined, formatPairPrice(m, mm))
      );
      const freshKind = mm.freshness === 'fresh' ? 'ok' : mm.freshness === 'aging' ? 'warn' : 'danger';
      const freshLabel =
        state.lang === 'ru'
          ? mm.freshness === 'fresh'
            ? 'СВЕЖИЕ'
            : mm.freshness === 'aging'
              ? 'УСТАРЕВАЮТ'
              : 'ПРОСРОЧЕНЫ'
          : mm.freshness.toUpperCase();
      item.append(badge(`${freshLabel} · ${mm.oracleAgeSec}${tr('с', 's')}`, freshKind));
      feeds.append(item);
    }
    wrap.append(feeds);
  }
  return wrap;
}

function buildOracleLimitsTab(
  ctx: SettingsPanelsContext,
  market: MarketTelemetry | null,
  metrics: MarketMetrics | null
): HTMLElement {
  const { state, t, tr } = ctx;
  const wrap = el('div', 'stack');
  if (!market || !metrics) {
    wrap.append(el('div', 'hint', t('fig03_no_market')));
    return wrap;
  }
  const guards = metrics.securityGuards;
  if (!guards) wrap.append(el('div', 'hint', t('fig04_no_guards')));
  const kv = el('div', 'position-grid');
  const add = makeAddPositionItem(kv);
  if (guards) {
    if (guards.maxPriceJumpBps !== undefined) add('maxPriceJumpBps', String(guards.maxPriceJumpBps));
    if (guards.anchorColPriceWad !== undefined) {
      add('anchorColPriceWad', `$${formatWad(safeBigIntString(guards.anchorColPriceWad), 4)}`);
    }
    if (guards.anchorLoanPriceWad !== undefined) {
      add('anchorLoanPriceWad', `$${formatWad(safeBigIntString(guards.anchorLoanPriceWad), 4)}`);
    }
    if (guards.maxSingleBorrow !== undefined) {
      add('maxSingleBorrow', formatGuardAmount(guards.maxSingleBorrow));
    }
    if (guards.maxSingleWithdraw !== undefined) {
      add('maxSingleWithdraw', formatGuardAmount(guards.maxSingleWithdraw));
    }
    if (guards.badDebtAutoPauseBps !== undefined) {
      add('badDebtAutoPauseBps', String(guards.badDebtAutoPauseBps));
    }
  }
  add(
    t('paused_sunset'),
    `${metrics.paused ? tr('да', 'yes') : tr('нет', 'no')} / ${metrics.sunset ? tr('да', 'yes') : tr('нет', 'no')}`
  );
  add(
    t('cb_utilization'),
    `${metrics.cbUtilizationPct.toFixed(1)}%${
      metrics.cbTriggered
        ? ` · ${tr('СРАБОТАЛ', 'TRIGGERED')}`
        : metrics.cbWarning
          ? ` · ${tr('ВНИМАНИЕ', 'WARNING')}`
          : ''
    }`
  );
  const loanDec = resolveMarketLoanDecimals(market);
  const quarantineAmount = formatUnitsCompact(safeBigIntString(market.quarantineAmountLoan), loanDec);
  add(
    t('quarantine_count'),
    `${metrics.quarantinedCount} · ${quarantineAmount} ${displayTokenSymbol(market.loanSymbol)}`
  );
  add(t('bad_debt'), formatGuardAmount(metrics.badDebtSocialized));
  if (metrics.maxSupplyCap) add('maxSupplyCap', formatGuardAmount(metrics.maxSupplyCap));
  if (metrics.maxColCap) add('maxColCap', formatGuardAmount(metrics.maxColCap));
  wrap.append(kv);

  if (metrics.guardedTvlCapUsd !== null && metrics.guardedTvlCapProgressPct !== null) {
    const capWrap = el('div');
    capWrap.append(
      el(
        'div',
        'micro-label',
        `${t('guarded_tvl_cap')} · ${formatUsd(metrics.tvlUsd)} / ${formatUsd(metrics.guardedTvlCapUsd)}`
      ),
      progressBar(
        metrics.guardedTvlCapProgressPct,
        100,
        metrics.guardedTvlCapProgressPct >= 100
          ? 'danger'
          : metrics.guardedTvlCapProgressPct >= 80
            ? 'warn'
            : 'white-fill'
      )
    );
    wrap.append(capWrap);
  }
  if (state.registry) {
    wrap.append(
      el(
        'div',
        'small muted mono',
        `${tr('Реестр протокола', 'ProtocolRegistry')} v${state.registry.protocolVersion} · ${tr('мин. клиент', 'min client')} v${state.registry.minClientVersion}`
      )
    );
  }
  return wrap;
}

function buildOracleCard(ctx: SettingsPanelsContext): HTMLElement {
  const { state, t, tr } = ctx;
  const card = el('article', 'glass-card panel-card oracle-card');
  const market = ctx.currentMarket();
  const metrics = market ? ctx.currentMetrics(market) : null;
  const head = el('div', 'card-head');
  const titleWrap = el('div');
  titleWrap.append(el('h2', 'card-title display', t('oracle_card_title')));
  const metaParts: string[] = [
    state.health ? `${tr('Эпоха', 'Epoch')} #${state.health.epochId}` : tr('Индексер', 'Indexer'),
    market ? displayPairLabel(market.colSymbol, market.loanSymbol) : '—',
  ];
  head.append(titleWrap, el('span', 'small muted mono', metaParts.join(' · ')));
  card.append(head);

  const tabs = el('div', 'seg-tabs');
  const tabFeed = button(
    t('oracle_tab_feed'),
    `seg-tab${state.securityOracleTab === 'feed' ? ' active' : ''}`,
    'oracle-tab-feed'
  );
  tabFeed.addEventListener('click', () => {
    state.securityOracleTab = 'feed';
    ctx.rerender();
  });
  const tabLimits = button(
    t('oracle_tab_limits'),
    `seg-tab${state.securityOracleTab === 'limits' ? ' active' : ''}`,
    'oracle-tab-limits'
  );
  tabLimits.addEventListener('click', () => {
    state.securityOracleTab = 'limits';
    ctx.rerender();
  });
  tabs.append(tabFeed, tabLimits);
  card.append(tabs);

  card.append(
    state.securityOracleTab === 'feed'
      ? buildOracleFeedTab(ctx, market, metrics)
      : buildOracleLimitsTab(ctx, market, metrics)
  );
  return card;
}

function buildKytCard(ctx: SettingsPanelsContext): HTMLElement {
  const { state, t } = ctx;
  const card = el('article', 'glass-card panel-card kyt-card');
  card.id = 'kyt-card';
  const head = el('div', 'card-head');
  const titleWrap = el('div');
  titleWrap.append(
    el('div', 'micro-label', t('fig04_kyt')),
    el('h2', 'card-title display', t('kyt_card_title'))
  );
  head.append(titleWrap);
  card.append(head);

  const kytSection = el('div', 'kyt-section stack');
  const kytStatus = getKytDisplayStatus(state.kytScreening, state.lang);
  const displayedHints = new Set<string>();
  const appendUniqueHint = (
    text: string | null | undefined,
    kind: 'ok' | 'error' | 'plain' = 'plain'
  ): void => {
    if (!text) return;
    const normalized = text.trim();
    if (!normalized || displayedHints.has(normalized)) return;
    displayedHints.add(normalized);
    kytSection.append(statusLine(text, kind));
  };
  const kytHead = el('div', 'kyt-status-row');
  const kytStatusText = kytStatus.label.replace(/^KYT:\s*/, '');
  const kytChipText =
    kytStatus.code === 'clear'
      ? ctx.tr('Проверка адреса · Чисто', 'KYT · Clean')
      : state.lang === 'ru'
        ? `Проверка адреса · ${kytStatusText}`
        : `KYT · ${kytStatusText}`;
  const kytBadge = badge(kytChipText, kytStatus.kind);
  kytBadge.id = 'kyt-status-badge';
  kytHead.append(kytBadge);
  kytSection.append(kytHead);
  kytSection.append(el('div', 'small muted', kytStatus.detail));
  if (kytStatus.detail.trim()) displayedHints.add(kytStatus.detail.trim());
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
    'field-input grow mono'
  );
  kytInput.autocomplete = 'off';
  kytInput.addEventListener('input', () => {
    state.kytCheckInput = kytInput.value;
  });
  kytInput.addEventListener('keydown', (event) => {
    if (event.key === 'Enter') {
      event.preventDefault();
      void ctx.handleKytWidgetCheck();
    }
  });
  const hasInput = state.kytCheckInput.trim().length > 0;
  const kytCheckBtn = button(t('fig04_kyt_check'), 'btn-glass sm', 'btn-kyt-check');
  kytCheckBtn.disabled = state.busy !== null;
  kytCheckBtn.addEventListener('click', () => {
    void ctx.handleKytWidgetCheck();
  });
  const kytRefreshBtn = button(t('fig04_kyt_refresh'), 'btn ghost sm', 'btn-kyt-refresh');
  kytRefreshBtn.disabled = state.busy !== null;
  kytRefreshBtn.addEventListener('click', () => {
    void ctx.handleKytRefresh();
  });
  // Show exactly one primary KYT action: check the typed address when present,
  // otherwise re-screen the connected wallet.
  kytCheckRow.append(kytInput, hasInput ? kytCheckBtn : kytRefreshBtn);
  kytSection.append(kytCheckRow);
  appendUniqueHint(state.kytCheckNotice, 'ok');
  appendUniqueHint(state.kytCheckError, 'error');
  const kytDisclaimer = el('div', 'kyt-disclaimer small muted', getKytDisclaimer(state.lang));
  kytDisclaimer.id = 'kyt-disclaimer';
  kytSection.append(kytDisclaimer);
  card.append(kytSection);
  return card;
}

// ---------------------------------------------------------------------------
// Migration
// ---------------------------------------------------------------------------

function buildMigrationSectionElement(ctx: SettingsPanelsContext): HTMLElement {
  const { state } = ctx;
  return renderMigrationSection({
    registry: state.registry,
    registryError: state.registryError,
    demoUpgradeSimulated: state.mode === 'demo' && state.demoSimulateUpgrade,
    demoMode: state.mode === 'demo',
    markets: ctx.sortedMarkets().map((m) => ({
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
    tonConnectReady: ctx.tonConnectReady,
    error: state.migrationError,
    kytScreening: state.kytScreening,
    lang: state.lang,
    nowMs: Date.now(),
    callbacks: {
      onSelectMarket: (marketId) => {
        state.migrationStep1Sent = false;
        state.migrationStep2Sent = false;
        ctx.handleSelectMigrationMarket(marketId);
      },
      onStep1AssetChange: (asset) => {
        state.migrationStep1Asset = asset;
        state.migrationStep1 = null;
        state.migrationStep1Sent = false;
        state.migrationError = null;
        ctx.rerender();
      },
      onStep1AmountInput: (value) => {
        state.migrationStep1Amount = sanitizeAmountInput(value);
        state.migrationStep1 = null;
        state.migrationStep1Sent = false;
        state.migrationError = null;
      },
      onBuildStep1: () => {
        void ctx.handleBuildMigrationStep1();
      },
      onStep2AssetChange: (asset) => {
        state.migrationStep2Asset = asset;
        state.migrationStep2 = null;
        state.migrationStep2Sent = false;
        state.migrationError = null;
        ctx.rerender();
      },
      onStep2AmountInput: (value) => {
        state.migrationStep2Amount = sanitizeAmountInput(value);
        state.migrationStep2 = null;
        state.migrationStep2Sent = false;
        state.migrationError = null;
      },
      onBuildStep2: () => {
        void ctx.handleBuildMigrationStep2();
      },
      onTonConnectSendStep1: () => {
        void ctx.handleMigrationTonConnectSend('step1');
      },
      onTonConnectSendStep2: () => {
        void ctx.handleMigrationTonConnectSend('step2');
      },
    },
  });
}

function buildMigrationCard(ctx: SettingsPanelsContext): HTMLElement {
  const { state, t, tr } = ctx;
  const card = el('section', 'glass-card panel-card migration-card');
  const wrap = el('div', 'migration-tab stack');
  const head = el('div', 'card-head migration-head');
  const left = el('div');
  left.append(el('h2', 'card-title display', t('migration_title')));
  const right = el('div', 'row wrap');
  if (state.registry) {
    right.append(
      badge(
        `v${state.registry.protocolVersion} · ${tr('мин. v', 'min v')}${state.registry.minClientVersion}`,
        'neutral'
      )
    );
  }
  right.append(badge(t('fig04_registry'), 'neutral'));
  head.append(left, right);
  wrap.append(head);

  const demoUpgradeActive = state.mode === 'demo' && state.demoSimulateUpgrade;
  if (hasUpgradeAvailable(state.registry, demoUpgradeActive)) {
    wrap.append(buildMigrationSectionElement(ctx));
  } else {
    wrap.append(
      el(
        'div',
        'hint',
        state.devModeUnlocked
          ? t('fig04_migration_hint')
          : tr('Нет активных миграций V1→V2', 'No active V1→V2 migrations')
      )
    );
    if (state.registryError) {
      wrap.append(statusLine(`${tr('Реестр:', 'Registry:')} ${state.registryError}`, 'error'));
    }
  }
  card.append(wrap);
  return card;
}

// ---------------------------------------------------------------------------
// Public builders for the four Settings tabs
// ---------------------------------------------------------------------------

export function buildNetworkSettingsPanel(ctx: SettingsPanelsContext): HTMLElement[] {
  return [buildNetworkSettingsCard(ctx)];
}

export function buildPqSettingsPanel(ctx: SettingsPanelsContext): HTMLElement[] {
  return [buildKeystoreCard(ctx), buildSlotsCard(ctx)];
}

export function buildOracleSettingsPanel(ctx: SettingsPanelsContext): HTMLElement[] {
  return [buildOracleCard(ctx), buildKytCard(ctx)];
}

export function buildMigrationSettingsPanel(ctx: SettingsPanelsContext): HTMLElement[] {
  return [buildMigrationCard(ctx)];
}

// ---------------------------------------------------------------------------
// Keystore actions (delegated from appMain)
// ---------------------------------------------------------------------------

export async function actionCreateEncryptedKeystore(
  ctx: SettingsPanelsContext,
  password: string
): Promise<void> {
  const { state } = ctx;
  if (!ctx.keystoreVault) {
    state.ksStatus = 'Persistent local storage is unavailable.';
    state.ksStatusKind = 'error';
    ctx.rerender();
    return;
  }
  if (!password) {
    state.ksStatus = 'Enter a password (never persisted to storage).';
    state.ksStatusKind = 'error';
    ctx.rerender();
    return;
  }
  const passwordError = newKeystorePasswordError(password);
  if (passwordError) {
    state.ksStatus = passwordError;
    state.ksStatusKind = 'error';
    ctx.rerender();
    return;
  }
  let existingBefore: AegisPqKeystoreV1 | null = null;
  try {
    existingBefore = ctx.keystoreVault.loadKeystore();
  } catch {
    existingBefore = null;
  }
  let storedExists = existingBefore !== null || state.hasStoredKeystore;
  if (existingBefore !== null) storedExists = true;
  if (storedExists && state.confirmOverwriteKeystore !== true) {
    state.hasStoredKeystore = true;
    state.confirmOverwriteKeystore = true;
    state.ksStatus = ctx.tr(
      'В локальном хранилище уже есть PQ-keystore. Подтвердите перезапись или отмените.',
      'A stored PQ keystore already exists. Confirm overwrite or cancel.'
    );
    state.ksStatusKind = 'info';
    ctx.rerender();
    return;
  }
  const overwriteConfirmed = state.confirmOverwriteKeystore === true;
  state.confirmOverwriteKeystore = false;
  state.busy = 'Deriving XMSS root in real WASM (H=12)…';
  state.ksStatus = 'Deriving XMSS root in real WASM (H=12)…';
  state.ksStatusKind = 'info';
  ctx.rerender();
  try {
    const passphraseKey = await importAegisPqPassphraseKey(password);
    const generated = await generateAegisPqKeystore({ height: 12, passphrase: passphraseKey });
    const ks = await saveAegisPqKeystoreToVaultLocked({
      vault: ctx.keystoreVault,
      keystore: generated,
      expectedKeystore: existingBefore,
      allowReplace: overwriteConfirmed,
      // New key creation always requires explicit recovery-backup confirmation,
      // persisted across reloads until the mandatory backup gate is completed.
      backupConfirmed: false,
    });
    state.hasStoredKeystore = true;
    state.unlockedKeystore = ks;
    state.unlockedPassphrase = '';
    state.unlockedPassphraseKey = passphraseKey;
    ctx.syncLeafTrackerFromKeystore(ks);
    state.keystoreExportText = '';
    state.ksStatus = `Encrypted Tinta PQ Keystore v1 stored (root 0x${ks.public.root_hex.slice(0, 12)}…, fingerprint 0x${ks.public.fingerprint_sha256.slice(0, 12)}…).`;
    state.ksStatusKind = 'ok';
    let freshlySavedJson = '';
    try {
      freshlySavedJson =
        ctx.keystoreVault.backingStorage().getItem(AEGIS_KEYSTORE_STORAGE_KEY) ?? '';
    } catch {
      freshlySavedJson = '';
    }
    const keystoreJson = freshlySavedJson || exportAegisPqKeystoreJson(ks);
    if (ctx.onKeystoreCreated) {
      ctx.onKeystoreCreated(keystoreJson);
    } else {
      state.recoveryModalOpen = true;
      state.recoveryModalMode = 'mandatory-backup';
      state.recoverySavedMethod = 'none';
      state.recoveryConfirmed = false;
      state.recoveryCodeRevealed = false;
      state.recoveryRestoreInput = '';
      state.recoveryRestoreError = null;
      state.recoveryKeystoreJson = keystoreJson;
    }
    // The mandatory recovery gate is the primary next action; suppress the
    // redundant creation toast while that modal auto-opens.
    const recoveryAutoOpened =
      state.recoveryModalOpen === true &&
      state.recoveryModalMode === 'mandatory-backup';
    if (!recoveryAutoOpened) ctx.showToast(ctx.t('toast_keystore_created'));
  } catch (err) {
    state.ksStatus = `Could not create keystore in WASM: ${errorMessage(err, 'unknown error')}`;
    state.ksStatusKind = 'error';
    ctx.showToast(ctx.t('toast_error'));
  } finally {
    state.busy = null;
    ctx.rerender();
  }
}

export async function actionUnlockKeystore(
  ctx: SettingsPanelsContext,
  password: string
): Promise<void> {
  const { state } = ctx;
  if (!ctx.keystoreVault) {
    state.ksStatus = 'Persistent local storage is unavailable.';
    state.ksStatusKind = 'error';
    ctx.rerender();
    return;
  }
  state.busy = 'Unlocking encrypted keystore…';
  ctx.rerender();
  try {
    let ks: AegisPqKeystoreV1 | null = null;
    try {
      ks = await withAegisKeystoreLock(async () => ctx.keystoreVault!.loadKeystore());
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
      if (!state.pqModalOpen) ctx.showToast(ctx.t('toast_error'));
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
        if (!state.pqModalOpen) ctx.showToast(ctx.t('toast_error'));
        return;
      }
      let active = ks;
      if (state.mode !== 'demo') {
        const positions = state.account?.positions ?? [];
        try {
          const reconciled = await reconcileKeystoreAcrossOnchainPositions({
            vault: ctx.keystoreVault,
            expectedKeystore: ks,
            passphrase: passphraseKey,
            mode: state.mode,
            network: ctx.currentNetworkId() === -3 ? 'testnet' : 'mainnet',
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
          ctx.showToast(ctx.t('toast_error'));
          return;
        }
      }
      state.hasStoredKeystore = true;
      state.unlockedKeystore = active;
      state.unlockedPassphrase = '';
      state.unlockedPassphraseKey = passphraseKey;
      ctx.syncLeafTrackerFromKeystore(active);
      state.ksStatus = `Unlocked Tinta PQ Keystore v1 (root 0x${active.public.root_hex.slice(0, 12)}…, fingerprint 0x${active.public.fingerprint_sha256.slice(0, 12)}…).`;
      state.ksStatusKind = 'ok';
      ctx.showToast(ctx.t('toast_keystore_unlocked'));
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
    if (!state.pqModalOpen) ctx.showToast(ctx.t('toast_error'));
  } finally {
    state.busy = null;
    ctx.rerender();
  }
}

export async function actionExportKeystore(
  ctx: SettingsPanelsContext,
  password: string
): Promise<void> {
  const { state } = ctx;
  if (!ctx.keystoreVault) {
    state.ksStatus = 'Persistent local storage is unavailable.';
    state.ksStatusKind = 'error';
    ctx.rerender();
    return;
  }
  if (!state.unlockedKeystore) {
    state.ksStatus = 'Unlock or create a keystore before exporting.';
    state.ksStatusKind = 'error';
    ctx.rerender();
    return;
  }
  state.busy = 'Re-encrypting keystore with fresh salt/IV…';
  ctx.rerender();
  let foreignKeyLocked = false;
  try {
    const exported = await exportAegisPqKeystoreFromVaultLocked({
      vault: ctx.keystoreVault,
      passphrase: password,
      fallbackKeystore: state.unlockedKeystore,
      onKeystoreLocked: (latest) => {
        const before = state.unlockedKeystore;
        adoptVaultKeystoreIfSessionMatches(state, latest, (ks) => {
          ctx.syncLeafTrackerFromKeystore(ks);
        });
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
      if (typeof state.vaultPassword === 'string') state.vaultPassword = '';
      state.ksStatus =
        'Keystore in browser storage was replaced in another tab; session locked — enter the new key password to unlock.';
      state.ksStatusKind = 'error';
      return;
    }
    // Export is read-only: storage keeps the latest advanced slot counters.
    state.unlockedKeystore = exported.keystore;
    ctx.syncLeafTrackerFromKeystore(exported.keystore);
    state.keystoreExportText = exported.json;
    try {
      await setAegisPqKeystoreBackupConfirmedLocked({
        vault: ctx.keystoreVault,
        keystore: exported.keystore,
        confirmed: true,
      });
    } catch {
      // Export succeeded; if confirmation cannot be persisted, signing remains fail-closed.
    }
    state.ksStatus = 'Exported Tinta PQ Keystore v1 JSON (fresh salt/IV; ciphertext only).';
    state.ksStatusKind = 'ok';
    ctx.showToast(ctx.t('toast_keystore_exported'));
  } catch {
    if (!foreignKeyLocked) {
      state.ksStatus = 'Export failed: password required and must match the keystore.';
      state.ksStatusKind = 'error';
    }
    ctx.showToast(ctx.t('toast_error'));
  } finally {
    state.busy = null;
    ctx.rerender();
  }
}

export async function actionImportKeystore(
  ctx: SettingsPanelsContext,
  password: string
): Promise<void> {
  const { state } = ctx;
  if (!ctx.keystoreVault) {
    state.ksStatus = 'Persistent local storage is unavailable.';
    state.ksStatusKind = 'error';
    ctx.rerender();
    return;
  }
  let existingBefore: AegisPqKeystoreV1 | null = null;
  try {
    existingBefore = ctx.keystoreVault.loadKeystore();
  } catch {
    existingBefore = null;
  }
  let storedExists = existingBefore !== null || state.hasStoredKeystore;
  if (existingBefore !== null) storedExists = true;
  if (storedExists && state.confirmOverwriteImport !== true) {
    state.hasStoredKeystore = true;
    state.confirmOverwriteImport = true;
    state.ksStatus = ctx.tr(
      'В локальном хранилище уже есть PQ-keystore. Подтвердите перезапись импортом или отмените.',
      'A stored PQ keystore already exists. Confirm overwrite on import or cancel.'
    );
    state.ksStatusKind = 'info';
    ctx.rerender();
    return;
  }
  const overwriteConfirmed = state.confirmOverwriteImport === true;
  state.confirmOverwriteImport = false;
  state.busy = 'Importing and re-encrypting keystore…';
  ctx.rerender();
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
      network: ctx.currentNetworkId() === -3 ? 'testnet' : 'mainnet',
      positions: state.account?.positions ?? [],
      indexerBaseUrl: state.client?.baseUrl ?? null,
    });
    let saved = await saveAegisPqKeystoreToVaultLocked({
      vault: ctx.keystoreVault,
      keystore: fresh,
      expectedKeystore: existingBefore,
      allowReplace: overwriteConfirmed,
      backupConfirmed: true,
    });
    let passphraseKey: CryptoKey;
    try {
      passphraseKey = await importAegisPqPassphraseKey(password);
      if (precheck.trailsOnchain && state.mode !== 'demo') {
        const reconciled = await reconcileKeystoreAcrossOnchainPositions({
          vault: ctx.keystoreVault,
          expectedKeystore: saved,
          passphrase: passphraseKey,
          mode: state.mode,
          network: ctx.currentNetworkId() === -3 ? 'testnet' : 'mainnet',
          positions: state.account?.positions ?? [],
          indexerBaseUrl: state.client?.baseUrl ?? null,
          requireComplete: true,
        });
        saved = reconciled.keystore;
      }
    } catch (err) {
      state.unlockedKeystore = null;
      state.unlockedPassphrase = '';
      state.unlockedPassphraseKey = null;
      state.hasStoredKeystore = true;
      throw err;
    }
    state.hasStoredKeystore = true;
    state.unlockedKeystore = saved;
    state.unlockedPassphrase = '';
    state.unlockedPassphraseKey = passphraseKey;
    ctx.syncLeafTrackerFromKeystore(saved);
    state.keystoreImportText = '';
    state.ksStatus = 'Imported Tinta PQ Keystore v1 JSON and re-encrypted with fresh salt/IV.';
    state.ksStatusKind = 'ok';
    ctx.showToast(ctx.t('toast_keystore_imported'));
  } catch {
    state.ksStatus = 'Import failed: malformed JSON, bad schema, or wrong password.';
    state.ksStatusKind = 'error';
    ctx.showToast(ctx.t('toast_error'));
  } finally {
    state.busy = null;
    ctx.rerender();
  }
}

export function actionLockKeystore(ctx: SettingsPanelsContext): void {
  const { state } = ctx;
  state.unlockedKeystore = null;
  state.unlockedPassphrase = '';
  state.unlockedPassphraseKey = null;
  state.keystoreExportText = '';
  state.lastSign = null;
  state.signError = null;
  state.ksStatus = 'Keystore locked; plaintext seed cleared from memory.';
  state.ksStatusKind = 'info';
  ctx.showToast(ctx.t('toast_keystore_locked'));
  ctx.rerender();
}

export function actionReconcileKeystoreFromVault(
  ctx: SettingsPanelsContext
): AegisPqKeystoreV1 | null {
  const { state } = ctx;
  if (!ctx.keystoreVault) {
    state.unlockedKeystore = null;
    state.unlockedPassphrase = '';
    state.unlockedPassphraseKey = null;
    return null;
  }
  try {
    const latest = ctx.keystoreVault.loadKeystore();
    if (latest) {
      state.hasStoredKeystore = true;
      return adoptVaultKeystoreIfSessionMatches(state, latest, (ks) => {
        ctx.syncLeafTrackerFromKeystore(ks);
      });
    }
    state.hasStoredKeystore = false;
    state.unlockedKeystore = null;
    state.unlockedPassphrase = '';
    state.unlockedPassphraseKey = null;
    return null;
  } catch (err) {
    state.unlockedKeystore = null;
    state.unlockedPassphrase = '';
    state.unlockedPassphraseKey = null;
    const broken = errorMessage(err, 'stored encrypted keystore is invalid');
    ctx.setLeafTrackerBroken(broken);
    state.ksStatus = `Stored encrypted keystore is invalid: ${broken}`;
    state.ksStatusKind = 'error';
    return null;
  }
}

export async function actionReserveDeviceLeaf(
  ctx: SettingsPanelsContext,
  slot: number
): Promise<void> {
  const { state } = ctx;
  if (state.busy) return;
  if (!ctx.keystoreVault) {
    state.ksStatus = 'Persistent keystore vault is unavailable.';
    state.ksStatusKind = 'error';
    ctx.rerender();
    return;
  }
  const keystore = state.unlockedKeystore;
  const passphrase: PqPassphraseInput | null =
    state.unlockedPassphraseKey ?? (state.unlockedPassphrase || null);
  if (!keystore || !passphrase) {
    state.ksStatus = 'Unlock the encrypted keystore before reserving a WOTS+C leaf in the vault.';
    state.ksStatusKind = 'error';
    ctx.rerender();
    return;
  }
  state.busy = 'Reserving WOTS+C leaf in the encrypted keystore vault…';
  ctx.rerender();
  try {
    const result = await reserveNextAegisPqKeystoreLeaf({
      vault: ctx.keystoreVault,
      expectedKeystore: keystore,
      passphrase,
      slot,
    });
    state.unlockedKeystore = result.keystore;
    ctx.syncLeafTrackerFromKeystore(result.keystore);
    state.ksStatus = `Reserved WOTS+C leaf ${result.reservation.leafIdx} (slot ${result.reservation.slot}, offset ${result.reservation.slotOffset}) and committed the updated encrypted keystore.`;
    state.ksStatusKind = 'ok';
    ctx.showToast(ctx.t('toast_leaf_reserved'));
  } catch (err) {
    const committed = extractCommittedKeystoreFromError(err);
    if (committed) {
      state.unlockedKeystore = committed;
      ctx.syncLeafTrackerFromKeystore(committed);
    } else if (err instanceof StaleKeystoreError && err.currentKeystore) {
      adoptVaultKeystoreIfSessionMatches(state, err.currentKeystore, (ks) => {
        ctx.syncLeafTrackerFromKeystore(ks);
      });
    }
    if (state.unlockedKeystore !== null) {
      state.ksStatus = `Leaf reservation refused: ${errorMessage(err, 'unknown error')}`;
      state.ksStatusKind = 'error';
    }
    ctx.showToast(ctx.t('toast_error'));
  } finally {
    ctx.reconcileKeystoreFromVault();
    state.busy = null;
    ctx.rerender();
  }
}

// ---------------------------------------------------------------------------
// V1 -> V2 migration actions (delegated from appMain)
// ---------------------------------------------------------------------------

function normalizeAddressKeyForMigration(raw: string | undefined | null): string {
  if (typeof raw !== 'string') return '';
  const trimmed = raw.trim();
  if (!trimmed) return '';
  try {
    return canonicalizeTonAddress(trimmed).raw.toLowerCase();
  } catch {
    return trimmed.toLowerCase();
  }
}

function currentUpgradeMarketRawFor(ctx: SettingsPanelsContext): RegistryMarket | null {
  const upgradeMarkets = selectUpgradeRegistryMarkets(ctx.state.registry);
  if (upgradeMarkets.length === 0) return null;
  const byMigration = upgradeMarkets.find((m) => m.marketId === ctx.state.migrationMarketId);
  if (byMigration) return byMigration;
  const bySelected = upgradeMarkets.find((m) => m.marketId === ctx.state.selectedMarketId);
  if (bySelected) return bySelected;
  return upgradeMarkets[0];
}

function migrationAssetDecimalsAndSymbol(
  ctx: SettingsPanelsContext,
  market: RegistryMarket,
  asset: 'col' | 'sup' | 'repay'
): { decimals: number; symbol: string; colDecimals: number; loanDecimals: number } {
  const telemetry = ctx.state.marketsResp?.markets.find(
    (candidate) => candidate.marketId === market.marketId
  );
  if (telemetry) {
    const colDecimals = resolveMarketColDecimals(telemetry);
    const loanDecimals = resolveMarketLoanDecimals(telemetry);
    const isCol = asset === 'col';
    return {
      decimals: isCol ? colDecimals : loanDecimals,
      symbol: displayTokenSymbol(isCol ? telemetry.colSymbol : telemetry.loanSymbol),
      colDecimals,
      loanDecimals,
    };
  }
  try {
    const cfg = getTxMarketConfig(market.marketId);
    return {
      decimals: asset === 'col' ? cfg.colDecimals : cfg.loanDecimals,
      symbol: displayTokenSymbol(asset === 'col' ? cfg.colSymbol : cfg.loanSymbol),
      colDecimals: cfg.colDecimals,
      loanDecimals: cfg.loanDecimals,
    };
  } catch {
    return {
      decimals: 9,
      symbol: asset === 'col' ? 'COLLATERAL' : 'LOAN',
      colDecimals: 9,
      loanDecimals: 9,
    };
  }
}

function resolveV1UserPositionAddressFor(
  ctx: SettingsPanelsContext,
  marketId: number,
  v1PoolAddr: string,
  positions: readonly UserPositionRecord[] | null | undefined
): string | undefined {
  const record = selectV1MigrationPosition(positions, marketId, v1PoolAddr);
  if (record && typeof record.positionAddress === 'string' && record.positionAddress.trim()) {
    return record.positionAddress.trim();
  }
  const explicit = ctx.state.userPositionAddressInput.trim();
  if (explicit) {
    const v1Key = normalizeAddressKeyForMigration(v1PoolAddr);
    const conflicting = (positions ?? []).some(
      (p) =>
        p.marketId === marketId &&
        typeof p.positionAddress === 'string' &&
        p.positionAddress.trim() === explicit &&
        !!p.poolAddress &&
        normalizeAddressKeyForMigration(p.poolAddress) !== v1Key
    );
    if (!conflicting) return explicit;
  }
  return undefined;
}

function migrationJettonMetadataFor(
  ctx: SettingsPanelsContext,
  marketId: number,
  isCol: boolean
): {
  jettonMasterAddress?: string;
  jettonWalletCode?: string;
  jettonLayout?: number;
  jettonHasSilentBounceFlag?: boolean;
} {
  const m = ctx.state.marketsResp?.markets.find((x) => x.marketId === marketId);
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

export async function actionBuildMigrationStep1(ctx: SettingsPanelsContext): Promise<void> {
  const { state } = ctx;
  if (state.busy) return;
  state.migrationStep1Sent = false;
  const chainMismatch = migrationBuildChainMismatchMessage(ctx);
  if (chainMismatch) {
    state.migrationStep1 = null;
    state.migrationError = chainMismatch;
    ctx.rerender();
    return;
  }
  state.migrationError = null;
  state.migrationStep1 = null;
  const market = currentUpgradeMarketRawFor(ctx);
  if (!market) {
    state.migrationError = ctx.tr(
      'В ProtocolRegistry нет доступного рынка V1 Sunset → V2 Active.',
      'No V1 Sunset → V2 Active market available in ProtocolRegistry.'
    );
    ctx.rerender();
    return;
  }
  const liveMode = state.mode !== 'demo';
  let verified;
  try {
    verified = verifyRegistryMarket(market, { liveMode });
  } catch (err) {
    state.migrationError = errorMessage(
      err,
      ctx.tr('Некорректный рынок миграции', 'Invalid migration market')
    );
    ctx.rerender();
    return;
  }
  if (verified.marketId > 2) {
    state.migrationError = ctx.tr(
      'Исполнение для этого рынка пока недоступно',
      'Execution unavailable for this market yet'
    );
    ctx.rerender();
    return;
  }
  if (
    verified.migrationDeadline > 0 &&
    Math.floor(Date.now() / 1000) >= verified.migrationDeadline
  ) {
    state.migrationError = ctx.tr(
      'Срок миграции истёк — сборка, подпись и отправка остановлены.',
      'Migration deadline has passed — build, sign and send are blocked.'
    );
    ctx.rerender();
    return;
  }
  const asset = state.migrationStep1Asset;
  const { decimals, symbol, colDecimals, loanDecimals } = migrationAssetDecimalsAndSymbol(
    ctx,
    market,
    asset
  );
  const parsed = parseDecimalUnits(state.migrationStep1Amount, decimals);
  if (parsed === null || parsed <= 0n) {
    state.migrationError = ctx.tr(
      `Введите положительную сумму ${symbol} для шага 1 (выход).`,
      `Enter a positive ${symbol} amount for Step 1 exit.`
    );
    ctx.rerender();
    return;
  }
  const owner = ctx.walletAddressRaw() ?? (state.mode === 'demo' ? DEMO_ADDRESS.raw : null);
  if (!owner) {
    state.migrationError = ctx.tr(
      'Подключите кошелёк перед миграцией V1→V2 (KYT-проверка недоступна).',
      'Connect a wallet before V1→V2 migration (KYT screening unavailable).'
    );
    ctx.rerender();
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
    ctx.walletAddressRaw() === migrationDraftSnapshot.owner &&
    state.migrationStep1Asset === migrationDraftSnapshot.asset &&
    state.migrationStep1Amount === migrationDraftSnapshot.amount &&
    state.recipientInput === migrationDraftSnapshot.recipient &&
    currentUpgradeMarketRawFor(ctx)?.marketId === migrationDraftSnapshot.marketId;
  state.busy = ctx.tr('Проверка KYT…', 'KYT screening…');
  ctx.rerender();
  try {
    const gate = await ctx.runKytScreenedAction(
      actors,
      ctx.tr('миграция V1→V2', 'V1→V2 migration'),
      async () => {
        if (!migrationDraftStillMatches()) {
          state.migrationStep1 = null;
          state.migrationError = ctx.tr(
            'Черновик миграции изменился во время проверки — действие отменено. Повторите сборку.',
            'Migration draft changed during verification — action aborted. Please rebuild.'
          );
          return;
        }
        try {
          assertMigrationDeadlineOpen(verified);
        } catch (err) {
          state.migrationStep1 = null;
          state.migrationError = errorMessage(
            err,
            ctx.tr('Срок миграции истёк.', 'Migration deadline has passed.')
          );
          return;
        }
        if (ctx.walletAddressRaw() && !state.account) await ctx.fetchAccount();
        if (!migrationDraftStillMatches()) {
          state.migrationStep1 = null;
          state.migrationError = ctx.tr(
            'Черновик миграции изменился во время проверки — действие отменено. Повторите сборку.',
            'Migration draft changed during verification — action aborted. Please rebuild.'
          );
          return;
        }
        const positions = state.account?.positions ?? [];
        const record = selectV1MigrationPosition(positions, market.marketId, verified.v1PoolAddr);
        const v1UserPos = resolveV1UserPositionAddressFor(
          ctx,
          market.marketId,
          verified.v1PoolAddr,
          positions
        );
        if (liveMode) {
          if (!v1UserPos) {
            state.migrationError =
              'No indexed V1 UserPosition found for the verified V1 sunset pool — refresh positions or connect the V1 owner wallet; never targeting the V2 UserPosition.';
            return;
          }
          if (isPlaceholderAddress(v1UserPos)) {
            state.migrationError =
              'Placeholder/demo V1 UserPosition address is forbidden in Live Mode migration exits.';
            return;
          }
        }

        let shares = parsed;
        let v1TotalAssets = 0n;
        let v1TotalShares = 0n;
        if (asset !== 'repay') {
          if (record) {
            if (asset === 'col') {
              v1TotalAssets = parseIndexedUnits(record.colAmount, colDecimals);
              v1TotalShares = parseShareString(record.colShares) ?? 0n;
            } else {
              v1TotalAssets = parseIndexedUnits(record.supAmount, loanDecimals);
              v1TotalShares = parseShareString(record.supplyShares) ?? 0n;
            }
          }
          if (v1TotalAssets > 0n && v1TotalShares > 0n) {
            shares = convertMigrationAssetsToShares(parsed, v1TotalAssets, v1TotalShares);
          } else if (!liveMode) {
            shares = convertAssetsToShares(parsed, 0n, 0n);
          } else {
            state.migrationError =
              'V1 pool share totals are unavailable from indexed position telemetry; refresh positions before migrating.';
            return;
          }
          if (shares <= 0n) {
            state.migrationError = 'Exit amount is too small to convert to V1 shares.';
            return;
          }
        }

        const hasDebt = asset === 'col' && positionHasDebt(record, loanDecimals);
        const marketTelemetry = state.marketsResp?.markets.find(
          (m) => m.marketId === market.marketId
        );
        let proofCell: OracleDualProof['dualProofCell'] | null = null;
        let oracleProof: OracleDualProof | null = null;
        if (asset === 'col' && hasDebt) {
          const proofResult = await ctx.fetchOracleProofIfNeeded(
            market.marketId,
            'withdraw_col',
            true
          );
          if (proofResult.error || !proofResult.proof) {
            state.migrationError =
              proofResult.error ??
              'Oracle dual proof is required for V1 collateral exit with debt.';
            return;
          }
          const freshnessError = validateOracleProofFreshness(
            { state, tr: ctx.tr } as unknown as TradeViewContext,
            marketTelemetry ?? ({} as MarketTelemetry),
            proofResult.proof,
            'withdraw_col',
            true,
            Math.floor(Date.now() / 1000)
          );
          if (freshnessError) {
            state.migrationError = freshnessError;
            state.migrationStep1 = null;
            return;
          }
          proofCell = proofResult.proof.dualProofCell;
          oracleProof = proofResult.proof;
        }

        if (asset === 'repay') {
          const jettonMeta = migrationJettonMetadataFor(ctx, market.marketId, false);
          const explicitJetton = state.userJettonWalletAddressInput.trim();
          try {
            state.migrationStep1 = buildMigrationStep1ExitTx({
              registryMarket: market,
              asset,
              opId: ctx.nextOpId(),
              amount: parsed,
              owner,
              recipient: recipientRaw,
              draftSnapshot: migrationDraftSnapshot,
              demoMode: !liveMode,
              liveMode,
              kytAllowed: true,
              ...(state.unlockedKeystore
                ? { signatureHeight: state.unlockedKeystore.public.height }
                : {}),
              ...(explicitJetton ? { userJettonWalletAddress: explicitJetton } : {}),
              ...jettonMeta,
            });
            if (!migrationDraftStillMatches()) {
              state.migrationStep1 = null;
              state.migrationError = ctx.tr(
                'Черновик миграции изменился во время сборки — действие отменено. Повторите сборку.',
                'Migration draft changed during build — action aborted. Please rebuild.'
              );
              return;
            }
            state.migrationError = null;
          } catch (err) {
            state.migrationStep1 = null;
            state.migrationError = errorMessage(err, 'Failed to build Step 1 exit BOC');
          }
          return;
        }

        const keystore = state.unlockedKeystore;
        const passphrase: PqPassphraseInput | null =
          state.unlockedPassphraseKey ?? (state.unlockedPassphrase || null);
        if (!keystore || !passphrase || !ctx.keystoreVault) {
          state.migrationError =
            'Unlock or create a Tinta PQ Keystore v1 before signing the V1 migration exit.';
          return;
        }
        const vault = ctx.keystoreVault;
        if (!migrationDraftStillMatches()) {
          state.migrationStep1 = null;
          state.migrationError = ctx.tr(
            'Черновик миграции изменился во время проверки — действие отменено. Повторите сборку.',
            'Migration draft changed during verification — action aborted. Please rebuild.'
          );
          return;
        }
        let slot = state.selectedSlot;
        const networkId = ctx.currentNetworkId();
        let workingKeystore = keystore;
        if (liveMode) {
          try {
            const reconciled = await reconcileKeystoreForOnchainPosition({
              vault,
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
              ctx.syncLeafTrackerFromKeystore(reconciled.keystore);
            }
          } catch (err) {
            state.migrationStep1 = null;
            state.migrationError = errorMessage(
              err,
              'On-chain PQ slot reconciliation failed before migration signing'
            );
            return;
          }
        }
        if (!migrationDraftStillMatches()) {
          state.migrationStep1 = null;
          state.migrationError = ctx.tr(
            'Черновик миграции изменился во время проверки — действие отменено. Повторите сборку.',
            'Migration draft changed during verification — action aborted. Please rebuild.'
          );
          return;
        }
        const slotResolution = resolveAvailableSigningSlot(workingKeystore, slot);
        if (!slotResolution) {
          state.migrationError = ctx.tr(
            'Все слоты устройства исчерпаны; замените ключ или выберите другой слот.',
            'All device slots are exhausted; rotate or choose another slot.'
          );
          return;
        }
        if (slotResolution.rolledOver) {
          slot = slotResolution.slot;
          state.selectedSlot = slotResolution.slot;
          saveSelectedPqSlot(vault.backingStorage(), slotResolution.slot);
        }
        const height = workingKeystore.public.height;
        const capacity = 1 << (height - 2);
        const slotInfo = workingKeystore.public.slots[slot];
        if (!slotInfo || slotInfo.next_leaf >= capacity) {
          state.migrationError = `Device slot ${slot} is exhausted; rotate or choose another slot.`;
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
              {
                state,
                tr: ctx.tr,
                currentMetrics: (m: MarketTelemetry) => ctx.currentMetrics(m),
              } as unknown as TradeViewContext,
              marketTelemetry ?? ({} as MarketTelemetry),
              oracleProof,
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
          oracleDualProof: proofCell ?? null,
          requiresOracleProof: proofCell !== null,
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
        const opId = ctx.nextOpId();
        state.busy = 'Signing V1→V2 migration Step 1 in WASM (commit-before-sign)…';
        ctx.rerender();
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
            oracleDualProof: proofCell ?? null,
            networkId,
            signatureHeight: workingKeystore.public.height,
            ...(v1UserPos ? { v1UserPositionAddress: v1UserPos } : {}),
            preview: true,
          };
          const preview = buildMigrationStep1ExitTx(baseParams);
          if (!preview.tx.requiresPqSignature || !preview.tx.pqMessage) {
            state.migrationError = 'Migration Step 1 did not produce a PQ message.';
            return;
          }
          const contractAddr = hexToBytesStrict(
            preview.tx.pqMessage.contractAddrHex,
            'contractAddr',
            32
          );
          const result = await signWithAegisPqKeystoreFromVault({
            vault,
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
              adoptVaultKeystoreIfSessionMatches(state, current, (ks) => {
                ctx.syncLeafTrackerFromKeystore(ks);
              });
            },
            commit: async (updated) => {
              vault.saveKeystore(updated);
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
          ctx.syncLeafTrackerFromKeystore(result.keystore);
          if (!migrationDraftStillMatches()) {
            state.migrationStep1 = null;
            state.migrationError = ctx.tr(
              'Черновик миграции изменился во время подписи — результат отброшен. Повторите сборку.',
              'Migration draft changed during signing — result discarded. Please rebuild.'
            );
            return;
          }
          if (
            verified.migrationDeadline > 0 &&
            Math.floor(Date.now() / 1000) >= verified.migrationDeadline
          ) {
            state.migrationStep1 = null;
            state.migrationError = ctx.tr(
              'Срок миграции истёк — подписанный результат отброшен.',
              'Migration deadline passed — signed result discarded.'
            );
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
            ctx.syncLeafTrackerFromKeystore(committed);
          } else if (err instanceof StaleKeystoreError && err.currentKeystore) {
            adoptVaultKeystoreIfSessionMatches(state, err.currentKeystore, (ks) => {
              ctx.syncLeafTrackerFromKeystore(ks);
            });
          }
          state.migrationStep1 = null;
          state.migrationError = errorMessage(err, 'Migration Step 1 signing failed');
        } finally {
          ctx.reconcileKeystoreFromVault();
          state.busy = null;
        }
      }
    );
    if (!gate.allowed) {
      state.migrationStep1 = null;
      state.migrationError =
        gate.error ??
        ctx.tr('KYT-проверка заблокировала миграцию V1→V2', 'KYT screening blocked V1→V2 migration');
    }
  } finally {
    state.busy = null;
  }
  ctx.rerender();
}

export async function actionBuildMigrationStep2(ctx: SettingsPanelsContext): Promise<void> {
  const { state } = ctx;
  if (state.busy) return;
  state.migrationStep2Sent = false;
  const chainMismatch = migrationBuildChainMismatchMessage(ctx);
  if (chainMismatch) {
    state.migrationStep2 = null;
    state.migrationError = chainMismatch;
    ctx.rerender();
    return;
  }
  state.migrationError = null;
  state.migrationStep2 = null;
  const market = currentUpgradeMarketRawFor(ctx);
  if (!market) {
    state.migrationError = ctx.tr(
      'В ProtocolRegistry нет доступного рынка V1 Sunset → V2 Active.',
      'No V1 Sunset → V2 Active market available in ProtocolRegistry.'
    );
    ctx.rerender();
    return;
  }
  const liveMode = state.mode !== 'demo';
  let verified;
  try {
    verified = verifyRegistryMarket(market, { liveMode });
  } catch (err) {
    state.migrationError = errorMessage(
      err,
      ctx.tr('Некорректный рынок миграции', 'Invalid migration market')
    );
    ctx.rerender();
    return;
  }
  if (verified.marketId > 2) {
    state.migrationError = ctx.tr(
      'Исполнение для этого рынка пока недоступно',
      'Execution unavailable for this market yet'
    );
    ctx.rerender();
    return;
  }
  if (
    verified.migrationDeadline > 0 &&
    Math.floor(Date.now() / 1000) >= verified.migrationDeadline
  ) {
    state.migrationError = ctx.tr(
      'Срок миграции истёк — сборка, подпись и отправка остановлены.',
      'Migration deadline has passed — build, sign and send are blocked.'
    );
    ctx.rerender();
    return;
  }
  const asset = state.migrationStep2Asset;
  const { decimals, symbol } = migrationAssetDecimalsAndSymbol(ctx, market, asset);
  const parsed = parseDecimalUnits(state.migrationStep2Amount, decimals);
  if (parsed === null || parsed <= 0n) {
    state.migrationError = ctx.tr(
      `Введите положительную сумму ${symbol} для шага 2 (депозит).`,
      `Enter a positive ${symbol} amount for Step 2 deposit.`
    );
    ctx.rerender();
    return;
  }
  const owner = ctx.walletAddressRaw() ?? (state.mode === 'demo' ? DEMO_ADDRESS.raw : null);
  if (!owner) {
    state.migrationError = ctx.tr(
      'Подключите кошелёк перед миграцией V1→V2 (KYT-проверка недоступна).',
      'Connect a wallet before V1→V2 migration (KYT screening unavailable).'
    );
    ctx.rerender();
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
    ctx.walletAddressRaw() === migrationDraftSnapshot.owner &&
    state.migrationStep2Asset === migrationDraftSnapshot.asset &&
    state.migrationStep2Amount === migrationDraftSnapshot.amount &&
    state.recipientInput === migrationDraftSnapshot.recipient &&
    currentUpgradeMarketRawFor(ctx)?.marketId === migrationDraftSnapshot.marketId;
  state.busy = ctx.tr('Проверка KYT…', 'KYT screening…');
  ctx.rerender();
  try {
    const gate = await ctx.runKytScreenedAction(
      actors,
      ctx.tr('миграция V1→V2', 'V1→V2 migration'),
      () => {
        if (!migrationDraftStillMatches()) {
          state.migrationStep2 = null;
          state.migrationError = ctx.tr(
            'Черновик миграции изменился во время проверки — действие отменено. Повторите сборку.',
            'Migration draft changed during verification — action aborted. Please rebuild.'
          );
          return;
        }
        try {
          assertMigrationDeadlineOpen(verified);
        } catch (err) {
          state.migrationStep2 = null;
          state.migrationError = errorMessage(
            err,
            ctx.tr('Срок миграции истёк.', 'Migration deadline has passed.')
          );
          return;
        }
        try {
          const jettonMeta = migrationJettonMetadataFor(ctx, market.marketId, asset === 'col');
          const explicitJetton = state.userJettonWalletAddressInput.trim();
          const builtStep2 = buildMigrationStep2DepositTx({
            registryMarket: market,
            asset,
            opId: ctx.nextOpId(),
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
            state.migrationError = ctx.tr(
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
            ctx.tr('Не удалось собрать BOC депозита шага 2', 'Failed to build Step 2 deposit BOC')
          );
        }
      }
    );
    if (!gate.allowed) {
      state.migrationStep2 = null;
      state.migrationError =
        gate.error ??
        ctx.tr('KYT-проверка заблокировала миграцию V1→V2', 'KYT screening blocked V1→V2 migration');
    }
  } catch (err) {
    state.migrationStep2 = null;
    state.migrationError = errorMessage(
      err,
      ctx.tr('Ошибка миграции V1→V2', 'V1→V2 migration failed')
    );
  } finally {
    state.busy = null;
  }
  ctx.rerender();
}

export async function actionMigrationTonConnectSend(
  ctx: SettingsPanelsContext,
  step: 'step1' | 'step2'
): Promise<void> {
  const { state } = ctx;
  if (state.busy) return;
  const result = step === 'step1' ? state.migrationStep1 : state.migrationStep2;
  if (!result) {
    state.migrationError = ctx.tr(
      `Сначала соберите шаг ${step === 'step1' ? '1' : '2'} миграции.`,
      `Build migration ${step === 'step1' ? 'Step 1' : 'Step 2'} first.`
    );
    ctx.rerender();
    return;
  }
  const sendFn = ctx.walletSendTransaction;
  if (ctx.walletMode !== 'tonconnect' || !sendFn) {
    state.migrationError = ctx.tr(
      'Подключите кошелёк перед отправкой через TON Connect.',
      'Connect a wallet before using TON Connect Send.'
    );
    ctx.rerender();
    return;
  }
  const owner = ctx.walletAddressRaw();
  if (!owner) {
    state.migrationError = ctx.tr(
      'Подключите кошелёк перед отправкой через TON Connect.',
      'Connect a wallet before using TON Connect Send.'
    );
    ctx.rerender();
    return;
  }
  if (
    result.tx.owner.toRawString().toLowerCase() !== owner.toLowerCase()
  ) {
    state.migrationError = ctx.tr(
      'Черновик миграции собран для другого кошелька — пересоберите его перед отправкой.',
      'This migration draft was built for a different wallet — rebuild it before sending.'
    );
    ctx.rerender();
    return;
  }
  if (
    result.verified.migrationDeadline > 0 &&
    Math.floor(Date.now() / 1000) >= result.verified.migrationDeadline
  ) {
    state.migrationError = ctx.tr(
      'Срок миграции истёк — отправка остановлена.',
      'Migration deadline has passed — send is blocked.'
    );
    ctx.rerender();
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
      ctx.walletAddressRaw() ?? (state.mode === 'demo' ? DEMO_ADDRESS.raw : null);
    if (!currentOwner || currentOwner.toLowerCase() !== draftSnapshot.owner.toLowerCase()) {
      return false;
    }
    if (currentUpgradeMarketRawFor(ctx)?.marketId !== draftSnapshot.marketId) {
      return false;
    }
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
    state.migrationError = ctx.tr(
      'Черновик миграции изменился после сборки — пересоберите шаг перед отправкой.',
      'Migration draft changed after build — rebuild this step before sending.'
    );
    ctx.rerender();
    return;
  }
  const chainMismatch = tonConnectChainMismatchMessage(ctx);
  if (chainMismatch) {
    state.migrationError = chainMismatch;
    ctx.rerender();
    return;
  }
  const liveMode = state.mode !== 'demo';
  if (liveMode) {
    const builtDestRaw = result.tx.destinationAddress?.toRawString() ?? '';
    if (
      isPlaceholderAddress(result.targetPoolAddr) ||
      isPlaceholderAddress(result.destinationAddr) ||
      isPlaceholderAddress(result.verified.v1PoolAddr) ||
      isPlaceholderAddress(result.verified.v2PoolAddr) ||
      isPlaceholderAddress(result.tx.owner.toRawString()) ||
      isPlaceholderAddress(result.tx.recipient.toRawString()) ||
      (builtDestRaw.length > 0 && isPlaceholderAddress(builtDestRaw))
    ) {
      state.migrationError = ctx.tr(
        'Адрес миграции не настроен в реестре (placeholder) — сборка, подпись и отправка в Live Mode остановлены.',
        'Migration address is a placeholder/not configured — build, sign and send are blocked in Live Mode.'
      );
      ctx.rerender();
      return;
    }
  }
  const actorOwner = result.tx.owner.toRawString();
  const actorRecipient = result.tx.recipient.toRawString();
  state.busy = ctx.tr(
    'Отправка миграции через TON Connect…',
    'Sending migration via TON Connect…'
  );
  ctx.rerender();
  try {
    const gate = await ctx.runKytScreenedAction(
      [actorOwner, actorRecipient],
      ctx.tr('отправка миграции TON Connect', 'migration TON Connect Send'),
      async () => {
        const currentResult = step === 'step1' ? state.migrationStep1 : state.migrationStep2;
        if (currentResult !== result) {
          state.migrationError = ctx.tr(
            'Черновик миграции изменился — отправка отменена. Пересоберите шаг миграции.',
            'Migration draft changed — send cancelled. Rebuild the migration step.'
          );
          return;
        }
        const built = result.tx;
        const liveOwnerNow = ctx.walletAddressRaw();
        if (
          !liveOwnerNow ||
          built.owner.toRawString().toLowerCase() !== liveOwnerNow.toLowerCase()
        ) {
          state.migrationError = ctx.tr(
            'Кошелёк изменился — пересоберите шаг миграции и повторите отправку.',
            'Wallet changed — rebuild the migration step and send again.'
          );
          return;
        }
        if (!migrationDraftStillMatches()) {
          state.migrationError = ctx.tr(
            'Черновик миграции изменился во время проверки — отправка отменена. Пересоберите шаг миграции.',
            'Migration draft changed during verification — send cancelled. Rebuild the migration step.'
          );
          return;
        }
        if (
          result.verified.migrationDeadline > 0 &&
          Math.floor(Date.now() / 1000) >= result.verified.migrationDeadline
        ) {
          state.migrationError = ctx.tr(
            'Срок миграции истёк — отправка остановлена.',
            'Migration deadline has passed — send is blocked.'
          );
          return;
        }
        if (built.requiresPqSignature && !built.signed) {
          state.migrationError = ctx.tr(
            'Подпишите этот выход миграции ключом WOTS+C перед отправкой через TON Connect.',
            'Sign this migration exit with the WOTS+C keystore before TON Connect Send.'
          );
          return;
        }
        const dest = ctx.resolveTonConnectDestination(built);
        if (!dest.address) {
          state.migrationError =
            dest.error ??
            ctx.tr(
              'Некорректный адрес TON Connect для миграции.',
              'Invalid migration TON Connect destination.'
            );
          return;
        }
        const chainMismatchNow = tonConnectChainMismatchMessage(ctx);
        if (chainMismatchNow) {
          state.migrationError = chainMismatchNow;
          return;
        }
        if (liveMode && isPlaceholderAddress(dest.address.toRawString())) {
          state.migrationError = ctx.tr(
            'Адрес миграции не настроен в реестре (placeholder) — отправка в Live Mode остановлена.',
            'Migration destination is a placeholder/not configured — send is blocked in Live Mode.'
          );
          return;
        }
        if (
          !migrationDraftStillMatches() ||
          (ctx.walletAddressRaw() ?? '').toLowerCase() !==
            built.owner.toRawString().toLowerCase() ||
          (result.verified.migrationDeadline > 0 &&
            Math.floor(Date.now() / 1000) >= result.verified.migrationDeadline)
        ) {
          state.migrationError = ctx.tr(
            'Черновик миграции, кошелёк или срок изменились непосредственно перед отправкой — действие отменено.',
            'Migration draft, wallet or deadline changed immediately before send — action cancelled.'
          );
          return;
        }
        const networkId = built.pqMessage?.networkId ?? ctx.currentNetworkId();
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
          state.walletNotice = ctx.tr(
            `Миграция (${step === 'step1' ? 'шаг 1: выход' : 'шаг 2: депозит'}) отправлена через TON Connect (сеть ${networkId}).`,
            `Migration ${step === 'step1' ? 'Step 1 exit' : 'Step 2 deposit'} submitted via TON Connect (network ${networkId}).`
          );
          state.migrationError = null;
        } catch (err) {
          state.migrationError = ctx.tr(
            `Ошибка отправки миграции через TON Connect: ${errorMessage(err, 'неизвестная ошибка')}`,
            `Migration TON Connect Send failed: ${errorMessage(err, 'unknown error')}`
          );
        }
      }
    );
    if (!gate.allowed) {
      state.migrationError =
        gate.error ??
        ctx.tr(
          'KYT-проверка отклонила отправку миграции через TON Connect',
          'KYT screening refused migration TON Connect Send'
        );
    }
  } catch (err) {
    state.migrationError = ctx.tr(
      `Ошибка отправки миграции через TON Connect: ${errorMessage(err, 'неизвестная ошибка')}`,
      `Migration TON Connect Send failed: ${errorMessage(err, 'unknown error')}`
    );
  } finally {
    state.busy = null;
  }
  ctx.rerender();
}


// ---------------------------------------------------------------------------
// KYT widget + oracle terminal feed actions
// ---------------------------------------------------------------------------

function kytRefusalMessageFor(
  ctx: SettingsPanelsContext,
  screening: KytActorScreening | null,
  actionLabel: string
): string {
  if (!screening) {
    return ctx.tr(
      `KYT-проверка недоступна (fail-closed): нет валидного результата перед действием «${actionLabel}».`,
      `KYT screening unavailable (fail-closed): no valid screening result before ${actionLabel}.`
    );
  }
  return ctx.tr(
    `KYT-проверка отклонила действие «${actionLabel}»: ${
      screening.reason || 'адрес не прошёл проверку'
    }`,
    `KYT screening refused ${actionLabel}: ${screening.reason || 'address is not clear'}`
  );
}

export async function actionKytWidgetCheck(ctx: SettingsPanelsContext): Promise<void> {
  const { state } = ctx;
  if (state.busy) return;
  const raw = state.kytCheckInput.trim();
  state.kytCheckNotice = null;
  state.kytCheckError = null;
  const validation = validateTonAddress(raw);
  if (!validation.ok) {
    const detail =
      raw.length > 0 ? `"${raw.slice(0, 64)}" — ${validation.error}` : validation.error;
    state.kytCheckError = ctx.tr(
      `Проверка адреса не пройдена: ${detail}`,
      `Address check failed: ${detail}`
    );
    ctx.showToast(ctx.t('toast_error'));
    ctx.rerender();
    return;
  }
  const canonical = validation.address;
  state.kytCheckInput = canonical.friendly;
  state.busy = ctx.tr('KYT-проверка адреса…', 'KYT screening address…');
  ctx.rerender();
  try {
    const gated = await runKytGatedAction(
      async () => {
        const screening = await screenTransactionActors(
          state.client,
          [canonical.raw],
          state.mode === 'demo'
        );
        state.kytWidgetResult = screening;
        return screening;
      },
      () => canonical.raw
    );
    if (gated.allowed) {
      const provider = gated.screening.results[0]?.provider ?? 'screen';
      state.kytCheckNotice = ctx.tr(
        `KYT: чисто — ${shortAddr(canonical.raw, 10, 6)} · ${provider}`,
        `KYT clear: ${shortAddr(canonical.raw, 10, 6)} · ${provider}`
      );
      ctx.showToast(ctx.t('toast_kyt_clear'));
    } else {
      state.kytCheckError = kytRefusalMessageFor(
        ctx,
        gated.screening,
        ctx.tr('проверка адреса KYT', 'KYT address check')
      );
      ctx.showToast(ctx.t('toast_kyt_refused'));
    }
  } catch (err) {
    state.kytCheckError = ctx.tr(
      `KYT-проверка недоступна: ${errorMessage(err, 'неизвестная ошибка')}`,
      `KYT screening unavailable: ${errorMessage(err, 'unknown error')}`
    );
    ctx.showToast(ctx.t('toast_error'));
  } finally {
    state.busy = null;
    ctx.rerender();
  }
}

export async function actionKytRefresh(ctx: SettingsPanelsContext): Promise<void> {
  const { state } = ctx;
  if (state.busy) return;
  state.kytCheckNotice = null;
  state.kytCheckError = null;
  state.busy = ctx.tr('KYT-проверка кошелька…', 'KYT screening wallet…');
  ctx.rerender();
  try {
    const screening = await ctx.refreshKytScreening();
    if (!screening) {
      state.kytCheckError = ctx.tr(
        'Подключите или укажите адрес Basechain для KYT-проверки.',
        'Connect or watch a Basechain address to run KYT screening.'
      );
    } else if (screening.allowed) {
      state.kytCheckNotice = ctx.tr(
        `KYT: чисто — проверено адресов: ${screening.results.length}.`,
        `KYT clear: ${screening.results.length} address(es) screened.`
      );
      ctx.showToast(ctx.t('toast_kyt_clear'));
    } else {
      state.kytCheckError = kytRefusalMessageFor(
        ctx,
        screening,
        ctx.tr('KYT-проверка', 'KYT screening')
      );
      ctx.showToast(ctx.t('toast_kyt_refused'));
    }
  } catch (err) {
    state.kytCheckError = ctx.tr(
      `KYT-проверка недоступна: ${errorMessage(err, 'неизвестная ошибка')}`,
      `KYT screening unavailable: ${errorMessage(err, 'unknown error')}`
    );
    ctx.showToast(ctx.t('toast_error'));
  } finally {
    state.busy = null;
    ctx.rerender();
  }
}

let oracleTimer: ReturnType<typeof setTimeout> | null = null;
let oracleFeedGeneration = 0;

export function stopOracleFeed(): void {
  oracleFeedGeneration += 1;
  if (oracleTimer !== null) {
    clearTimeout(oracleTimer);
    oracleTimer = null;
  }
}

function prefersReducedMotion(): boolean {
  if (typeof window === 'undefined' || typeof window.matchMedia !== 'function') return false;
  try {
    return window.matchMedia('(prefers-reduced-motion: reduce)').matches;
  } catch {
    return false;
  }
}

function oracleFeedLines(ctx: SettingsPanelsContext): string[] {
  const { state } = ctx;
  const lines: string[] = [];
  if (state.health) {
    lines.push(
      ctx.tr(
        `> эпоха #${state.health.epochId} · корень 0x${state.health.epochRootHex.slice(0, 16)}… · ${state.health.pqTlsRecommended}`,
        `> epoch #${state.health.epochId} · root 0x${state.health.epochRootHex.slice(0, 16)}… · ${state.health.pqTlsRecommended}`
      )
    );
    const degradedReasons = state.health.degradedReasons?.filter((reason) => reason.length > 0);
    const degradedSuffix =
      degradedReasons && degradedReasons.length > 0
        ? ctx.tr(
            ` · деградация: ${degradedReasons.join(', ')}`,
            ` · degraded: ${degradedReasons.join(', ')}`
          )
        : state.health.degraded === true
          ? ctx.tr(' · деградация', ' · degraded')
          : '';
    lines.push(
      ctx.tr(
        `> статус индексера ${state.health.status}${state.health.ready === false ? ' (синхронизация)' : ''}${degradedSuffix} · аптайм ${state.health.uptimeSec}с · рынков ${state.health.marketsCount}`,
        `> indexer status ${state.health.status}${state.health.ready === false ? ' (syncing)' : ''}${degradedSuffix} · uptime ${state.health.uptimeSec}s · ${state.health.marketsCount} markets`
      )
    );
  }
  const seenMarketIds = new Set<number>();
  for (const market of ctx.sortedMarkets()) {
    if (seenMarketIds.has(market.marketId)) continue;
    seenMarketIds.add(market.marketId);
    const metrics = ctx.currentMetrics(market);
    const freshness =
      state.lang === 'ru'
        ? metrics.freshness === 'fresh'
          ? 'свежие'
          : metrics.freshness === 'aging'
            ? 'устаревают'
            : 'просрочены'
        : metrics.freshness.toUpperCase();
    const pairLabel = displayPairLabel(market.colSymbol, market.loanSymbol);
    lines.push(
      ctx.tr(
        `> оракул: ${pairLabel} ${formatPairPrice(market, metrics)} · возраст ${metrics.oracleAgeSec}с · ${freshness}`,
        `> oracle: ${pairLabel} ${formatPairPrice(market, metrics)} · age ${metrics.oracleAgeSec}s · ${freshness}`
      )
    );
  }
  if (state.registry) {
    lines.push(
      ctx.tr(
        `> реестр: v${state.registry.protocolVersion} · мин. клиент v${state.registry.minClientVersion} · wton ${shortAddr(state.registry.wtonMasterAddr, 10, 6)}`,
        `> registry: v${state.registry.protocolVersion} · min client v${state.registry.minClientVersion} · wton ${shortAddr(state.registry.wtonMasterAddr, 10, 6)}`
      )
    );
  }
  const uniqueLines = Array.from(new Set(lines));
  return uniqueLines.length > 0 ? uniqueLines : [ctx.t('fig04_oracle_wait')];
}

export function startOracleFeed(ctx: SettingsPanelsContext): void {
  stopOracleFeed();
  const generation = oracleFeedGeneration;
  const prev = document.getElementById('oraclePrev');
  const current = document.getElementById('oracleCurrent');
  if (!prev || !current) return;
  const lines = oracleFeedLines(ctx);
  prev.textContent = ctx.tr(
    '> oracle_quorum: двойное Merkle-доказательство · KYT-шлюз fail-closed',
    '> oracle_quorum: dual-feed Merkle proof · fail-closed KYT gate'
  );
  current.textContent = lines[0];
  if (prefersReducedMotion() || lines.length <= 1) return;
  let lineIdx = 0;
  let charIdx = 0;
  const typeNext = (): void => {
    if (generation !== oracleFeedGeneration) return;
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
// Persistent keystore vault + monotonic four-slot leaf runtime
// ---------------------------------------------------------------------------

export interface KeystoreRuntime {
  keystoreVault: AegisPqKeystoreVault | null;
  initialStatus: string;
  initialStatusKind: 'info' | 'ok' | 'error';
  initialStoredKeystore: boolean;
  getLeafTracker(): FourSlotLeafTracker;
  getLeafTrackerBroken(): string | null;
  setLeafTrackerBroken(message: string | null): void;
  syncLeafTrackerFromKeystore(ks: AegisPqKeystoreV1): void;
}

export function createKeystoreRuntime(): KeystoreRuntime {
  let persistentStorage: Storage | null = null;
  try {
    persistentStorage = window.localStorage;
  } catch {
    persistentStorage = null;
  }
  const legacyKeystoreVault = persistentStorage
    ? new EncryptedKeystoreVault(persistentStorage, KEYSTORE_STORAGE_KEY)
    : null;
  const keystoreVault = persistentStorage
    ? new AegisPqKeystoreVault(persistentStorage, AEGIS_KEYSTORE_STORAGE_KEY)
    : null;
  const makeEmpty = (height = 12): FourSlotLeafTracker =>
    new FourSlotLeafTracker({
      height,
      initialState: makeFourSlotLeafState(height, [0, 0, 0, 0]),
    });
  let leafTracker: FourSlotLeafTracker;
  let leafTrackerBroken: string | null = null;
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
      leafTracker = makeEmpty();
    }
  } catch (err) {
    leafTrackerBroken = errorMessage(err, 'stored encrypted keystore is invalid');
    leafTracker = makeEmpty();
  }
  let initialStatus =
    'No encrypted Tinta PQ Keystore v1 loaded. Enter a password to create or import one.';
  let initialStatusKind: 'info' | 'ok' | 'error' = 'info';
  let initialStoredKeystore = false;
  try {
    if (keystoreVault?.loadKeystore()) {
      initialStoredKeystore = true;
      initialStatus =
        'Encrypted Tinta PQ Keystore v1 found in local storage. Enter password to unlock.';
    } else if (legacyKeystoreVault?.loadEncrypted()) {
      initialStoredKeystore = true;
      initialStatus =
        'Legacy keystore envelope found. Import a Tinta PQ Keystore v1 JSON backup to migrate.';
    }
  } catch {
    initialStoredKeystore = true;
    initialStatus = 'Stored encrypted keystore is corrupted. Import a valid backup.';
    initialStatusKind = 'error';
  }
  if (leafTrackerBroken) {
    initialStatus = `Leaf tracker fail-closed: ${leafTrackerBroken}`;
    initialStatusKind = 'error';
  }
  return {
    keystoreVault,
    initialStatus,
    initialStatusKind,
    initialStoredKeystore,
    getLeafTracker: () => leafTracker,
    getLeafTrackerBroken: () => leafTrackerBroken,
    setLeafTrackerBroken: (message) => {
      leafTrackerBroken = message;
    },
    syncLeafTrackerFromKeystore: (ks) => {
      const offsets = ks.public.slots.map((s) => s.next_leaf) as [number, number, number, number];
      leafTracker = new FourSlotLeafTracker({
        height: ks.public.height,
        initialState: makeFourSlotLeafState(ks.public.height, offsets),
      });
      leafTrackerBroken = null;
    },
  };
}

// ---------------------------------------------------------------------------
// Shared UI copy + runtime helpers
// ---------------------------------------------------------------------------

export const APP_UI_TEXT: Record<UiLang, Record<string, string>> = {
  ru: {
    "nav_markets": "Рынки", "nav_trade": "Операции", "nav_swap": "Обмен", "nav_connect_wallet": "Подключить кошелёк",
    "nav_wallet_title": "Кошелёк", "apply": "Применить", "copy": "Копировать", "copied": "Скопировано",
    "copy_failed": "Не удалось", "loading_indexer": "Загрузка телеметрии индексера…", "toast_copied": "СКОПИРОВАНО ✓",
    "toast_copy_failed": "НЕ УДАЛОСЬ СКОПИРОВАТЬ",
    "toast_keystore_created": "Ключ создан ✓",
    "toast_keystore_exported": "Ключ экспортирован ✓", "toast_keystore_unlocked": "Ключ разблокирован ✓",
    "toast_keystore_imported": "Ключ импортирован ✓", "toast_keystore_locked": "Ключ заблокирован",
    "toast_leaf_reserved": "Лист подписи зарезервирован ✓", "toast_wallet_watching": "Тестовый кошелёк подключён ✓",
    "toast_wallet_connected": "TON CONNECT ПОДКЛЮЧЁН ✓", "toast_wallet_disconnected": "КОШЕЛЁК ОТКЛЮЧЁН",
    "toast_payload_built": "Транзакция готова", "toast_signed_verified": "Подписано Quantum Key",
    "toast_tx_sent": "Транзакция отправлена", "toast_kyt_clear": "Адрес проверен",
    "toast_kyt_refused": "Адрес не прошёл проверку", "toast_error": "Что-то пошло не так — проверьте детали", "toast_wasm_ready": "WASM ГОТОВ ✓",
    "modal_no_market": "Рынок не выбран. Загрузите телеметрию рынка.", "portfolio_deposit": "Ваш депозит",
    "portfolio_debt": "Ваш долг", "portfolio_hf": "Фактор здоровья (HF)", "portfolio_min_hf": "Мин. HF по портфелю", "portfolio_pool": "Активный пул",
    "filter_all": "Все", "filter_usdt": "USDT", "filter_ton": "GRAM", "filter_lst": "LST",
    "markets_search": "Поиск актива…", "markets_empty": "Нет рынков, удовлетворяющих фильтру.", "th_asset": "Актив",
    "th_supplied": "Всего внесено", "th_supply_apy": "Доходность (APR)", "th_borrow_apy": "Ставка займа (APR)",
    "th_max_ltv": "Макс. LTV", "th_util": "Загрузка", "th_action": "Действие", "market_paused": "Пауза",
    "market_sunset": "Sunset", "hero_market_loading": "Загрузка рынков…", "fig01_util": "Утилизация",
    "fig01_supply": "Доходность (APR)", "fig01_borrow": "Ставка займа (APR)", "modal_more_actions": "Ещё операции",
    "modal_amount": "Сумма", "modal_max": "MAX", "modal_guard_borrow": "Slippage guard (макс. debt shares)",
    "modal_guard_share": "Slippage guard (мин. assets out)", "modal_guard_unused": "Slippage guard (не используется)",
    "modal_hint_share": "Конвертируется в точные доли пула по живым итогам.",
    "modal_hint_wrap": "Нативная сумма GRAM для обёртки 1:1 в wTON.",
    "modal_amount_disabled_ph": "Сумма не требуется", "modal_exit_asset": "Актив Emergency Exit",
    "modal_claim_asset": "Актив возврата",
    "modal_oneclick": "1-click: Auto-wrap GRAM → wTON и внести в Market 0 как обеспечение", "modal_kyt": "Проверка адреса",
    "modal_reset": "Сбросить черновик", "panel_advanced": "Расширенные параметры",
    "modal_recipient": "Получатель / адрес onBehalf (опционально)", "modal_pool": "Адрес IsolatedPool",
    "modal_userpos": "Адрес UserPosition", "modal_userjetton": "Адрес jetton-кошелька пользователя",
    "modal_wton": "Адрес мастера wTON", "modal_slot": "Слот Quantum Key",
    "modal_recipient_hint": "Пусто = подключённый кошелёк. Отдельный адрес проходит KYT-скрининг.",
    "modal_pool_hint": "Пусто = активный пул из ProtocolRegistry.",
    "modal_userpos_hint": "Пусто = реальный UserPosition из индексера. Placeholder 0xb0… запрещён в Live Mode.",
    "modal_userjetton_hint": "Пусто = выводится из метаданных jetton рынка.",
    "modal_wton_hint": "Пусто = ProtocolRegistry.wtonMasterAddr.", "modal_unlocked": "Quantum Key разблокирован",
    "modal_locked": "Quantum Key заблокирован", "wasm_label": "WASM",
    "output_empty": "Соберите payload или подпишите действие Quantum Key, чтобы увидеть разбивку, BOC и msg_hash.",
    "fig03_no_market": "Загрузите телеметрию рынка.", "fig03_no_position": "Нет загруженной позиции.",
    "fig03_claim_c": "Возврат обеспечения", "fig03_claim_l": "Возврат займа", "keys_tab_key": "Ключ",
    "keys_tab_backup": "Бэкап", "keys_local_title": "Локальный ключ", "keys_slots_title": "Подпись и слоты",
    "keys_tab_devices": "Устройства", "keys_tab_signature": "Подпись", "keys_tab_dev": "Для разработчиков",
    "vault_status_unlocked": "Активен", "vault_status_locked": "Заблокирован", "vault_status_none": "Нет ключа",
    "vault_password_label": "Пароль keystore (только в памяти)", "fig02_password_ph": "пароль — не сохраняется",
    "fig02_create": "Создать", "fig02_unlock": "Открыть", "fig02_create_again": "Создать заново",
    "fig02_lock": "Заблокировать",
    "fig02_no_keystore_title": "Нет локального ключа. Создайте его — пароль не сохраняется.",
    "fig02_locked_hint": "Локальный ключ найден. Введите пароль, чтобы открыть.", "root_label": "Корень (root)",
    "fingerprint_label": "Отпечаток (fingerprint)", "fig02_backup_export": "Экспортировать JSON",
    "fig02_backup_import": "Импортировать и перешифровать",
    "fig02_backup_password_ph": "Пароль для экспорта / импорта",
    "fig02_export_ph": "Зашифрованный Tinta PQ Keystore v1 JSON появится здесь.",
    "fig02_import_ph": "Вставьте Tinta PQ Keystore v1 JSON сюда.",
    "fig02_backup_hint": "Экспорт перешифровывает с новыми salt/IV. Импорт проверяет JSON и пароль.",
    "device_n": "Устройство", "device_slot": "слот", "device_next_leaf": "след. leaf",
    "fig02_rotation": "Предупреждение о ротации: слот(ы)",
    "fig02_rotation_tail": "— осталось <= 10% листьев. Ротируйте XMSS-корень до исчерпания.",
    "fig02_no_sign": "Подписи ещё нет. Создайте или откройте ключ, затем подпишите операцию.",
    "sig_verified": "Проверено", "sig_unverified": "Не проверено", "sig_leaf": "Индекс листа",
    "sig_counter": "Счётчик", "sig_latency": "Задержка", "sig_len": "Подпись", "sig_msg_hash": "Хеш сообщения",
    "sig_payload_hash": "Хеш payload", "sig_preview": "Превью подписи", "copy_sig_full": "Скопировать подпись",
    "copy_boc_hex": "Копировать BOC hex", "copy_boc_b64": "Копировать BOC base64",
    "dev_public": "Публичные метаданные", "slot_manual": "Ручной резерв leaf",
    "fig02_reserve": "Зарезервировать leaf", "dev_raw_copy": "Сырые hex / BOC", "dev_wasm_status": "Ленивый WASM",
    "dev_load_wasm": "Загрузить WASM",
    "dev_no_raw": "Соберите payload или подпишите операцию, чтобы получить raw hex/BOC.",
    "wasm_loading_busy": "Загрузка WASM…", "fig02_no_keystore": "Нет разблокированного keystore.",
    "oracle_card_title": "Оракул и лимиты", "oracle_tab_feed": "Поток оракула", "oracle_tab_limits": "Лимиты пула",
    "metric_oracle_age": "Возраст оракула", "metric_max_jump": "Макс. скачок", "metric_cb_load": "Нагрузка CB",
    "fig04_oracle_sub": "Двойное Merkle-доказательство", "fig04_oracle_wait": "> ожидание телеметрии индексера…",
    "fig04_feeds": "Фиды по рынкам", "fig04_no_guards": "SecurityGuards телеметрия не предоставлена индексером.",
    "guarded_tvl_cap": "Лимит TVL (guard)", "quarantine_count": "В карантине", "bad_debt": "Списано в bad debt",
    "cb_utilization": "Загрузка CB", "paused_sunset": "Пауза / Sunset", "net_title": "Сеть и KYT",
    "sec_custom_url": "Свой URL API", "fig04_kyt": "Проверка KYT", "fig04_kyt_ph": "0:... или UQ.../EQ...",
    "fig04_kyt_check": "Проверить", "fig04_kyt_refresh": "Перепроверить", "migration_title": "Реестр протокола",
    "fig04_migration_hint": "В реестре протокола нет пулов V1 Sunset → V2 Active.",
    "fig04_registry": "По данным реестра", "era_epoch": "Эпоха", "settings_button": "Настройки",
    "settings_title": "Настройки протокола", "settings_close": "Закрыть",
    "settings_drawer_sub": "Сеть, Quantum Key, оракул, KYT и миграция V1→V2.", "settings_tab_network": "Сеть",
    "settings_tab_pq": "Quantum Key", "settings_tab_oracle": "Оракул и KYT", "settings_tab_migration": "Миграция V1→V2",
    "bottom_site_link": "На сайт", "wallet_pq_settings_link": "Quantum Key",
    "migration_banner_prefix": "Доступна миграция V1 → V2", "migration_banner_open": "Открыть миграцию",
    "inline_pq_title": "Quantum Key",
    "inline_pq_hint": "Для подписи нужен Quantum Key. Пароль не покидает браузер и не сохраняется.",
    "inline_pq_create": "Создать и продолжить", "inline_pq_unlock": "Разблокировать и продолжить",
    "inline_pq_open_settings": "Открыть Quantum Key", "inline_pq_cancel": "Отмена",
    "kyt_card_title": "KYT-скринер Basechain", "toast_direct_built": "Транзакция готова",
  },
  en: {
    "nav_markets": "Markets", "nav_trade": "Trade", "nav_swap": "Swap", "nav_connect_wallet": "Connect Wallet",
    "nav_wallet_title": "Wallet", "apply": "Apply", "copy": "Copy", "copied": "Copied", "copy_failed": "Copy failed",
    "loading_indexer": "Loading indexer telemetry…", "toast_copied": "COPIED ✓", "toast_copy_failed": "COPY FAILED",
    "toast_keystore_created": "Key created ✓", "toast_keystore_exported": "Key exported ✓",
    "toast_keystore_unlocked": "Key unlocked ✓", "toast_keystore_imported": "Key imported ✓",
    "toast_keystore_locked": "Key locked", "toast_leaf_reserved": "Signature leaf reserved ✓",
    "toast_wallet_watching": "Test wallet connected ✓", "toast_wallet_connected": "TON CONNECT CONNECTED ✓",
    "toast_wallet_disconnected": "WALLET DISCONNECTED", "toast_payload_built": "Transaction ready",
    "toast_signed_verified": "Signed with Quantum Key", "toast_tx_sent": "Transaction sent",
    "toast_kyt_clear": "Address verified", "toast_kyt_refused": "Address check failed",
    "toast_error": "Something went wrong — check details", "toast_wasm_ready": "WASM READY ✓",
    "modal_no_market": "No market selected. Load market telemetry.", "portfolio_deposit": "Your deposit",
    "portfolio_debt": "Your debt", "portfolio_hf": "Health Factor (HF)", "portfolio_min_hf": "Min portfolio HF", "portfolio_pool": "Active pool",
    "filter_all": "All", "filter_usdt": "USDT", "filter_ton": "GRAM", "filter_lst": "LST",
    "markets_search": "Search asset…", "markets_empty": "No markets match this filter.", "th_asset": "Asset",
    "th_supplied": "Total Supplied", "th_supply_apy": "Supply APR", "th_borrow_apy": "Borrow APR",
    "th_max_ltv": "Max LTV", "th_util": "Utilization", "th_action": "Action", "market_paused": "Paused",
    "market_sunset": "Sunset", "hero_market_loading": "Loading markets…", "fig01_util": "Utilization",
    "fig01_supply": "Supply APR", "fig01_borrow": "Borrow APR", "modal_more_actions": "More actions",
    "modal_amount": "Amount", "modal_max": "MAX", "modal_guard_borrow": "Slippage guard (max debt shares)",
    "modal_guard_share": "Slippage guard (min assets out)", "modal_guard_unused": "Slippage guard (unused)",
    "modal_hint_share": "Converted to exact pool shares using live totals.",
    "modal_hint_wrap": "Native GRAM amount to wrap 1:1 into wTON.",
    "modal_amount_disabled_ph": "No amount needed", "modal_exit_asset": "Emergency Exit asset",
    "modal_claim_asset": "Refund asset",
    "modal_oneclick": "1-click: Auto-wrap GRAM → wTON and deposit into Market 0 as collateral", "modal_kyt": "Address check",
    "modal_reset": "Reset draft", "panel_advanced": "Advanced parameters",
    "modal_recipient": "Recipient / onBehalf address (optional)", "modal_pool": "IsolatedPool address",
    "modal_userpos": "UserPosition address", "modal_userjetton": "User jetton wallet address",
    "modal_wton": "wTON master address", "modal_slot": "Quantum Key slot",
    "modal_recipient_hint": "Empty = connected wallet. Any distinct address is KYT-screened.",
    "modal_pool_hint": "Empty = active pool from ProtocolRegistry.",
    "modal_userpos_hint": "Empty = real indexed UserPosition. 0xb0 placeholder is forbidden in Live Mode.",
    "modal_userjetton_hint": "Empty = derived from market jetton metadata.",
    "modal_wton_hint": "Empty = ProtocolRegistry.wtonMasterAddr.", "modal_unlocked": "Quantum Key unlocked",
    "modal_locked": "Quantum Key locked", "wasm_label": "WASM",
    "output_empty": "Build a payload or sign a Quantum Key action to see the breakdown, BOC and msg_hash.",
    "fig03_no_market": "Load market telemetry.", "fig03_no_position": "No position loaded.",
    "fig03_claim_c": "Collateral refund", "fig03_claim_l": "Loan refund", "keys_tab_key": "Key",
    "keys_tab_backup": "Backup", "keys_local_title": "Local key", "keys_slots_title": "Device slots",
    "keys_tab_devices": "Devices", "keys_tab_signature": "Signature", "keys_tab_dev": "For developers",
    "vault_status_unlocked": "Active", "vault_status_locked": "Locked", "vault_status_none": "No key",
    "vault_password_label": "Keystore password (memory only)", "fig02_password_ph": "passphrase — never stored",
    "fig02_create": "Create", "fig02_unlock": "Unlock", "fig02_create_again": "Create anew", "fig02_lock": "Lock",
    "fig02_no_keystore_title": "No local key yet. Create one — your passphrase is never stored.",
    "fig02_locked_hint": "Local key found. Enter your passphrase to unlock.", "root_label": "Root",
    "fingerprint_label": "Fingerprint", "fig02_backup_export": "Export encrypted JSON",
    "fig02_backup_import": "Import & re-encrypt", "fig02_backup_password_ph": "Passphrase for export / import",
    "fig02_export_ph": "Encrypted Tinta PQ Keystore v1 JSON appears here.",
    "fig02_import_ph": "Paste Tinta PQ Keystore v1 JSON here.",
    "fig02_backup_hint": "Export re-encrypts with fresh salt/IV. Import validates JSON and passphrase.",
    "device_n": "Device", "device_slot": "slot", "device_next_leaf": "next leaf",
    "fig02_rotation": "Rotation warning: slot(s)",
    "fig02_rotation_tail": "have <= 10% of leaves remaining. Rotate the XMSS root before exhaustion.",
    "fig02_no_sign": "No signature yet. Create or unlock a key, then sign an action.", "sig_verified": "Verified",
    "sig_unverified": "Unverified", "sig_leaf": "leaf_idx", "sig_counter": "counter", "sig_latency": "latency",
    "sig_len": "signature", "sig_msg_hash": "msg_hash", "sig_payload_hash": "payload_hash",
    "sig_preview": "signature preview", "copy_sig_full": "Copy full signature", "copy_boc_hex": "Copy signed BOC hex",
    "copy_boc_b64": "Copy signed BOC base64", "dev_public": "Public metadata", "slot_manual": "Manual leaf reserve",
    "fig02_reserve": "Reserve leaf", "dev_raw_copy": "Raw hex / BOC", "dev_wasm_status": "Lazy WASM",
    "dev_load_wasm": "Load WASM", "dev_no_raw": "Build a payload or sign an action to get raw hex/BOC.",
    "wasm_loading_busy": "Loading WASM…", "fig02_no_keystore": "No unlocked keystore.",
    "oracle_card_title": "Oracle & limits", "oracle_tab_feed": "Oracle feed", "oracle_tab_limits": "Pool limits",
    "metric_oracle_age": "Oracle age", "metric_max_jump": "Max jump", "metric_cb_load": "CB load",
    "fig04_oracle_sub": "Dual-feed Merkle proof", "fig04_oracle_wait": "> waiting for indexer telemetry…",
    "fig04_feeds": "Per-market feeds", "fig04_no_guards": "SecurityGuards telemetry not provided by indexer.",
    "guarded_tvl_cap": "Guarded TVL cap", "quarantine_count": "Quarantined", "bad_debt": "Bad debt socialized",
    "cb_utilization": "CB utilization", "paused_sunset": "Paused / sunset", "net_title": "Network & KYT",
    "sec_custom_url": "Custom URL API", "fig04_kyt": "KYT screening", "fig04_kyt_ph": "0:... or UQ.../EQ...",
    "fig04_kyt_check": "Check", "fig04_kyt_refresh": "Re-screen", "migration_title": "V1 → V2 migration",
    "fig04_migration_hint": "ProtocolRegistry reports no V1 Sunset → V2 Active pools.",
    "fig04_registry": "Registry-driven", "era_epoch": "Epoch", "settings_button": "Settings",
    "settings_title": "Protocol settings", "settings_close": "Close",
    "settings_drawer_sub": "Network, Quantum Key, oracle, KYT and V1→V2 migration.", "settings_tab_network": "Network",
    "settings_tab_pq": "Quantum Key", "settings_tab_oracle": "Oracle & KYT", "settings_tab_migration": "V1→V2 Migration",
    "bottom_site_link": "Website", "wallet_pq_settings_link": "Quantum Key",
    "migration_banner_prefix": "V1 → V2 upgrade available", "migration_banner_open": "Open migration",
    "inline_pq_title": "Quantum Key",
    "inline_pq_hint": "Quantum Key is required to sign. Your password never leaves this browser or persists.",
    "inline_pq_create": "Create & continue", "inline_pq_unlock": "Unlock & continue",
    "inline_pq_open_settings": "Open Quantum Key", "inline_pq_cancel": "Cancel",
    "kyt_card_title": "Basechain KYT screener", "toast_direct_built": "Transaction ready",
  },
};

// ---------------------------------------------------------------------------
// Indexer lifecycle + KYT screening actions (delegated from appMain)
// ---------------------------------------------------------------------------

function setClientFailureFor(ctx: SettingsPanelsContext, err: unknown): void {
  const { state } = ctx;
  state.health = null;
  state.healthState = 'error';
  state.marketsResp = null;
  state.registry = null;
  state.registryConfigured = null;
  state.registryError = null;
  state.account = null;
  state.accountError = null;
  state.accountNotice = null;
  state.kytScreening = null;
  state.kytWidgetResult = null;
  state.kytError = null;
  state.loading = false;
  state.migrationStep1 = null;
  state.migrationStep2 = null;
  state.migrationError = null;
  state.dataError = errorMessage(err, 'Failed to configure indexer client');
  ctx.rerender();
}

function isLocalLoopbackBaseUrlForAccount(baseUrl: string | null | undefined): boolean {
  if (!baseUrl) return false;
  try {
    const host = new URL(baseUrl).hostname.toLowerCase();
    return host === 'localhost' || host === '127.0.0.1' || host === '[::1]' || host === '::1';
  } catch {
    return false;
  }
}

function isDefaultTestWalletForAccount(address: string | null | undefined): boolean {
  if (!address) return false;
  try {
    return canonicalizeTonAddress(address).raw === canonicalizeTonAddress(DEFAULT_TEST_WALLET_ADDRESS).raw;
  } catch {
    return address.trim().toLowerCase() === DEFAULT_TEST_WALLET_ADDRESS.toLowerCase();
  }
}

function normalizeLocalTestAccountForUi(account: UserAccountRecord): UserAccountRecord {
  const decimalize = (raw: string | undefined): string => {
    const text = (raw ?? '0').trim();
    if (!text) return '0.0';
    return /^[0-9]+$/.test(text) ? `${text}.0` : text;
  };
  return {
    ...account,
    positions: account.positions.map((pos) => {
      const suffix = Math.max(0, Math.trunc(pos.marketId)).toString(16).padStart(2, '0').slice(-2);
      return {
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
            : `0:a1e5${'0'.repeat(58)}${suffix}`,
      };
    }),
  };
}

function buildLocalTestAccountFallback(
  ctx: SettingsPanelsContext,
  address: string,
  client: IndexerClient
): UserAccountRecord | null {
  const state = ctx.state;
  if (state.mode !== 'demo') return null;
  if (client.mode !== 'demo' && !isLocalLoopbackBaseUrlForAccount(client.baseUrl)) return null;
  if (!isDefaultTestWalletForAccount(address)) return null;
  if (!state.localLedger) return null;
  let raw = address;
  try {
    raw = canonicalizeTonAddress(address).raw;
  } catch {
    // keep provided address
  }
  try {
    return normalizeLocalTestAccountForUi(
      buildLocalTestAccountRecord(
        raw,
        state.localLedger,
        state.marketsResp?.markets ?? [],
        state.livePrices
      )
    );
  } catch {
    return null;
  }
}

export async function actionFetchAccount(ctx: SettingsPanelsContext): Promise<void> {
  const { state } = ctx;
  const client = state.client;
  const watched = ctx.walletAddressRaw();
  const gen = ctx.walletGeneration?.() ?? 0;
  const isStale = (): boolean =>
    state.client !== client ||
    (ctx.walletGeneration?.() ?? 0) !== gen ||
    ctx.walletAddressRaw() !== watched;
  if (!watched) {
    if (state.client !== client) return;
    state.account = null;
    state.accountError = null;
    state.accountNotice = null;
    return;
  }
  const localAccount =
    buildLocalTestAccountFallback(ctx, watched, client) ??
    (ctx.localTestAccountFor ? ctx.localTestAccountFor(watched) : null);
  if (localAccount) {
    if (isStale()) return;
    state.account = localAccount;
    state.accountError = null;
    state.accountNotice = null;
    return;
  }
  try {
    const account = await client.getPositions(watched);
    if (isStale()) return;
    state.account = account;
    state.accountError = null;
    state.accountNotice = null;
  } catch (err) {
    if (isStale()) return;
    const apiCode = err instanceof IndexerApiError ? String(err.code ?? '') : '';
    const noPositionError =
      err instanceof IndexerApiError &&
      (err.status === 404 ||
        err.code === 'not_found' ||
        apiCode === 'position_not_found' ||
        /position_not_found/i.test(err.apiError ?? '') ||
        /position_not_found/i.test(err.message ?? ''));
    if (noPositionError) {
      const fallbackAccount =
        buildLocalTestAccountFallback(ctx, watched, client) ??
        (ctx.localTestAccountFor ? ctx.localTestAccountFor(watched) : null);
      if (fallbackAccount) {
        if (isStale()) return;
        state.account = fallbackAccount;
        state.accountError = null;
        state.accountNotice = null;
        return;
      }
    }
    if (isStale()) return;
    state.account = null;
    if (noPositionError) {
      const notice = ctx.tr(
        'Пока нет on-chain позиции — внесите обеспечение или займ, чтобы инициализировать.',
        'No on-chain position yet — supply or deposit collateral to initialize.'
      );
      state.accountError = null;
      state.accountNotice = notice;
      state.walletNotice = notice;
    } else {
      state.accountNotice = null;
      state.accountError = errorMessage(
        err,
        ctx.tr('Не удалось загрузить позиции', 'Failed to load positions')
      );
    }
  }
}

function currentActorAddressesFor(
  ctx: SettingsPanelsContext,
  extraAddresses: Array<string | null | undefined> = []
): string[] {
  const actors: string[] = [];
  const watched = ctx.walletAddressRaw();
  if (watched) actors.push(watched);
  if (ctx.state.mode === 'demo' && actors.length === 0) actors.push(DEMO_ADDRESS.raw);
  for (const extra of extraAddresses) {
    if (typeof extra === 'string' && extra.trim().length > 0) actors.push(extra.trim());
  }
  return actors;
}

function kytRefusalMessageCore(
  ctx: SettingsPanelsContext,
  screening: KytActorScreening | null,
  actionLabel: string
): string {
  if (!screening) {
    return ctx.tr(
      `KYT-проверка недоступна (fail-closed): нет валидного результата перед действием «${actionLabel}».`,
      `KYT screening unavailable (fail-closed): no valid screening result before ${actionLabel}.`
    );
  }
  return ctx.tr(
    `KYT-проверка отклонила действие «${actionLabel}»: ${screening.reason || 'адрес не прошёл проверку'}`,
    `KYT screening refused ${actionLabel}: ${screening.reason || 'address is not clear'}`
  );
}

export async function actionRefreshKytScreening(
  ctx: SettingsPanelsContext,
  extraAddresses: Array<string | null | undefined> = []
): Promise<KytActorScreening | null> {
  const { state } = ctx;
  const client = state.client;
  const demoMode = state.mode === 'demo';
  const actors = currentActorAddressesFor(ctx, extraAddresses);
  const gen = ctx.walletGeneration?.() ?? 0;
  const watchedBefore = ctx.walletAddressRaw();
  if (actors.length === 0) {
    state.kytScreening = null;
    state.kytError = ctx.tr(
      'Подключите или укажите адрес Basechain для KYT-проверки.',
      'Connect or watch a Basechain address to run KYT screening.'
    );
    return null;
  }
  const screening = await screenTransactionActors(client, actors, demoMode);
  if (
    state.client !== client ||
    (ctx.walletGeneration?.() ?? 0) !== gen ||
    ctx.walletAddressRaw() !== watchedBefore
  ) {
    return screening;
  }
  state.kytScreening = screening;
  state.kytError = screening.allowed ? null : screening.reason;
  return screening;
}

export async function actionRunKytScreenedAction<T>(
  ctx: SettingsPanelsContext,
  actorAddresses: Array<string | null | undefined>,
  actionLabel: string,
  action: () => Promise<T> | T
): Promise<{ allowed: boolean; screening: KytActorScreening; result?: T; error?: string }> {
  const { state } = ctx;
  const client = state.client;
  const demoMode = state.mode === 'demo';
  const gen = ctx.walletGeneration?.() ?? 0;
  const watchedBefore = ctx.walletAddressRaw();
  const gated = await runKytGatedAction(
    async () => {
      const screening = await screenTransactionActors(client, actorAddresses, demoMode);
      if (
        state.client !== client ||
        (ctx.walletGeneration?.() ?? 0) !== gen ||
        ctx.walletAddressRaw() !== watchedBefore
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
      error: kytRefusalMessageCore(ctx, gated.screening, actionLabel),
    };
  }
  return { allowed: true, screening: gated.screening, result: gated.result };
}

export async function actionReloadData(ctx: SettingsPanelsContext): Promise<void> {
  const { state } = ctx;
  const client = state.client;
  state.loading = true;
  state.healthState = 'loading';
  state.dataError = null;
  state.healthError = null;
  ctx.rerender();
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
      state.registryError = errorMessage(registryResult.error, 'Failed to load ProtocolRegistry');
    }
    state.migrationStep1 = null;
    state.migrationStep2 = null;
    state.migrationError = null;
    state.healthState = resolveHealthState(client.mode, health);
    state.healthError = formatHealthErrorSummary(health);
    if (
      state.busy === null &&
      !markets.markets.some((m) => m.marketId === state.selectedMarketId)
    ) {
      state.selectedMarketId = markets.markets[0]?.marketId ?? 0;
    }
    const upgradeMarkets = selectUpgradeRegistryMarkets(state.registry);
    if (
      state.migrationMarketId === null ||
      !upgradeMarkets.some((m) => m.marketId === state.migrationMarketId)
    ) {
      state.migrationMarketId = upgradeMarkets[0]?.marketId ?? null;
    }
    await actionFetchAccount(ctx);
    await actionRefreshKytScreening(ctx);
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
    state.kytError = errorMessage(err, 'KYT screening unavailable (fail-closed)');
    state.migrationStep1 = null;
    state.migrationStep2 = null;
    state.migrationError = null;
    state.dataError = errorMessage(err, 'Failed to query indexer');
  } finally {
    if (state.client === client) {
      state.loading = false;
      ctx.rerender();
    }
  }
}

function isTypingInFormControlLocal(): boolean {
  if (typeof document === 'undefined') return false;
  const active = document.activeElement;
  if (!active) return false;
  if (active instanceof HTMLTextAreaElement) return true;
  if (active instanceof HTMLInputElement) {
    const type = (active.type || 'text').toLowerCase();
    return !['button', 'submit', 'reset', 'checkbox', 'radio', 'file', 'range', 'color', 'image'].includes(type);
  }
  return active instanceof HTMLElement && active.isContentEditable;
}

function shouldSkipLivePollFor(ctx: SettingsPanelsContext): boolean {
  if (typeof document !== 'undefined' && document.hidden) return true;
  if (ctx.state.pqModalOpen === true || ctx.state.recoveryModalOpen === true) return true;
  if (ctx.state.busy) return true;
  if (isTypingInFormControlLocal()) return true;
  return false;
}

function refreshDataPayloadSnapshot(state: SettingsPanelState): string {
  return JSON.stringify({
    health: state.health,
    markets: state.marketsResp,
    account: state.account,
    epochId: state.health?.epochId ?? state.marketsResp?.epochId ?? null,
    epochTs: state.health?.epochTs ?? state.marketsResp?.epochTs ?? null,
    loading: state.loading === true,
    healthError: state.healthError ?? null,
    dataError: state.dataError ?? null,
    accountError: state.accountError ?? null,
    accountNotice: state.accountNotice ?? null,
  });
}

export async function actionRefreshData(ctx: SettingsPanelsContext): Promise<void> {
  if (shouldSkipLivePollFor(ctx)) return;
  const { state } = ctx;
  const client = state.client;
  const beforeSnapshot = refreshDataPayloadSnapshot(state);
  const beforeSelectedMarketId = state.selectedMarketId;
  try {
    const [health, markets] = await Promise.all([client.getHealth(), client.getMarkets()]);
    if (state.client !== client) return;
    state.health = health;
    state.marketsResp = markets;
    state.loading = false;
    state.dataError = null;
    state.healthState = resolveHealthState(client.mode, health);
    state.healthError = formatHealthErrorSummary(health);
    if (
      state.busy === null &&
      !markets.markets.some((m) => m.marketId === state.selectedMarketId)
    ) {
      state.selectedMarketId = markets.markets[0]?.marketId ?? 0;
    }
    if (ctx.walletAddressRaw()) await actionFetchAccount(ctx);
    if (state.client !== client) return;
    const afterSnapshot = refreshDataPayloadSnapshot(state);
    const selectionChanged =
      beforeSelectedMarketId !== undefined &&
      state.selectedMarketId !== beforeSelectedMarketId;
    if (afterSnapshot === beforeSnapshot && !selectionChanged) return;
    ctx.rerender();
  } catch (err) {
    if (state.client !== client) return;
    state.loading = false;
    state.health = null;
    state.healthState = 'error';
    state.healthError = null;
    if (!state.marketsResp) state.dataError = errorMessage(err, 'Failed to query indexer');
    ctx.rerender();
  }
}

let livePricesFetchInFlight = false;

export async function actionRefreshLivePrices(ctx: SettingsPanelsContext): Promise<void> {
  if (livePricesFetchInFlight) return;
  if (ctx.state.mode === 'demo') return;
  if (shouldSkipLivePollFor(ctx)) return;
  const startMode = ctx.state.mode;
  const startClient = ctx.state.client;
  livePricesFetchInFlight = true;
  try {
    const snapshot = await fetchLiveMarketPrices();
    if (!snapshot) return;
    const modeNow = String(ctx.state.mode);
    if (modeNow === 'demo' || modeNow !== String(startMode)) return;
    if (ctx.state.client !== startClient) return;
    if (ctx.state.livePrices?.fetchedAtSec === snapshot.fetchedAtSec) return;
    ctx.state.livePrices = snapshot;
    ctx.rerender();
  } catch {
    // Keep last-known live prices and fall back to indexer oracle prices.
  } finally {
    livePricesFetchInFlight = false;
  }
}

export function actionApplyCustomUrl(ctx: SettingsPanelsContext): void {
  const { state } = ctx;
  state.built = null;
  state.buildError = null;
  state.signError = null;
  state.lastTxSent = false;
  state.localTestApplied = false;
  if (!state.devModeUnlocked || !isDevModeAllowed(ctx)) return;
  // A custom indexer origin change invalidates every cached live-price,
  // history and wallet-balance entry (cache keys are origin-scoped).
  clearLivePricesCache();
  clearOnchainMarketHistoryCache();
  const swap = state.swap;
  if (swap) {
    swap.quoteGeneration += 1;
    swap.simulation = null;
    swap.simulationError = null;
    swap.simulationLoading = false;
    swap.receipt = null;
    swap.busy = false;
    swap.quoteStatusNotice = null;
    swap.quoteRefreshPending = false;
  }
  const wasDemo = state.mode === 'demo';
  // Keep the selected network/chain so a custom indexer URL never silently
  // masquerades as Mainnet (-239); when leaving demo, use the default network
  // resolution (safe Testnet fallback).
  state.mode =
    state.mode === 'mainnet' || state.mode === 'testnet'
      ? state.mode
      : resolveDefaultNetworkMode();
  if (wasDemo) {
    ctx.disconnectDemoWallet?.();
  }
  state.walletBalances = null;
  state.livePrices = null;
  state.livePriceHistory = {};
  state.inlinePqPrompt = false;
  state.account = null;
  state.accountError = null;
  state.accountNotice = null;
  state.kytScreening = null;
  state.kytWidgetResult = null;
  state.kytError = null;
  const raw = state.customUrl.trim();
  if (!raw) {
    setClientFailureFor(
      ctx,
      new Error(ctx.tr('Введите URL API со схемой http(s).', 'Enter an API base URL with an http(s) scheme.'))
    );
    return;
  }
  try {
    state.client = new AegisIndexerClient({ baseUrl: raw });
    state.walletNotice = null;
    state.dataError = null;
    void actionReloadData(ctx);
  } catch (err) {
    setClientFailureFor(ctx, err);
  }
}
