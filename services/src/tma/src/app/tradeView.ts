/**
 * Exchange Pair (Trade) view for the standalone Aegis Exchange App.
 *
 * Renders the single-row pair ticker bar, the 2/3 interactive chart card
 * (including real historical `Price` and embedded `IRM rate curve`),
 * the bottom position/liquidity/history card and the 1/3 sticky order ticket
 * with the liquidation-price preview, yield hint, one-click CTA and 4-line
 * receipt. Also exports the pure formatting/simulation helpers shared by the
 * sibling view modules so every module stays DOM-API + textContent only.
 */

import {
  buildPosInitTx,
  buildTransaction,
  canUseOneClickWtonWrap,
  computeAutoBorrowMaxDebtShares,
  computeAutoShareWithdrawMinAssetsOut,
  convertAssetsToShares,
  formatUnitsDisplay,
  getDefaultPoolAddress,
  getDefaultUserPositionAddress,
  getTxMarketConfig,
  isDeterministicUserPositionPlaceholder,
  isDirectPoolAction,
  isJettonAction,
  isPlaceholderAddress,
  isShareAction,
  isTonConnectChainMismatch,
  resolveMarketShareTotals,
  simulateHealthFactor,
  validateActionPreSign,
  actionRequiresPqSignature,
  HF_INFINITY_WAD,
  TX_ACTIONS,
  TX_MARKETS,
  WAD,
  type BuiltTransaction,
  type HfSimulationResult,
  type HfSimAction,
  type SimPoolState,
  type SimPositionState,
  type SimPrices,
  type TxAction,
  type WotsSignatureInput,
} from '../txBuilder';
import {
  computeMarketMetrics,
  inspectOracleDualProofCell,
  normalizeMarketTokenSymbol,
  resolveMarketColDecimals,
  resolveMarketLoanDecimals,
  resolveOracleFreshness,
  type MarketHistoryPoint,
  type MarketMetrics,
  type MarketTelemetry,
  type OracleDualProof,
  type ProtocolRegistryResponse,
  type UserPositionRecord,
} from '../apiClient';
import { Address } from '@ton/core';
import {
  extractCommittedKeystoreFromError,
  hexToBytesStrict,
  needsPqKeyAutoRenewal,
  PQ_ROTATION_RESERVE_LEAVES,
  resolveAegisPqSignatureMeters,
  resolveAvailableSigningSlot,
  sameAegisPqKeyIdentity,
  saveSelectedPqSlot,
  signWithAegisPqKeystoreFromVault,
  StaleKeystoreError,
  verifyAegisPqSignature,
  type AegisPqKeystoreV1,
  type AegisPqKeystoreVault,
  type PqPassphraseInput,
} from '../pqKeystore';
import type {
  LiveMarketPricesSnapshot,
  LivePriceHistoryResult,
  LiveTokenPrice,
  WalletTokenBalances,
} from '../livePrices';
import { fetchLivePairPriceHistory, normalizeIndexerBaseUrl } from '../livePrices';
import { getKytDisplayStatus, type KytActorScreening } from '../kytClient';
import {
  computeLiquidationMetrics,
  getAvailableActionBalance,
  resolvePendingWdColAssetsTokens,
  type LiquidationMetrics,
  type LiquidationSeverity,
  type LocalTestActionResult,
  type LocalTestLedgerState,
} from './localLedger';
import { canonicalizeTonAddress, toTonConnectRequest, type TonConnectRequest } from '../walletAdapter';
import { sanitizeAmountInput } from '../sanitize';
import {
  buildRecoveryModal,
  decodeRecoveryCode,
  encodeRecoveryCode,
  type RecoveryModalMode,
} from './recoveryModal';
import { buildTokenPairIcon } from '../tokenIcons';
import { buildArrowSvg, buildChevronSvg, buildCloseSvg, buildSettingsGearSvg, el, button } from './dom';
import {
  displayPairLabel,
  displayTokenSubtitle,
  displayTokenSymbol,
  fmtCompactUsd,
  fmtPriceUsd,
  fmtSignedPct,
  formatTimeShort,
  parseIndexedUnits,
  shortAddr,
  unitsToNumber,
} from './format';
import {
  fetchTonApiMarketHistoryResult,
  tonviewerAddressUrl,
  type OnchainHistoryEntry,
  type OnchainNetwork,
} from './onchainHistory';
import {
  PqOnchainReconciliationError,
  reconcileKeystoreForOnchainPosition,
} from './pqOnchainGate';
import type { UiLang } from './i18n';
import {
  buildPoolSeries,
  drawPoolChart,
  formatPoolHoverTimestampLabel,
  poolChartClientDxToPlotFraction,
  poolChartClientXToPlotNormX,
  type PoolChartLineStyle,
  type PoolChartMetric,
  type PoolChartPlotGeometry,
  type PoolChartPoint,
  type PoolChartTimeframe,
} from '../poolChart';
import {
  computeIrmRates,
  deriveRStarAprPct,
  drawIrmChart,
  resolveMarketKinkPct,
  resolveMarketIrmParams,
} from '../irmChart';
import {
  expectedChainForMode,
  isWalletChainMismatch,
} from '../networkGuard';
import {
  PREVIEW_BADGE_LABEL,
  PREVIEW_CAPTION,
  explorerNetworkForMode,
  tonExplorerAddressUrl,
} from '../registryStatus';
import { newKeystorePasswordError } from '../passwordPolicy';

// ---------------------------------------------------------------------------
// Shared primitive / formatting helpers (reused by sibling view modules)
// ---------------------------------------------------------------------------

export function badge(
  text: string,
  kind: 'ok' | 'warn' | 'danger' | 'accent' | 'neutral' = 'neutral'
): HTMLSpanElement {
  return el('span', `badge ${kind}`, text);
}

export function statusLine(text: string, kind: 'ok' | 'error' | 'plain' = 'plain'): HTMLDivElement {
  return el('div', kind === 'plain' ? 'status-line' : `status-line ${kind}`, text);
}

export function progressBar(value: number, max: number, kind = '', tall = false): HTMLProgressElement {
  const p = el('progress', `bar ${kind}${tall ? ' tall' : ''}`.trim());
  const safeMax = Number.isFinite(max) && max > 0 ? max : 1;
  p.max = safeMax;
  p.value = Number.isFinite(value) ? Math.max(0, Math.min(safeMax, value)) : 0;
  return p;
}

function formatFinitePercent(value: number, digits = 2): string {
  return Number.isFinite(value) ? `${value.toFixed(digits)}%` : '—';
}

export function textInput(
  id: string,
  value: string,
  placeholder: string,
  className = 'field-input'
): HTMLInputElement {
  const input = el('input', className);
  input.id = id;
  input.type = 'text';
  input.value = value;
  input.placeholder = placeholder;
  return input;
}

export function field(
  labelText: string,
  control: HTMLElement,
  hintText?: string,
  full = false
): HTMLDivElement {
  const wrap = el('div', full ? 'field field-full' : 'field');
  const label = el('label', undefined, labelText);
  if (control.id) label.htmlFor = control.id;
  wrap.append(label, control);
  if (hintText) wrap.append(el('div', 'hint', hintText));
  return wrap;
}

export function selectInput(
  id: string,
  options: Array<{ value: string; label: string }>,
  value: string
): HTMLSelectElement {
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

export function addPositionItem(parent: HTMLElement, label: string, value: string): void {
  const item = el('div', 'position-item');
  item.append(el('span', 'stat-label', label), el('strong', undefined, value));
  parent.append(item);
}

export function makeAddPositionItem(parent: HTMLElement): (label: string, value: string) => void {
  return (label, value) => addPositionItem(parent, label, value);
}

export function compactNumber(value: number): string {
  if (!Number.isFinite(value)) return '—';
  const abs = Math.abs(value);
  if (abs >= 1_000_000_000) return `${(value / 1_000_000_000).toFixed(2)}B`;
  if (abs >= 1_000_000) return `${(value / 1_000_000).toFixed(2)}M`;
  if (abs >= 1_000) return `${(value / 1_000).toFixed(1)}K`;
  if (abs >= 1) return value.toFixed(2);
  if (abs === 0) return '0';
  return value.toFixed(4);
}

export function formatUsd(value: number): string {
  return fmtCompactUsd(value);
}

export function formatGuardAmount(raw: string): string {
  if (!/^[0-9]+$/.test(raw)) return raw.slice(0, 24);
  const trimmed = raw.replace(/^0+(?=\d)/, '');
  if (trimmed.length > 24) return `${trimmed.slice(0, 12)}… (${trimmed.length} digits)`;
  return trimmed.replace(/\B(?=(\d{3})+(?!\d))/g, ',');
}

export interface PerTxCapDisplayOptions {
  colDecimals: number;
  loanDecimals: number;
  colSymbol: string;
  loanSymbol: string;
}

export function formatCapAmount(raw: string, decimals: number, symbol: string): string {
  const trimmed = raw.trim();
  if (!/^[0-9]+$/.test(trimmed)) return formatGuardAmount(raw);
  const units = parseIndexedUnits(trimmed, decimals);
  const formatted = formatUnitsCompact(units, decimals);
  const displaySymbol = displayTokenSymbol(symbol);
  return displaySymbol ? `${formatted} ${displaySymbol}` : formatted;
}

/**
 * Formats on-chain per-tx guards. `maxSingleBorrow` is denominated in loan base
 * units; `maxSingleWithdraw` is compared against the withdrawn asset's base
 * units (collateral for withdraw_col, loan/supply for withdraw_sup), so the
 * withdraw guard is shown against both assets.
 */
export function formatPerTxCaps(
  maxSingleBorrow: string | undefined,
  maxSingleWithdraw: string | undefined,
  opts: PerTxCapDisplayOptions,
  tr: (ru: string, en: string) => string
): string[] {
  const capDisabled = (value: string | undefined): boolean =>
    value === undefined || /^0+$/.test(value.trim());
  if (maxSingleBorrow === undefined && maxSingleWithdraw === undefined) return [];
  if (capDisabled(maxSingleBorrow) && capDisabled(maxSingleWithdraw)) {
    return [tr('Без лимита на транзакцию', 'No per-tx cap')];
  }
  const parts: string[] = [];
  if (maxSingleBorrow !== undefined) {
    parts.push(
      capDisabled(maxSingleBorrow)
        ? `${tr('Займ', 'Borrow')}: ${tr('без лимита', 'no limit')}`
        : `${tr('Займ', 'Borrow')}: ${tr('до', 'up to')} ${formatCapAmount(
            maxSingleBorrow,
            opts.loanDecimals,
            opts.loanSymbol
          )}`
    );
  }
  if (maxSingleWithdraw !== undefined) {
    if (capDisabled(maxSingleWithdraw)) {
      parts.push(`${tr('Вывод', 'Withdraw')}: ${tr('без лимита', 'no limit')}`);
    } else {
      const colCap = formatCapAmount(maxSingleWithdraw, opts.colDecimals, opts.colSymbol);
      const loanCap = formatCapAmount(maxSingleWithdraw, opts.loanDecimals, opts.loanSymbol);
      parts.push(
        `${tr('Вывод', 'Withdraw')}: ${tr('до', 'up to')} ${colCap} ${tr(
          '(обеспечение)',
          '(collateral)'
        )} / ${loanCap} ${tr('(поставка)', '(supply)')}`
      );
    }
  }
  return parts;
}

export function formatUnitsCompact(units: bigint, decimals: number): string {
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

export function formatHfNumber(hf: number): string {
  if (!Number.isFinite(hf) || hf >= 1_000_000_000) return '∞';
  return hf.toFixed(4).replace(/0+$/, '').replace(/\.$/, '');
}

export function formatWad(wad: bigint, digits = 4): string {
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

export function formatSignedWad(delta: bigint): string {
  if (delta === 0n) return '0';
  const abs = delta < 0n ? -delta : delta;
  const sign = delta > 0n ? '+' : '-';
  if (abs >= 10n ** 27n) return `${sign}∞`;
  return `${sign}${formatWad(abs, 4)}`;
}

export function parseDecimalUnits(raw: string, decimals: number): bigint | null {
  const trimmed = raw.trim();
  if (!/^[0-9]+(\.[0-9]+)?$/.test(trimmed)) return null;
  const dot = trimmed.indexOf('.');
  const whole = dot === -1 ? trimmed : trimmed.slice(0, dot);
  const frac = dot === -1 ? '' : trimmed.slice(dot + 1);
  if (whole.length > 30 || frac.length > 64) return null;
  const padded = decimals <= 0 ? '' : (frac + '0'.repeat(decimals)).slice(0, decimals);
  try {
    return BigInt((whole + padded).replace(/^0+(?=\d)/, ''));
  } catch {
    return null;
  }
}

export function parseIntegerString(raw: string): bigint | null {
  const trimmed = raw.trim();
  if (trimmed === '') return 0n;
  if (!/^[0-9]+$/.test(trimmed) || trimmed.length > 40) return null;
  try {
    return BigInt(trimmed);
  } catch {
    return null;
  }
}

export function usdToWad(value: number): bigint {
  if (!Number.isFinite(value) || value <= 0) throw new RangeError('price must be positive');
  return BigInt(Math.round(value * 1_000_000)) * 1_000_000_000_000n;
}

export function safeBigIntString(value: string): bigint {
  try {
    return BigInt(value);
  } catch {
    return 0n;
  }
}

export function formatGroupedInt(n: number): string {
  return Math.max(0, Math.trunc(n))
    .toString()
    .replace(/\B(?=(\d{3})+(?!\d))/g, ' ');
}

export function formatNumberAmount(value: number): string {
  if (!Number.isFinite(value)) return '0';
  if (Math.abs(value) >= 1000) {
    return value.toLocaleString('en-US', { maximumFractionDigits: 2 });
  }
  return value.toLocaleString('en-US', { maximumFractionDigits: 4 });
}

export function formatKinkPct(kinkPct: number): string {
  return Number.isInteger(kinkPct) ? String(kinkPct) : kinkPct.toFixed(2);
}

function marketQuotesInLoanSymbol(market: Pick<MarketTelemetry, 'loanSymbol'>): boolean {
  const loanSymbol =
    typeof market.loanSymbol === 'string' ? market.loanSymbol.trim().toUpperCase() : '';
  return loanSymbol.length > 0 && loanSymbol !== 'USDT' && loanSymbol !== 'USD';
}

function formatMarketPairPrice(
  market: Pick<MarketTelemetry, 'loanSymbol'>,
  price: number,
  trimZeros = false
): string {
  if (!marketQuotesInLoanSymbol(market)) return fmtPriceUsd(price);
  const fixed = price.toFixed(4);
  const value = trimZeros ? fixed.replace(/0+$/, '').replace(/\.$/, '') : fixed;
  return `${value} ${displayTokenSymbol(market.loanSymbol)}`;
}

export function formatPairPrice(market: MarketTelemetry, metrics: MarketMetrics): string {
  return formatMarketPairPrice(market, metrics.oraclePairPrice, true);
}

export function marketHumanSubtitle(market: MarketTelemetry): string {
  return displayTokenSubtitle(market.colSymbol, market.loanSymbol);
}

export function errorMessage(err: unknown, fallback: string): string {
  if (err instanceof Error && err.message) return err.message;
  if (typeof err === 'string' && err) return err;
  return fallback;
}

/**
 * Turn raw TON Connect / wallet SDK error noise into one calm, human line.
 * Strips SDK wrapper prefixes and maps the common "transaction was not sent"
 * wallet error to a clear retry hint.
 */
export function friendlyWalletError(
  err: unknown,
  tr?: (ru: string, en: string) => string
): string {
  const localize = tr ?? ((_ru: string, en: string) => en);
  let raw = '';
  if (err instanceof Error && typeof err.message === 'string') {
    raw = err.message;
  } else if (typeof err === 'string') {
    raw = err;
  } else if (err && typeof err === 'object' && typeof (err as { message?: unknown }).message === 'string') {
    raw = (err as { message: string }).message;
  } else if (err !== null && err !== undefined) {
    try {
      raw = String(err);
    } catch {
      raw = '';
    }
  }
  let cleaned = raw
    .replace(/\[TON_CONNECT_SDK_ERROR\]/gi, ' ')
    .replace(/\bTonConnectUIError\s*:?/gi, ' ')
    .replace(/\bTonConnectError\s*:?/gi, ' ')
    .replace(/TON Connect transaction failed\s*:?/gi, ' ')
    .replace(/\s+/g, ' ')
    .trim()
    .replace(/^[\s:—-]+/, '')
    .trim();
  if (/transaction was not sent/i.test(cleaned) || /transaction was not sent/i.test(raw)) {
    return localize(
      'Транзакция не была отправлена. Проверьте кошелёк и попробуйте ещё раз.',
      'Transaction was not sent. Check your wallet and try again.'
    );
  }
  if (!cleaned) {
    return localize(
      'Не удалось отправить транзакцию. Попробуйте ещё раз.',
      'Transaction could not be sent. Please try again.'
    );
  }
  return cleaned;
}

function isWalletAbortError(err: unknown): boolean {
  const record = typeof err === 'object' && err !== null ? (err as { name?: unknown; message?: unknown }) : null;
  if (record && record.name === 'AbortError') return true;
  const message =
    err instanceof Error
      ? err.message
      : typeof err === 'string'
        ? err
        : record && typeof record.message === 'string'
          ? record.message
          : '';
  return /abort|cancel|closed|reject|disconnect/i.test(message);
}

export function copyButton(
  ctx: Pick<TradeViewContext, 't' | 'copyText' | 'showToast'>,
  label: string,
  getText: () => string,
  id?: string
): HTMLButtonElement {
  const b = button(label, 'copy-btn', id);
  b.addEventListener('click', () => {
    void ctx.copyText(getText()).then((ok) => {
      b.textContent = ok ? ctx.t('copied') : ctx.t('copy_failed');
      ctx.showToast(ok ? ctx.t('toast_copied') : ctx.t('toast_copy_failed'));
      setTimeout(() => {
        b.textContent = label;
      }, 1200);
    });
  });
  return b;
}

export function actionDecimalsFor(
  market: MarketTelemetry,
  action: TxAction,
  isCol: boolean
): number {
  const colDecimals = marketColDecimals(market);
  const loanDecimals = marketLoanDecimals(market);
  if (action === 'wton_wrap') return 9;
  if (action === 'withdraw_col' || action === 'deposit_col') return colDecimals;
  if (action === 'emergency_exit') return isCol ? colDecimals : loanDecimals;
  return loanDecimals;
}

export function actionSymbolFor(
  market: MarketTelemetry,
  action: TxAction,
  isCol: boolean
): string {
  if (action === 'wton_wrap') return displayTokenSymbol('TON');
  if (action === 'withdraw_col' || action === 'deposit_col') return displayTokenSymbol(market.colSymbol);
  if (action === 'emergency_exit') {
    return displayTokenSymbol(isCol ? market.colSymbol : market.loanSymbol);
  }
  return displayTokenSymbol(market.loanSymbol);
}

export function parseShareString(raw: string | undefined): bigint | null {
  if (raw === undefined) return null;
  if (!/^[0-9]+$/.test(raw) || raw.length > 80) return null;
  try {
    return BigInt(raw);
  } catch {
    return null;
  }
}

export function positionHasDebt(record: UserPositionRecord | null, loanDecimals: number): boolean {
  if (!record) return false;
  const debtShares = parseShareString(record.debtShares);
  if (debtShares !== null && debtShares > 0n) return true;
  return parseIndexedUnits(record.debtAmount, loanDecimals) > 0n;
}

// ---------------------------------------------------------------------------
// Vault / WASM status localization (shared with settingsPanels)
// ---------------------------------------------------------------------------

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
  'Password must be at least 8 characters': 'vault_ks_password_too_short',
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

const VAULT_KS_RU: Record<string, string> = {
  vault_ks_none:
    'Зашифрованный Tinta PQ Keystore v1 не загружен. Введите пароль, чтобы создать или импортировать его.',
  vault_ks_found:
    'Зашифрованный Tinta PQ Keystore v1 найден в локальном хранилище. Введите пароль для разблокировки.',
  vault_ks_legacy:
    'Найден устаревший конверт keystore. Импортируйте резервную копию Tinta PQ Keystore v1 JSON для миграции.',
  vault_ks_corrupt: 'Сохранённый зашифрованный keystore повреждён. Импортируйте корректную резервную копию.',
  vault_ks_storage_unavailable: 'Локальное хранилище недоступно.',
  vault_ks_password_required: 'Введите пароль (он не сохраняется в хранилище).',
  vault_ks_password_too_short: 'Пароль должен содержать минимум 8 символов.',
  vault_ks_deriving: 'Вывод корня XMSS в WASM (H=12)…',
  vault_ks_unlocking: 'Разблокировка зашифрованного keystore…',
  vault_ks_none_stored: 'Зашифрованный Tinta PQ Keystore v1 ещё не сохранён.',
  vault_ks_invalid_password: 'Неверный пароль или повреждённый keystore.',
  vault_ks_unlock_first: 'Разблокируйте или создайте keystore перед экспортом.',
  vault_ks_exporting: 'Перешифровка keystore с новыми salt/IV…',
  vault_ks_exported:
    'Tinta PQ Keystore v1 JSON экспортирован (новые salt/IV; только шифртекст).',
  vault_ks_export_failed: 'Ошибка экспорта: требуется пароль, совпадающий с keystore.',
  vault_ks_importing: 'Импорт и перешифровка keystore…',
  vault_ks_imported:
    'Tinta PQ Keystore v1 JSON импортирован и перешифрован с новыми salt/IV.',
  vault_ks_import_failed: 'Ошибка импорта: некорректный JSON, схема или пароль.',
  vault_ks_locked: 'Keystore заблокирован; открытый seed удалён из памяти.',
  vault_ks_vault_unavailable: 'Хранилище keystore недоступно.',
  vault_ks_unlock_before_reserve:
    'Разблокируйте зашифрованный keystore перед резервированием WOTS+C leaf.',
  vault_ks_reserving: 'Резервирование WOTS+C leaf в зашифрованном хранилище…',
};

export function localizeVaultStatus(lang: UiLang, text: string): string {
  if (lang !== 'ru') return text;
  const key = VAULT_STATUS_I18N[text];
  if (key && VAULT_KS_RU[key]) return VAULT_KS_RU[key];
  const stored = text.match(
    /^Encrypted Tinta PQ Keystore v1 stored \(root (0x[0-9a-f]+…), fingerprint (0x[0-9a-f]+…)\)\.$/
  );
  if (stored) {
    return `Зашифрованный Tinta PQ Keystore v1 сохранён (корень ${stored[1]}, отпечаток ${stored[2]}).`;
  }
  const unlocked = text.match(
    /^Unlocked Tinta PQ Keystore v1 \(root (0x[0-9a-f]+…), fingerprint (0x[0-9a-f]+…)\)\.$/
  );
  if (unlocked) {
    return `Tinta PQ Keystore v1 разблокирован (корень ${unlocked[1]}, отпечаток ${unlocked[2]}).`;
  }
  const couldNotCreatePrefix = 'Could not create keystore in WASM: ';
  if (text.startsWith(couldNotCreatePrefix)) {
    return `Не удалось создать keystore в WASM: ${text.slice(couldNotCreatePrefix.length)}`;
  }
  const invalidStoredPrefix = 'Stored encrypted keystore is invalid: ';
  if (text.startsWith(invalidStoredPrefix)) {
    return `Сохранённый зашифрованный keystore некорректен: ${text.slice(invalidStoredPrefix.length)}`;
  }
  const failClosedPrefix = 'Leaf tracker fail-closed: ';
  if (text.startsWith(failClosedPrefix)) {
    return `Трекер листьев в fail-closed: ${text.slice(failClosedPrefix.length)}`;
  }
  const reserved = text.match(
    /^Reserved WOTS\+C leaf (\d+) \(slot (\d+), offset (\d+)\) and committed the updated encrypted keystore\.$/
  );
  if (reserved) {
    return `Зарезервирован WOTS+C leaf ${reserved[1]} (слот ${reserved[2]}, смещение ${reserved[3]}); обновлённый зашифрованный keystore зафиксирован.`;
  }
  const refusedPrefix = 'Leaf reservation refused: ';
  if (text.startsWith(refusedPrefix)) {
    return `Резервирование leaf отклонено: ${text.slice(refusedPrefix.length)}`;
  }
  const migrationSigned = text.match(
    /^Signed V1→V2 migration Step 1 \((.+)\) at leaf (\d+); verified in WASM; slot committed before signing\.$/
  );
  if (migrationSigned) {
    return `Подписана миграция V1→V2 Шаг 1 (${migrationSigned[1]}) на leaf ${migrationSigned[2]}; проверено в WASM; слот зафиксирован до подписи.`;
  }
  const actionSigned = text.match(
    /^Signed (.+) on (.+) at leaf (\d+) \(slot (\d+), offset (\d+), counter (\d+)\); verified in WASM; slot state committed before signing\.$/
  );
  if (actionSigned) {
    return `Подписано: ${actionSigned[1]} на ${actionSigned[2]}, leaf ${actionSigned[3]} (слот ${actionSigned[4]}, смещение ${actionSigned[5]}, counter ${actionSigned[6]}); проверено в WASM; состояние слота зафиксировано до подписи.`;
  }
  return text;
}

export function localizedWasmStatus(lang: UiLang, wasmStatus: string): string {
  const ru = lang === 'ru';
  if (wasmStatus === 'WASM not loaded yet') return ru ? 'ещё не загружен' : 'not loaded yet';
  if (wasmStatus === 'Loading aegis_pq_wasm.wasm…') {
    return ru ? 'загрузка aegis_pq_wasm.wasm…' : 'loading aegis_pq_wasm.wasm…';
  }
  if (wasmStatus === 'WASM ready (real aegis_pq_wasm.wasm)') {
    return ru ? 'готов (реальный aegis_pq_wasm.wasm)' : 'ready (real aegis_pq_wasm.wasm)';
  }
  const failedPrefix = 'WASM load failed: ';
  if (wasmStatus.startsWith(failedPrefix)) {
    const detail = wasmStatus.slice(failedPrefix.length);
    return ru ? `ошибка загрузки: ${detail}` : `load failed: ${detail}`;
  }
  return wasmStatus;
}

// ---------------------------------------------------------------------------
// Metadata-driven market helpers (supports marketIds 0..31 in UI flows)
// ---------------------------------------------------------------------------

function marketColDecimals(market: MarketTelemetry): number {
  return resolveMarketColDecimals(market);
}

function marketLoanDecimals(market: MarketTelemetry): number {
  return resolveMarketLoanDecimals(market);
}

function marketHfTargetWad(market: MarketTelemetry): bigint | null {
  try {
    return getTxMarketConfig(market.marketId).hfTargetWad;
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

// ---------------------------------------------------------------------------
// Types
// ---------------------------------------------------------------------------

export type TradeChartMode = PoolChartMetric | 'irm';

/**
 * Honest chart time ranges exposed by the pair chart controls. `'1y'` is kept
 * as an explicit range value so the UI can request it without mislabelling a
 * shorter window as a full year.
 */
export type LineChartTimeframe = PoolChartTimeframe | '1y';

export type { MarketHistoryPoint };

function adoptVaultKeystoreIfSessionMatches(
  state: {
    unlockedKeystore: AegisPqKeystoreV1 | null;
    unlockedPassphrase: string;
    unlockedPassphraseKey?: CryptoKey | null;
    ksStatus: string;
    ksStatusKind: 'info' | 'ok' | 'error';
  },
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
    state.ksStatus =
      'Keystore in browser storage was replaced in another tab; session locked — enter the new key password to unlock.';
    state.ksStatusKind = 'error';
    return null;
  }
  state.unlockedKeystore = latest;
  syncLeafTracker(latest);
  return latest;
}

export interface TradeSessionTx {
  timeSec: number;
  marketLabel: string;
  actionLabel: string;
  amountText: string;
  signed: boolean;
  hashShort: string;
}

export interface UiSnapshot {
  pool: SimPoolState;
  position: SimPositionState;
  prices: SimPrices;
  record: UserPositionRecord | null;
  authoritativeHfWad: bigint | null;
  simulatorPreview: boolean;
}

export interface HfPresentation {
  hfTarget: number | null;
  live: { value: number | null; authoritative: boolean };
  hfKind: string;
  statusLabel: string;
  statusKind: 'neutral' | 'ok' | 'warn' | 'danger';
  ltvPct: number | null;
  liquidationPriceInLoan: number | null;
  bufferPct: number | null;
  metrics: LiquidationMetrics | null;
}

export type ChartPopoverKind = 'tf' | 'style' | 'fx' | 'gear';
export type ChartOptionKey =
  | 'logScale'
  | 'showVolume'
  | 'showGrid'
  | 'showLastLine'
  | 'showMa7'
  | 'showEma20';

export type TradeAction = TxAction;

export interface PendingTradeTx {
  marketId: number;
  action: TradeAction;
  amountInput: string;
  amountLabel: string;
  sentAtMs: number;
  explorerUrl: string | null;
}

export interface TradeState {
  lang: UiLang;
  mode: 'mainnet' | 'testnet' | 'demo';
  /** Optional indexer client (or base URL carrier) for same-host OHLCV requests. */
  client?: { baseUrl?: string | null } | null;
  route: 'markets' | 'trade' | 'swap';
  selectedMarketId: number;
  selectedSlot: number;
  account: {
    address?: string;
    positions?: UserPositionRecord[];
    xmssHeight?: number;
    xmssRootHex?: string;
    tep911BackupHash?: string | null;
  } | null;
  accountError: string | null;
  walletError: string | null;
  registry: ProtocolRegistryResponse | null;
  registryConfigured?: boolean | null;
  action: TxAction;
  amountInput: string;
  guardInput: string;
  exitIsCol: boolean;
  claimIsCol: boolean;
  recipientInput: string;
  poolAddressInput: string;
  userPositionAddressInput: string;
  userJettonWalletAddressInput: string;
  wtonMasterInput: string;
  oneClickDepositCol: boolean;
  priceDropPct: number;
  built: BuiltTransaction | null;
  buildError: string | null;
  signError: string | null;
  lastSign: {
    verified: boolean;
    opId: bigint;
    msgHashHex: string;
    payloadHashHex: string;
    signatureHex: string;
    signaturePreview: string;
    signatureLength: number;
    actionLabel: string;
    marketName: string;
    leafIdx: number;
    slot: number;
    slotOffset: number;
    counter: number;
    latencyMs: number;
    signMs: number;
    verifyMs: number;
    bocHex: string;
    bocBase64: string;
  } | null;
  unlockedKeystore: AegisPqKeystoreV1 | null;
  unlockedPassphrase: string;
  unlockedPassphraseKey?: CryptoKey | null;
  ksStatus: string;
  ksStatusKind: 'info' | 'ok' | 'error';
  busy: string | null;
  wasmStatus: string;
  wasmReady: boolean;
  walletNotice: string | null;
  inlinePqPrompt: boolean;
  terminalMoreOpen: boolean;
  hasStoredKeystore: boolean;
  recoveryModalOpen?: boolean;
  pqModalOpen?: boolean;
  pqModalError?: string | null;
  recoveryModalMode?: RecoveryModalMode;
  recoverySavedMethod?: 'none' | 'file' | 'code';
  recoveryConfirmed?: boolean;
  recoveryCodeRevealed?: boolean;
  recoveryRestoreInput?: string;
  recoveryRestoreError?: string | null;
  recoveryKeystoreJson?: string | null;
  openPanels: Set<string>;
  pairDropdownOpen: boolean;
  chartMetric: TradeChartMode;
  chartTimeframe: LineChartTimeframe;
  chartLineStyle: PoolChartLineStyle;
  chartLogScale: boolean;
  chartShowVolume: boolean;
  chartShowGrid: boolean;
  chartShowLastLine: boolean;
  chartShowMa7: boolean;
  chartShowEma20: boolean;
  chartViewStart: number | null;
  chartViewEnd: number | null;
  chartOpenPopover: ChartPopoverKind | null;
  chartHoverNormX: number | null;
  tradeBottomTab: 'position' | 'liquidity' | 'history';
  kytScreening: KytActorScreening | null;
  health?: {
    epochId?: string | null;
    epochTs?: number | null;
    epochRootHex?: string | null;
  } | null;
  marketsResp?: { epochId?: string | null; epochRootHex?: string | null } | null;
  livePrices: LiveMarketPricesSnapshot | null;
  livePriceHistory: Record<string, LivePriceHistoryResult>;
  realPoolHistory: Record<string, MarketHistoryPoint[] | null>;
  sessionFlowsUsd: Record<number, number>;
  sessionTxHistory: TradeSessionTx[];
  lastTxSent: boolean;
  pendingTradeTx?: PendingTradeTx | null;
  migrationStep1?: unknown | null;
  migrationStep2?: unknown | null;
  migrationStep1Sent?: boolean;
  migrationStep2Sent?: boolean;
  migrationError?: string | null;
  localTestApplied: boolean;
  irmUtilPct: number | null;
  localLedger: LocalTestLedgerState;
  walletBalances: WalletTokenBalances | null;
  devModeUnlocked: boolean;
  dataError?: string | null;
}

export interface TradeViewContext {
  state: TradeState;
  t(key: string): string;
  tr(ru: string, en: string): string;
  sortedMarkets(): MarketTelemetry[];
  currentMarket(): MarketTelemetry | null;
  currentMetrics(market: MarketTelemetry): MarketMetrics;
  resolveActivePositionRecord(marketId: number): UserPositionRecord | null;
  resolveSelectedPoolAddress(marketId: number): string | null;
  ownerRaw(): string | null;
  fetchOracleDualProof(marketId: number): Promise<OracleDualProof>;
  currentNetworkId(): number;
  hasLiveStoredKeystore(): boolean;
  copyText(text: string): Promise<boolean>;
  showToast(message: string): void;
  rerender(): void;
  invalidateDraft(): void;
  actionDisplayLabel(action: TxAction): string;
  onActionSelect(action: TxAction): void;
  onMoreToggle(): void;
  onPanelToggle(key: string): void;
  onPrimaryAction(): void;
  onInlinePqSubmit(mode: 'unlock' | 'create', password: string): void;
  onCancelInlinePq(): void;
  onClaimRefund(isCol: boolean): void;
  onResetDraft(): void;
  onTxHistoryLink(): void;
  onOpenTrade(marketId: number): void;
  onPairDropdownToggle(): void;
  onChartModeSelect(mode: TradeChartMode): void;
  onTimeframeSelect(tf: LineChartTimeframe): void;
  onBottomTabSelect(tab: 'position' | 'liquidity' | 'history'): void;
  onSelectSlot(slot: number): void;
  slotLeafNext(slot: number): number;
  modalMaxAmount(market: MarketTelemetry): string;
  presetAmountFor(market: MarketTelemetry, pct: number): string;
  primaryActionLabel(market: MarketTelemetry): string;
  buildPostTradeHfDelta(market: MarketTelemetry, snapshot: UiSnapshot): string;
  onOpenSettings(tab?: 'pq'): void;
  onOpenPqModal?(): void;
  onRequestPqAuth?(): boolean;
  onRequestPqInitSetup?(marketId: number): boolean;
  onAutoRenewPqKey?: (opts?: { resumeAction?: boolean }) => Promise<boolean>;
  keystoreVault: AegisPqKeystoreVault | null;
  runKytScreenedAction<T>(
    actorAddresses: Array<string | null | undefined>,
    actionLabel: string,
    action: () => Promise<T> | T
  ): Promise<{ allowed: boolean; result?: T; error?: string }>;
  fetchAccount(): Promise<void>;
  nextOpId(): bigint;
  syncLeafTrackerFromKeystore(ks: AegisPqKeystoreV1): void;
  reconcileKeystoreFromVault(): AegisPqKeystoreV1 | null;
  setPendingFocus(id: string | null): void;
  openWalletModal(): void;
  createEncryptedKeystore(password: string): Promise<void>;
  unlockKeystore(password: string): Promise<void>;
  walletAddressRaw(): string | null;
  walletMode: 'watch' | 'tonconnect' | null;
  walletSendTransaction: ((tx: TonConnectRequest) => Promise<{ boc?: string } | void>) | null;
  walletConnectedChain?(): string | null;
  cancelPendingWalletTx?: () => void;
  hasPendingWalletTx?: () => boolean;
  onTradeTxSent?: (info: {
    marketId: number;
    action: TradeAction;
    amountInput: string;
    amountLabel: string;
  }) => void;
  onDismissPendingTradeTx?: () => void;
  onRetryMarkets?: () => void;
  isPosInitConfirming?(positionAddress: string): boolean;
  onPosInitSubmitted?(positionAddress: string): void;
  verifyPosInitOnChain?(positionAddress: string): Promise<boolean>;
  isTestWallet(): boolean;
  isLocalLoopback(): boolean;
  isLocalTestMode(): boolean;
  devModeAvailable?(): boolean;
  applyLocalTestAction(
    market: MarketTelemetry,
    action: TxAction,
    amount: number,
    colPriceUsd: number,
    loanPriceUsd: number,
    exitIsCol?: boolean
  ): LocalTestActionResult;
  refreshWalletAfterSend(): Promise<void>;
  onChartPopoverToggle(kind: ChartPopoverKind): void;
  onChartLineStyleSelect(style: PoolChartLineStyle): void;
  onChartOptionToggle(key: ChartOptionKey): void;
  onChartResetView(): void;
}

/**
 * Friendly / localized pre-sign copy that must survive render-time
 * humanization untouched (including every output produced by
 * `humanizePreSignError` itself, so the function is strictly idempotent).
 */
function isFriendlyPreSignMessage(message: string): boolean {
  const text = message.trim();
  if (!text) return false;
  return (
    // Already-humanized outputs of humanizePreSignError (idempotency).
    /^This market is locked to (?:a different |another )?Quantum Key\b/i.test(text) ||
    /^Этот рынок привязан к (?:другому )?Quantum Key\b/i.test(text) ||
    /^Your position for this market is not ready yet\. Refresh and try again\.$/i.test(text) ||
    /^Позиция для этого рынка ещё не готова\. Обновите данные и повторите\.$/i.test(text) ||
    /^Could not resolve the jetton wallet for this market\./i.test(text) ||
    /^Не удалось определить jetton-кошелёк для этого рынка\./i.test(text) ||
    /^Oracle price is updating\. Wait a few seconds and try again\.$/i.test(text) ||
    /^Цена оракула обновляется\. Подождите несколько секунд и повторите\.$/i.test(text) ||
    /^This action cannot be signed yet\. Please try again\.$/i.test(text) ||
    /^Действие пока нельзя подписать\. Повторите попытку\.$/i.test(text) ||
    /^This action is temporarily unavailable for this market\./i.test(text) ||
    /^Операция сейчас недоступна для этого рынка\./i.test(text) ||
    /^Invalid amount for this market\. Check the amount and try again\.$/i.test(text) ||
    /^Некорректная сумма для этого рынка\. Проверьте сумму и повторите\.$/i.test(text) ||
    /^Amount exceeds this market's per-transaction limit\.$/i.test(text) ||
    /^Сумма превышает лимит одной транзакции для этого рынка\.$/i.test(text) ||
    /^Signing session expired\. Please try again\.$/i.test(text) ||
    /^Сессия подписи истекла\. Повторите действие\.$/i.test(text) ||
    /^Could not prepare this action for signing\. Check the details and try again\.$/i.test(text) ||
    /^Не удалось подготовить действие к подписанию\. Проверьте параметры и повторите попытку\.$/i.test(text) ||
    // POS_INIT activation and deposit-first guidance.
    /^Activate your Quantum Key once before signing on this market\.?$/i.test(text) ||
    /^Активируйте Quantum Key один раз перед подписанием на этом рынке\.?$/i.test(text) ||
    /^Deposit supply or collateral on this market first to deploy your position contract/i.test(text) ||
    /^Сначала внесите поставку или залог на этот рынок, чтобы развернуть контракт позиции/i.test(text) ||
    // Root-mismatch guidance carrying the specific key ids.
    /^This market is locked to Quantum Key\b/i.test(text) ||
    /^Этот рынок привязан к Quantum Key/i.test(text) ||
    // KYT refusals are already localized by kytRefusalMessage.
    /^(?:KYT\b|KYT-скрининг|KYT-проверка)/i.test(text) ||
    // Wallet / draft / balance / expiry / amount-limit copy.
    /^(?:Connect (?:a |your )?wallet|Connect or watch|Connected wallet does not match|Wallet is connected to a different TON network|Transaction was not sent|Transaction could not be sent)\b/i.test(text) ||
    /^(?:Подключите (?:кошелёк|или укажите)|Подключённый кошелёк не совпадает|Кошелёк подключён к другой сети TON|Транзакция не была отправлена|Не удалось отправить транзакцию)/i.test(text) ||
    /^(?:This transaction draft was built for a different wallet|Transaction draft changed during|Migration draft changed during)\b/i.test(text) ||
    /^(?:Черновик транзакции собран для другого кошелька|Черновик транзакции изменился во время|Черновик миграции изменился во время)/i.test(text) ||
    /^(?:Insufficient\b|Недостаточно|Enter a positive\b|Введите положительную сумму|Amount is too small\b|Сумма слишком мала|Max debt shares guard\b|Ограничение max debt shares|Slippage guard\b|Ограничение проскальзывания|Prices are unavailable or stale\b|Цены недоступны или устарели|Amount exceeds this market's per-transaction limit\b|Сумма превышает лимит одной транзакции|Invalid amount for this market\b|Некорректная сумма для этого рынка|Signing session expired\b|Сессия подписи истекла|Back up your Quantum Key recovery kit\b|Сначала сохраните резервную копию Quantum Key|Quantum Key renewal did not complete\b|Обновление Quantum Key не завершено|Only 8 reserved signatures left\b|Осталось 8 резервных подписей|All 4,096 signatures on this Quantum Key are used\b|Все 4 096 подписей этого Quantum Key использованы|All device slots are exhausted\b|Все слоты устройства исчерпаны|Device slot \d+ is exhausted\b|Слот устройства \d+ исчерпан)/i.test(text) ||
    // Localized tr() proof/builder diagnostics that intentionally carry
    // protocol terms (Oracle/proof/WOTS+C/UserPosition/wTON) and must not be
    // mistaken for raw developer errors.
    /^(?:Oracle proof\b|No oracle proof bounds configured\b|FeedID\b|FeedIds inside dualProofCell\b|Invalid oracle dualProofCell\b|Invalid oracle proof prices\b|Invalid sampleTs\b|Oracle dualProofCell contents\b)/i.test(text) ||
    /^(?:Доказательство оракула|Корень эпохи оракула|Для рынка #\d+ не настроены границы доказательства оракула|FeedID доказательства оракула|FeedID внутри dualProofCell|Некорректная структура dualProofCell|Некорректные цены в доказательстве оракула|Содержимое dualProofCell|Некорректная метка времени sampleTs|Относительный спред доказательства оракула)/i.test(text) ||
    /^(?:No indexed UserPosition address\b|Нет индексированного адреса UserPosition|wTON master address\b|Адрес мастера wTON|Sign this PQ action with the WOTS\+C keystore\b|Подпишите это PQ-действие ключом WOTS\+C|Persistent keystore vault is unavailable — |Хранилище ключей недоступно — |Contract address not configured in registry\b|Адрес контракта не настроен|This action is authorized directly\b|Это действие авторизуется напрямую|PQ action did not produce a PQ message\.?$|PQ-действие не сформировало PQ-сообщение\.?$|Failed to reconcile PQ slots with on-chain state$|Не удалось сверить PQ-слоты с ончейн-состоянием$|Failed to build transaction payload$|Не удалось собрать payload транзакции$|Failed to build TON Connect payload$|Не удалось собрать payload TON Connect$|Invalid build parameters$|Некорректные параметры сборки$|Invalid send parameters$|Некорректные параметры отправки$|Invalid TON Connect Send destination\.?$|Некорректный адрес TON Connect\.?$|Connected wallet does not match the position owner\b|Подключённый кошелёк не совпадает с владельцем позиции)/i.test(text)
  );
}

/** Raw technical/developer diagnostics that must never reach production users. */
function isRawTechnicalPreSignError(message: string): boolean {
  if (
    /\b(?:TypeError|RangeError|SyntaxError|ReferenceError|EvalError|URIError|AggregateError|DOMException|WalletAdapterError|IndexerApiError|KytClientError|PqOnchainReconciliationError|StaleKeystoreError|KeystoreLockUnavailableError|AbortError)\b/.test(
      message
    ) ||
    /\bError\s*:/.test(message)
  ) {
    return true;
  }
  if (/\bERR_[A-Z0-9_]+\b/.test(message)) return true;
  if (/\b(?:ECONNABORTED|ECONNREFUSED|ECONNRESET|ETIMEDOUT|ENOTFOUND|EAI_AGAIN|EPIPE)\b/.test(message)) {
    return true;
  }
  if (
    /\b(?:failed to fetch|fetch failed|networkerror|network error|load failed|request failed|timed out)\b/i.test(
      message
    )
  ) {
    return true;
  }
  if (
    /\b(?:http|status(?:\s+code)?)\b[^\n]{0,24}\b(?:5xx|[45]\d\d)\b/i.test(message) ||
    /\b(?:bad gateway|service unavailable|gateway timeout|internal server error)\b/i.test(message)
  ) {
    return true;
  }
  if (/\bTonConnect(?:UI|Error|SDK|Wallet)?\b/.test(message) || /TON_CONNECT_SDK_ERROR/i.test(message)) {
    return true;
  }
  if (
    /\bundefined\b|\bNaN\b|\[object Object\]|Cannot read propert(?:y|ies)|\bis not a function\b|\bis not defined\b|Unexpected token|Unexpected end of JSON|JSON parse/i.test(
      message
    )
  ) {
    return true;
  }
  if (
    /\b(?:Invalid pre-sign context|Persistent keystore vault is unavailable|WASM signature|self-verification failed|Market is (?:paused|halted insolvent|in sunset mode)|PQ signing failed|Failed to reconcile PQ slots with on-chain state\s*:)\b/i.test(
      message
    ) ||
    /Ошибка подписи PQ/.test(message)
  ) {
    return true;
  }
  if (
    /\n\s*at\s+/.test(message) ||
    /\(\s*[^\s()]+:\d+:\d+\s*\)/.test(message) ||
    /(?:^|\s)[^\s()]+\.(?:ts|tsx|js|mjs|cjs):\d+(?::\d+)?/.test(message)
  ) {
    return true;
  }
  // Raw developer identifiers (camelCase / snake_case / UPPER_SNAKE).
  if (/\b[a-z][a-zA-Z0-9]*[A-Z][a-zA-Z0-9]*\b/.test(message)) return true;
  if (/\b[a-z][a-z0-9]*_[a-z0-9_]+\b/.test(message)) return true;
  if (/\b[A-Z][A-Z0-9]*_[A-Z0-9_]+\b/.test(message)) return true;
  return false;
}

/**
 * Humanize raw pre-sign / validation errors for production users. Developer
 * mode keeps the full diagnostic strings so debugging is not obscured.
 * Already-friendly/localized errors are preserved, and applying the function
 * twice always returns the same string (strictly idempotent).
 */
export function humanizePreSignError(ctx: TradeViewContext, message: string): string {
  if (!message) return message;
  const devMode = tradeDevModeAvailable(ctx) || Boolean(ctx.state?.devModeUnlocked);
  if (devMode) return message;

  // Preserve user-facing / already-humanized messages before keyword matching
  // so specific guidance (root mismatch ids, POS_INIT, proof errors, KYT,
  // wallet/draft/balance copy) is never replaced by the generic fallback.
  if (isFriendlyPreSignMessage(message)) return message;

  const lower = message.toLowerCase();
  if (
    lower.includes('on-chain pq root does not match') ||
    lower.includes('pq root does not match')
  ) {
    return ctx.tr(
      'Этот рынок привязан к другому Quantum Key. Восстановите подходящую резервную копию перед подписью.',
      'This market is locked to a different Quantum Key. Restore the matching backup before signing.'
    );
  }
  if (lower.includes('0xb0') || lower.includes('userposition')) {
    return ctx.tr(
      'Позиция для этого рынка ещё не готова. Обновите данные и повторите.',
      'Your position for this market is not ready yet. Refresh and try again.'
    );
  }
  if (
    lower.includes('userjettonwalletaddress') ||
    lower.includes('jetton metadata') ||
    lower.includes('jetton wallet') ||
    lower.includes('jetton-кошел')
  ) {
    return ctx.tr(
      'Не удалось определить jetton-кошелёк для этого рынка. Проверьте метаданные jetton рынка или укажите адрес jetton-кошелька.',
      'Could not resolve the jetton wallet for this market. Check the market jetton metadata or provide an explicit jetton wallet address.'
    );
  }
  if (
    (lower.includes('wots+c') || lower.includes('oracle') || lower.includes('оракул')) &&
    (lower.includes('oracle') ||
      lower.includes('оракул') ||
      lower.includes('leaf') ||
      lower.includes('лист'))
  ) {
    return ctx.tr(
      'Цена оракула обновляется. Подождите несколько секунд и повторите.',
      'Oracle price is updating. Wait a few seconds and try again.'
    );
  }
  if (lower.includes('wots+c')) {
    return ctx.tr(
      'Действие пока нельзя подписать. Повторите попытку.',
      'This action cannot be signed yet. Please try again.'
    );
  }
  if (lower.includes('nack')) {
    return ctx.tr(
      'Операция сейчас недоступна для этого рынка. Проверьте статус рынка и повторите позже.',
      'This action is temporarily unavailable for this market. Check market status and try again later.'
    );
  }
  if (lower.includes('base units')) {
    return ctx.tr(
      'Некорректная сумма для этого рынка. Проверьте сумму и повторите.',
      'Invalid amount for this market. Check the amount and try again.'
    );
  }
  if (lower.includes('maxsingleborrow') || lower.includes('maxsinglewithdraw')) {
    return ctx.tr(
      'Сумма превышает лимит одной транзакции для этого рынка.',
      "Amount exceeds this market's per-transaction limit."
    );
  }
  if (lower.includes('validuntil') || lower.includes('leafidx')) {
    return ctx.tr(
      'Сессия подписи истекла. Повторите действие.',
      'Signing session expired. Please try again.'
    );
  }
  if (lower.includes('kyt screening') || lower.includes('kyt-скрининг')) {
    return message;
  }
  if (isRawTechnicalPreSignError(message)) {
    return ctx.tr(
      'Не удалось подготовить действие к подписанию. Проверьте параметры и повторите попытку.',
      'Could not prepare this action for signing. Check the details and try again.'
    );
  }
  // Remaining messages are already human-readable/localized copy.
  return message;
}

function isPendingTradeTxDuplicate(ctx: TradeViewContext, market: MarketTelemetry): boolean {
  const pending = ctx.state.pendingTradeTx;
  if (!pending) return false;
  if (pending.marketId !== market.marketId) return false;
  if (pending.action !== ctx.state.action) return false;
  if (pending.amountInput !== ctx.state.amountInput) return false;
  return Date.now() - pending.sentAtMs < 15_000;
}

// ---------------------------------------------------------------------------
// Simulation & derived helpers
// ---------------------------------------------------------------------------

export function actionDecimals(ctx: TradeViewContext, market: MarketTelemetry): number {
  return actionDecimalsFor(market, ctx.state.action, ctx.state.exitIsCol);
}

export function actionSymbol(ctx: TradeViewContext, market: MarketTelemetry): string {
  return actionSymbolFor(market, ctx.state.action, ctx.state.exitIsCol);
}

export function buildUiSnapshot(ctx: TradeViewContext, market: MarketTelemetry): UiSnapshot {
  const colDecimals = marketColDecimals(market);
  const loanDecimals = marketLoanDecimals(market);
  const metrics = ctx.currentMetrics(market);
  const record = ctx.resolveActivePositionRecord(market.marketId);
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
  const deriveSharesWithSanity = (raw: string | undefined, derived: bigint): bigint => {
    const parsed = parseShareString(raw);
    if (parsed === null || parsed <= 0n) return derived;
    if (derived <= 0n) return derived;
    const ratio = Number(parsed) / Number(derived);
    if (!Number.isFinite(ratio) || ratio > 10 || ratio < 0.1) return derived;
    return parsed;
  };
  const derivedColShares = convertAssetsToShares(colUnits, pool.cTotal, pool.cShares);
  const derivedSupShares = convertAssetsToShares(
    supUnits,
    pool.sTotal ?? 0n,
    pool.sShares ?? 0n
  );
  const derivedDebtShares = convertAssetsToShares(debtUnits, pool.bTotal, pool.bShares);
  const position: SimPositionState = {
    marketId: market.marketId,
    colShares: deriveSharesWithSanity(record?.colShares, derivedColShares),
    supShares: deriveSharesWithSanity(record?.supplyShares, derivedSupShares),
    debtShares: deriveSharesWithSanity(record?.debtShares, derivedDebtShares),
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

export interface SimulationOutcome {
  result: HfSimulationResult | null;
  actionError: string | null;
  actionApplied: string | null;
}

export function simulateForState(
  ctx: TradeViewContext,
  market: MarketTelemetry,
  snapshot: UiSnapshot
): SimulationOutcome {
  const decimals = actionDecimals(ctx, market);
  const symbol = actionSymbol(ctx, market);
  const amount = parseDecimalUnits(ctx.state.amountInput, decimals);
  let action: HfSimAction = { type: 'none' };
  let actionApplied: string | null = null;
  let actionError: string | null = null;
  const priceDropPct = Math.max(0, Math.min(100, ctx.state.priceDropPct));

  if (amount !== null && amount > 0n) {
    if (ctx.state.action === 'borrow') {
      action = { type: 'borrow', amount };
      actionApplied = `${ctx.tr('Занять', 'Borrow')} ${formatUnitsCompact(amount, decimals)} ${symbol}`;
    } else if (ctx.state.action === 'repay') {
      action = { type: 'repay', amount };
      actionApplied = `${ctx.tr('Погасить', 'Repay')} ${formatUnitsCompact(amount, decimals)} ${symbol}`;
    } else if (ctx.state.action === 'deposit_col') {
      action = { type: 'deposit_col', amount };
      actionApplied = `${ctx.tr('Внести обеспечение', 'Deposit')} ${formatUnitsCompact(amount, decimals)} ${symbol}`;
    } else if (ctx.state.action === 'withdraw_col') {
      const shares = convertAssetsToShares(amount, snapshot.pool.cTotal, snapshot.pool.cShares);
      action = { type: 'withdraw_col', shares };
      actionApplied = `${ctx.tr('Вывести обеспечение', 'Withdraw')} ${formatUnitsCompact(amount, decimals)} ${symbol}`;
    } else if (ctx.state.action === 'withdraw_sup') {
      const shares =
        snapshot.pool.sTotal !== undefined && snapshot.pool.sShares !== undefined
          ? convertAssetsToShares(amount, snapshot.pool.sTotal, snapshot.pool.sShares)
          : convertAssetsToShares(amount, snapshot.pool.cTotal, snapshot.pool.cShares);
      action = { type: 'withdraw_sup', shares };
      actionApplied = `${ctx.tr('Вывести поставку', 'Withdraw supply')} ${formatUnitsCompact(amount, decimals)} ${symbol}`;
    } else if (ctx.state.action === 'emergency_exit') {
      const totals = resolveMarketShareTotals(market, ctx.state.exitIsCol);
      const shares = convertAssetsToShares(amount, totals.totalAssets, totals.totalShares);
      action = { type: 'emergency_exit', isCol: ctx.state.exitIsCol, shares };
      actionApplied = `${ctx.tr('Экстренный выход', 'Emergency exit')} ${formatUnitsCompact(amount, decimals)} ${symbol}`;
    }
  }

  if (!Number.isInteger(market.marketId) || market.marketId < 0 || market.marketId > 2) {
    return {
      result: null,
      actionError: ctx.tr(
        'Исполнение для этого рынка пока недоступно',
        'Execution unavailable for this market yet'
      ),
      actionApplied: null,
    };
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
    actionError = errorMessage(
      err,
      ctx.tr('симуляция действия недоступна', 'action simulation unavailable')
    );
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

export function hfClassFromWad(hfWad: bigint, hfTargetWad: bigint | null): string {
  if (hfWad >= HF_INFINITY_WAD / 2n) return 'ok';
  if (hfWad < WAD) return 'danger';
  if (hfTargetWad === null) return '';
  if (hfWad < hfTargetWad) return 'warn';
  return 'ok';
}

function resolveLiveSnapshotTokenEntry(
  snapshot: LiveMarketPricesSnapshot | null | undefined,
  symbol: string
): { priceUsd: number; diff24hPct: number | null } | null {
  if (!snapshot) return null;
  const normalized = normalizeMarketTokenSymbol(symbol);
  let entry: LiveTokenPrice | null = null;
  if (normalized === 'TON') entry = snapshot.TON ?? null;
  else if (normalized === 'TSTON') entry = snapshot.tsTON ?? null;
  else if (normalized === 'USDT') entry = snapshot.USDT ?? null;
  else if (normalized === 'STON') {
    const stonPrice = snapshot.stonUsd ?? snapshot.STON?.priceUsd;
    if (typeof stonPrice === 'number' && Number.isFinite(stonPrice) && stonPrice > 0) {
      const base = snapshot.STON;
      entry = {
        symbol: 'STON',
        priceUsd: stonPrice,
        diff24hPct: base?.diff24hPct ?? null,
        diff7dPct: base?.diff7dPct ?? null,
        diff30dPct: base?.diff30dPct ?? null,
        sources: base?.sources ?? [],
        updatedAtSec: base?.updatedAtSec ?? snapshot.fetchedAtSec ?? 0,
      };
    }
  }
  if (
    !entry ||
    typeof entry.priceUsd !== 'number' ||
    !Number.isFinite(entry.priceUsd) ||
    entry.priceUsd <= 0
  ) {
    return null;
  }
  const diff =
    typeof entry.diff24hPct === 'number' && Number.isFinite(entry.diff24hPct)
      ? entry.diff24hPct
      : null;
  return { priceUsd: entry.priceUsd, diff24hPct: diff };
}

export function resolveLiveTokenPriceUsd(
  snapshot: LiveMarketPricesSnapshot | null | undefined,
  symbol: string
): number | null {
  return resolveLiveSnapshotTokenEntry(snapshot, symbol)?.priceUsd ?? null;
}

const DEMO_OFFLINE_PRICES_USD: Readonly<Record<string, number>> = {
  TON: 0.74,
  TSTON: 0.88,
  USDT: 1.0,
  STON: 0.3,
};

/** Maximum age of a client live-price snapshot accepted by HF/slippage guards. */
export const LIVE_PRICES_MAX_AGE_SEC = 120;

export function isLivePricesSnapshotFresh(
  snapshot: LiveMarketPricesSnapshot | null | undefined,
  nowSec: number = Math.floor(Date.now() / 1000)
): boolean {
  if (!snapshot) return false;
  const raw = (snapshot as { fetchedAtSec?: unknown }).fetchedAtSec;
  const fetchedAtSec = typeof raw === 'number' ? raw : Number(raw);
  if (!Number.isFinite(fetchedAtSec) || fetchedAtSec <= 0) return false;
  const ageSec = nowSec - fetchedAtSec;
  return ageSec <= LIVE_PRICES_MAX_AGE_SEC;
}

export function resolveLiveMarketPricesUsd(
  ctx: TradeViewContext,
  market: MarketTelemetry,
  nowSec: number = Math.floor(Date.now() / 1000)
): { colPriceUsd: number; loanPriceUsd: number } | null {
  if (isLivePricesSnapshotFresh(ctx.state.livePrices, nowSec)) {
    const colPriceUsd = resolveLiveTokenPriceUsd(ctx.state.livePrices, market.colSymbol);
    const loanPriceUsd = resolveLiveTokenPriceUsd(ctx.state.livePrices, market.loanSymbol);
    if (colPriceUsd !== null && loanPriceUsd !== null) return { colPriceUsd, loanPriceUsd };
  }
  if (ctx.state.mode === 'demo' && !isLivePricesSnapshotFresh(ctx.state.livePrices, nowSec)) {
    const demoCol = DEMO_OFFLINE_PRICES_USD[normalizeMarketTokenSymbol(market.colSymbol)];
    const demoLoan = DEMO_OFFLINE_PRICES_USD[normalizeMarketTokenSymbol(market.loanSymbol)];
    if (demoCol !== undefined && demoLoan !== undefined) {
      return { colPriceUsd: demoCol, loanPriceUsd: demoLoan };
    }
  }
  return null;
}

export interface GuardMarketPricesResult {
  prices: { colPriceUsd: number; loanPriceUsd: number } | null;
  source: 'live' | 'oracle' | 'proof' | 'demo' | null;
  error: string | null;
}

function resolveFreshnessModeForMarket(
  mode: string | undefined,
  market: Pick<MarketTelemetry, 'networkId'>
): 'demo' | 'testnet' | 'mainnet' {
  if (mode === 'demo') return 'demo';
  if (market.networkId === -3) return 'testnet';
  if (mode === 'testnet') return 'testnet';
  return 'mainnet';
}

/**
 * Fail-closed price resolution for borrow / debt-bearing withdraw HF guards:
 *   1. fresh client live snapshot (TTL-bounded);
 *   2. fresh indexer oracle prices from market telemetry;
 *   3. fresh oracle dual proof sample prices;
 *   4. demo offline preview prices (demo mode only).
 * Returns an explicit stale/unavailable error instead of silently passing.
 */
export function resolveGuardMarketPricesUsd(
  ctx: TradeViewContext,
  market: MarketTelemetry,
  proof?: OracleDualProof | null,
  nowSec: number = Math.floor(Date.now() / 1000)
): GuardMarketPricesResult {
  const live = resolveLiveMarketPricesUsd(ctx, market, nowSec);
  if (live) {
    return {
      prices: live,
      source: ctx.state.mode === 'demo' && !isLivePricesSnapshotFresh(ctx.state.livePrices, nowSec)
        ? 'demo'
        : 'live',
      error: null,
    };
  }
  let metrics: MarketMetrics | null = null;
  if (typeof ctx.currentMetrics === 'function') {
    try {
      metrics = ctx.currentMetrics(market);
    } catch {
      metrics = null;
    }
  }
  if (metrics) {
    const freshness = resolveOracleFreshness(
      metrics.oracleAgeSec,
      resolveFreshnessModeForMarket(ctx.state.mode, market)
    );
    const hasExplicitOraclePrice =
      market.oraclePriceUsd !== undefined || market.pairPrice !== undefined;
    if (
      hasExplicitOraclePrice &&
      freshness === 'fresh' &&
      Number.isFinite(metrics.oracleColPriceUsd) &&
      metrics.oracleColPriceUsd > 0 &&
      Number.isFinite(metrics.oracleLoanPriceUsd) &&
      metrics.oracleLoanPriceUsd > 0
    ) {
      return {
        prices: {
          colPriceUsd: metrics.oracleColPriceUsd,
          loanPriceUsd: metrics.oracleLoanPriceUsd,
        },
        source: 'oracle',
        error: null,
      };
    }
  }
  if (proof) {
    const sampleTs = Number(proof.sampleTs);
    const proofAgeSec = nowSec - sampleTs;
    const colPriceUsd = Number(proof.colPriceWad) / 1e18;
    const loanPriceUsd = Number(proof.loanPriceWad) / 1e18;
    if (
      Number.isFinite(sampleTs) &&
      proofAgeSec <= ORACLE_PROOF_MAX_AGE_SEC &&
      Number.isFinite(colPriceUsd) &&
      colPriceUsd > 0 &&
      Number.isFinite(loanPriceUsd) &&
      loanPriceUsd > 0
    ) {
      return {
        prices: { colPriceUsd, loanPriceUsd },
        source: 'proof',
        error: null,
      };
    }
  }
  return {
    prices: null,
    source: null,
    error: ctx.tr(
      `Цены недоступны или устарели (live snapshot > ${LIVE_PRICES_MAX_AGE_SEC}с и свежие oracle-цены отсутствуют) — обновите цены перед подписанием.`,
      `Prices are unavailable or stale (live snapshot > ${LIVE_PRICES_MAX_AGE_SEC}s and no fresh oracle prices) — refresh prices before signing.`
    ),
  };
}

function isNativeWalletTokenSymbol(symbol: string): boolean {
  return normalizeMarketTokenSymbol(symbol) === 'TON';
}

function refundAmountsForMarket(
  ctx: TradeViewContext,
  market: MarketTelemetry
): { refundCUnits: bigint; refundLUnits: bigint } {
  const record = ctx.resolveActivePositionRecord(market.marketId);
  if (!record) return { refundCUnits: 0n, refundLUnits: 0n };
  return {
    refundCUnits: parseIndexedUnits(record.refundC ?? '0', marketColDecimals(market)),
    refundLUnits: parseIndexedUnits(record.refundL ?? '0', marketLoanDecimals(market)),
  };
}

/**
 * Returns the secondary/conditional actions currently applicable to a market.
 * The primary tabs (supply / deposit_col / borrow) are always present;
 * deposit_col stays in this allow-list so the shared action selector accepts
 * the promoted primary tab, and the ticket filters it out of the "More" grid.
 * emergency_exit is conditional on paused/sunset or unlocked dev mode;
 * claim_refund only when the active position actually carries a refund;
 * wton_wrap stays dev-only on TON markets.
 */
export function getVisibleSecondaryActions(
  ctx: TradeViewContext,
  market: MarketTelemetry
): TxAction[] {
  const actions: TxAction[] = ['deposit_col', 'repay', 'withdraw_sup', 'withdraw_col'];
  const metrics = ctx.currentMetrics(market);
  const devMode = Boolean(ctx.state.devModeUnlocked);
  if (devMode || metrics.paused || metrics.sunset) actions.push('emergency_exit');
  const { refundCUnits, refundLUnits } = refundAmountsForMarket(ctx, market);
  if (refundCUnits > 0n || refundLUnits > 0n) actions.push('claim_refund');
  if (devMode && (market.colSymbol === 'TON' || market.loanSymbol === 'TON')) {
    actions.push('wton_wrap');
  }
  return actions;
}

export function normalizeActionForCurrentMarket(ctx: TradeViewContext): void {
  const market = ctx.currentMarket();
  const state = ctx.state;
  if (!market) return;
  if (state.action === 'supply' || state.action === 'borrow' || state.action === 'deposit_col') return;
  const allowed = getVisibleSecondaryActions(ctx, market);
  if (!allowed.includes(state.action)) {
    state.action = 'supply';
    state.guardInput = '0';
    state.built = null;
    state.buildError = null;
    state.signError = null;
    state.localTestApplied = false;
    state.lastTxSent = false;
    state.terminalMoreOpen = false;
    return;
  }
  if (state.action === 'claim_refund') {
    const { refundCUnits, refundLUnits } = refundAmountsForMarket(ctx, market);
    state.claimIsCol = refundCUnits > 0n || !(refundLUnits > 0n);
  }
}

interface PositionHumanAmounts {
  /** Strictly free collateral tokens (excludes pending withdrawal shares). */
  colTokens: number;
  /** free + pendingWdCol, used only for HF/display semantics. */
  effectiveColTokens: number;
  /** Alias of colTokens for callers that want to be explicit. */
  freeColTokens: number;
  supTokens: number;
  debtTokens: number;
}

function resolveColPoolTotals(
  market: MarketTelemetry
): { cTotal: bigint; cShares: bigint } {
  const colDecimals = marketColDecimals(market);
  const sTotal = safeBigIntString(market.sTotal);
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
  return { cTotal, cShares };
}

function positionHumanAmounts(
  market: MarketTelemetry,
  record: UserPositionRecord | null
): PositionHumanAmounts {
  if (!record) {
    return {
      colTokens: 0,
      effectiveColTokens: 0,
      freeColTokens: 0,
      supTokens: 0,
      debtTokens: 0,
    };
  }
  const colDecimals = marketColDecimals(market);
  const loanDecimals = marketLoanDecimals(market);
  const totals = resolveColPoolTotals(market);
  const freeColTokens = unitsToNumber(
    parseIndexedUnits(record.colAmount, colDecimals),
    colDecimals
  );
  const pendingColTokens = resolvePendingWdColAssetsTokens({
    pendingWdCol: record.pendingWdCol,
    colDecimals,
    cTotal: totals.cTotal,
    cShares: totals.cShares,
  });
  const effectiveColTokens = freeColTokens + pendingColTokens;
  return {
    colTokens: freeColTokens,
    freeColTokens,
    effectiveColTokens,
    supTokens: unitsToNumber(
      parseIndexedUnits(record.supAmount, loanDecimals),
      loanDecimals
    ),
    debtTokens: unitsToNumber(
      parseIndexedUnits(record.debtAmount, loanDecimals),
      loanDecimals
    ),
  };
}

function computePositionMetrics(
  market: MarketTelemetry,
  record: UserPositionRecord | null,
  livePrices: { colPriceUsd: number; loanPriceUsd: number } | null
): { amounts: PositionHumanAmounts; metrics: LiquidationMetrics | null } {
  const amounts = positionHumanAmounts(market, record);
  if (!record || !livePrices) return { amounts, metrics: null };
  return {
    amounts,
    metrics: computeLiquidationMetrics({
      colTokens: amounts.effectiveColTokens,
      debtLoanTokens: amounts.debtTokens,
      lltvPct: market.lltvPct,
      colPriceUsd: livePrices.colPriceUsd,
      loanPriceUsd: livePrices.loanPriceUsd,
    }),
  };
}

function hfClassForValue(hf: number | null): string {
  if (hf === null) return '';
  if (!Number.isFinite(hf)) return 'ok';
  if (hf < 1) return 'danger';
  if (hf < 1.5) return 'warn';
  return 'ok';
}

function formatHfValue(hf: number | null): string {
  if (hf === null) return '—';
  if (!Number.isFinite(hf)) return '∞';
  return formatHfNumber(hf);
}

export function resolveLiveHf(
  market: MarketTelemetry,
  snapshot: UiSnapshot
): { value: number | null; authoritative: boolean } {
  if (!snapshot.record) return { value: null, authoritative: false };
  const colPriceUsd = Number(snapshot.prices.colPriceWad) / 1e18;
  const loanPriceUsd = Number(snapshot.prices.loanPriceWad) / 1e18;
  if (!(colPriceUsd > 0) || !(loanPriceUsd > 0)) return { value: null, authoritative: false };
  const { metrics } = computePositionMetrics(market, snapshot.record, {
    colPriceUsd,
    loanPriceUsd,
  });
  if (!metrics) return { value: null, authoritative: false };
  const value = Number.isFinite(metrics.healthFactor) ? metrics.healthFactor : Infinity;
  return { value, authoritative: false };
}

export function resolveLiveHfForContext(
  ctx: TradeViewContext,
  market: MarketTelemetry,
  snapshot: UiSnapshot
): number | null {
  if (!snapshot.record) return null;
  const livePrices = resolveLiveMarketPricesUsd(ctx, market);
  if (!livePrices) return null;
  const { metrics } = computePositionMetrics(market, snapshot.record, livePrices);
  if (!metrics) return null;
  if (!Number.isFinite(metrics.healthFactor)) return null;
  return metrics.healthFactor;
}

export function positionLtvPct(
  ctx: TradeViewContext,
  market: MarketTelemetry,
  snapshot: UiSnapshot
): number {
  const record = snapshot.record;
  if (!record) return 0;
  const livePrices = resolveLiveMarketPricesUsd(ctx, market);
  if (!livePrices) return 0;
  const { metrics } = computePositionMetrics(market, record, livePrices);
  if (!metrics || !Number.isFinite(metrics.ltvPct)) return 0;
  return Math.max(0, Math.min(999, metrics.ltvPct));
}

export function computeHfPresentation(
  ctx: TradeViewContext,
  market: MarketTelemetry,
  snapshot: UiSnapshot
): HfPresentation {
  const hfTargetWad = marketHfTargetWad(market);
  const hfTarget = hfTargetWad === null ? null : Number(hfTargetWad) / 1e18;
  const livePrices = resolveLiveMarketPricesUsd(ctx, market);
  const hasPosition = snapshot.record !== null;
  const { metrics } = computePositionMetrics(market, snapshot.record, livePrices);
  let hfValue: number | null = null;
  if (hasPosition && metrics) {
    hfValue = Number.isFinite(metrics.healthFactor) ? metrics.healthFactor : Infinity;
  }
  let hfKind = '';
  let statusLabel = ctx.tr('Нет позиции', 'NO POSITION');
  let statusKind: 'neutral' | 'ok' | 'warn' | 'danger' = 'neutral';
  if (hasPosition && hfValue !== null) {
    if (!Number.isFinite(hfValue) || hfValue >= 1.5) {
      hfKind = 'ok';
      statusLabel = ctx.tr('Безопасно', 'SAFE');
      statusKind = 'ok';
    } else if (hfValue < 1) {
      hfKind = 'danger';
      statusLabel = ctx.tr('Риск ликвидации', 'LIQUIDATION RISK');
      statusKind = 'danger';
    } else {
      hfKind = 'warn';
      statusLabel = ctx.tr('Осторожно', 'CAUTION');
      statusKind = 'warn';
    }
  } else if (hasPosition && livePrices === null) {
    statusLabel = ctx.tr('Загрузка цен', 'LOADING PRICES');
  }
  const ltvPct =
    metrics && Number.isFinite(metrics.ltvPct) ? Math.max(0, metrics.ltvPct) : null;
  return {
    hfTarget,
    live: { value: hfValue, authoritative: false },
    hfKind,
    statusLabel,
    statusKind,
    ltvPct,
    liquidationPriceInLoan: metrics?.liquidationPriceInLoan ?? null,
    bufferPct: metrics?.bufferPct ?? null,
    metrics,
  };
}

export function stressSimResult(
  ctx: TradeViewContext,
  market: MarketTelemetry,
  snapshot: UiSnapshot
): HfSimulationResult | null {
  try {
    return simulateHealthFactor({
      marketId: market.marketId,
      pool: snapshot.pool,
      position: snapshot.position,
      prices: snapshot.prices,
      action: { type: 'none' },
      priceDropPct: Math.max(0, Math.min(100, ctx.state.priceDropPct)),
    });
  } catch {
    return null;
  }
}

function presetWalletBalances(ctx: TradeViewContext): WalletTokenBalances | null {
  if (!ctx.walletAddressRaw()) return null;
  if (ctx.state.mode === 'demo' && (ctx.isTestWallet ? ctx.isTestWallet() : false)) {
    const ledger = ctx.state.localLedger;
    if (ledger) {
      return {
        address: ctx.walletAddressRaw() ?? '',
        ton: ledger.ton,
        usdt: ledger.usdt,
        tston: ledger.tston,
        ston: ledger.ston,
        source: 'tonapi',
        fetchedAtSec: Math.floor(Date.now() / 1000),
      };
    }
  }
  return ctx.state.walletBalances;
}

function presetDecimalsFor(
  ctx: TradeViewContext,
  market: MarketTelemetry,
  action: TxAction
): number {
  const colDecimals = marketColDecimals(market);
  const loanDecimals = marketLoanDecimals(market);
  if (action === 'wton_wrap') return 9;
  if (action === 'deposit_col' || action === 'withdraw_col') return colDecimals;
  if (action === 'emergency_exit') return ctx.state.exitIsCol ? colDecimals : loanDecimals;
  return loanDecimals;
}

export function orderPresetBaseUnits(
  ctx: TradeViewContext,
  market: MarketTelemetry
): { units: bigint; decimals: number } | null {
  const action = ctx.state.action;
  if (!ctx.walletAddressRaw()) return null;
  const snapshot = buildUiSnapshot(ctx, market);
  const guardPrices = resolveGuardMarketPricesUsd(ctx, market).prices;
  const amounts = positionHumanAmounts(market, snapshot.record);
  const available = getAvailableActionBalance({
    balances: presetWalletBalances(ctx),
    position: snapshot.record
      ? {
          colTokens: amounts.colTokens,
          freeColTokens: amounts.colTokens,
          effectiveColTokens: amounts.effectiveColTokens,
          supTokens: amounts.supTokens,
          debtTokens: amounts.debtTokens,
        }
      : null,
    market,
    action,
    exitIsCol: ctx.state.exitIsCol,
    colPriceUsd: guardPrices?.colPriceUsd ?? 0,
    loanPriceUsd: guardPrices?.loanPriceUsd ?? 0,
  });
  if (!Number.isFinite(available.amount) || !(available.amount > 0)) return null;
  const decimals = presetDecimalsFor(ctx, market, action);
  const units = BigInt(Math.max(0, Math.floor(available.amount * 10 ** decimals)));
  if (units <= 0n) return null;
  return { units, decimals };
}

export function presetAmountFor(ctx: TradeViewContext, market: MarketTelemetry, pct: number): string {
  const base = orderPresetBaseUnits(ctx, market);
  if (!base || base.units <= 0n) return '';
  const part = pct >= 100 ? base.units : (base.units * BigInt(pct)) / 100n;
  if (part <= 0n) return '';
  return sanitizeAmountInput(formatUnitsDisplay(part, base.decimals));
}

export function modalMaxAmount(ctx: TradeViewContext, market: MarketTelemetry): string {
  const preset = presetAmountFor(ctx, market, 100);
  if (preset) return preset;
  return '';
}

interface PreviewOrderMath {
  connected: boolean;
  hasAmount: boolean;
  amountHuman: number;
  livePrices: { colPriceUsd: number; loanPriceUsd: number } | null;
  currentMetrics: LiquidationMetrics | null;
  projectedMetrics: LiquidationMetrics | null;
  currentHf: number | null;
  projectedHf: number | null;
}

function computePreviewOrderMath(
  ctx: TradeViewContext,
  market: MarketTelemetry,
  snapshot: UiSnapshot
): PreviewOrderMath {
  const livePrices = resolveGuardMarketPricesUsd(ctx, market).prices;
  const connected = ctx.walletAddressRaw() !== null;
  const decimals = actionDecimals(ctx, market);
  const parsed = parseDecimalUnits(ctx.state.amountInput, decimals);
  const hasAmount = parsed !== null && parsed > 0n;
  const amountHuman = hasAmount ? unitsToNumber(parsed, decimals) : 0;
  if (!connected || !livePrices) {
    return {
      connected,
      hasAmount,
      amountHuman,
      livePrices,
      currentMetrics: null,
      projectedMetrics: null,
      currentHf: null,
      projectedHf: null,
    };
  }
  const base = positionHumanAmounts(market, snapshot.record);
  let colTokens = base.effectiveColTokens;
  let debtTokens = base.debtTokens;
  if (hasAmount) {
    switch (ctx.state.action) {
      case 'deposit_col':
        colTokens += amountHuman;
        break;
      case 'withdraw_col':
        colTokens = Math.max(0, colTokens - amountHuman);
        break;
      case 'borrow':
        debtTokens += amountHuman;
        break;
      case 'repay':
        debtTokens = Math.max(0, debtTokens - amountHuman);
        break;
      default:
        break;
    }
  }
  const currentMetrics = computeLiquidationMetrics({
    colTokens: base.effectiveColTokens,
    debtLoanTokens: base.debtTokens,
    lltvPct: market.lltvPct,
    colPriceUsd: livePrices.colPriceUsd,
    loanPriceUsd: livePrices.loanPriceUsd,
  });
  const projectedMetrics = hasAmount
    ? computeLiquidationMetrics({
        colTokens,
        debtLoanTokens: debtTokens,
        lltvPct: market.lltvPct,
        colPriceUsd: livePrices.colPriceUsd,
        loanPriceUsd: livePrices.loanPriceUsd,
      })
    : null;
  const toHf = (metrics: LiquidationMetrics | null): number | null => {
    if (!metrics) return null;
    return Number.isFinite(metrics.healthFactor) ? metrics.healthFactor : Infinity;
  };
  return {
    connected,
    hasAmount,
    amountHuman,
    livePrices,
    currentMetrics,
    projectedMetrics,
    currentHf: toHf(currentMetrics),
    projectedHf: toHf(projectedMetrics),
  };
}

export function formatLiquidationPriceInLoan(
  market: MarketTelemetry,
  priceInLoan: number
): string {
  if (!Number.isFinite(priceInLoan) || priceInLoan <= 0) return '—';
  if (market.loanSymbol.toUpperCase() === 'USDT') return fmtPriceUsd(priceInLoan);
  return `${priceInLoan.toFixed(4)} ${displayTokenSymbol(market.loanSymbol)}`;
}

function formatLiquidationBufferText(
  ctx: TradeViewContext,
  metrics: LiquidationMetrics | null
): { text: string; kind: '' | 'ok' | 'warn' | 'danger' } {
  if (!metrics) return { text: '', kind: '' };
  const bufferPct = metrics.bufferPct;
  if (bufferPct === null || !Number.isFinite(bufferPct) || Math.abs(bufferPct) > 999) {
    return { text: '', kind: '' };
  }
  if (bufferPct < 0 || metrics.healthFactor < 1) {
    return { text: ctx.tr('Ниже порога ликвидации', 'Below liquidation threshold'), kind: 'danger' };
  }
  const kind = bufferPct < 10 ? 'danger' : bufferPct < 25 ? 'warn' : 'ok';
  return {
    text: `${fmtSignedPct(-bufferPct, 1)} ${ctx.tr('до ликвидации', 'to liquidation')}`,
    kind,
  };
}

function formatHfTransition(current: number | null, projected: number | null): string {
  if (current === null || projected === null) return '—';
  const currentText = formatHfValue(current);
  const projectedText = formatHfValue(projected);
  if (currentText === projectedText) return currentText;
  return `${currentText} → ${projectedText}`;
}

interface UnsafeActionGuard {
  message: string;
  buttonLabel: string;
}

export function evaluateUnsafeActionGuard(
  ctx: TradeViewContext,
  market: MarketTelemetry,
  snapshot?: UiSnapshot
): UnsafeActionGuard | null {
  const action = ctx.state.action;
  if (action !== 'borrow' && action !== 'withdraw_col') return null;
  if (!ctx.walletAddressRaw()) return null;
  const snap = snapshot ?? buildUiSnapshot(ctx, market);
  const amounts = positionHumanAmounts(market, snap.record);
  const decimals = actionDecimals(ctx, market);
  const parsed = parseDecimalUnits(ctx.state.amountInput, decimals);
  const amountHuman = parsed !== null && parsed > 0n ? unitsToNumber(parsed, decimals) : 0;
  const needsPriceGuard =
    action === 'borrow' || (action === 'withdraw_col' && amounts.debtTokens > 0);
  const priceResult = needsPriceGuard
    ? resolveGuardMarketPricesUsd(ctx, market)
    : { prices: null, source: null, error: null };
  const prices = priceResult.prices;
  let unsafe = false;
  let stalePriceMessage: string | null = null;
  // Free collateral only: pending withdrawal shares are already earmarked.
  if (amounts.colTokens <= 0) {
    unsafe = true;
  } else if (needsPriceGuard && !prices) {
    unsafe = true;
    stalePriceMessage =
      priceResult.error ??
      ctx.tr(
        'Цены недоступны или устарели — обновите цены перед операцией',
        'Prices are unavailable or stale — refresh prices before continuing'
      );
  } else if (action === 'borrow' && prices) {
    const projectedDebt = amounts.debtTokens + amountHuman;
    const metrics = computeLiquidationMetrics({
      colTokens: amounts.colTokens,
      debtLoanTokens: projectedDebt,
      lltvPct: market.lltvPct,
      colPriceUsd: prices.colPriceUsd,
      loanPriceUsd: prices.loanPriceUsd,
    });
    if (Number.isFinite(metrics.healthFactor) && metrics.healthFactor < 1.05) {
      unsafe = true;
    }
  } else {
    if (amounts.colTokens - amountHuman < 0) {
      unsafe = true;
    } else if (needsPriceGuard && prices) {
      const metrics = computeLiquidationMetrics({
        colTokens: Math.max(0, amounts.colTokens - amountHuman),
        debtLoanTokens: amounts.debtTokens,
        lltvPct: market.lltvPct,
        colPriceUsd: prices.colPriceUsd,
        loanPriceUsd: prices.loanPriceUsd,
      });
      if (Number.isFinite(metrics.healthFactor) && metrics.healthFactor < 1.05) {
        unsafe = true;
      }
    }
  }
  if (!unsafe) return null;
  const message =
    stalePriceMessage ??
    (action === 'borrow'
      ? ctx.tr('Недостаточно залога для займа', 'Insufficient collateral for borrow')
      : ctx.tr(
          'Недостаточно залога: фактор здоровья упадёт ниже 1.05',
          'Insufficient collateral: health factor would fall below 1.05'
        ));
  const collateralSymbol = displayTokenSymbol(market.colSymbol);
  const buttonLabel = ctx.tr(
    `Добавить залог (${collateralSymbol})`,
    `Add collateral (${collateralSymbol})`
  );
  return { message, buttonLabel };
}

export function buildPostTradeHfDelta(
  ctx: TradeViewContext,
  market: MarketTelemetry,
  snapshot: UiSnapshot
): string {
  const preview = computePreviewOrderMath(ctx, market, snapshot);
  if (
    !preview.connected ||
    !preview.hasAmount ||
    !preview.livePrices ||
    preview.currentHf === null ||
    preview.projectedHf === null
  ) {
    return 'HF —';
  }
  const currentText = formatHfValue(preview.currentHf);
  const projectedText = formatHfValue(preview.projectedHf);
  if (Number.isFinite(preview.currentHf) && Number.isFinite(preview.projectedHf)) {
    const delta = preview.projectedHf - preview.currentHf;
    const deltaText =
      delta === 0
        ? '0'
        : `${delta > 0 ? '+' : '-'}${Math.abs(delta)
            .toFixed(4)
            .replace(/0+$/, '')
            .replace(/\.$/, '')}`;
    return `HF ${currentText} → ${projectedText} · Δ ${deltaText}`;
  }
  return `HF ${currentText} → ${projectedText}`;
}

// ---------------------------------------------------------------------------
// Transaction preparation helpers
// ---------------------------------------------------------------------------

export async function fetchOracleProofIfNeeded(
  ctx: TradeViewContext,
  marketId: number,
  action: TxAction,
  hasDebt: boolean
): Promise<{ proof: OracleDualProof | null; error: string | null }> {
  const needsProof =
    action === 'borrow' ||
    ((action === 'withdraw_col' || action === 'emergency_exit') && hasDebt);
  if (!needsProof) return { proof: null, error: null };
  try {
    const proof = await ctx.fetchOracleDualProof(marketId);
    return { proof, error: null };
  } catch (err) {
    return {
      proof: null,
      error: `Oracle dual Merkle proof unavailable for market #${marketId}: ${errorMessage(
        err,
        'request failed'
      )}`,
    };
  }
}

export interface PreparedActionParams {
  params?: Parameters<typeof buildTransaction>[0];
  proof?: OracleDualProof | null;
  position?: UserPositionRecord | null;
  error?: string;
}

export function fetchOracleProofForContext(
  ctx: TradeViewContext,
  marketId: number,
  action: TxAction,
  hasDebt: boolean
): Promise<{ proof: OracleDualProof | null; error: string | null }> {
  return fetchOracleProofIfNeeded(ctx, marketId, action, hasDebt);
}

/** On-chain oracle bandwidth bound `T_MAX_BW` (seconds): proofs older than this are stale. */
const ORACLE_PROOF_MAX_AGE_SEC = 60;

function normalizeOracleEpochId(raw: unknown): string | null {
  if (typeof raw === 'string') {
    const trimmed = raw.trim();
    return trimmed.length > 0 && trimmed !== '0' ? trimmed : null;
  }
  if (typeof raw === 'number' && Number.isFinite(raw) && raw > 0) {
    return String(Math.trunc(raw));
  }
  return null;
}

function normalizeOracleRootHex(raw: unknown): string | null {
  if (typeof raw !== 'string') return null;
  const trimmed = raw.trim();
  const noPrefix = trimmed.startsWith('0x') || trimmed.startsWith('0X') ? trimmed.slice(2) : trimmed;
  if (noPrefix.length === 0) return null;
  return noPrefix.toLowerCase();
}

function resolveCurrentOracleEpoch(ctx: TradeViewContext): {
  epochId: string | null;
  epochRootHex: string | null;
  epochTs: number | null;
} {
  const state = ctx.state;
  const rawHealthTs = state.health?.epochTs;
  const rawMarketsTs = (
    state.marketsResp as { epochTs?: number | null } | null | undefined
  )?.epochTs;
  const pickTs = (raw: unknown): number | null =>
    typeof raw === 'number' && Number.isFinite(raw) && raw > 0 ? Math.floor(raw) : null;
  return {
    epochId:
      normalizeOracleEpochId(state.health?.epochId) ??
      normalizeOracleEpochId(state.marketsResp?.epochId),
    epochRootHex:
      normalizeOracleRootHex(state.health?.epochRootHex) ??
      normalizeOracleRootHex(state.marketsResp?.epochRootHex),
    epochTs: pickTs(rawHealthTs) ?? pickTs(rawMarketsTs),
  };
}

const ORACLE_GAMMA_WAD = 250_000_000_000_000n;

function pade33M6Ray(xRay: bigint): bigint {
  const RAY = 1_000_000_000_000_000_000_000_000_000n;
  if (xRay <= 0n) return RAY;
  const clamped = xRay > 4n * RAY ? 4n * RAY : xRay;
  const y = clamped >> 6n;
  const y2 = (y * y) / RAY;
  const y3 = (y2 * y) / RAY;
  const num = 120n * RAY + 60n * y + 12n * y2 + y3;
  const den = 120n * RAY - 60n * y + 12n * y2 - y3;
  let r = (num * RAY) / den;
  for (let i = 0; i < 6; i++) {
    r = (r * r) / RAY;
  }
  const lower = RAY + clamped;
  return r > lower ? r : lower;
}

function computeOracleRelativeSigmaWad(
  priceWad: bigint,
  sigma0Wad: bigint,
  ageSec: number
): bigint {
  if (priceWad <= 0n || sigma0Wad < 0n) return 1n << 256n;
  const dt = BigInt(Math.max(0, Math.floor(ageSec)));
  const xRay = ORACLE_GAMMA_WAD * dt * 1_000_000_000n;
  const multRay = pade33M6Ray(xRay);
  const sigmaExpandedWad = (sigma0Wad * multRay) / (1_000_000_000_000_000_000_000_000_000n);
  return (sigmaExpandedWad * 1_000_000_000_000_000_000n) / priceWad;
}

function actionNeedsOracleProof(action: TxAction, hasDebt: boolean): boolean {
  return (
    action === 'borrow' ||
    ((action === 'withdraw_col' || action === 'emergency_exit') && hasDebt)
  );
}

/**
 * Live-mode pre-sign guard: reject stale / cross-epoch oracle proofs before a
 * WOTS+C leaf is burned on a guaranteed NACK.
 */
export function validateOracleProofFreshness(
  ctx: TradeViewContext,
  market: MarketTelemetry,
  proof: OracleDualProof | null,
  action: TxAction,
  hasDebt: boolean,
  nowSec: number
): string | null {
  if (ctx.state.mode === 'demo') return null;
  if (!actionNeedsOracleProof(action, hasDebt)) return null;
  if (!proof) return null;
  const currentEpoch = resolveCurrentOracleEpoch(ctx);
  if (currentEpoch.epochId !== null && proof.epochId.trim() !== currentEpoch.epochId) {
    return ctx.tr(
      `Доказательство оракула устарело: эпоха #${proof.epochId} не совпадает с активной эпохой #${currentEpoch.epochId}. Дождитесь нового пуша эпохи оракула перед подписью — лист WOTS+C не будет потрачен.`,
      `Oracle proof epoch #${proof.epochId} does not match active epoch #${currentEpoch.epochId} — wait for a fresh oracle epoch push before signing (prevents wasting WOTS+C leaves).`
    );
  }
  const proofRootHex = normalizeOracleRootHex(proof.epochRootHex);
  if (currentEpoch.epochRootHex !== null && proofRootHex !== currentEpoch.epochRootHex) {
    return ctx.tr(
      'Корень эпохи оракула в доказательстве не совпадает с активным корнем эпохи — дождитесь нового пуша эпохи оракула перед подписью (лист WOTS+C не будет потрачен).',
      'Oracle proof epoch root does not match the active epoch root — wait for a fresh oracle epoch push before signing (prevents wasting WOTS+C leaves).'
    );
  }
  if (proof.marketId !== market.marketId) {
    return ctx.tr(
      `Доказательство оракула относится к рынку #${proof.marketId}, а не к активному рынку #${market.marketId}.`,
      `Oracle proof marketId #${proof.marketId} does not match active market #${market.marketId}.`
    );
  }
  const marketConfig = TX_MARKETS[market.marketId];
  if (!marketConfig) {
    return ctx.tr(
      `Для рынка #${market.marketId} не настроены границы доказательства оракула — подпись отклонена.`,
      `No oracle proof bounds configured for market #${market.marketId} — signing refused.`
    );
  }
  if (
    proof.colFeedId !== marketConfig.colFeedId ||
    proof.loanFeedId !== marketConfig.loanFeedId
  ) {
    return ctx.tr(
      `FeedID доказательства оракула (${proof.colFeedId}/${proof.loanFeedId}) не соответствуют рынку #${market.marketId} (${marketConfig.colFeedId}/${marketConfig.loanFeedId}).`,
      `Oracle proof feedIds (${proof.colFeedId}/${proof.loanFeedId}) do not match market #${market.marketId} (${marketConfig.colFeedId}/${marketConfig.loanFeedId}).`
    );
  }
  let summary: ReturnType<typeof inspectOracleDualProofCell>;
  try {
    summary = inspectOracleDualProofCell(proof.dualProofCell);
  } catch (err) {
    const detail = errorMessage(err, 'invalid proof cell');
    return ctx.tr(
      `Некорректная структура dualProofCell: ${
        ctx.state.lang === 'ru' ? 'ошибка проверки структуры доказательства' : detail
      }. Подпись отклонена до сжигания листа WOTS+C.`,
      `Invalid oracle dualProofCell structure: ${detail}. Signing refused before burning a WOTS+C leaf.`
    );
  }
  if (
    summary.col.feedId !== marketConfig.colFeedId ||
    summary.loan.feedId !== marketConfig.loanFeedId
  ) {
    return ctx.tr(
      'FeedID внутри dualProofCell не соответствуют активному рынку — подпись отклонена.',
      'FeedIds inside dualProofCell do not match the active market — signing refused.'
    );
  }
  let topColPrice: bigint;
  let topLoanPrice: bigint;
  try {
    topColPrice = BigInt(String(proof.colPriceWad));
    topLoanPrice = BigInt(String(proof.loanPriceWad));
  } catch {
    return ctx.tr(
      'Некорректные цены в доказательстве оракула — подпись отклонена.',
      'Invalid oracle proof prices — signing refused.'
    );
  }
  if (
    summary.col.priceWad !== topColPrice ||
    summary.loan.priceWad !== topLoanPrice ||
    Math.max(summary.col.sampleTs, summary.loan.sampleTs) !== proof.sampleTs
  ) {
    return ctx.tr(
      'Содержимое dualProofCell не совпадает с полями доказательства оракула (цена/время) — подпись отклонена.',
      'Oracle dualProofCell contents do not match proof metadata fields (price/sampleTs) — signing refused.'
    );
  }
  const sampleTs = Number(proof.sampleTs);
  if (
    !Number.isFinite(sampleTs) ||
    sampleTs < 0 ||
    !Number.isFinite(summary.col.sampleTs) ||
    !Number.isFinite(summary.loan.sampleTs)
  ) {
    return ctx.tr(
      'Некорректная метка времени sampleTs в доказательстве оракула.',
      'Invalid sampleTs timestamp in oracle proof.'
    );
  }
  const futureCutoff = nowSec + 30;
  const epochFutureCutoff =
    currentEpoch.epochTs !== null ? currentEpoch.epochTs + 5 : null;
  if (
    sampleTs > futureCutoff ||
    summary.col.sampleTs > futureCutoff ||
    summary.loan.sampleTs > futureCutoff ||
    (epochFutureCutoff !== null &&
      (sampleTs > epochFutureCutoff ||
        summary.col.sampleTs > epochFutureCutoff ||
        summary.loan.sampleTs > epochFutureCutoff))
  ) {
    return ctx.tr(
      'Доказательство оракула имеет будущую метку sampleTs — подпись отклонена.',
      'Oracle proof sampleTs is in the future — signing refused.'
    );
  }
  const colAgeSec = Math.max(0, nowSec - summary.col.sampleTs);
  const loanAgeSec = Math.max(0, nowSec - summary.loan.sampleTs);
  const epochAgeSec =
    currentEpoch.epochTs !== null ? Math.max(0, nowSec - currentEpoch.epochTs) : 0;
  // Match the on-chain conservative band: both the staleness check and the
  // age-expanded sigma band use max(epochAge, sampleAge) per leg.
  const colAge = Math.max(epochAgeSec, colAgeSec);
  const loanAge = Math.max(epochAgeSec, loanAgeSec);
  const rawMarketMaxAge = (market as MarketTelemetry & { tMaxLiq?: unknown }).tMaxLiq;
  const maxAgeLiq =
    typeof rawMarketMaxAge === 'number' &&
    Number.isFinite(rawMarketMaxAge) &&
    rawMarketMaxAge > 0
      ? rawMarketMaxAge
      : marketConfig.tMaxLiq;
  const effectiveMaxAge = Math.min(ORACLE_PROOF_MAX_AGE_SEC, maxAgeLiq);
  if (colAge > effectiveMaxAge || loanAge > effectiveMaxAge) {
    const ageText = `${colAge}s/${loanAge}s`;
    return ctx.tr(
      `Доказательство оракула устарело (возраст ${ageText} > ${effectiveMaxAge}с). Дождитесь нового пуша эпохи оракула перед подписью — лист WOTS+C не будет потрачен.`,
      `Oracle proof is stale (age ${ageText} > ${effectiveMaxAge}s) — wait for a fresh oracle epoch push before signing (prevents wasting WOTS+C leaves).`
    );
  }
  const rawDeltaMax = (market as MarketTelemetry & { deltaMaxLiqWad?: unknown })
    .deltaMaxLiqWad;
  let deltaMaxLiqWad = marketConfig.deltaMaxLiqWad;
  if (typeof rawDeltaMax === 'bigint' && rawDeltaMax >= 0n) {
    deltaMaxLiqWad = rawDeltaMax;
  } else if (
    typeof rawDeltaMax === 'string' &&
    /^[0-9]+$/.test(rawDeltaMax.trim())
  ) {
    deltaMaxLiqWad = BigInt(rawDeltaMax.trim());
  }
  const colRelSigma = computeOracleRelativeSigmaWad(
    summary.col.priceWad,
    summary.col.sigmaWad,
    colAge
  );
  const loanRelSigma = computeOracleRelativeSigmaWad(
    summary.loan.priceWad,
    summary.loan.sigmaWad,
    loanAge
  );
  if (colRelSigma > deltaMaxLiqWad || loanRelSigma > deltaMaxLiqWad) {
    return ctx.tr(
      `Относительный спред доказательства оракула превышает предел рынка (${deltaMaxLiqWad.toString()}) — подпись отклонена.`,
      `Oracle proof relative spread exceeds the market bound (${deltaMaxLiqWad.toString()}) — signing refused.`
    );
  }
  return null;
}

function resolveEffectiveUserPositionAddress(
  ctx: TradeViewContext,
  market: MarketTelemetry
): string {
  const explicit = ctx.state.userPositionAddressInput.trim();
  if (explicit) return explicit;
  const record = ctx.resolveActivePositionRecord(market.marketId);
  return record?.positionAddress?.trim() ?? '';
}

function resolveLocalPqKeystore(ctx: TradeViewContext): AegisPqKeystoreV1 | null {
  if (ctx.state.unlockedKeystore) return ctx.state.unlockedKeystore;
  const vault = ctx.keystoreVault;
  if (!vault) return null;
  try {
    return vault.loadKeystore();
  } catch {
    return null;
  }
}

function isAccountPqInitialized(
  account: TradeViewContext['state']['account'] | null | undefined
): boolean {
  if (!account) return false;
  const height = Number(account.xmssHeight ?? 0);
  const rawRoot = typeof account.xmssRootHex === 'string' ? account.xmssRootHex.trim() : '';
  const root =
    rawRoot.startsWith('0x') || rawRoot.startsWith('0X') ? rawRoot.slice(2) : rawRoot;
  return Number.isFinite(height) && height > 0 && root.length > 0 && !/^0+$/.test(root);
}

export interface PosInitRequirement {
  required: boolean;
  needsDepositFirst: boolean;
  userPositionAddress: string;
  keystore: AegisPqKeystoreV1 | null;
}

function normalizeCanonicalAddressKey(raw: unknown): string {
  if (typeof raw !== 'string') return '';
  const trimmed = raw.trim();
  if (!trimmed) return '';
  try {
    return canonicalizeTonAddress(trimmed).raw.toLowerCase();
  } catch {
    return trimmed.toLowerCase();
  }
}

function addressesCanonicallyMatch(
  left: string | null | undefined,
  right: string | null | undefined
): boolean {
  if (typeof left !== 'string' || typeof right !== 'string') return false;
  try {
    return (
      canonicalizeTonAddress(left.trim()).raw.toLowerCase() ===
      canonicalizeTonAddress(right.trim()).raw.toLowerCase()
    );
  } catch {
    return false;
  }
}

function resolveDeployedActivePosition(
  ctx: TradeViewContext,
  market: MarketTelemetry
): UserPositionRecord | null {
  const marketId = market.marketId;
  const rawPositions = ctx.state.account?.positions ?? [];
  const candidates = rawPositions.filter((p) => p && p.marketId === marketId);
  const resolved =
    typeof ctx.resolveActivePositionRecord === 'function'
      ? ctx.resolveActivePositionRecord(marketId)
      : null;
  const all: UserPositionRecord[] = [];
  if (resolved && resolved.marketId === marketId) all.push(resolved);
  for (const candidate of candidates) {
    if (!all.includes(candidate)) all.push(candidate);
  }
  const nonSunset = all.filter((p) => p.isSunset !== true);
  const selectedPoolKey = normalizeCanonicalAddressKey(
    typeof ctx.resolveSelectedPoolAddress === 'function'
      ? ctx.resolveSelectedPoolAddress(marketId)
      : null
  );
  if (selectedPoolKey) {
    const exact = nonSunset.find(
      (p) => normalizeCanonicalAddressKey(p.poolAddress) === selectedPoolKey
    );
    if (exact) return exact;
    const legacy = nonSunset.find((p) => !normalizeCanonicalAddressKey(p.poolAddress));
    if (legacy) return legacy;
    return null;
  }
  return nonSunset[0] ?? null;
}

function normalizeRootHex64(value: string | null | undefined): string | null {
  if (typeof value !== 'string') return null;
  const cleaned = value.trim().replace(/^0x/i, '').toLowerCase();
  if (!/^[0-9a-f]{64}$/.test(cleaned) || /^0+$/.test(cleaned)) return null;
  return cleaned;
}

function shortRootKeyId(rootHex: string): string {
  return `${rootHex.slice(0, 6)}…${rootHex.slice(-6)}`;
}

export function resolveActiveMarketPqRootMismatch(
  ctx: TradeViewContext,
  market: MarketTelemetry
): { expectedRootHex: string; localRootHex: string } | null {
  if (ctx.state.mode === 'demo') return null;
  const localKs = resolveLocalPqKeystore(ctx);
  const localRootHex = normalizeRootHex64(localKs?.public?.root_hex);
  if (!localRootHex) return null;
  const activePos = resolveDeployedActivePosition(ctx, market);
  if (!activePos) return null;
  const account = ctx.state.account;
  const posRoot = normalizeRootHex64(activePos.pqXmssRootHex);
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
  const fallbackRoot =
    deployedPositions.length <= 1 ? normalizeRootHex64(account?.xmssRootHex) : null;
  const expectedRootHex = posRoot ?? fallbackRoot;
  if (!expectedRootHex || expectedRootHex === localRootHex) return null;
  return { expectedRootHex, localRootHex };
}

function resolveUnlockedPassphraseCredential(
  state: TradeState
): PqPassphraseInput | null {
  if (state.unlockedPassphraseKey) return state.unlockedPassphraseKey;
  if (state.unlockedPassphrase && state.unlockedPassphrase.length > 0) {
    return state.unlockedPassphrase;
  }
  return null;
}

function resolveIdleOrderStatusMessage(
  ctx: TradeViewContext
): { hidden: boolean; text: string } {
  if (ctx.state.inlinePqPrompt) {
    return { hidden: true, text: '' };
  }
  if (ctx.state.amountInput.trim().length > 0) {
    if (actionRequiresPqSignature(ctx.state.action) && !ctx.state.unlockedKeystore) {
      return {
        hidden: false,
        text: ctx.tr(
          'Нажмите кнопку — откроется окно Quantum Key для подписи.',
          'Press the button to set up or unlock your Quantum Key and sign.'
        ),
      };
    }
    return { hidden: true, text: '' };
  }
  return {
    hidden: false,
    text: ctx.tr(
      'Введите сумму и нажмите кнопку операции.',
      'Enter an amount and press the action button.'
    ),
  };
}

/**
 * 1-click on-chain PQ key activation gate (OP_POS_INIT): a live PQ action
 * targeting a real UserPosition cannot sign until the deployed position for
 * this active pool is PQ-initialized; otherwise the first WOTS+C leaf is wasted.
 */
export function evaluatePosInitRequirement(
  ctx: TradeViewContext,
  market: MarketTelemetry
): PosInitRequirement {
  const activePos = resolveDeployedActivePosition(ctx, market);
  const deployedAddress = activePos?.positionAddress?.trim() ?? '';
  const hasDeployedPosition = deployedAddress.length > 0 && !isPlaceholderAddress(deployedAddress);
  const explicitAddress = ctx.state.userPositionAddressInput.trim();
  const userPositionAddress =
    (explicitAddress && !isPlaceholderAddress(explicitAddress) ? explicitAddress : '') ||
    deployedAddress ||
    explicitAddress ||
    resolveEffectiveUserPositionAddress(ctx, market);
  const inactive: PosInitRequirement = {
    required: false,
    needsDepositFirst: false,
    userPositionAddress,
    keystore: null,
  };
  if (ctx.state.mode === 'demo') return inactive;
  if (!actionRequiresPqSignature(ctx.state.action)) return inactive;
  if (!ctx.walletAddressRaw()) return inactive;
  if (!hasDeployedPosition) {
    return {
      required: true,
      needsDepositFirst: true,
      userPositionAddress,
      keystore: resolveLocalPqKeystore(ctx),
    };
  }
  const keystore = resolveLocalPqKeystore(ctx);
  if (activePos?.pqInitialized === true) return inactive;
  if (activePos?.pqInitialized === false) {
    return {
      required: true,
      needsDepositFirst: false,
      userPositionAddress,
      keystore,
    };
  }
  const account = ctx.state.account;
  const positionCount = account?.positions?.length ?? 0;
  if (positionCount <= 1 && isAccountPqInitialized(account)) return inactive;
  return {
    required: true,
    needsDepositFirst: false,
    userPositionAddress,
    keystore,
  };
}

function posInitDepositFirstMessage(ctx: TradeViewContext): string {
  return ctx.tr(
    'Сначала внесите поставку или залог на этот рынок, чтобы развернуть контракт позиции.',
    'Deposit supply or collateral on this market first to deploy your position contract'
  );
}

export function posInitRequiredMessage(ctx: TradeViewContext, gate?: PosInitRequirement): string {
  if (gate?.needsDepositFirst) return posInitDepositFirstMessage(ctx);
  return ctx.tr(
    'Активируйте Quantum Key один раз перед подписанием на этом рынке.',
    'Activate your Quantum Key once before signing on this market.'
  );
}

function isTradeWalletChainMismatch(ctx: TradeViewContext): boolean {
  if (ctx.state.mode === 'demo') return false;
  if (ctx.walletMode !== 'tonconnect') return false;
  const connectedChain =
    typeof ctx.walletConnectedChain === 'function' ? ctx.walletConnectedChain() : null;
  return isTonConnectChainMismatch({
    connectedChain,
    expectedNetworkId: ctx.currentNetworkId(),
  });
}

function walletChainMismatchMessage(ctx: TradeViewContext): string {
  return ctx.tr(
    'Кошелёк подключён к другой сети TON — переключите сеть в кошельке или в настройках',
    'Wallet is connected to a different TON network — switch networks in your wallet or settings'
  );
}

function resolvePoolAddressForGuard(
  ctx: TradeViewContext,
  market: MarketTelemetry
): string {
  const selected = ctx.resolveSelectedPoolAddress(market.marketId);
  const raw = selected && selected.trim() ? selected.trim() : ctx.state.poolAddressInput.trim();
  return raw;
}

function contractAddressNotConfiguredMessage(ctx: TradeViewContext): string {
  return ctx.tr(
    'Адрес контракта не настроен в реестре — пул или адрес назначения не сконфигурирован (placeholder). Сборка и отправка в Live Mode остановлены.',
    'Contract address not configured in registry — pool or destination address is a placeholder; build and send are blocked in Live Mode.'
  );
}

function livePlaceholderGuardError(
  ctx: TradeViewContext,
  market: MarketTelemetry,
  destination?: string | null
): string | null {
  if (ctx.state.mode === 'demo') return null;
  if (isPlaceholderAddress(resolvePoolAddressForGuard(ctx, market))) {
    return contractAddressNotConfiguredMessage(ctx);
  }
  if (destination && isPlaceholderAddress(destination)) {
    return contractAddressNotConfiguredMessage(ctx);
  }
  return null;
}

export async function prepareBuildParams(
  ctx: TradeViewContext,
  opts: {
    market: MarketTelemetry;
    opId: bigint;
    leafIdx: number;
    validUntil: number;
    preview: boolean;
    action?: TxAction;
  }
): Promise<PreparedActionParams> {
  const market = opts.market;
  const uiAction = opts.action ?? ctx.state.action;
  const oneClickWtonSubOp: 'supply' | 'deposit_col' | 'repay' | null =
    canUseOneClickWtonWrap(market.marketId, uiAction) &&
    (uiAction === 'supply' || uiAction === 'deposit_col' || uiAction === 'repay')
      ? uiAction
      : null;
  const action: TxAction = oneClickWtonSubOp !== null ? 'wton_wrap' : uiAction;
  const owner = ctx.ownerRaw();
  if (!owner) {
    return {
      error: ctx.tr(
        'Подключите кошелёк перед сборкой транзакции.',
        'Connect a wallet before building a transaction.'
      ),
    };
  }
  const recipientRaw = ctx.state.recipientInput.trim();
  const recipient = recipientRaw.length > 0 ? recipientRaw : owner;
  const isCol = action === 'claim_refund' ? ctx.state.claimIsCol : ctx.state.exitIsCol;
  const decimals = actionDecimalsFor(market, action, isCol);
  const symbol = actionSymbolFor(market, action, isCol);
  let amount = 0n;
  if (action !== 'claim_refund') {
    const parsed = parseDecimalUnits(ctx.state.amountInput, decimals);
    if (parsed === null || parsed <= 0n) {
      return {
        error: ctx.tr(
          `Введите положительную сумму ${symbol}.`,
          `Enter a positive ${symbol} amount.`
        ),
      };
    }
    amount = parsed;
  }

  let shares: bigint | undefined;
  if (isShareAction(action)) {
    const totals = resolveMarketShareTotals(
      market,
      action === 'emergency_exit' ? ctx.state.exitIsCol : action === 'withdraw_col'
    );
    shares = convertAssetsToShares(amount, totals.totalAssets, totals.totalShares);
    if (shares <= 0n) {
      return {
        error: ctx.tr(
          'Сумма слишком мала для конвертации в доли пула.',
          'Amount is too small to convert to pool shares.'
        ),
      };
    }
  }

  let minAssetsOut = 0n;
  let maxDebtShares = 0n;
  if (action === 'borrow') {
    const guard = parseIntegerString(ctx.state.guardInput);
    if (guard === null) {
      return {
        error: ctx.tr(
          'Ограничение max debt shares должно быть неотрицательным целым числом.',
          'Max debt shares guard must be a non-negative integer.'
        ),
      };
    }
    maxDebtShares =
      guard > 0n
        ? guard
        : computeAutoBorrowMaxDebtShares(amount, market);
  } else if (isShareAction(action)) {
    const guardRaw = ctx.state.guardInput.trim();
    let explicitGuard = 0n;
    if (guardRaw !== '') {
      const guard = parseDecimalUnits(guardRaw, decimals);
      if (guard === null) {
        return {
          error: ctx.tr(
            'Ограничение проскальзывания (мин. активы на выходе) должно быть неотрицательной суммой.',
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
        (action === 'emergency_exit' && ctx.state.exitIsCol);
      minAssetsOut = computeAutoShareWithdrawMinAssetsOut(shares, market, isColSide);
    }
  }

  const position = ctx.resolveActivePositionRecord(market.marketId);
  const hasDebt = positionHasDebt(position, marketLoanDecimals(market));
  const { proof, error: proofError } = await fetchOracleProofIfNeeded(
    ctx,
    market.marketId,
    action,
    hasDebt
  );
  if (proofError) return { error: proofError };

  const nowSec = Math.floor(Date.now() / 1000);
  const proofFreshnessError = validateOracleProofFreshness(
    ctx,
    market,
    proof,
    action,
    hasDebt,
    nowSec
  );
  if (proofFreshnessError) return { error: proofFreshnessError };

  // H2: borrow and debt-bearing withdraw_col fail closed if neither fresh live
  // prices nor fresh indexer oracle prices are available (stale live snapshot
  // is rejected by resolveGuardMarketPricesUsd's TTL).
  const priceDependent =
    action === 'borrow' || (action === 'withdraw_col' && hasDebt);
  const priceGuardResult = priceDependent
    ? resolveGuardMarketPricesUsd(ctx, market, proof, nowSec)
    : null;
  if (priceDependent && (!priceGuardResult || !priceGuardResult.prices)) {
    return {
      error:
        priceGuardResult?.error ??
        ctx.tr(
          'Цены недоступны или устарели — обновите цены перед подписанием',
          'Prices are unavailable or stale — refresh prices before signing'
        ),
    };
  }

  let userPositionRaw =
    ctx.state.userPositionAddressInput.trim() ||
    (position?.positionAddress ? position.positionAddress.trim() : '');
  if (ctx.state.mode === 'demo' && !userPositionRaw) {
    userPositionRaw = '';
  }
  if (!actionRequiresPqSignature(action)) {
    userPositionRaw = ctx.state.userPositionAddressInput.trim();
  } else if (!userPositionRaw && ctx.state.mode !== 'demo') {
    return {
      error: ctx.tr(
        'Нет индексированного адреса UserPosition для этого рынка — подключите кошелёк, обновите позиции или укажите реальный адрес UserPosition.',
        'No indexed UserPosition address for this market — Connect a wallet, refresh positions, or enter the real UserPosition address.'
      ),
    };
  }

  const preSignError = validateActionPreSign({
    marketId: market.marketId,
    action: uiAction,
    amount,
    owner,
    userPositionAddress: userPositionRaw || undefined,
    oracleDualProof: proof?.dualProofCell ?? null,
    requiresOracleProof: proof !== null,
    validUntil: actionRequiresPqSignature(action) ? opts.validUntil : undefined,
    leafIdx: actionRequiresPqSignature(action) ? opts.leafIdx : undefined,
    liveMode: ctx.state.mode !== 'demo',
    nowSec,
    hasDebt,
    exitIsCol: ctx.state.exitIsCol,
    pricesFresh: priceDependent ? Boolean(priceGuardResult?.prices) : true,
    priceGuardError: priceDependent ? priceGuardResult?.error ?? null : null,
    market,
  });
  if (preSignError) return { error: preSignError };

  const explicitJettonWallet = ctx.state.userJettonWalletAddressInput.trim();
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

  let wtonMasterAddress: string | undefined;
  if (action === 'wton_wrap') {
    const marketMeta = market as MarketTelemetry & {
      wtonMasterAddr?: string;
      wtonMasterAddress?: string;
    };
    const marketWtonRaw = marketMeta.wtonMasterAddr ?? marketMeta.wtonMasterAddress;
    const marketWton = typeof marketWtonRaw === 'string' ? marketWtonRaw.trim() : '';
    const resolvedWtonMaster =
      ctx.state.wtonMasterInput.trim() ||
      ctx.state.registry?.wtonMasterAddr?.trim() ||
      marketWton;
    if (resolvedWtonMaster) {
      if (ctx.state.mode !== 'demo' && isPlaceholderAddress(resolvedWtonMaster)) {
        return {
          error: ctx.tr(
            'Адрес мастера wTON в реестре не настроен (placeholder) — укажите реальный wtonMasterAddress перед сборкой в Live Mode.',
            'wTON master address is not configured in the registry (placeholder) — configure ProtocolRegistry or enter a real wtonMasterAddress before building in Live Mode.'
          ),
        };
      }
      wtonMasterAddress = resolvedWtonMaster;
    } else if (
      ctx.state.mode === 'demo' &&
      ctx.isLocalTestMode &&
      ctx.isLocalTestMode()
    ) {
      wtonMasterAddress = `0:${'a2'.repeat(32)}`;
    } else {
      return {
        error: ctx.tr(
          'Адрес мастера wTON недоступен — настройте ProtocolRegistry или укажите явный wtonMasterAddress.',
          'wTON master address is unavailable — configure ProtocolRegistry or enter an explicit wtonMasterAddress.'
        ),
      };
    }
  }

  const poolRaw =
    ctx.resolveSelectedPoolAddress(market.marketId) ?? ctx.state.poolAddressInput.trim();
  const signingKeystore = resolveLocalPqKeystore(ctx);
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
      ...(signingKeystore ? { signatureHeight: signingKeystore.public.height } : {}),
      oracleDualProof: proof?.dualProofCell ?? null,
      isCol,
      networkId: ctx.currentNetworkId(),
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
      ...(oneClickWtonSubOp !== null ? { oneClickWtonSubOp } : {}),
      oneClickDepositCol:
        action === 'wton_wrap' &&
        oneClickWtonSubOp === null &&
        ctx.state.oneClickDepositCol &&
        isNativeGramMarketSymbol(market.colSymbol),
    },
  };
}

// ---------------------------------------------------------------------------
// Trade preview (works without a connected wallet)
// ---------------------------------------------------------------------------

export function computeLiquidationPrice(
  projectedDebtUsd: number,
  projectedColUnits: number,
  lltvPct: number
): number | null {
  if (!(projectedDebtUsd > 0) || !(projectedColUnits > 0) || !(lltvPct > 0)) return null;
  const price = projectedDebtUsd / (projectedColUnits * (lltvPct / 100));
  return Number.isFinite(price) && price > 0 ? price : null;
}

function formatLiquidationPrice(price: number): string {
  if (!Number.isFinite(price) || price <= 0) return '—';
  if (price >= 1000) return fmtPriceUsd(price);
  if (price >= 0.01) return `$${price.toFixed(2)}`;
  return `$${price.toFixed(6).replace(/0+$/, '').replace(/\.$/, '')}`;
}

function formatTokenAmountShort(value: number): string {
  if (!Number.isFinite(value) || value <= 0) return '0';
  const abs = Math.abs(value);
  if (abs >= 1000) return value.toLocaleString('en-US', { maximumFractionDigits: 2 });
  if (abs >= 1) return value.toLocaleString('en-US', { maximumFractionDigits: 4 });
  return value.toLocaleString('en-US', { maximumFractionDigits: 6 });
}

function gasEstimateText(ctx: TradeViewContext, market: MarketTelemetry): string {
  const built = ctx.state.built;
  const tonPriceUsd = resolveLiveTokenPriceUsd(ctx.state.livePrices, 'TON');
  const nativeSymbol = displayTokenSymbol('TON');
  if (built) {
    const attached = Number(built.attachedTon);
    const usd =
      tonPriceUsd !== null && Number.isFinite(attached)
        ? ` ≈ $${(attached * tonPriceUsd).toFixed(2)}`
        : '';
    return `${built.attachedTon} ${nativeSymbol}${usd}`;
  }
  const estimate = actionRequiresPqSignature(ctx.state.action) ? 0.14 : 0.08;
  const usd = tonPriceUsd !== null ? ` ≈ $${(estimate * tonPriceUsd).toFixed(2)}` : '';
  return `~${estimate.toFixed(2)} ${nativeSymbol}${usd}`;
}

function previewRateInfo(
  ctx: TradeViewContext,
  market: MarketTelemetry
): { label: string; value: string } {
  const metrics = ctx.currentMetrics(market);
  switch (ctx.state.action) {
    case 'supply':
      return {
        label: ctx.tr('Ставка вклада (APR)', 'Supply APR'),
        value: formatFinitePercent(metrics.supplyAprPct),
      };
    case 'borrow':
      return {
        label: ctx.tr('Ставка займа (APR)', 'Borrow APR'),
        value: formatFinitePercent(metrics.borrowAprPct),
      };
    case 'deposit_col':
    case 'wton_wrap':
      return { label: ctx.tr('Доходность (APR)', 'Yield (APR)'), value: '—' };
    default:
      return { label: ctx.tr('Доходность / ставка (APR)', 'Yield / rate (APR)'), value: '—' };
  }
}

function orderYieldHintInfo(
  ctx: TradeViewContext,
  market: MarketTelemetry
): { text: string; muted: boolean } {
  const action = ctx.state.action;
  const metrics = ctx.currentMetrics(market);
  const decimals = actionDecimals(ctx, market);
  const parsed = parseDecimalUnits(ctx.state.amountInput, decimals);
  const hasAmount = parsed !== null && parsed > 0n;
  if (!hasAmount || parsed === null) return { text: '', muted: true };
  const amount = unitsToNumber(parsed, decimals);
  const loanPriceUsd = resolveLiveTokenPriceUsd(ctx.state.livePrices, market.loanSymbol);
  const yearLabel = ctx.tr('год', 'yr');
  if (action === 'deposit_col' || action === 'wton_wrap') {
    return { text: ctx.tr('Залог не приносит процент', 'Collateral earns no interest'), muted: true };
  }
  if (action === 'supply') {
    const yearlyTokens = amount * (metrics.supplyAprPct / 100);
    const tokenText = `+${formatTokenAmountShort(yearlyTokens)} ${displayTokenSymbol(market.loanSymbol)} / ${yearLabel}`;
    if (market.loanSymbol.toUpperCase() === 'TON') {
      if (loanPriceUsd === null) return { text: `≈ ${tokenText}`, muted: false };
      const usdText = `+$${(yearlyTokens * loanPriceUsd).toFixed(2)} / ${yearLabel}`;
      return { text: `≈ ${usdText} · ${tokenText}`, muted: false };
    }
    if (loanPriceUsd === null) return { text: `≈ ${tokenText}`, muted: false };
    const yearlyUsd = yearlyTokens * loanPriceUsd;
    const safeUsd = Number.isFinite(yearlyUsd) ? Math.max(0, yearlyUsd) : 0;
    return { text: `≈ +$${safeUsd.toFixed(2)} / ${yearLabel}`, muted: false };
  }
  if (action === 'borrow') {
    const prefix = ctx.tr('Стоимость займа', 'Borrow cost');
    const yearlyTokens = amount * (metrics.borrowAprPct / 100);
    const tokenText = `+${formatTokenAmountShort(yearlyTokens)} ${displayTokenSymbol(market.loanSymbol)} / ${yearLabel}`;
    if (market.loanSymbol.toUpperCase() === 'TON') {
      if (loanPriceUsd === null) return { text: `${prefix} ≈ ${tokenText}`, muted: true };
      const usdText = `$${(yearlyTokens * loanPriceUsd).toFixed(2)} / ${yearLabel}`;
      return { text: `${prefix} ≈ ${usdText} · ${tokenText}`, muted: true };
    }
    if (loanPriceUsd === null) return { text: `${prefix} ≈ ${tokenText}`, muted: true };
    const yearlyUsd = yearlyTokens * loanPriceUsd;
    const safeUsd = Number.isFinite(yearlyUsd) ? Math.max(0, yearlyUsd) : 0;
    return { text: `${prefix} ≈ $${safeUsd.toFixed(2)} / ${yearLabel}`, muted: true };
  }
  return { text: '', muted: true };
}

export function fillTradePreview(
  ctx: TradeViewContext,
  host: HTMLElement,
  market: MarketTelemetry
): void {
  const snapshot = buildUiSnapshot(ctx, market);
  const preview = computePreviewOrderMath(ctx, market, snapshot);
  const kyt = getKytDisplayStatus(ctx.state.kytScreening, ctx.state.lang);
  host.replaceChildren();
  const addItem = (label: string, value: string, kind = ''): void => {
    const item = el('div', 'sim-card preview-item');
    const val = el('strong', kind || undefined, value);
    item.append(el('span', 'micro-label', label), val);
    host.append(item);
  };
  const rate = previewRateInfo(ctx, market);
  addItem(rate.label, rate.value);
  const previewReady = preview.connected && preview.hasAmount && preview.livePrices !== null;
  if (previewReady) {
    addItem(
      ctx.tr('Прогноз HF', 'HF forecast'),
      formatHfTransition(preview.currentHf, preview.projectedHf),
      hfClassForValue(preview.projectedHf)
    );
  } else {
    addItem(ctx.tr('Прогноз HF', 'HF forecast'), '—');
  }
  addItem(ctx.tr('Газ', 'Gas'), gasEstimateText(ctx, market));
  const kytStatus = kyt.label.replace(/^KYT:\s*/, '');
  const kytChipText =
    kyt.code === 'clear'
      ? ctx.tr('Проверка адреса · Чисто', 'KYT · Clean')
      : ctx.state.lang === 'ru'
        ? `Проверка адреса · ${kytStatus}`
        : `KYT · ${kytStatus}`;
  addItem(
    ctx.tr('Статус адреса', 'Address status'),
    kytChipText,
    kyt.kind === 'neutral' ? '' : kyt.kind
  );
  const previewAction = ctx.state.action;
  const guardBlocked = evaluateUnsafeActionGuard(ctx, market) !== null;
  const depositBlocked = evaluatePosInitRequirement(ctx, market).needsDepositFirst;
  if (actionRequiresPqSignature(previewAction)) {
    const unlocked = ctx.state.unlockedKeystore;
    const hasStored = Boolean(unlocked) || ctx.hasLiveStoredKeystore();
    const rootMismatch = resolveActiveMarketPqRootMismatch(ctx, market);
    let pqValue: string;
    let pqKind: 'ok' | 'warn';
    if (rootMismatch) {
      pqValue = ctx.tr('Другой ключ · Восстановить', 'Different key · Restore');
      pqKind = 'warn';
    } else if (unlocked) {
      const meters = resolveAegisPqSignatureMeters(unlocked, ctx.state.selectedSlot);
      const leftText = String(meters.remaining).replace(/\B(?=(\d{3})+(?!\d))/g, ',');
      if (meters.remaining <= 0) {
        pqValue = ctx.tr('Исчерпан · 0 ост.', 'Exhausted · 0 left');
        pqKind = 'warn';
      } else {
        pqValue = ctx.tr(`Готов · ${leftText} подп.`, `Ready · ${leftText} left`);
        pqKind = 'ok';
      }
    } else if (hasStored) {
      pqValue = ctx.tr('Заблокирован · Открыть', 'Locked · Unlock');
      pqKind = 'warn';
    } else {
      pqValue = ctx.tr('Нужен ключ · Настроить', 'Required · Set up');
      pqKind = 'warn';
    }
    const calmPqStatus = (guardBlocked || depositBlocked) && !rootMismatch;
    const pqBtn = button(
      '',
      calmPqStatus
        ? 'sim-card preview-item preview-item-btn preview-item-pq muted'
        : `sim-card preview-item preview-item-btn preview-item-pq ${pqKind}`,
      'tradePqStatusCard'
    );
    pqBtn.setAttribute('aria-label', `Quantum Key — ${pqValue}`);
    const pqMeta = el('span', 'preview-pq-meta');
    pqMeta.append(
      el('strong', calmPqStatus ? undefined : pqKind, pqValue),
      buildArrowSvg('right')
    );
    pqBtn.append(el('span', 'micro-label', 'Quantum Key'), pqMeta);
    pqBtn.addEventListener('click', () => {
      if (typeof ctx.onOpenPqModal === 'function') ctx.onOpenPqModal();
      else ctx.onOpenSettings('pq');
    });
    host.append(pqBtn);
  }
  const oracleAgeSec = ctx.currentMetrics(market)?.oracleAgeSec;
  if (
    !guardBlocked &&
    !depositBlocked &&
    (previewAction === 'borrow' ||
      previewAction === 'withdraw_col' ||
      previewAction === 'withdraw_sup') &&
    typeof oracleAgeSec === 'number' &&
    Number.isFinite(oracleAgeSec) &&
    oracleAgeSec > 60
  ) {
    const oracleNotice = el(
      'div',
      'sim-note hint oracle-refresh-notice',
      ctx.tr('Цена оракула обновляется — займы на паузе', 'Oracle updating — borrows paused briefly')
    );
    oracleNotice.id = 'oracleRefreshNotice';
    host.append(oracleNotice);
  }
  const hintInfo = orderYieldHintInfo(ctx, market);
  if (hintInfo.text) {
    const hint = el(
      'div',
      hintInfo.muted ? 'order-yield-hint sim-note' : 'order-yield-hint',
      hintInfo.text
    );
    hint.id = 'orderYieldHint';
    host.append(hint);
  }
}

export function refreshTradePreview(ctx: TradeViewContext): void {
  const host = document.getElementById('trade-preview');
  const market = ctx.currentMarket();
  if (!host || !market) return;
  fillTradePreview(ctx, host, market);
}

export function refreshOutputPanel(ctx: TradeViewContext): void {
  const host = document.getElementById('output-panel-body');
  if (!host) return;
  host.replaceChildren(buildOutputBody(ctx));
}

function ticketAvailableBalanceInfo(
  ctx: TradeViewContext,
  market: MarketTelemetry,
  snapshot: UiSnapshot
): { label: string; value: string; clickable: boolean } {
  const action = ctx.state.action;
  if (!ctx.walletAddressRaw()) {
    return {
      label: ctx.tr(
        'Подключите кошелёк, чтобы увидеть баланс',
        'Connect a wallet to see your balance'
      ),
      value: '',
      clickable: false,
    };
  }
  if (action === 'claim_refund') {
    return {
      label: ctx.tr('Сумма возврата', 'Refund amount'),
      value: '—',
      clickable: false,
    };
  }
  const livePrices = resolveGuardMarketPricesUsd(ctx, market).prices;
  const amounts = positionHumanAmounts(market, snapshot.record);
  const balances = presetWalletBalances(ctx);
  const available = getAvailableActionBalance({
    balances,
    position: {
      colTokens: amounts.colTokens,
      freeColTokens: amounts.colTokens,
      effectiveColTokens: amounts.effectiveColTokens,
      supTokens: amounts.supTokens,
      debtTokens: amounts.debtTokens,
    },
    market,
    action,
    exitIsCol: ctx.state.exitIsCol,
    colPriceUsd: livePrices?.colPriceUsd ?? 0,
    loanPriceUsd: livePrices?.loanPriceUsd ?? 0,
  });
  let label: string;
  let clickable = false;
  switch (action) {
    case 'supply':
    case 'deposit_col':
    case 'repay':
    case 'wton_wrap':
      label = ctx.tr('Баланс кошелька', 'Wallet balance');
      clickable = true;
      break;
    case 'borrow':
      label = ctx.tr('Доступно к займу', 'Available to borrow');
      break;
    case 'withdraw_sup':
    case 'withdraw_col':
      label = ctx.tr('Доступно к выводу', 'Available to withdraw');
      break;
    default:
      label = ctx.tr('Доступно', 'Available');
      break;
  }
  const symbol = displayTokenSymbol(
    action === 'wton_wrap'
      ? 'TON'
      : action === 'deposit_col' || action === 'withdraw_col'
        ? market.colSymbol
        : action === 'emergency_exit'
          ? ctx.state.exitIsCol
            ? market.colSymbol
            : market.loanSymbol
          : market.loanSymbol
  );
  const needsWalletBalance =
    action === 'supply' || action === 'deposit_col' || action === 'repay' || action === 'wton_wrap';
  if (needsWalletBalance && balances === null) {
    return { label, value: '—', clickable: false };
  }
  if (
    needsWalletBalance &&
    balances &&
    balances.jettonsUnavailable &&
    !isNativeWalletTokenSymbol(symbol)
  ) {
    return { label, value: '—', clickable: false };
  }
  if (action === 'borrow' && livePrices === null) {
    return { label, value: '—', clickable: false };
  }
  const value =
    available.amount > 0
      ? `${formatTokenAmountShort(available.amount)} ${symbol}`
      : `0 ${symbol}`;
  return { label, value, clickable };
}

/**
 * Pre-sign balance guard. Returns `insufficient: true` only when a live
 * available balance is known and the entered amount exceeds it; loading or
 * unavailable balances are skipped so the UI never blocks on stale data.
 */
export function checkAmountAgainstAvailableBalance(
  ctx: TradeViewContext,
  market: MarketTelemetry
): { insufficient: boolean; message: string | null; availableText: string | null } {
  const ok = { insufficient: false, message: null, availableText: null };
  const action = ctx.state.action;
  if (action === 'claim_refund') return ok;
  if (typeof ctx.walletAddressRaw !== 'function' || !ctx.walletAddressRaw()) return ok;
  const decimals = actionDecimals(ctx, market);
  const parsed = parseDecimalUnits(ctx.state.amountInput, decimals);
  if (parsed === null || parsed <= 0n) return ok;
  const entered = unitsToNumber(parsed, decimals);
  if (!Number.isFinite(entered) || entered <= 0) return ok;
  const balances = presetWalletBalances(ctx);
  const needsWalletBalance =
    action === 'supply' || action === 'deposit_col' || action === 'repay' || action === 'wton_wrap';
  if (needsWalletBalance) {
    if (balances === null || balances === undefined) return ok;
    const walletSymbol = actionSymbol(ctx, market);
    if (balances.jettonsUnavailable && !isNativeWalletTokenSymbol(walletSymbol)) return ok;
  }
  const record =
    typeof ctx.resolveActivePositionRecord === 'function'
      ? ctx.resolveActivePositionRecord(market.marketId)
      : null;
  const hasDebt = record ? positionHasDebt(record, marketLoanDecimals(market)) : false;
  const needsPriceGuard =
    action === 'borrow' || (action === 'withdraw_col' && hasDebt);
  let guardPrices: { colPriceUsd: number; loanPriceUsd: number } | null = null;
  if (needsPriceGuard) {
    const priceResult = resolveGuardMarketPricesUsd(ctx, market);
    if (!priceResult.prices) {
      return {
        insufficient: true,
        message:
          priceResult.error ??
          ctx.tr(
            'Цены недоступны или устарели — обновите цены перед подписанием',
            'Prices are unavailable or stale — refresh prices before signing'
          ),
        availableText: null,
      };
    }
    guardPrices = priceResult.prices;
  }
  const needsPositionCapacity =
    action === 'borrow' ||
    action === 'withdraw_col' ||
    action === 'withdraw_sup' ||
    action === 'emergency_exit';
  if (
    needsPositionCapacity &&
    (ctx.state.account === null || ctx.state.account === undefined) &&
    !record
  ) {
    return ok;
  }
  const amounts = positionHumanAmounts(market, record);
  const available = getAvailableActionBalance({
    balances: balances ?? null,
    position: {
      colTokens: amounts.colTokens,
      freeColTokens: amounts.colTokens,
      effectiveColTokens: amounts.effectiveColTokens,
      supTokens: amounts.supTokens,
      debtTokens: amounts.debtTokens,
    },
    market,
    action,
    exitIsCol: ctx.state.exitIsCol,
    colPriceUsd: guardPrices?.colPriceUsd ?? 0,
    loanPriceUsd: guardPrices?.loanPriceUsd ?? 0,
  });
  if (!Number.isFinite(available.amount)) return ok;
  const availableSafe = Math.max(0, available.amount);
  if (entered <= availableSafe + 1e-9) return ok;
  const symbol = actionSymbol(ctx, market);
  const availableText = `${formatTokenAmountShort(availableSafe)} ${symbol}`;
  return {
    insufficient: true,
    message: ctx.tr(
      `Недостаточно ${symbol} (доступно: ${availableText})`,
      `Insufficient ${symbol} balance (available: ${availableText})`
    ),
    availableText,
  };
}

function fillTicketBalanceRow(
  ctx: TradeViewContext,
  market: MarketTelemetry,
  host: HTMLElement,
  snapshot?: UiSnapshot
): void {
  const snap = snapshot ?? buildUiSnapshot(ctx, market);
  const info = ticketAvailableBalanceInfo(ctx, market, snap);
  host.replaceChildren(el('span', 'micro-label', info.label));
  if (!info.value) return;
  if (info.clickable) {
    const btn = button(info.value, 'ticket-balance-val', 'ticketBalanceVal');
    btn.title = ctx.tr('Подставить максимальную сумму', 'Fill maximum amount');
    btn.addEventListener('click', () => {
      const max = ctx.modalMaxAmount(market);
      if (!max) return;
      ctx.state.pendingTradeTx = null;
      ctx.state.amountInput = max;
      const input = document.getElementById('amount-input');
      if (input instanceof HTMLInputElement) input.value = max;
      ctx.invalidateDraft();
    });
    host.append(btn);
  } else {
    const valueEl = el('span', 'ticket-balance-val', info.value);
    valueEl.id = 'ticketBalanceVal';
    host.append(valueEl);
  }
}

function fillOrderLiqPriceRow(
  ctx: TradeViewContext,
  market: MarketTelemetry,
  host: HTMLElement,
  snapshot?: UiSnapshot
): void {
  const snap = snapshot ?? buildUiSnapshot(ctx, market);
  const loanDecimals = marketLoanDecimals(market);
  const livePrices = resolveLiveMarketPricesUsd(ctx, market);
  const preview = computePreviewOrderMath(ctx, market, snap);
  const fallbackMetrics = computePositionMetrics(market, snap.record, livePrices).metrics;
  const currentMetrics = preview.currentMetrics ?? fallbackMetrics;
  const currentLiq = currentMetrics?.liquidationPriceInLoan ?? null;
  const projectedMetrics = preview.projectedMetrics;
  const projectedLiq = projectedMetrics?.liquidationPriceInLoan ?? null;
  const hasDebtNow = snap.record ? positionHasDebt(snap.record, loanDecimals) : false;
  const hasAmountPreview =
    preview.connected && preview.hasAmount && projectedMetrics !== null;
  const action = ctx.state.action;
  const leveragePreview =
    hasAmountPreview &&
    (action === 'borrow' || action === 'withdraw_col') &&
    projectedLiq !== null;
  const showRow = leveragePreview || (hasDebtNow && (currentLiq !== null || projectedLiq !== null));
  if (!showRow) {
    host.replaceChildren();
    host.hidden = true;
    return;
  }
  host.hidden = false;
  host.replaceChildren(
    el('span', 'micro-label', ctx.tr('Цена ликвидации', 'Liquidation price'))
  );
  let valueText = '—';
  let valueKind: '' | 'ok' | 'warn' | 'danger' = '';
  if (hasAmountPreview && projectedMetrics) {
    if (projectedLiq !== null) {
      const projectedText = formatLiquidationPriceInLoan(market, projectedLiq);
      const buffer = formatLiquidationBufferText(ctx, projectedMetrics);
      if (hasDebtNow && currentLiq !== null) {
        const currentText = formatLiquidationPriceInLoan(market, currentLiq);
        valueText = currentText === projectedText ? projectedText : `${currentText} → ${projectedText}`;
        if (buffer.text) valueText += ` (${buffer.text})`;
      } else {
        valueText = buffer.text ? `${projectedText} · ${buffer.text}` : projectedText;
      }
      valueKind = buffer.kind;
    }
  } else if (currentLiq !== null && currentMetrics) {
    const priceText = formatLiquidationPriceInLoan(market, currentLiq);
    const buffer = formatLiquidationBufferText(ctx, currentMetrics);
    valueText = buffer.text ? `${priceText} · ${buffer.text}` : priceText;
    valueKind = buffer.kind;
  }
  const className =
    valueKind === 'danger'
      ? 'liq-buffer-risk'
      : valueKind === 'warn'
        ? 'liq-buffer-warn'
        : valueKind === 'ok'
          ? 'liq-buffer-safe'
          : undefined;
  const valueEl = el('strong', className, valueText);
  valueEl.id = 'orderLiqPriceVal';
  host.append(valueEl);
}

function isOrderPrimaryDisabled(
  ctx: TradeViewContext,
  market: MarketTelemetry,
  guard: UnsafeActionGuard | null
): boolean {
  if (ctx.state.busy !== null) return true;
  if (isPendingTradeTxDuplicate(ctx, market)) return true;
  if (!ctx.walletAddressRaw()) return false;
  if (isTradeWalletChainMismatch(ctx)) return true;
  if (evaluatePosInitRequirement(ctx, market).required) return true;
  if (
    actionRequiresPqSignature(ctx.state.action) &&
    resolveActiveMarketPqRootMismatch(ctx, market) !== null
  ) {
    return true;
  }
  if (guard !== null) return true;
  if (ctx.state.action === 'claim_refund') return false;
  if (checkAmountAgainstAvailableBalance(ctx, market).insufficient) return true;
  const decimals = actionDecimals(ctx, market);
  const parsed = parseDecimalUnits(ctx.state.amountInput, decimals);
  return parsed === null || parsed <= 0n;
}

export function refreshOrderTicketLiveState(ctx: TradeViewContext): void {
  const market = ctx.currentMarket();
  if (!market) return;
  const snapshot = buildUiSnapshot(ctx, market);
  const guard = evaluateUnsafeActionGuard(ctx, market, snapshot);
  const cta = document.getElementById('orderPrimaryCta');
  if (cta instanceof HTMLButtonElement) {
    cta.textContent = ctx.primaryActionLabel(market);
    cta.disabled = isOrderPrimaryDisabled(ctx, market, guard);
  }
  const guardRow = document.getElementById('orderUnsafeGuard');
  if (guardRow instanceof HTMLElement) {
    guardRow.replaceChildren();
    guardRow.hidden = guard === null;
    if (guard) {
      guardRow.append(el('span', undefined, guard.message));
      const addBtn = button(guard.buttonLabel, 'btn-glass sm', 'orderAddCollateralBtn');
      addBtn.append(buildArrowSvg('right'));
      addBtn.addEventListener('click', () => {
        ctx.state.pendingTradeTx = null;
        ctx.onActionSelect('deposit_col');
      });
      guardRow.append(addBtn);
    }
  }
  const balanceRow = document.getElementById('ticketBalanceRow');
  if (balanceRow instanceof HTMLElement) {
    fillTicketBalanceRow(ctx, market, balanceRow, snapshot);
  }
  const liqRow = document.getElementById('orderLiqPriceRow');
  if (liqRow instanceof HTMLElement) {
    fillOrderLiqPriceRow(ctx, market, liqRow, snapshot);
  }
  if (ctx.state.built === null) {
    const staleReceipt = document.getElementById('txReceiptCard');
    if (staleReceipt) staleReceipt.remove();
    const staleReset = document.getElementById('btn-reset-draft');
    if (staleReset) staleReset.remove();
  }
  refreshTradePreview(ctx);
  refreshTradeHfReadouts(ctx);
  const statusLineEl = document.getElementById('orderStatusLine');
  if (
    statusLineEl instanceof HTMLElement &&
    !ctx.state.busy &&
    !ctx.state.built &&
    !ctx.state.buildError &&
    !ctx.state.signError
  ) {
    const idle = resolveIdleOrderStatusMessage(ctx);
    statusLineEl.hidden = idle.hidden;
    statusLineEl.textContent = idle.text;
  }
}

export function refreshTradeHfReadouts(ctx: TradeViewContext): void {
  const market = ctx.currentMarket();
  if (!market) return;
  const snapshot = buildUiSnapshot(ctx, market);
  const presentation = computeHfPresentation(ctx, market, snapshot);
  const tradeHfValue = document.getElementById('tradeHfValue');
  if (tradeHfValue) {
    tradeHfValue.textContent =
      presentation.live.value === null ? '—' : formatHfNumber(presentation.live.value);
  }
  const tradeHfBar = document.getElementById('tradeHfBar');
  if (tradeHfBar instanceof HTMLProgressElement) {
    const hfMax = Math.max(2, (presentation.hfTarget ?? 1.05) * 2);
    tradeHfBar.max = hfMax;
    tradeHfBar.value =
      presentation.live.value === null
        ? 0
        : !Number.isFinite(presentation.live.value)
          ? hfMax
          : Math.max(0, Math.min(hfMax, presentation.live.value));
    tradeHfBar.className = `bar ${presentation.hfKind || 'white-fill'}`;
  }
  const tradeHfStatus = document.getElementById('tradeHfStatus');
  if (tradeHfStatus) {
    tradeHfStatus.textContent = presentation.statusLabel;
    tradeHfStatus.className = `badge ${presentation.statusKind}`;
  }
  const tradeHfLtv = document.getElementById('tradeHfLtv');
  if (tradeHfLtv) {
    tradeHfLtv.textContent =
      presentation.ltvPct === null ? 'LTV —' : `LTV ${presentation.ltvPct.toFixed(1)}%`;
  }
  const tradeLiqPriceValue = document.getElementById('tradeLiqPriceValue');
  if (tradeLiqPriceValue) {
    let liqText = '—';
    let liqClass = '';
    if (presentation.liquidationPriceInLoan !== null) {
      const priceText = formatLiquidationPriceInLoan(market, presentation.liquidationPriceInLoan);
      const buffer = formatLiquidationBufferText(ctx, presentation.metrics);
      liqText = buffer.text ? `${priceText} (${buffer.text})` : priceText;
      liqClass =
        buffer.kind === 'danger'
          ? 'liq-buffer-risk'
          : buffer.kind === 'warn'
            ? 'liq-buffer-warn'
            : buffer.kind === 'ok'
              ? 'liq-buffer-safe'
              : '';
    }
    tradeLiqPriceValue.textContent = liqText;
    tradeLiqPriceValue.className = liqClass || 'mono';
  }
  const tradeHfDelta = document.getElementById('tradeHfDelta');
  if (tradeHfDelta) tradeHfDelta.textContent = ctx.buildPostTradeHfDelta(market, snapshot);
}

// ---------------------------------------------------------------------------
// Chart helpers (pool chart + inline IRM curve)
// ---------------------------------------------------------------------------

let poolChartResizeObserver: ResizeObserver | null = null;
export function getPoolChartResizeObserver(): ResizeObserver | null {
  return poolChartResizeObserver;
}
export function setPoolChartResizeObserver(observer: ResizeObserver | null): void {
  poolChartResizeObserver = observer;
}

const priceHistoryInFlight = new Map<string, symbol>();
const priceHistoryFailed = new Set<string>();
const priceHistoryLastAttempt = new Map<string, number>();
const priceHistoryFetchedAt = new Map<string, number>();
let livePriceHistoryGeneration = 0;

export function resetTradePriceHistoryCaches(): void {
  livePriceHistoryGeneration += 1;
  priceHistoryInFlight.clear();
  priceHistoryFailed.clear();
  priceHistoryLastAttempt.clear();
  priceHistoryFetchedAt.clear();
}
const LIVE_PRICE_HISTORY_TTL_MS = 60_000;
const CHART_HISTORY_WINDOW_SEC: Readonly<Record<PoolChartTimeframe, number>> = {
  '1m': 3_600,
  '5m': 5 * 3_600,
  '15m': 16 * 3_600,
  '30m': 24 * 3_600,
  '1h': 3_600,
  '4h': 4 * 3_600,
  '1d': 86_400,
  '1w': 7 * 86_400,
  '1M': 30 * 86_400,
  '24h': 86_400,
  '7d': 7 * 86_400,
  '30d': 30 * 86_400,
  '90d': 90 * 86_400,
  '1y': 365 * 86_400,
};

function chartHistoryWindowSec(timeframe: LineChartTimeframe): number {
  const seconds = CHART_HISTORY_WINDOW_SEC[timeframe as PoolChartTimeframe];
  return typeof seconds === 'number' && seconds > 0 ? seconds : 86_400;
}

interface CachedOnchainHistory {
  entries: OnchainHistoryEntry[];
  rawEventCount: number;
  network: OnchainNetwork;
  fetchedAtMs: number;
}

const onchainHistoryCache = new Map<string, CachedOnchainHistory>();
const onchainHistoryInFlight = new Set<string>();
const onchainHistoryFailedAt = new Map<string, number>();
const onchainHistoryLastAttempt = new Map<string, number>();
let onchainHistoryCacheGen = 0;
const ONCHAIN_HISTORY_TTL_MS = 30_000;
const ONCHAIN_HISTORY_RETRY_MS = 15_000;

export function clearOnchainMarketHistoryCache(): void {
  onchainHistoryCache.clear();
  onchainHistoryInFlight.clear();
  onchainHistoryFailedAt.clear();
  onchainHistoryLastAttempt.clear();
  onchainHistoryCacheGen += 1;
}

function onchainHistoryKey(ctx: TradeViewContext, market: MarketTelemetry, poolAddress: string): string {
  const indexerBase = normalizeIndexerBaseUrl(ctx.state.client?.baseUrl) || 'default';
  return `${ctx.state.mode}:${indexerBase}:${market.marketId}:${poolAddress}`;
}

function onchainNetworkForMode(ctx: TradeViewContext): OnchainNetwork {
  return ctx.state.mode === 'testnet' ? 'testnet' : 'mainnet';
}

export type OnchainHistoryUiState =
  | {
      status: 'ready';
      entries: OnchainHistoryEntry[];
      network: OnchainNetwork;
      rawEventCount: number;
    }
  | { status: 'loading' | 'error' | 'unavailable'; entries: [] };

export function getOnchainMarketHistoryState(
  ctx: TradeViewContext,
  market: MarketTelemetry
): OnchainHistoryUiState {
  if (ctx.state.mode === 'demo') return { status: 'unavailable', entries: [] };
  const poolAddress = ctx.resolveSelectedPoolAddress(market.marketId);
  if (!poolAddress) return { status: 'unavailable', entries: [] };
  const key = onchainHistoryKey(ctx, market, poolAddress);
  const cached = onchainHistoryCache.get(key);
  if (cached) {
    return {
      status: 'ready',
      entries: cached.entries,
      network: cached.network,
      rawEventCount: cached.rawEventCount,
    };
  }
  const failedAt = onchainHistoryFailedAt.get(key);
  if (failedAt !== undefined && Date.now() - failedAt < 60_000) {
    return { status: 'error', entries: [] };
  }
  return { status: 'loading', entries: [] };
}

export function ensureOnchainMarketHistory(
  ctx: TradeViewContext,
  market: MarketTelemetry,
  force = false
): void {
  if (ctx.state.mode === 'demo') return;
  const poolAddress = ctx.resolveSelectedPoolAddress(market.marketId);
  if (!poolAddress) return;
  const key = onchainHistoryKey(ctx, market, poolAddress);
  const cached = onchainHistoryCache.get(key);
  if (!force && cached && Date.now() - cached.fetchedAtMs < ONCHAIN_HISTORY_TTL_MS) return;
  if (onchainHistoryInFlight.has(key)) return;
  const now = Date.now();
  const lastAttempt = onchainHistoryLastAttempt.get(key) ?? 0;
  if (!force && now - lastAttempt < ONCHAIN_HISTORY_RETRY_MS) return;
  onchainHistoryLastAttempt.set(key, now);
  onchainHistoryFailedAt.delete(key);
  onchainHistoryInFlight.add(key);
  const startGen = onchainHistoryCacheGen;
  const startClient = ctx.state.client;
  const meta = {
    colSymbol: displayTokenSymbol(market.colSymbol),
    loanSymbol: displayTokenSymbol(market.loanSymbol),
    colJettonMaster: market.colJettonMaster,
    loanJettonMaster: market.loanJettonMaster,
  };
  const network = onchainNetworkForMode(ctx);
  void (async () => {
    const isStale = (): boolean =>
      onchainHistoryCacheGen !== startGen || ctx.state.client !== startClient;
    try {
      const result = await fetchTonApiMarketHistoryResult({
        network,
        poolAddress,
        market: meta,
        limit: 30,
        indexerBaseUrl: ctx.state.client?.baseUrl ?? null,
        marketId: market.marketId,
      });
      if (isStale()) return;
      if (result !== null) {
        onchainHistoryCache.set(key, {
          entries: result.entries,
          rawEventCount: result.rawEventCount,
          network,
          fetchedAtMs: Date.now(),
        });
        onchainHistoryFailedAt.delete(key);
      } else {
        onchainHistoryFailedAt.set(key, Date.now());
      }
    } catch {
      if (!isStale()) onchainHistoryFailedAt.set(key, Date.now());
    } finally {
      const stale = isStale();
      // Only delete our own in-flight marker when the cache generation is
      // unchanged; a cleared/reissued request may own the same key now.
      if (!stale && onchainHistoryCacheGen === startGen) {
        onchainHistoryInFlight.delete(key);
      }
      const stillRelevant =
        !stale &&
        ctx.state.route === 'trade' &&
        ctx.state.tradeBottomTab === 'history' &&
        ctx.state.selectedMarketId === market.marketId &&
        ctx.resolveSelectedPoolAddress(market.marketId) === poolAddress;
      if (stillRelevant) ctx.rerender();
    }
  })();
}

let poolChartPulseRaf: number | null = null;
let poolChartPulseCtx: TradeViewContext | null = null;
let poolChartPulseCanvas: HTMLCanvasElement | null = null;
let poolChartPulsePhase = 0;
let poolChartPulseLastTick = 0;
let poolChartLastSeriesLength = 0;
let poolChartLastSeries: PoolChartPoint[] = [];
let poolChartLastGeometry: PoolChartPlotGeometry | null = null;
let poolChartLastVisibleSpanSec: number | null = null;

function prefersReducedMotion(): boolean {
  try {
    return (
      typeof window !== 'undefined' &&
      typeof window.matchMedia === 'function' &&
      window.matchMedia('(prefers-reduced-motion: reduce)').matches
    );
  } catch {
    return false;
  }
}

export function stopPoolChartPulse(): void {
  if (poolChartPulseRaf !== null && typeof cancelAnimationFrame === 'function') {
    cancelAnimationFrame(poolChartPulseRaf);
  }
  poolChartPulseRaf = null;
  poolChartPulseCtx = null;
  poolChartPulseCanvas = null;
}

function ensurePoolChartPulse(ctx: TradeViewContext, canvas: HTMLCanvasElement): void {
  if (typeof requestAnimationFrame !== 'function') return;
  if (prefersReducedMotion()) return;
  if (typeof document !== 'undefined' && document.hidden) return;
  poolChartPulseCtx = ctx;
  poolChartPulseCanvas = canvas;
  if (poolChartPulseRaf !== null) return;
  const tick = (ts: number): void => {
    poolChartPulseRaf = null;
    const activeCtx = poolChartPulseCtx;
    const activeCanvas = poolChartPulseCanvas;
    if (!activeCtx || !activeCanvas || !activeCanvas.isConnected) return;
    if (typeof document === 'undefined' || document.hidden || prefersReducedMotion()) return;
    if (ts - poolChartPulseLastTick >= 50) {
      poolChartPulseLastTick = ts;
      poolChartPulsePhase = (poolChartPulsePhase + 0.08) % 1;
      redrawExchangeChart(activeCtx, true);
    }
    if (poolChartPulseCtx && poolChartPulseCanvas && poolChartPulseCanvas.isConnected) {
      poolChartPulseRaf = requestAnimationFrame(tick);
    }
  };
  poolChartPulseRaf = requestAnimationFrame(tick);
}

function livePriceHistoryKey(marketId: number, timeframe: LineChartTimeframe): string {
  return `${marketId}:${timeframe}`;
}

export function realPoolHistoryKey(marketId: number, timeframe: LineChartTimeframe): string {
  return `${marketId}:${timeframe || '7d'}`;
}

function finiteHistoryNumber(record: Record<string, unknown>, keys: string[]): number | undefined {
  for (const key of keys) {
    const raw = record[key];
    const value = typeof raw === 'number' ? raw : typeof raw === 'string' ? Number(raw) : NaN;
    if (Number.isFinite(value)) return value;
  }
  return undefined;
}

/**
 * Normalize opportunistic indexer market-history payloads (array or
 * `{ points: [...] }`) into typed points. Returns [] for malformed payloads
 * so callers can keep TVL/APY tabs hidden until at least 2 valid points exist.
 */
export function normalizeMarketHistoryPoints(
  raw: unknown,
  bounds?: { startSec?: number; endSec?: number }
): MarketHistoryPoint[] {
  let rows: unknown[] = [];
  if (Array.isArray(raw)) {
    rows = raw;
  } else if (raw && typeof raw === 'object') {
    const record = raw as Record<string, unknown>;
    if (Array.isArray(record.points)) rows = record.points;
    else if (Array.isArray(record.history)) rows = record.history;
    else if (Array.isArray(record.items)) rows = record.items;
    else if (Array.isArray(record.data)) rows = record.data;
  }
  const startBound =
    bounds && typeof bounds.startSec === 'number' && Number.isFinite(bounds.startSec)
      ? bounds.startSec
      : null;
  const endBound =
    bounds && typeof bounds.endSec === 'number' && Number.isFinite(bounds.endSec)
      ? bounds.endSec
      : null;
  const points: MarketHistoryPoint[] = [];
  for (const row of rows) {
    if (!row || typeof row !== 'object') continue;
    const record = row as Record<string, unknown>;
    const rawTs = finiteHistoryNumber(record, [
      'timestampSec',
      'timestamp',
      'timestamp_sec',
      'ts',
      'time',
      't',
    ]);
    if (rawTs === undefined || rawTs <= 0) continue;
    const timestampSec = rawTs > 1e12 ? Math.floor(rawTs / 1000) : rawTs;
    if (!Number.isFinite(timestampSec) || timestampSec <= 0) continue;
    if (startBound !== null && timestampSec < startBound) continue;
    if (endBound !== null && timestampSec > endBound) continue;
    const tvlUsd = finiteHistoryNumber(record, ['tvlUsd', 'tvl_usd', 'tvl']);
    const supplyAprPct = finiteHistoryNumber(record, [
      'supplyAprPct',
      'supply_apr_pct',
      'supplyApyPct',
      'supplyApy',
      'supplyApr',
      'supply_apr',
    ]);
    const borrowAprPct = finiteHistoryNumber(record, [
      'borrowAprPct',
      'borrow_apr_pct',
      'borrowApyPct',
      'borrowApy',
      'borrowApr',
      'borrow_apr',
    ]);
    const utilizationPct = finiteHistoryNumber(record, [
      'utilizationPct',
      'utilization_pct',
      'utilization',
      'utilPct',
    ]);
    if (
      tvlUsd === undefined ||
      supplyAprPct === undefined ||
      borrowAprPct === undefined ||
      utilizationPct === undefined ||
      tvlUsd < 0 ||
      supplyAprPct < 0 ||
      borrowAprPct < 0 ||
      utilizationPct < 0
    ) {
      continue;
    }
    const point: MarketHistoryPoint & { volumeUsd?: number } = {
      timestampSec,
      tvlUsd,
      supplyAprPct,
      borrowAprPct,
      utilizationPct,
    };
    const volumeUsd = finiteHistoryNumber(record, ['volumeUsd', 'volume_usd', 'volume']);
    if (volumeUsd !== undefined && volumeUsd >= 0) point.volumeUsd = volumeUsd;
    points.push(point);
  }
  points.sort((a, b) => a.timestampSec - b.timestampSec);
  const deduped = new Map<number, MarketHistoryPoint>();
  for (const point of points) deduped.set(point.timestampSec, point);
  return Array.from(deduped.values());
}

function realPoolHistoryPoints(
  ctx: TradeViewContext,
  market: MarketTelemetry,
  timeframe: LineChartTimeframe
): MarketHistoryPoint[] {
  const map = ctx.state.realPoolHistory;
  if (!map) return [];
  const raw =
    map[realPoolHistoryKey(market.marketId, timeframe)] ??
    map[String(market.marketId)] ??
    null;
  return Array.isArray(raw) ? raw : [];
}

export function hasRealPoolHistory(
  ctx: TradeViewContext,
  market: MarketTelemetry | null,
  timeframe: LineChartTimeframe = ctx.state.chartTimeframe
): boolean {
  if (!market) return false;
  return realPoolHistoryPoints(ctx, market, timeframe).length >= 2;
}

export function poolChartPointsFromRealHistory(
  points: readonly MarketHistoryPoint[],
  timeframe?: LineChartTimeframe
): PoolChartPoint[] {
  const num = (value: number | undefined): number =>
    typeof value === 'number' && Number.isFinite(value) ? value : 0;
  const sortedByTime = new Map<number, MarketHistoryPoint>();
  for (const point of points) {
    if (
      !point ||
      !Number.isFinite(point.timestampSec) ||
      point.timestampSec <= 0
    ) {
      continue;
    }
    sortedByTime.set(point.timestampSec, point);
  }
  let sorted = Array.from(sortedByTime.values()).sort(
    (a, b) => a.timestampSec - b.timestampSec
  );
  if (timeframe && sorted.length > 0) {
    const endSec = sorted[sorted.length - 1].timestampSec;
    const startSec = endSec - chartHistoryWindowSec(timeframe);
    sorted = sorted.filter(
      (point) => point.timestampSec >= startSec && point.timestampSec <= endSec
    );
  }
  const out: PoolChartPoint[] = [];
  let prevTvl: number | null = null;
  for (const point of sorted) {
    const tvlUsd = num(point.tvlUsd);
    const netFlowUsd = prevTvl === null ? 0 : tvlUsd - prevTvl;
    const volumeRaw = (point as MarketHistoryPoint & { volumeUsd?: number }).volumeUsd;
    const volumeUsd =
      typeof volumeRaw === 'number' && Number.isFinite(volumeRaw) && volumeRaw > 0
        ? volumeRaw
        : 0;
    out.push({
      timestampSec: point.timestampSec,
      tvlUsd,
      netFlowUsd,
      volumeUsd,
      supplyAprPct: num(point.supplyAprPct),
      borrowAprPct: num(point.borrowAprPct),
      priceUsd: 0,
      utilizationPct: num(point.utilizationPct),
    });
    prevTvl = tvlUsd;
  }
  return out;
}

const PRICE_HISTORY_LIVE_BRIDGE_WARN_SEC = 12 * 3_600;
const PRICE_HISTORY_LIVE_BRIDGE_DAILY_WARN_SEC = 36 * 3_600;
const DAILY_BUCKETED_CHART_TIMEFRAMES: ReadonlySet<string> = new Set([
  '90d',
  '3m',
  '1y',
]);
const MONTH_LABELS_SHORT_EN = [
  'Jan',
  'Feb',
  'Mar',
  'Apr',
  'May',
  'Jun',
  'Jul',
  'Aug',
  'Sep',
  'Oct',
  'Nov',
  'Dec',
] as const;

function formatShortMonthDayEn(timestampSec: number): string {
  if (!Number.isFinite(timestampSec) || timestampSec <= 0) return '';
  const date = new Date(timestampSec * 1000);
  if (!Number.isFinite(date.getTime())) return '';
  const month = MONTH_LABELS_SHORT_EN[date.getMonth()] ?? '';
  return month ? `${month} ${date.getDate()}` : '';
}

function priceHistoryLiveBridge(
  ctx: TradeViewContext,
  market: MarketTelemetry | null,
  history: LivePriceHistoryResult
): { lastProviderTimestampSec: number; liveTimestampSec: number } | null {
  if (!market || ctx.state.mode === 'demo') return null;
  const livePrice = liveChartPrice(ctx, market);
  if (livePrice === null) return null;
  const snapshot = ctx.state.livePrices;
  const fetchedAtRaw = snapshot?.fetchedAtSec;
  const fetchedAtSec =
    typeof fetchedAtRaw === 'number' && Number.isFinite(fetchedAtRaw) && fetchedAtRaw > 0
      ? fetchedAtRaw
      : null;
  if (fetchedAtSec === null) return null;
  const providerPoints = priceSeriesFromHistory(history, fetchedAtSec);
  const lastProvider = providerPoints[providerPoints.length - 1];
  if (!lastProvider) return null;
  const gapSec = fetchedAtSec - lastProvider.timestampSec;
  const timeframe = history.timeframe || ctx.state.chartTimeframe;
  const warnSec = DAILY_BUCKETED_CHART_TIMEFRAMES.has(timeframe)
    ? PRICE_HISTORY_LIVE_BRIDGE_DAILY_WARN_SEC
    : PRICE_HISTORY_LIVE_BRIDGE_WARN_SEC;
  if (!(gapSec > warnSec)) return null;
  return {
    lastProviderTimestampSec: lastProvider.timestampSec,
    liveTimestampSec: fetchedAtSec,
  };
}

function describePriceHistorySource(
  source: string,
  bridge?: { lastProviderTimestampSec: number; liveTimestampSec: number } | null
): string {
  const normalized = typeof source === 'string' ? source.trim().toLowerCase() : '';
  const parts = normalized
    ? normalized
        .split('+')
        .map((part) => {
          if (part === 'indexer') return 'STON.fi · Live';
          if (part === 'stonfi') return 'STON.fi';
          if (part === 'demo') return 'Demo model';
          return part;
        })
        .filter((part) => part.length > 0)
    : [];
  const base = parts.length > 0 ? parts.join(' · ') : 'STON.fi · Live';
  if (bridge) {
    const endLabel = formatShortMonthDayEn(bridge.lastProviderTimestampSec);
    if (/\blive\b/i.test(base)) {
      if (!endLabel) return base;
      const prefix = base.replace(/\s*·\s*live\b/i, '').trim() || 'STON.fi';
      return `${prefix} (to ${endLabel}) · Live`;
    }
    return endLabel ? `${base} (ends ${endLabel}) + live` : `${base} + live`;
  }
  return base;
}

export function poolChartSourceText(ctx: TradeViewContext, market: MarketTelemetry | null): string {
  if (ctx.state.chartMetric === 'price') {
    if (ctx.state.mode === 'demo') return ctx.tr('Демо-модель', 'Demo model');
    if (market) {
      const history = ctx.state.livePriceHistory[
        livePriceHistoryKey(market.marketId, ctx.state.chartTimeframe)
      ];
      if (history && priceSeriesFromHistory(history).length > 0) {
        return describePriceHistorySource(
          history.source,
          priceHistoryLiveBridge(ctx, market, history)
        );
      }
      if (priceHistoryFailed.has(livePriceHistoryKey(market.marketId, ctx.state.chartTimeframe))) {
        return ctx.tr('Недоступно', 'Unavailable');
      }
      return ctx.tr('Загрузка…', 'Loading…');
    }
    return ctx.tr('Недоступно', 'Unavailable');
  }
  if (ctx.state.chartMetric === 'tvl' || ctx.state.chartMetric === 'apy') {
    if (ctx.state.mode === 'demo') return ctx.tr('Демо-модель', 'Demo model');
    if (market && hasRealPoolHistory(ctx, market)) {
      return ctx.tr('Индексер · история', 'Indexer · history');
    }
    return ctx.tr('Недоступно', 'Unavailable');
  }
  return ctx.tr('Снимок пула', 'Pool snapshot');
}

type PriceHistoryUiState = 'ready' | 'loading' | 'error' | 'demo-model';

function priceHistoryUiState(
  ctx: TradeViewContext,
  market: MarketTelemetry | null
): PriceHistoryUiState {
  if (!market) return 'loading';
  if (ctx.state.mode === 'demo') return 'demo-model';
  if (hasLoadedPriceHistory(ctx, market)) return 'ready';
  const key = livePriceHistoryKey(market.marketId, ctx.state.chartTimeframe);
  return priceHistoryFailed.has(key) ? 'error' : 'loading';
}

export function priceSeriesFromHistory(
  history: LivePriceHistoryResult,
  endSecOverride?: number
): PoolChartPoint[] {
  if (!history || !Array.isArray(history.points)) return [];
  const validRaw: Array<{
    timestampSec: number;
    price: number;
    volumeUsd?: number;
    open?: number;
    high?: number;
    low?: number;
  }> = [];
  let maxTimestampSec = 0;
  for (const point of history.points) {
    if (
      !point ||
      typeof point.timestampSec !== 'number' ||
      !Number.isFinite(point.timestampSec) ||
      point.timestampSec <= 0 ||
      typeof point.price !== 'number' ||
      !Number.isFinite(point.price) ||
      point.price <= 0
    ) {
      continue;
    }
    const entry: (typeof validRaw)[number] = {
      timestampSec: point.timestampSec,
      price: point.price,
    };
    if (
      typeof point.volumeUsd === 'number' &&
      Number.isFinite(point.volumeUsd) &&
      point.volumeUsd >= 0
    ) {
      entry.volumeUsd = point.volumeUsd;
    }
    if (typeof point.open === 'number' && Number.isFinite(point.open) && point.open > 0) {
      entry.open = point.open;
    }
    if (typeof point.high === 'number' && Number.isFinite(point.high) && point.high > 0) {
      entry.high = point.high;
    }
    if (typeof point.low === 'number' && Number.isFinite(point.low) && point.low > 0) {
      entry.low = point.low;
    }
    validRaw.push(entry);
    if (point.timestampSec > maxTimestampSec) maxTimestampSec = point.timestampSec;
  }
  if (validRaw.length === 0) return [];
  let endSec = maxTimestampSec;
  if (
    typeof endSecOverride === 'number' &&
    Number.isFinite(endSecOverride) &&
    endSecOverride > endSec
  ) {
    endSec = endSecOverride;
  }
  const startSec = endSec - chartHistoryWindowSec(history.timeframe);
  const byTimestamp = new Map<number, PoolChartPoint>();
  for (const point of validRaw) {
    if (point.timestampSec < startSec || point.timestampSec > endSec) continue;
    const mapped: PoolChartPoint = {
      timestampSec: point.timestampSec,
      tvlUsd: 0,
      netFlowUsd: 0,
      volumeUsd: point.volumeUsd ?? 0,
      supplyAprPct: 0,
      borrowAprPct: 0,
      priceUsd: point.price,
      utilizationPct: 0,
    };
    if (point.open !== undefined) mapped.openUsd = point.open;
    if (point.high !== undefined) mapped.highUsd = point.high;
    if (point.low !== undefined) mapped.lowUsd = point.low;
    byTimestamp.set(point.timestampSec, mapped);
  }
  return Array.from(byTimestamp.values()).sort(
    (a, b) => a.timestampSec - b.timestampSec
  );
}

function liveChartPrice(
  ctx: TradeViewContext,
  market: MarketTelemetry
): number | null {
  if (ctx.state.mode === 'demo') return null;
  const snapshot = ctx.state.livePrices;
  if (!snapshot) return null;
  const colPriceUsd = resolveLiveTokenPriceUsd(snapshot, market.colSymbol);
  if (colPriceUsd === null) return null;
  // Markets 0/1 history is token/USD; market 2 history is tsTON/TON ratio.
  if (market.loanSymbol.toUpperCase() === 'USDT') return colPriceUsd;
  const loanPriceUsd = resolveLiveTokenPriceUsd(snapshot, market.loanSymbol);
  if (loanPriceUsd === null || !(loanPriceUsd > 0)) return null;
  const ratio = colPriceUsd / loanPriceUsd;
  return Number.isFinite(ratio) && ratio > 0 ? ratio : null;
}

export function priceSeriesForChart(
  ctx: TradeViewContext,
  market: MarketTelemetry,
  history: LivePriceHistoryResult
): PoolChartPoint[] {
  if (!history || !Array.isArray(history.points)) return [];
  const livePrice = ctx.state.mode === 'demo' ? null : liveChartPrice(ctx, market);
  const snapshot = ctx.state.livePrices;
  const fetchedAtRaw = snapshot?.fetchedAtSec;
  const fetchedAtSec =
    typeof fetchedAtRaw === 'number' && Number.isFinite(fetchedAtRaw) && fetchedAtRaw > 0
      ? fetchedAtRaw
      : null;
  if (livePrice === null || fetchedAtSec === null) {
    return priceSeriesFromHistory(history);
  }
  const points = priceSeriesFromHistory(history, fetchedAtSec);
  const lastPoint = points.length > 0 ? points[points.length - 1] : null;
  if (lastPoint && fetchedAtSec <= lastPoint.timestampSec) return points;
  const rawHistoryValid = priceSeriesFromHistory(history).length > 0;
  if (!lastPoint && !rawHistoryValid) return points;
  const prevClose = lastPoint ? lastPoint.priceUsd : livePrice;
  const bridgePoint: PoolChartPoint = {
    timestampSec: fetchedAtSec,
    tvlUsd: 0,
    netFlowUsd: 0,
    volumeUsd: 0,
    supplyAprPct: 0,
    borrowAprPct: 0,
    priceUsd: livePrice,
    utilizationPct: 0,
  };
  const hasOhlc = points.some(
    (p) =>
      typeof p.openUsd === 'number' &&
      typeof p.highUsd === 'number' &&
      typeof p.lowUsd === 'number'
  );
  if (hasOhlc) {
    bridgePoint.openUsd = prevClose;
    bridgePoint.highUsd = Math.max(prevClose, livePrice);
    bridgePoint.lowUsd = Math.min(prevClose, livePrice);
  }
  points.push(bridgePoint);
  return points;
}

function isDemoChartMode(ctx: TradeViewContext): boolean {
  return ctx.state.mode === 'demo';
}

export async function ensureLivePriceHistory(
  ctx: TradeViewContext,
  market: MarketTelemetry,
  timeframe: LineChartTimeframe,
  force = false
): Promise<void> {
  if (isDemoChartMode(ctx)) return;
  const key = livePriceHistoryKey(market.marketId, timeframe);
  const cached = ctx.state.livePriceHistory[key];
  const hasUsableCache = !!cached && priceSeriesFromHistory(cached).length > 0;
  const now = Date.now();
  const fetchedAt = priceHistoryFetchedAt.get(key) ?? 0;
  if (
    hasUsableCache &&
    !force &&
    now - fetchedAt < LIVE_PRICE_HISTORY_TTL_MS
  ) {
    priceHistoryFailed.delete(key);
    return;
  }
  if (priceHistoryInFlight.has(key)) return;
  // Capture the exact client + generation for stale-response rejection below.
  const lastAttempt = priceHistoryLastAttempt.get(key) ?? 0;
  if (!force && now - lastAttempt < 15_000) {
    if (hasUsableCache) priceHistoryFailed.delete(key);
    return;
  }
  priceHistoryLastAttempt.set(key, now);
  priceHistoryFailed.delete(key);
  const token = Symbol(key);
  priceHistoryInFlight.set(key, token);
  const requestMode = ctx.state.mode;
  const requestClient = ctx.state.client;
  const requestGen = livePriceHistoryGeneration;
  const requestCurrent = (): boolean =>
    ctx.state.mode === requestMode &&
    ctx.state.client === requestClient &&
    livePriceHistoryGeneration === requestGen;
  const stillRelevant = (): boolean =>
    requestCurrent() &&
    !isDemoChartMode(ctx) &&
    ctx.state.route === 'trade' &&
    ctx.state.chartMetric === 'price' &&
    ctx.state.selectedMarketId === market.marketId &&
    ctx.state.chartTimeframe === timeframe &&
    typeof document !== 'undefined' &&
    document.getElementById('poolExchangeCanvas') !== null;
  let loaded = false;
  let failed = false;
  try {
    const result = await fetchLivePairPriceHistory(
      market.marketId,
      timeframe as Parameters<typeof fetchLivePairPriceHistory>[1],
      { indexerBaseUrl: requestClient?.baseUrl ?? null }
    );
    if (!requestCurrent() || isDemoChartMode(ctx)) {
      // Mode/client/generation changed while the request was in flight:
      // never leak stale exchange history into the current cache.
    } else if (!result || priceSeriesFromHistory(result).length === 0) {
      failed = true;
    } else {
      ctx.state.livePriceHistory[key] = result;
      priceHistoryFetchedAt.set(key, Date.now());
      loaded = true;
      priceHistoryFailed.delete(key);
    }
  } catch {
    if (requestCurrent() && !isDemoChartMode(ctx)) {
      failed = true;
    }
  } finally {
    if (priceHistoryInFlight.get(key) === token) priceHistoryInFlight.delete(key);
    if (!loaded && failed && !hasUsableCache && requestCurrent()) {
      priceHistoryFailed.add(key);
    }
    if (stillRelevant()) {
      redrawExchangeChart(ctx);
    }
  }
}

export function resolveLiveTokenEntry(
  ctx: TradeViewContext,
  symbol: string
): { priceUsd: number; diff24hPct: number | null } | null {
  return resolveLiveSnapshotTokenEntry(ctx.state.livePrices, symbol);
}

function market24hDiffPct(ctx: TradeViewContext, market: MarketTelemetry): number | null {
  const colEntry = resolveLiveTokenEntry(ctx, market.colSymbol);
  const loanEntry = resolveLiveTokenEntry(ctx, market.loanSymbol);
  if (colEntry) {
    if (loanEntry && market.loanSymbol.toUpperCase() !== 'USDT') {
      const colDiff = colEntry.diff24hPct;
      const loanDiff = loanEntry.diff24hPct;
      if (colDiff !== null && loanDiff !== null) {
        const prevCol = colEntry.priceUsd / (1 + colDiff / 100);
        const prevLoan = loanEntry.priceUsd / (1 + loanDiff / 100);
        if (prevCol > 0 && prevLoan > 0) {
          const currentRatio = colEntry.priceUsd / loanEntry.priceUsd;
          const prevRatio = prevCol / prevLoan;
          const pct = (currentRatio / prevRatio - 1) * 100;
          return Number.isFinite(pct) ? pct : null;
        }
      }
      if (colDiff !== null && loanDiff === null) return colDiff;
    } else if (loanEntry && market.loanSymbol.toUpperCase() === 'USDT') {
      const colDiff = colEntry.diff24hPct;
      const loanDiff = loanEntry.diff24hPct;
      if (colDiff !== null && loanDiff !== null && Math.abs(loanDiff) > 0.001) {
        const prevCol = colEntry.priceUsd / (1 + colDiff / 100);
        const prevLoan = loanEntry.priceUsd / (1 + loanDiff / 100);
        if (prevCol > 0 && prevLoan > 0) {
          const currentRatio = colEntry.priceUsd / loanEntry.priceUsd;
          const prevRatio = prevCol / prevLoan;
          const pct = (currentRatio / prevRatio - 1) * 100;
          return Number.isFinite(pct) ? pct : null;
        }
      }
      if (colDiff !== null) return colDiff;
    }
  }
  if (ctx.state.mode === 'demo') return null;
  const history = ctx.state.livePriceHistory[livePriceHistoryKey(market.marketId, '24h')];
  if (history && history.points.length >= 2) {
    const first = history.points[0];
    const last = history.points[history.points.length - 1];
    if (first.price > 0 && Number.isFinite(last.price)) {
      const pct = (last.price / first.price - 1) * 100;
      return Number.isFinite(pct) ? pct : null;
    }
  }
  return null;
}

function poolSeriesForMarket(
  ctx: TradeViewContext,
  market: MarketTelemetry,
  timeframe: LineChartTimeframe
): PoolChartPoint[] {
  const metrics = ctx.currentMetrics(market);
  const loanIsUsd = market.loanSymbol.toUpperCase() === 'USDT';
  const priceInQuote =
    loanIsUsd || !(metrics.oracleLoanPriceUsd > 0)
      ? metrics.oracleColPriceUsd
      : metrics.oracleColPriceUsd / metrics.oracleLoanPriceUsd;
  return buildPoolSeries({
    marketId: market.marketId,
    tvlUsd: metrics.tvlUsd,
    supplyAprPct: metrics.supplyAprPct,
    borrowAprPct: metrics.borrowAprPct,
    priceUsd: priceInQuote,
    utilizationPct: metrics.utilizationPct,
    timeframe: timeframe as PoolChartTimeframe,
    sessionFlowUsd: ctx.state.sessionFlowsUsd[market.marketId] ?? 0,
  });
}

export function formatExchangeChartTime(
  lang: UiLang,
  timestampSec: number,
  timeframe: LineChartTimeframe,
  visibleSpanSec?: number
): string {
  return formatPoolHoverTimestampLabel(
    timestampSec,
    timeframe as PoolChartTimeframe,
    lang,
    visibleSpanSec
  );
}

function formatQuotePriceValue(market: MarketTelemetry | null, value: number): string {
  if (!Number.isFinite(value) || value <= 0) return '—';
  if (market && market.loanSymbol.toUpperCase() !== 'USDT') {
    return `${value.toFixed(4)} ${displayTokenSymbol(market.loanSymbol)}`;
  }
  return fmtPriceUsd(value);
}

function formatExchangeReadoutValue(
  metric: TradeChartMode,
  point: PoolChartPoint,
  liveReady = true,
  market: MarketTelemetry | null = null
): string {
  if (metric === 'apy') {
    return Number.isFinite(point.supplyAprPct) ? `${point.supplyAprPct.toFixed(2)}%` : '—';
  }
  if (metric === 'price') {
    return Number.isFinite(point.priceUsd) && point.priceUsd > 0
      ? formatQuotePriceValue(market, point.priceUsd)
      : '—';
  }
  if (metric === 'irm') return '—';
  return liveReady ? formatUsd(point.tvlUsd) : '—';
}

function hasLoadedPriceHistory(ctx: TradeViewContext, market: MarketTelemetry): boolean {
  if (ctx.state.mode === 'demo') return false;
  const history =
    ctx.state.livePriceHistory[livePriceHistoryKey(market.marketId, ctx.state.chartTimeframe)];
  return !!history && priceSeriesFromHistory(history).length > 0;
}

function populatePriceHistoryOverlay(
  overlay: HTMLElement,
  ctx: TradeViewContext,
  market: MarketTelemetry | null
): void {
  overlay.replaceChildren();
  const active = ctx.state.chartMetric === 'price' && market !== null;
  const activePoolHistory =
    (ctx.state.chartMetric === 'tvl' || ctx.state.chartMetric === 'apy') &&
    market !== null;
  if (
    activePoolHistory &&
    ctx.state.mode !== 'demo' &&
    !hasRealPoolHistory(ctx, market)
  ) {
    overlay.hidden = false;
    overlay.classList.add('visible');
    overlay.append(
      el(
        'div',
        'chart-state-title',
        ctx.tr('История TVL/APY недоступна', 'Pool history unavailable')
      ),
      el(
        'div',
        'chart-state-sub',
        ctx.tr(
          'Индексер не вернул историю рынка для этого таймфрейма',
          'Indexer did not return market history for this timeframe'
        )
      )
    );
    return;
  }
  const uiState = active ? priceHistoryUiState(ctx, market) : 'ready';
  if (!active || uiState === 'ready' || uiState === 'demo-model') {
    overlay.hidden = true;
    overlay.classList.remove('visible');
    return;
  }
  overlay.hidden = false;
  overlay.classList.add('visible');
  if (uiState === 'loading') {
    overlay.append(
      el('div', 'chart-state-title', ctx.tr('Загрузка реальной истории…', 'Loading price history…')),
      el(
        'div',
        'chart-state-sub',
        ctx.tr('Реальные рыночные цены · STON.fi · Live', 'Real market prices · STON.fi · Live')
      )
    );
    return;
  }
  overlay.append(
    el(
      'div',
      'chart-state-title',
      ctx.tr('История временно недоступна', 'Price history temporarily unavailable')
    ),
    el(
      'div',
      'chart-state-sub',
      ctx.tr(
        'Реальные данные не загружены — синтетика не рисуется',
        'No real data loaded — nothing synthetic is drawn'
      )
    )
  );
  const retryBtn = button(
    ctx.tr('Повторить', 'Retry'),
    'btn-glass sm chart-retry-btn',
    'chartRetryHistoryBtn'
  );
  retryBtn.addEventListener('click', (event) => {
    event.stopPropagation();
    const activeMarket = ctx.currentMarket() ?? market;
    if (!activeMarket) return;
    const timeframe = ctx.state.chartTimeframe;
    const key = livePriceHistoryKey(activeMarket.marketId, timeframe);
    priceHistoryFailed.delete(key);
    priceHistoryLastAttempt.delete(key);
    void ensureLivePriceHistory(ctx, activeMarket, timeframe, true);
    redrawExchangeChart(ctx);
  });
  overlay.append(retryBtn);
}

function syncPriceHistoryOverlay(
  ctx: TradeViewContext,
  market: MarketTelemetry | null
): void {
  const overlay = document.getElementById('poolChartStateOverlay');
  if (!overlay) return;
  populatePriceHistoryOverlay(overlay, ctx, market);
}

function updateExchangeChartReadout(
  ctx: TradeViewContext,
  result: ReturnType<typeof drawPoolChart> | null
): void {
  const market = ctx.currentMarket();
  const point = result ? (result.hovered ? result.hovered.point : result.latest) : null;
  const liveReady = ctx.state.livePrices !== null || ctx.state.mode === 'demo';
  const priceUiState =
    ctx.state.chartMetric === 'price' ? priceHistoryUiState(ctx, market) : 'ready';
  const priceLoading = priceUiState === 'loading';
  const priceError = priceUiState === 'error';
  const priceMissing = priceLoading || priceError;
  const primary = document.getElementById('chartPrimaryValue');
  if (primary) {
    if (priceLoading) {
      primary.textContent = ctx.tr('Загрузка реальной истории…', 'Loading price history…');
    } else if (priceError) {
      primary.textContent = ctx.tr(
        'История временно недоступна',
        'Price history temporarily unavailable'
      );
    } else {
      primary.textContent = point
        ? formatExchangeReadoutValue(ctx.state.chartMetric, point, liveReady, market)
        : '—';
    }
  }
  const delta = document.getElementById('chartDeltaPill');
  if (delta) {
    if (priceMissing || !point) {
      delta.textContent = '—';
      delta.className = 'muted';
    } else {
      const changePct = result ? result.changePct : 0;
      delta.textContent = `${changePct > 0 ? '+' : ''}${changePct.toFixed(2)}%`;
      delta.className = changePct >= 0 ? 'delta-pos' : 'delta-neg';
    }
  }
  const flow = result ? result.periodNetFlowUsd : 0;
  const flowNode = document.getElementById('chartFlowValue');
  if (flowNode) {
    if (ctx.state.chartMetric === 'price' || !liveReady) {
      flowNode.textContent = '';
    } else {
      const absFlow = Math.abs(flow);
      flowNode.textContent =
        flow >= 0
          ? `${ctx.tr('Приток', 'Inflow')}: +${formatUsd(absFlow)}`
          : `${ctx.tr('Отток', 'Outflow')}: -${formatUsd(absFlow)}`;
    }
  }
  const timeNode = document.getElementById('chartHoverTime');
  if (timeNode) {
    timeNode.textContent =
      !priceMissing && point
        ? formatExchangeChartTime(
            ctx.state.lang,
            point.timestampSec,
            ctx.state.chartTimeframe,
            poolChartLastVisibleSpanSec ?? undefined
          )
        : '—';
  }
  const sourceNode = document.getElementById('chartSourceTag');
  if (sourceNode) sourceNode.textContent = poolChartSourceText(ctx, market);
  syncPriceHistoryOverlay(ctx, market);
}

function normalizeChartView(
  ctx: TradeViewContext,
  length: number
): { start: number | null; end: number | null } {
  if (length < 2) return { start: null, end: null };
  const rawStart = ctx.state.chartViewStart;
  const rawEnd = ctx.state.chartViewEnd;
  if (rawStart === null || rawEnd === null) return { start: null, end: null };
  if (!Number.isFinite(rawStart) || !Number.isFinite(rawEnd)) return { start: null, end: null };
  let start = Math.max(0, Math.min(length - 1, Math.floor(rawStart)));
  let end = Math.max(0, Math.min(length - 1, Math.floor(rawEnd)));
  if (end <= start) {
    start = 0;
    end = length - 1;
  }
  if (start === 0 && end === length - 1) return { start: null, end: null };
  return { start, end };
}

function chartViewBounds(
  ctx: TradeViewContext,
  length: number
): { start: number; end: number } {
  const view = normalizeChartView(ctx, length);
  if (view.start === null || view.end === null) return { start: 0, end: Math.max(0, length - 1) };
  return { start: view.start, end: view.end };
}

function setChartView(ctx: TradeViewContext, start: number, end: number, length: number): void {
  if (length < 2) {
    ctx.state.chartViewStart = null;
    ctx.state.chartViewEnd = null;
  } else {
    const s = Math.max(0, Math.min(length - 1, Math.round(start)));
    const e = Math.max(0, Math.min(length - 1, Math.round(end)));
    if (e - s < 1 || (s === 0 && e === length - 1)) {
      ctx.state.chartViewStart = null;
      ctx.state.chartViewEnd = null;
    } else {
      ctx.state.chartViewStart = s;
      ctx.state.chartViewEnd = e;
    }
  }
  const resetBtn =
    typeof document !== 'undefined' ? document.getElementById('chartResetZoomBtn') : null;
  if (resetBtn instanceof HTMLButtonElement) {
    resetBtn.disabled = ctx.state.chartViewStart === null && ctx.state.chartViewEnd === null;
  }
}

function chartSeriesTimeBounds(
  series: readonly PoolChartPoint[],
  start: number,
  end: number
): { startSec: number; endSec: number } | null {
  if (!Array.isArray(series) || start < 0 || end >= series.length || end <= start) {
    return null;
  }
  let prev = -Infinity;
  let first = 0;
  let last = 0;
  for (let i = start; i <= end; i++) {
    const t = series[i]?.timestampSec;
    if (typeof t !== 'number' || !Number.isFinite(t) || t <= 0 || t < prev) {
      return null;
    }
    if (i === start) first = t;
    last = t;
    prev = t;
  }
  return last > first ? { startSec: first, endSec: last } : null;
}

function chartVisibleSpanSecFor(
  series: readonly PoolChartPoint[],
  start: number,
  end: number
): number | null {
  const bounds = chartSeriesTimeBounds(series, start, end);
  return bounds ? bounds.endSec - bounds.startSec : null;
}

function chartPointerNormX(canvas: HTMLCanvasElement, clientX: number): number | null {
  const rect = canvas.getBoundingClientRect();
  if (!rect || !(rect.width > 0)) return null;
  if (poolChartLastGeometry) {
    return poolChartClientXToPlotNormX(
      poolChartLastGeometry,
      clientX,
      rect.left,
      rect.width
    );
  }
  return Math.max(0, Math.min(1, (clientX - rect.left) / rect.width));
}

function zoomChartAt(ctx: TradeViewContext, normX: number, zoomIn: boolean): void {
  const length = poolChartLastSeriesLength;
  if (length < 3) return;
  const { start, end } = chartViewBounds(ctx, length);
  const span = end - start;
  if (span < 1) return;
  const minSpan = Math.max(2, Math.min(length - 1, 6));
  const factor = zoomIn ? 0.8 : 1.25;
  const nextSpan = Math.max(minSpan, Math.min(length - 1, Math.round(span * factor)));
  if (nextSpan === span && zoomIn) return;
  const clampedX = Math.max(0, Math.min(1, normX));
  const timeBounds = chartSeriesTimeBounds(poolChartLastSeries, start, end);
  if (timeBounds) {
    const anchorTime =
      timeBounds.startSec +
      clampedX * (timeBounds.endSec - timeBounds.startSec);
    const maxStart = Math.max(0, length - 1 - nextSpan);
    let bestStart = 0;
    let bestScore = Infinity;
    for (let s = 0; s <= maxStart; s++) {
      const candidate = chartSeriesTimeBounds(poolChartLastSeries, s, s + nextSpan);
      if (!candidate) continue;
      const candidateSpan = candidate.endSec - candidate.startSec;
      const frac =
        candidateSpan > 0
          ? (anchorTime - candidate.startSec) / candidateSpan
          : clampedX;
      const score = Math.abs(frac - clampedX);
      if (score < bestScore) {
        bestScore = score;
        bestStart = s;
      }
    }
    if (Number.isFinite(bestScore)) {
      setChartView(ctx, bestStart, bestStart + nextSpan, length);
      redrawExchangeChart(ctx);
      return;
    }
  }
  const anchor = start + clampedX * span;
  let nextStart = Math.round(anchor - clampedX * nextSpan);
  let nextEnd = nextStart + nextSpan;
  if (nextStart < 0) {
    nextEnd -= nextStart;
    nextStart = 0;
  }
  if (nextEnd > length - 1) {
    nextStart -= nextEnd - (length - 1);
    nextEnd = length - 1;
  }
  nextStart = Math.max(0, nextStart);
  setChartView(ctx, nextStart, nextEnd, length);
  redrawExchangeChart(ctx);
}

export function redrawExchangeChart(ctx: TradeViewContext, skipPulse = false): void {
  const canvas = document.getElementById('poolExchangeCanvas');
  if (!(canvas instanceof HTMLCanvasElement)) return;
  const market = ctx.currentMarket();
  if (!market) return;
  if (ctx.state.chartMetric === 'irm') return;
  const metric: PoolChartMetric = ctx.state.chartMetric;
  const demoMode = ctx.state.mode === 'demo';
  const historyKey = livePriceHistoryKey(market.marketId, ctx.state.chartTimeframe);
  const priceHistory = ctx.state.livePriceHistory[historyKey];
  let series: PoolChartPoint[] = [];
  if (metric === 'price') {
    if (demoMode) {
      // Demo mode is always synthetic; never reuse or fetch real history.
      series = poolSeriesForMarket(ctx, market, ctx.state.chartTimeframe);
    } else {
      if (priceHistory && priceSeriesFromHistory(priceHistory).length > 0) {
        series = priceSeriesForChart(ctx, market, priceHistory);
      }
      void ensureLivePriceHistory(ctx, market, ctx.state.chartTimeframe);
    }
  } else if (demoMode) {
    series = poolSeriesForMarket(ctx, market, ctx.state.chartTimeframe);
  } else {
    const realPoints = realPoolHistoryPoints(ctx, market, ctx.state.chartTimeframe);
    if (realPoints.length >= 2) {
      series = poolChartPointsFromRealHistory(realPoints, ctx.state.chartTimeframe);
    }
  }
  const loanIsUsd = market.loanSymbol.toUpperCase() === 'USDT';
  const quoteUnit = loanIsUsd ? '$' : displayTokenSymbol(market.loanSymbol);
  let liquidationOptions: { liquidationPrice?: number; liquidationLabel?: string } = {};
  if (metric === 'price') {
    try {
      const snapshot = buildUiSnapshot(ctx, market);
      const previewMath = computePreviewOrderMath(ctx, market, snapshot);
      const liquidationPrice =
        previewMath.projectedMetrics?.liquidationPriceInLoan ??
        previewMath.currentMetrics?.liquidationPriceInLoan ??
        null;
      if (
        liquidationPrice !== null &&
        Number.isFinite(liquidationPrice) &&
        liquidationPrice > 0
      ) {
        const baseLabel = ctx.tr('Ликвидация', 'Liquidation');
        liquidationOptions = {
          liquidationPrice,
          liquidationLabel:
            quoteUnit === '$'
              ? baseLabel
              : `${baseLabel} ${formatLiquidationPriceInLoan(market, liquidationPrice)}`,
        };
      }
    } catch {
      liquidationOptions = {};
    }
  }
  if (series.length === 0) {
    stopPoolChartPulse();
    poolChartLastGeometry = null;
  }
  poolChartLastSeries = series;
  poolChartLastSeriesLength = series.length;
  const view = normalizeChartView(ctx, series.length);
  const visibleViewStart = view.start ?? 0;
  const visibleViewEnd =
    view.end ?? Math.max(0, series.length - 1);
  poolChartLastVisibleSpanSec = chartVisibleSpanSecFor(
    series,
    visibleViewStart,
    visibleViewEnd
  );
  const wrap = document.getElementById('poolChartWrap');
  const dpr = Math.min(typeof window !== 'undefined' ? window.devicePixelRatio || 1 : 1, 2);
  const wrapRect = wrap ? wrap.getBoundingClientRect() : null;
  const canvasRect = canvas.getBoundingClientRect();
  const cssW = Math.max(180, Math.round(wrapRect && wrapRect.width > 0 ? wrapRect.width : 720));
  const cssH = Math.max(
    120,
    Math.round(
      wrapRect && wrapRect.height > 0
        ? wrapRect.height
        : canvasRect.height > 0
          ? canvasRect.height
          : 360
    )
  );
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
    const latest = series.length > 0 ? series[series.length - 1] : null;
    const first = series.length > 0 ? series[0] : null;
    const metricValue = (p: PoolChartPoint): number =>
      metric === 'apy' ? p.supplyAprPct : metric === 'price' ? p.priceUsd : p.tvlUsd;
    const baseVal = first ? metricValue(first) : 0;
    const lastVal = latest ? metricValue(latest) : 0;
    const changePct =
      first && latest && Math.abs(baseVal) > 1e-12 ? ((lastVal - baseVal) / Math.abs(baseVal)) * 100 : 0;
    let periodNetFlowUsd = 0;
    for (
      let i = visibleViewStart + 1;
      i <= visibleViewEnd && i < series.length;
      i += 1
    ) {
      const flowValue = series[i]?.netFlowUsd;
      if (typeof flowValue === 'number' && Number.isFinite(flowValue)) {
        periodNetFlowUsd += flowValue;
      }
    }
    if (!Number.isFinite(periodNetFlowUsd)) periodNetFlowUsd = 0;
    poolChartLastGeometry = null;
    updateExchangeChartReadout(ctx, {
      hovered: null,
      latest,
      changePct: Number.isFinite(changePct) ? changePct : 0,
      periodNetFlowUsd,
      minVal: 0,
      maxVal: 0,
      plot: {
        width: cssW,
        height: cssH,
        plotLeft: 0,
        plotRight: cssW,
        plotW: cssW,
        mainTop: 0,
        mainBottom: cssH,
        flowTop: cssH,
        flowBottom: cssH,
        viewStart: visibleViewStart,
        viewEnd: visibleViewEnd,
      },
    });
    return;
  }
  if (typeof context.setTransform === 'function') context.setTransform(dpr, 0, 0, dpr, 0, 0);
  const animate =
    !prefersReducedMotion() && !(typeof document !== 'undefined' && document.hidden);
  const result = drawPoolChart(context, {
    width: cssW,
    height: cssH,
    series,
    metric,
    timeframe: ctx.state.chartTimeframe as PoolChartTimeframe,
    lang: ctx.state.lang,
    hoverNormX: ctx.state.chartHoverNormX,
    colSymbol: displayTokenSymbol(market.colSymbol),
    loanSymbol: displayTokenSymbol(market.loanSymbol),
    lineStyle: ctx.state.chartLineStyle,
    logScale: ctx.state.chartLogScale,
    showVolume: metric === 'price' ? false : ctx.state.chartShowVolume,
    showGrid: ctx.state.chartShowGrid,
    showLastLine: ctx.state.chartShowLastLine,
    showMa7: ctx.state.chartShowMa7,
    showEma20: ctx.state.chartShowEma20,
    viewStart: view.start ?? undefined,
    viewEnd: view.end ?? undefined,
    livePulsePhase: animate ? poolChartPulsePhase : undefined,
    quoteUnit,
    ...liquidationOptions,
  });
  poolChartLastGeometry = result.plot;
  updateExchangeChartReadout(ctx, result);
  if (!skipPulse && series.length > 0) ensurePoolChartPulse(ctx, canvas);
}

function irmRawMetadata(market: MarketTelemetry | null): {
  kinkPct?: unknown;
  irmKinkPct?: unknown;
  optimalUtilizationPct?: unknown;
  uStarPct?: unknown;
} | null {
  if (!market) return null;
  return market as unknown as {
    kinkPct?: unknown;
    irmKinkPct?: unknown;
    optimalUtilizationPct?: unknown;
    uStarPct?: unknown;
  };
}

export function redrawInlineIrmChart(ctx: TradeViewContext): void {
  const canvas = document.getElementById('irmCanvas');
  if (!(canvas instanceof HTMLCanvasElement)) return;
  const market = ctx.currentMarket();
  if (!market) return;
  const metrics = ctx.currentMetrics(market);
  const params = resolveMarketIrmParams(market.marketId);
  const kinkPct = resolveMarketKinkPct(market.marketId, irmRawMetadata(market));
  const liveUtilPct = Math.max(0, Math.min(100, market.utilizationPct));
  const rStar = deriveRStarAprPct(
    liveUtilPct,
    metrics.borrowAprPct,
    kinkPct,
    params.kD,
    params.kU
  );
  const atLive = ctx.state.irmUtilPct === null;
  const utilPct = atLive
    ? liveUtilPct
    : Math.max(0, Math.min(100, ctx.state.irmUtilPct ?? liveUtilPct));
  const curve = computeIrmRates(
    utilPct,
    kinkPct,
    params.reserveFactorPct,
    rStar,
    params.kD,
    params.kU
  );
  const nearLive = atLive || Math.abs(utilPct - liveUtilPct) < 0.005;
  const displayBorrow = nearLive ? metrics.borrowAprPct : curve.borrowAprPct;
  const displaySupply = nearLive ? metrics.supplyAprPct : curve.supplyAprPct;

  const dpr = Math.min(typeof window !== 'undefined' ? window.devicePixelRatio || 1 : 1, 2);
  const parent = canvas.parentElement;
  const rect = parent ? parent.getBoundingClientRect() : null;
  const cssW = Math.max(180, Math.round(rect && rect.width > 0 ? rect.width : 640));
  const cssH = Math.max(150, Math.round(rect && rect.height > 0 ? rect.height : 280));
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
  if (context) {
    context.setTransform(dpr, 0, 0, dpr, 0, 0);
    drawIrmChart(context, {
      width: cssW,
      height: cssH,
      utilPct,
      kinkPct,
      reserveFactorPct: params.reserveFactorPct,
      marketId: market.marketId,
      anchorUtilPct: liveUtilPct,
      anchorBorrowAprPct: metrics.borrowAprPct,
      currentUtilPct: liveUtilPct,
      kD: params.kD,
      kU: params.kU,
      labels:
        ctx.state.lang === 'ru'
          ? { borrow: 'Заём', supply: 'Вклад', kink: 'Излом' }
          : { borrow: 'Borrow', supply: 'Supply', kink: 'Kink' },
    });
  }
  const setText = (id: string, text: string): void => {
    const node = document.getElementById(id);
    if (node) node.textContent = text;
  };
  const utilLabel = atLive
    ? `${liveUtilPct.toFixed(1)}%`
    : Number.isInteger(utilPct)
      ? `${utilPct}%`
      : `${utilPct.toFixed(1)}%`;
  setText('irmInlineUtilVal', utilLabel);
  setText('irmInlineBorrowVal', formatFinitePercent(displayBorrow));
  setText('irmInlineSupplyVal', formatFinitePercent(displaySupply));
  const slider = document.getElementById('irmInlineSlider');
  if (slider instanceof HTMLInputElement) {
    const targetVal = String(Math.round(atLive ? liveUtilPct : utilPct));
    if (slider.value !== targetVal) slider.value = targetVal;
  }
}

// ---------------------------------------------------------------------------
// Session tracking helpers
// ---------------------------------------------------------------------------

function effectiveSessionAction(built: BuiltTransaction): TxAction {
  return built.action === 'wton_wrap' && built.oneClickWtonSubOp
    ? built.oneClickWtonSubOp
    : built.action;
}

export function sessionBuiltAmountDetails(
  built: BuiltTransaction,
  market: MarketTelemetry,
  exitIsColFallback = false
): { decimals: number; symbol: string; isColToken: boolean } {
  const colDecimals = marketColDecimals(market);
  const loanDecimals = marketLoanDecimals(market);
  const action = effectiveSessionAction(built);
  if (action === 'deposit_col' || action === 'withdraw_col') {
    return { decimals: colDecimals, symbol: displayTokenSymbol(market.colSymbol), isColToken: true };
  }
  if (action === 'emergency_exit') {
    const isColSide =
      built.isCol === null || built.isCol === undefined ? exitIsColFallback : built.isCol;
    return isColSide
      ? { decimals: colDecimals, symbol: displayTokenSymbol(market.colSymbol), isColToken: true }
      : { decimals: loanDecimals, symbol: displayTokenSymbol(market.loanSymbol), isColToken: false };
  }
  if (action === 'wton_wrap') {
    return { decimals: 9, symbol: displayTokenSymbol('TON'), isColToken: false };
  }
  return { decimals: loanDecimals, symbol: displayTokenSymbol(market.loanSymbol), isColToken: false };
}

function effectiveLocalTestAction(built: BuiltTransaction): TxAction {
  if (built.action === 'wton_wrap' && built.oneClickWtonSubOp !== null) {
    return built.oneClickWtonSubOp;
  }
  return built.action;
}

/**
 * Asset-denominated amount for receipt / session history / local ledger.
 * Share actions (withdraw_col / withdraw_sup / emergency_exit) carry their
 * asset amount in `assetAmount` (the wire `amount` is null for them); fall
 * back to the current draft input if an older built object lacks it.
 */
function resolveBuiltAssetAmount(
  built: BuiltTransaction,
  market: MarketTelemetry,
  amountInput: string,
  exitIsColFallback = false
): bigint | null {
  if (built.assetAmount !== undefined && built.assetAmount !== null && built.assetAmount > 0n) {
    return built.assetAmount;
  }
  if (built.amount !== null && built.amount > 0n) return built.amount;
  if (isShareAction(built.action)) {
    const isCol =
      built.action === 'withdraw_col'
        ? true
        : built.action === 'emergency_exit'
          ? built.isCol === null || built.isCol === undefined
            ? exitIsColFallback
            : built.isCol
          : false;
    const decimals = actionDecimalsFor(market, built.action, isCol);
    const parsed = parseDecimalUnits(amountInput, decimals);
    return parsed !== null && parsed > 0n ? parsed : null;
  }
  return null;
}

// ---------------------------------------------------------------------------
// Breakdown localization
// ---------------------------------------------------------------------------

const TX_BREAKDOWN_RU: Record<string, string> = {
  Action: 'Действие',
  Market: 'Рынок',
  Header: 'Заголовок',
  'opId / queryId': 'opId / queryId',
  Amount: 'Сумма',
  Shares: 'Доли',
  'Jetton transfer': 'Перевод jetton',
  'User jetton wallet (message destination)': 'Jetton-кошелёк пользователя (получатель)',
  'Forward payload': 'Forward payload',
  'Forward GRAM': 'Forward GRAM',
  IsolatedPool: 'IsolatedPool',
  'Refund asset': 'Актив возврата',
  'wTON master': 'Мастер wTON',
  'Wrap recipient': 'Получатель обёртки',
  '1-click forward': '1-click forward',
  Recipient: 'Получатель',
  UserPosition: 'UserPosition',
  leafIdx: 'Индекс листа (leafIdx)',
  validUntil: 'Действует до',
  'Slippage guard': 'Защита от проскальзывания',
  'PQ signature': 'PQ-подпись',
  'Oracle dual proof': 'Двойное доказательство оракула',
  'Pool address': 'Адрес пула',
  'Network ID': 'ID сети',
  'Attached GRAM': 'Прикреплено GRAM',
  'Payload hash': 'Хеш payload',
  'BOC size': 'Размер BOC',
};

function localizeBreakdownLabel(ctx: TradeViewContext, label: string): string {
  if (ctx.state.lang !== 'ru') return label;
  return TX_BREAKDOWN_RU[label] ?? label;
}

function localizeBreakdownValue(
  ctx: TradeViewContext,
  label: string,
  value: string,
  action: TxAction
): string {
  if (ctx.state.lang !== 'ru') return value;
  if (label === 'Action') return `${ctx.actionDisplayLabel(action)} (${action})`;
  return value
    .replace(/ share units/g, ' долей')
    .replace(/ base units/g, ' базовых единиц')
    .replace(/ bytes/g, ' байт')
    .replace(/unsigned preview with zero placeholder signature/g, 'предпросмотр без подписи с нулевой заглушкой')
    .replace(/attached \(H=/g, 'прикреплена (H=')
    .replace(/deterministic test placeholder/g, 'детерминированная тестовая заглушка')
    .replace(/\(deterministic test placeholder\)/g, '(детерминированная тестовая заглушка)')
    .replace(
      /placeholder ref \(supply live OracleEpoch Merkle proof before broadcast\)/g,
      'ссылка-заглушка (укажите актуальное Merkle-доказательство OracleEpoch перед отправкой)'
    )
    .replace(/not attached \(optional for this action\)/g, 'не прикреплено (необязательно для этого действия)')
    .replace(/attached ref cell/g, 'ячейка-ссылка прикреплена')
    .replace(
      /missing — set userJettonWalletAddress or market jetton metadata before TON Connect Send/g,
      'отсутствует — укажите userJettonWalletAddress или метаданные jetton рынка перед TON Connect Send'
    )
    .replace(/custom forward payload attached/g, 'прикреплён пользовательский forward payload')
    .replace(/none/g, 'нет')
    .replace(/gas floor/g, 'газ-флор');
}

// ---------------------------------------------------------------------------
// Builders
// ---------------------------------------------------------------------------

export function buildOutputBody(ctx: TradeViewContext): HTMLElement {
  const wrap = el('div', 'output-body-inner stack');
  const built = ctx.state.built;
  if (!built) {
    wrap.append(el('div', 'empty-state', ctx.t('output_empty')));
    return wrap;
  }
  const badgeRow = el('div', 'badge-row');
  if (!built.requiresPqSignature) {
    badgeRow.append(badge(ctx.tr('Тело перевода TEP-74 Jetton', 'TEP-74 Jetton transfer body'), 'accent'));
  } else if (built.signed) {
    badgeRow.append(badge(ctx.tr('Подписанный PQ BOC', 'Signed PQ BOC'), 'ok'));
  } else {
    badgeRow.append(
      badge(
        ctx.tr('Предпросмотр без подписи · нулевая заглушка', 'Unsigned preview · zero placeholder signature'),
        'warn'
      )
    );
  }
  badgeRow.append(
    badge(`${ctx.actionDisplayLabel(built.action)} · ${ctx.tr('Рынок', 'Market')} #${built.marketId}`, 'neutral'),
    badge(`op ${built.opcodeHex}`, 'neutral')
  );
  if (built.subOpHex) badgeRow.append(badge(`subop ${built.subOpHex}`, 'neutral'));
  badgeRow.append(
    badge(`${ctx.tr('прикреплено', 'attached')} ${built.attachedTon} ${displayTokenSymbol('TON')}`, 'neutral'),
    badge(`${ctx.tr('газ-флор', 'gas floor')} ${built.gasFloor} ${displayTokenSymbol('TON')}`, 'neutral'),
    badge(`opId ${built.opId.toString()}`, 'neutral')
  );
  wrap.append(badgeRow);

  const breakdown = el('div', 'breakdown');
  for (const item of built.breakdown) {
    const row = el('div', 'breakdown-row');
    row.append(
      el('span', 'k', localizeBreakdownLabel(ctx, item.label)),
      el('span', 'v', localizeBreakdownValue(ctx, item.label, item.value, built.action))
    );
    breakdown.append(row);
  }
  wrap.append(breakdown);

  const addCode = (label: string, value: string, id: string, copyId: string): void => {
    const section = el('div', 'output-section');
    const labelRow = el('div', 'output-label-row');
    labelRow.append(el('span', 'output-label', label), copyButton(ctx, ctx.t('copy'), () => value, copyId));
    const block = el('div', 'code-block mono', value);
    block.id = id;
    section.append(labelRow, block);
    wrap.append(section);
  };
  addCode(ctx.tr('Хеш payload (hex)', 'Payload hash (hex)'), built.payloadHashHex, 'payload-hash-value', 'copy-payload-hash');
  addCode('BOC (HEX)', built.bocHex, 'boc-hex-value', 'copy-boc-hex');
  addCode('BOC (base64)', built.bocBase64, 'boc-base64-value', 'copy-boc-base64');

  if (built.pqMessage) {
    const pqSection = el('div', 'output-section');
    const pqRow = el('div', 'output-label-row');
    pqRow.append(
      el('span', 'output-label', ctx.tr('Входы PQ msg_hash', 'PQ msg_hash inputs')),
      copyButton(ctx, ctx.tr('Копировать хеш payload', 'Copy payload hash'), () => built.payloadHashHex)
    );
    const pqBlock = el(
      'div',
      'code-block mono',
      `DOM_MSG "AEGISMSG" · workchain ${built.pqMessage.workchain} · networkId ${built.pqMessage.networkId}\n` +
        `contractAddr ${built.pqMessage.contractAddrHex}\n` +
        `leafIdx ${built.pqMessage.leafIdx} · validUntil ${built.pqMessage.validUntil}`
    );
    pqSection.append(pqRow, pqBlock);
    if (built.signed && ctx.state.lastSign) {
      const msgRow = el('div', 'output-label-row');
      msgRow.append(
        el('span', 'output-label', 'PQ msg_hash'),
        copyButton(ctx, ctx.t('copy'), () => ctx.state.lastSign?.msgHashHex ?? '', 'copy-msg-hash')
      );
      const msgBlock = el('div', 'code-block mono', ctx.state.lastSign.msgHashHex);
      msgBlock.id = 'pq-msg-hash-value';
      pqSection.append(msgRow, msgBlock);
    } else {
      pqSection.append(
        el(
          'div',
          'hint',
          ctx.tr(
            'PQ msg_hash вычисляется в WASM при подписи из DOM_MSG("AEGISMSG") · workchain · networkId · contractAddr · leafIdx · validUntil.',
            'PQ msg_hash is computed in WASM at signing from DOM_MSG("AEGISMSG") · workchain · networkId · contractAddr · leafIdx · validUntil.'
          )
        )
      );
    }
    wrap.append(pqSection);
  }

  const copyRow = el('div', 'row wrap');
  copyRow.append(
    copyButton(ctx, ctx.tr('Копировать хеш payload', 'Copy payload hash'), () => built.payloadHashHex),
    copyButton(ctx, ctx.tr('Копировать BOC hex', 'Copy BOC hex'), () => built.bocHex),
    copyButton(ctx, ctx.tr('Копировать BOC base64', 'Copy BOC base64'), () => built.bocBase64)
  );
  wrap.append(copyRow);
  return wrap;
}

export async function activatePqKeyOnChain(
  ctx: TradeViewContext,
  market: MarketTelemetry
): Promise<void> {
  if (ctx.state.busy !== null) return;
  const gate = evaluatePosInitRequirement(ctx, market);
  const activePos = resolveDeployedActivePosition(ctx, market);
  const deployedAddress = activePos?.positionAddress?.trim() ?? '';
  if (
    gate.needsDepositFirst ||
    !activePos ||
    !deployedAddress ||
    isPlaceholderAddress(deployedAddress)
  ) {
    ctx.state.signError = posInitDepositFirstMessage(ctx);
    ctx.showToast(ctx.t('toast_error'));
    ctx.rerender();
    return;
  }
  const explicitInput = ctx.state.userPositionAddressInput.trim();
  const userPositionAddress =
    (explicitInput && !isPlaceholderAddress(explicitInput) ? explicitInput : '') ||
    deployedAddress;
  if (!userPositionAddress || isPlaceholderAddress(userPositionAddress)) {
    ctx.state.signError = contractAddressNotConfiguredMessage(ctx);
    ctx.showToast(ctx.t('toast_error'));
    ctx.rerender();
    return;
  }
  if (ctx.isPosInitConfirming?.(userPositionAddress)) return;
  const keystore = resolveLocalPqKeystore(ctx);
  if (!keystore) {
    ctx.onOpenSettings('pq');
    return;
  }
  const networkId = ctx.currentNetworkId();
  const sendFn = ctx.walletSendTransaction;
  if (ctx.walletMode !== 'tonconnect' || !sendFn) {
    ctx.state.signError = ctx.tr(
      'Подключите кошелёк, чтобы активировать Quantum Key на этом рынке.',
      'Connect your wallet to activate your Quantum Key on this market.'
    );
    ctx.showToast(ctx.t('toast_error'));
    ctx.rerender();
    return;
  }
  const connectedChain =
    typeof ctx.walletConnectedChain === 'function' ? ctx.walletConnectedChain() : null;
  if (isTonConnectChainMismatch({ connectedChain, expectedNetworkId: networkId })) {
    ctx.state.signError = walletChainMismatchMessage(ctx);
    ctx.showToast(ctx.t('toast_error'));
    ctx.rerender();
    return;
  }
  const accountAddress = ctx.state.account?.address;
  if (
    typeof accountAddress === 'string' &&
    accountAddress.trim().length > 0 &&
    !addressesCanonicallyMatch(ctx.walletAddressRaw(), accountAddress)
  ) {
    ctx.state.signError = ctx.tr(
      'Подключённый кошелёк не совпадает с владельцем позиции — активация остановлена.',
      'Connected wallet does not match the position owner — activation stopped.'
    );
    ctx.showToast(ctx.t('toast_error'));
    ctx.rerender();
    return;
  }
  ctx.state.busy = ctx.tr('Активация Quantum Key…', 'Activating Quantum Key…');
  ctx.state.buildError = null;
  ctx.state.signError = null;
  ctx.state.inlinePqPrompt = false;
  ctx.rerender();
  try {
    const backupHash = ctx.state.account?.tep911BackupHash;
    const posInit = buildPosInitTx({
      userPositionAddress,
      opId: ctx.nextOpId(),
      xmssRootHex: keystore.public.root_hex,
      pkSeedHex: keystore.public.pk_seed_hex,
      height: keystore.public.height,
      networkId,
      tep911BackupHashHex: typeof backupHash === 'string' && backupHash.trim() ? backupHash : null,
    });
    const request = toTonConnectRequest({
      destination: posInit.destinationAddress,
      amountNano: posInit.attachedTonNano,
      payloadBase64: posInit.payloadBocBase64,
      network: String(posInit.networkId),
    });
    const liveChain =
      typeof ctx.walletConnectedChain === 'function' ? ctx.walletConnectedChain() : null;
    if (isTonConnectChainMismatch({ connectedChain: liveChain, expectedNetworkId: networkId })) {
      ctx.state.signError = walletChainMismatchMessage(ctx);
      ctx.showToast(ctx.t('toast_error'));
      return;
    }
    await sendFn(request);
    ctx.onPosInitSubmitted?.(userPositionAddress);
    ctx.state.walletNotice = ctx.tr(
      'Активация отправлена — подтвердите в кошельке и подождите немного',
      'Activation sent — confirm in your wallet and wait a moment'
    );
    ctx.showToast(
      ctx.tr(
        'Активация отправлена — подтвердите в кошельке и подождите немного',
        'Activation sent — confirm in your wallet and wait a moment'
      )
    );
    if (typeof ctx.refreshWalletAfterSend === 'function') {
      await ctx.refreshWalletAfterSend();
    }
    try {
      await ctx.fetchAccount();
    } catch {
      // Account refresh after activation is best-effort.
    }
  } catch (err) {
    if (isWalletAbortError(err)) {
      ctx.state.signError = null;
      ctx.state.walletNotice = ctx.tr('Активация отменена', 'Activation cancelled');
      ctx.showToast(ctx.tr('Активация отменена', 'Activation cancelled'));
    } else {
      let alreadyActive = false;
      if (typeof ctx.verifyPosInitOnChain === 'function') {
        try {
          alreadyActive = (await ctx.verifyPosInitOnChain(userPositionAddress)) === true;
        } catch {
          alreadyActive = false;
        }
      }
      if (alreadyActive) {
        ctx.state.signError = null;
        ctx.state.walletNotice = null;
        ctx.showToast(
          ctx.tr('Quantum Key уже активен на этом рынке', 'Quantum Key is already active on this market')
        );
        return;
      }
      ctx.state.signError = friendlyWalletError(err, ctx.tr);
      ctx.showToast(ctx.t('toast_error'));
    }
  } finally {
    ctx.state.busy = null;
    ctx.rerender();
  }
}

export function buildPosInitPrompt(
  ctx: TradeViewContext,
  market: MarketTelemetry
): HTMLElement | null {
  const gate = evaluatePosInitRequirement(ctx, market);
  if (!gate.required) return null;
  const panel = el('div', 'pos-init-prompt stack');
  panel.id = 'pos-init-prompt';

  if (gate.needsDepositFirst) {
    const head = el('div', 'pos-init-head');
    head.append(el('div', 'pos-init-title', ctx.tr('Сначала депозит', 'Deposit required first')));
    panel.append(
      head,
      el(
        'p',
        'hint pos-init-hint',
        ctx.tr(
          'Внесите поставку или залог на этот рынок, чтобы включить займы и выводы с подписью Quantum Key.',
          'Supply or add collateral on this market before enabling quantum-signed borrows or withdrawals.'
        )
      )
    );
    return panel;
  }

  const busy = ctx.state.busy !== null;
  const confirming = ctx.isPosInitConfirming?.(gate.userPositionAddress) === true;
  const actions = el('div', 'pos-init-actions');
  if (gate.keystore) {
    if (confirming) {
      const head = el('div', 'pos-init-head');
      head.append(el('div', 'pos-init-title', ctx.tr('Активация Quantum Key', 'Activating Quantum Key')));
      panel.append(
        head,
        el(
          'p',
          'hint pos-init-hint',
          ctx.tr(
            'Подтверждение в TON — обновится автоматически через несколько секунд.',
            'Confirming on TON — updates automatically in a few seconds.'
          )
        )
      );
      const confirmingBtn = button(
        ctx.tr('Подтверждение on-chain…', 'Confirming on-chain…'),
        'btn-ceramic btn-block pos-init-action pos-init-confirming',
        'btn-pos-init-activate'
      );
      confirmingBtn.disabled = true;
      actions.append(confirmingBtn);
      panel.append(actions);
      return panel;
    }
    const head = el('div', 'pos-init-head');
    head.append(
      el('div', 'pos-init-title', ctx.tr('Активировать Quantum Key', 'Activate Quantum Key'))
    );
    panel.append(
      head,
      el(
        'p',
        'hint pos-init-hint',
        ctx.tr(
          'Подтвердите один раз в кошельке, чтобы включить займы и выводы с подписью Quantum Key на этом рынке.',
          'Confirm once in your wallet to enable quantum-signed borrows and withdrawals on this market.'
        )
      )
    );
    const activateBtn = button(
      busy
        ? ctx.tr('Подтвердите в кошельке…', 'Confirm in wallet…')
        : ctx.tr('Активировать в кошельке', 'Activate in Wallet'),
      'btn-ceramic btn-block pos-init-action',
      'btn-pos-init-activate'
    );
    activateBtn.disabled = busy;
    activateBtn.addEventListener('click', () => {
      void activatePqKeyOnChain(ctx, market);
    });
    actions.append(activateBtn);
    if (busy) {
      const cancelBtn = button(
        ctx.tr('Отмена', 'Cancel'),
        'btn ghost sm pos-init-cancel',
        'btn-pos-init-cancel'
      );
      cancelBtn.addEventListener('click', () => ctx.cancelPendingWalletTx?.());
      actions.append(cancelBtn);
    }
  } else {
    const head = el('div', 'pos-init-head');
    head.append(el('div', 'pos-init-title', ctx.tr('Нужен Quantum Key', 'Quantum Key required')));
    panel.append(
      head,
      el(
        'p',
        'hint pos-init-hint',
        ctx.tr(
          'Создайте зашифрованный ключ в браузере для подписи займов и выводов.',
          'Create an encrypted key in your browser to sign borrows and withdrawals.'
        )
      )
    );
    const openBtn = button(
      ctx.tr('Настроить Quantum Key', 'Set up Quantum Key'),
      'btn-ceramic btn-block pos-init-action',
      'btn-pos-init-open-key'
    );
    openBtn.addEventListener('click', () => {
      if (ctx.onRequestPqInitSetup?.(market.marketId)) return;
      ctx.onOpenSettings('pq');
    });
    actions.append(openBtn);
  }
  panel.append(actions);
  return panel;
}

function cleanInlinePqStatusText(ctx: TradeViewContext, status: string): string {
  return localizeVaultStatus(ctx.state.lang, status)
    .replace(/Tinta\s+PQ\s+Keystore\s+v1/gi, 'Quantum Key')
    .replace(/PQ\s+signing\s+key/gi, 'Quantum Key')
    .replace(/WOTS\s*\+\s*C\s+leaf/gi, 'signing key')
    .replace(/WOTS\s*\+\s*C/gi, 'Quantum Key');
}

export function buildInlinePqPrompt(ctx: TradeViewContext): HTMLElement {
  const panel = el('div', 'inline-pq-prompt stack');
  panel.id = 'inline-pq-prompt';
  const hasStored = ctx.hasLiveStoredKeystore();
  if (hasStored) ctx.state.hasStoredKeystore = true;
  const head = el('div', 'row between inline-pq-head');
  head.append(
    el('strong', 'inline-pq-title', 'Quantum Key'),
    el(
      'span',
      'small muted inline-pq-state',
      hasStored ? ctx.tr('Заблокирован', 'Locked') : ctx.tr('Не настроен', 'Not set up')
    )
  );
  panel.append(
    head,
    el(
      'div',
      'hint inline-pq-hint',
      hasStored
        ? ctx.tr(
            'Введите пароль Quantum Key, чтобы подписать операцию. Пароль не покидает браузер.',
            'Enter your Quantum Key password to sign this action. It never leaves this browser.'
          )
        : ctx.tr(
            'Создайте Quantum Key, чтобы подписывать операции. Пароль не покидает браузер.',
            'Create a Quantum Key to sign actions. Your password never leaves this browser.'
          )
    )
  );

  const passwordInput = el('input', 'field-input inline-pq-password');
  passwordInput.id = 'inline-pq-password';
  passwordInput.type = 'password';
  passwordInput.autocomplete = 'off';
  passwordInput.placeholder = ctx.tr('Пароль — не сохраняется', 'Password — never stored');
  passwordInput.setAttribute('aria-label', ctx.tr('Пароль Quantum Key', 'Quantum Key password'));
  panel.append(field(ctx.tr('Пароль Quantum Key', 'Quantum Key password'), passwordInput));

  if (ctx.state.ksStatusKind === 'error' && ctx.state.ksStatus) {
    panel.append(statusLine(cleanInlinePqStatusText(ctx, ctx.state.ksStatus), 'error'));
  }

  const row = el('div', 'form-actions inline-pq-actions');
  const submit = (mode: 'unlock' | 'create'): void => {
    const pw = passwordInput.value;
    passwordInput.value = '';
    ctx.onInlinePqSubmit(mode, pw);
  };
  if (hasStored) {
    const unlockBtn = button(
      ctx.t('inline_pq_unlock'),
      'btn-ceramic inline-pq-submit',
      'btn-inline-pq-unlock'
    );
    unlockBtn.disabled = ctx.state.busy !== null;
    unlockBtn.addEventListener('click', () => submit('unlock'));
    passwordInput.addEventListener('keydown', (event) => {
      if (event.key === 'Enter') {
        event.preventDefault();
        submit('unlock');
      }
    });
    row.append(unlockBtn);
  } else {
    const createBtn = button(
      ctx.t('inline_pq_create'),
      'btn-ceramic inline-pq-submit',
      'btn-inline-pq-create'
    );
    createBtn.disabled = ctx.state.busy !== null;
    createBtn.addEventListener('click', () => submit('create'));
    passwordInput.addEventListener('keydown', (event) => {
      if (event.key === 'Enter') {
        event.preventDefault();
        submit('create');
      }
    });
    row.append(createBtn);
  }
  const cancelBtn = button(
    ctx.t('inline_pq_cancel'),
    'text-toggle inline-pq-cancel',
    'btn-inline-pq-cancel'
  );
  cancelBtn.disabled = ctx.state.busy !== null;
  cancelBtn.addEventListener('click', () => ctx.onCancelInlinePq());
  row.append(cancelBtn);
  panel.append(row);
  const openKeySettings = button(
    ctx.tr('Настройки Quantum Key', 'Quantum Key settings'),
    'text-toggle inline-pq-open-settings',
    'btn-inline-pq-open-settings'
  );
  openKeySettings.append(buildArrowSvg('right'));
  openKeySettings.addEventListener('click', () => ctx.onOpenSettings('pq'));
  panel.append(openKeySettings);
  return panel;
}

export function buildTxReceiptCard(ctx: TradeViewContext, market: MarketTelemetry): HTMLElement | null {
  const built = ctx.state.built;
  if (!built) return null;
  const card = el('div', 'tx-receipt-card');
  card.id = 'txReceiptCard';
  const details = sessionBuiltAmountDetails(built, market, ctx.state.exitIsCol);
  const assetAmount = resolveBuiltAssetAmount(
    built,
    market,
    ctx.state.amountInput,
    ctx.state.exitIsCol
  );
  const amountText =
    assetAmount !== null && assetAmount > 0n
      ? `${formatUnitsCompact(assetAmount, details.decimals)} ${details.symbol}`
      : built.action === 'claim_refund'
        ? ctx.tr('возврат', 'refund')
        : '—';
  const statusText = ctx.state.localTestApplied
    ? ctx.tr('Применено локально (тест)', 'Applied locally (test)')
    : ctx.state.lastTxSent
      ? ctx.tr('Отправлено', 'Sent')
      : built.requiresPqSignature
        ? built.signed
          ? ctx.tr('Подписано · готово к отправке', 'Signed · ready to send')
          : ctx.tr('Подготовлено', 'Prepared')
        : ctx.tr('Готово', 'Ready');
  const addRow = (label: string, value: string): void => {
    const row = el('div', 'tx-receipt-row');
    row.append(el('span', 'muted', label), el('strong', undefined, value));
    card.append(row);
  };
  addRow(
    ctx.tr('Операция', 'Operation'),
    `${ctx.actionDisplayLabel(built.action)} · ${displayPairLabel(market.colSymbol, market.loanSymbol)}`
  );
  addRow(ctx.tr('Сумма', 'Amount'), amountText);
  addRow(ctx.tr('Газ', 'Gas'), `${built.attachedTon} ${displayTokenSymbol('TON')}`);
  if (built.requiresPqSignature && built.signed) {
    const usedLeaf = ctx.state.lastSign?.leafIdx ?? built.pqMessage?.leafIdx;
    addRow(
      'Quantum Key',
      usedLeaf !== undefined
        ? ctx.tr(`Подтверждён · leaf #${usedLeaf}`, `Verified · leaf #${usedLeaf}`)
        : ctx.tr('Подтверждён', 'Verified')
    );
  }
  addRow(ctx.tr('Статус', 'Status'), statusText);
  return card;
}

function tradeDevModeAvailable(ctx: TradeViewContext): boolean {
  return typeof ctx.devModeAvailable === 'function' ? ctx.devModeAvailable() : false;
}

function buildMarketsLoadError(ctx: TradeViewContext, extraClass = ''): HTMLElement {
  const box = el(
    'div',
    `empty-state trade-error-state${extraClass ? ` ${extraClass}` : ''}`
  );
  box.id = 'tradeMarketsError';
  box.append(
    el(
      'strong',
      'trade-error-title',
      ctx.tr('Не удалось загрузить рынки', 'Unable to load markets')
    ),
    el(
      'div',
      'hint',
      ctx.state.dataError ||
        ctx.tr('Проверьте соединение и повторите.', 'Check your connection and try again.')
    )
  );
  const retryBtn = button(ctx.tr('Повторить', 'Retry'), 'btn-ceramic sm', 'tradeMarketsRetryBtn');
  retryBtn.addEventListener('click', () => {
    if (typeof ctx.onRetryMarkets === 'function') ctx.onRetryMarkets();
    else ctx.rerender();
  });
  box.append(retryBtn);
  return box;
}

function buildMarketPlaceholder(ctx: TradeViewContext, loadingText: string): HTMLElement {
  const markets = typeof ctx.sortedMarkets === 'function' ? ctx.sortedMarkets() : [];
  if (markets.length === 0 && ctx.state.dataError) {
    return buildMarketsLoadError(ctx);
  }
  return el('div', 'empty-state', loadingText);
}

function buildPendingTradeBanner(ctx: TradeViewContext, pending: PendingTradeTx): HTMLElement {
  const banner = el('div', 'pending-tx-banner');
  banner.id = 'pendingTradeTxBanner';
  banner.setAttribute('role', 'status');
  const head = el('div', 'pending-tx-banner-head');
  head.append(
    el(
      'strong',
      'pending-tx-banner-title',
      ctx.tr(
        'Транзакция отправлена · Подтверждается в TON…',
        'Transaction sent · Confirming on TON…'
      )
    )
  );
  const dismissBtn = button('', 'pending-tx-banner-dismiss', 'btnDismissPendingTradeTx');
  dismissBtn.append(buildCloseSvg());
  dismissBtn.setAttribute('aria-label', ctx.tr('Скрыть уведомление', 'Dismiss notification'));
  dismissBtn.addEventListener('click', () => {
    ctx.state.pendingTradeTx = null;
    if (typeof ctx.onDismissPendingTradeTx === 'function') ctx.onDismissPendingTradeTx();
    ctx.rerender();
  });
  head.append(dismissBtn);
  banner.append(head);
  const meta = el('div', 'pending-tx-banner-meta');
  const actionLabel =
    typeof ctx.actionDisplayLabel === 'function'
      ? ctx.actionDisplayLabel(pending.action)
      : pending.action;
  const amountLabel = (pending.amountLabel || '').trim();
  meta.append(
    el(
      'span',
      'pending-tx-banner-detail',
      amountLabel ? `${actionLabel} · ${amountLabel}` : actionLabel
    )
  );
  if (pending.explorerUrl) {
    const explorerLink = el(
      'a',
      'pending-tx-banner-link',
      ctx.tr('Открыть в Tonviewer', 'View on Tonviewer')
    );
    explorerLink.append(buildArrowSvg('up-right'));
    explorerLink.href = pending.explorerUrl;
    explorerLink.target = '_blank';
    explorerLink.rel = 'noopener noreferrer';
    meta.append(explorerLink);
  }
  banner.append(meta);
  return banner;
}

export function buildTerminalBuilderCard(ctx: TradeViewContext): HTMLElement {
  const card = el('article', 'glass-card order-ticket-card');
  card.id = 'terminal-builder';
  const devMode = tradeDevModeAvailable(ctx);

  const market = ctx.currentMarket();
  if (!market) {
    card.append(buildMarketPlaceholder(ctx, ctx.t('modal_no_market')));
    return card;
  }

  const controlsSection = el('div', 'stack');
  const addActionBtn = (parent: HTMLElement, action: TxAction, label?: string): void => {
    const actionBtn = button(
      label ?? ctx.actionDisplayLabel(action),
      `action-tab${ctx.state.action === action ? ' active' : ''}`,
      `modal-action-${action}`
    );
    actionBtn.dataset.action = action;
    actionBtn.addEventListener('click', () => {
      ctx.state.pendingTradeTx = null;
      ctx.onActionSelect(action);
    });
    parent.append(actionBtn);
  };
  const primaryTabs = el('div', 'action-tabs order-main-tabs');
  addActionBtn(primaryTabs, 'supply', ctx.tr('Внести', 'Supply'));
  addActionBtn(primaryTabs, 'deposit_col', ctx.tr('Залог', 'Collateral'));
  addActionBtn(primaryTabs, 'borrow', ctx.tr('Занять', 'Borrow'));
  controlsSection.append(primaryTabs);
  const isPrimaryAction =
    ctx.state.action === 'supply' ||
    ctx.state.action === 'borrow' ||
    ctx.state.action === 'deposit_col';
  const showSecondaryActionLabel = !isPrimaryAction && !ctx.state.terminalMoreOpen;
  const moreToggle = button(
    showSecondaryActionLabel
      ? ctx.actionDisplayLabel(ctx.state.action)
      : ctx.t('modal_more_actions'),
    `action-more-toggle btn ghost sm${ctx.state.terminalMoreOpen || showSecondaryActionLabel ? ' active' : ''}`,
    'btn-terminal-more-actions'
  );
  moreToggle.setAttribute('aria-expanded', ctx.state.terminalMoreOpen ? 'true' : 'false');
  moreToggle.append(buildChevronSvg('ink-chevron'));
  moreToggle.addEventListener('click', (event) => {
    event.stopPropagation();
    ctx.onMoreToggle();
  });
  const tabsRow = el('div', 'modal-tabs-row');
  tabsRow.append(primaryTabs, moreToggle);
  controlsSection.append(tabsRow);
  if (ctx.state.terminalMoreOpen) {
    const secondaryActions = getVisibleSecondaryActions(ctx, market).filter(
      (action) => action !== 'deposit_col' && action !== 'supply' && action !== 'borrow'
    );
    const secondaryGrid = el('div', 'secondary-actions');
    for (const action of secondaryActions) addActionBtn(secondaryGrid, action);
    controlsSection.append(secondaryGrid);
  }

  const form = el('div', 'stack');
  const symbol = actionSymbol(ctx, market);
  const isClaim = ctx.state.action === 'claim_refund';
  const balanceRow = el('div', 'ticket-balance-row');
  balanceRow.id = 'ticketBalanceRow';
  fillTicketBalanceRow(ctx, market, balanceRow);
  form.append(balanceRow);
  const amountWrap = el('div', 'amount-wrap has-unit');
  const amountInput = textInput(
    'amount-input',
    ctx.state.amountInput,
    isClaim ? ctx.tr('Сумма не требуется', 'No amount needed') : `0 ${symbol}`,
    'field-input mono'
  );
  amountInput.inputMode = 'decimal';
  amountInput.autocomplete = 'off';
  if (isClaim) amountInput.disabled = true;
  amountInput.addEventListener('input', () => {
    const sanitized = sanitizeAmountInput(amountInput.value);
    ctx.state.pendingTradeTx = null;
    ctx.state.amountInput = sanitized;
    if (amountInput.value !== sanitized) amountInput.value = sanitized;
    ctx.invalidateDraft();
  });
  const amountUnit = el('span', 'amount-unit', symbol);
  amountWrap.append(amountInput, amountUnit);
  const presetStrip = el('div', 'pct-presets');
  const pctDefs: Array<[number, string]> = [
    [25, '25%'],
    [50, '50%'],
    [75, '75%'],
    [100, 'MAX'],
  ];
  for (const [pct, label] of pctDefs) {
    const presetBtn = button(
      label,
      'pct-preset-btn',
      pct === 100 ? 'modalMaxBtn' : `order-pct-${pct}`
    );
    const presetValue = ctx.presetAmountFor(market, pct);
    presetBtn.disabled = isClaim || ctx.state.busy !== null || !presetValue;
    presetBtn.setAttribute('aria-pressed', 'false');
    presetBtn.addEventListener('click', () => {
      const next = pct === 100 ? ctx.modalMaxAmount(market) : ctx.presetAmountFor(market, pct);
      if (!next) return;
      ctx.state.pendingTradeTx = null;
      ctx.state.amountInput = next;
      amountInput.value = next;
      ctx.invalidateDraft();
    });
    presetStrip.append(presetBtn);
  }
  const amountField = field(
    `${ctx.t('modal_amount')} (${symbol})`,
    amountWrap,
    ctx.state.action === 'wton_wrap'
      ? ctx.t('modal_hint_wrap')
      : isShareAction(ctx.state.action)
        ? ctx.t('modal_hint_share')
        : undefined
  );
  amountField.append(presetStrip);
  form.append(amountField);
  if (canUseOneClickWtonWrap(market.marketId, ctx.state.action)) {
    const wrapCaption = el(
      'div',
      'hint order-wrap-caption',
      ctx.tr(
        'Автообёртка нативного GRAM → wTON за 1 транзакцию',
        'Auto-wraps native GRAM → wTON in 1 transaction'
      )
    );
    wrapCaption.id = 'orderOneClickWrapCaption';
    form.append(wrapCaption);
  }

  if (ctx.state.action === 'emergency_exit') {
    const exitSelect = selectInput(
      'exit-asset-select',
      [
        {
          value: 'col',
          label: `${ctx.tr('Обеспечение', 'Collateral')} (${displayTokenSymbol(market.colSymbol)})`,
        },
        {
          value: 'sup',
          label: `${ctx.tr('Поставка', 'Supply')} (${displayTokenSymbol(market.loanSymbol)})`,
        },
      ],
      ctx.state.exitIsCol ? 'col' : 'sup'
    );
    exitSelect.addEventListener('change', () => {
      ctx.state.pendingTradeTx = null;
      ctx.state.exitIsCol = exitSelect.value !== 'sup';
      ctx.state.built = null;
      ctx.state.buildError = null;
      ctx.state.signError = null;
      ctx.rerender();
    });
    form.append(field(ctx.t('modal_exit_asset'), exitSelect, undefined, true));
  }
  if (ctx.state.action === 'claim_refund') {
    const claimSelect = selectInput(
      'claim-asset-select',
      [
        {
          value: 'col',
          label: `${ctx.tr('Возврат обеспечения', 'Collateral refund')} (${displayTokenSymbol(market.colSymbol)})`,
        },
        {
          value: 'loan',
          label: `${ctx.tr('Возврат займа', 'Loan refund')} (${displayTokenSymbol(market.loanSymbol)})`,
        },
      ],
      ctx.state.claimIsCol ? 'col' : 'loan'
    );
    claimSelect.addEventListener('change', () => {
      ctx.state.pendingTradeTx = null;
      ctx.state.claimIsCol = claimSelect.value !== 'loan';
      ctx.state.built = null;
      ctx.state.buildError = null;
      ctx.state.signError = null;
      ctx.rerender();
    });
    form.append(field(ctx.tr('Актив возврата', 'Refund asset'), claimSelect, undefined, true));
  }
  if (ctx.state.action === 'wton_wrap') {
    const oneClickWrap = el('label', 'checkbox-row');
    const oneClickBox = el('input');
    oneClickBox.type = 'checkbox';
    oneClickBox.id = 'oneclick-deposit-col';
    oneClickBox.checked = ctx.state.oneClickDepositCol;
    oneClickBox.addEventListener('change', () => {
      ctx.state.oneClickDepositCol = oneClickBox.checked;
      ctx.invalidateDraft();
    });
    oneClickWrap.append(oneClickBox, el('span', 'small muted', ctx.t('modal_oneclick')));
    form.append(oneClickWrap);
  }
  controlsSection.append(form);

  const previewGrid = el('div', 'preview-grid');
  previewGrid.id = 'trade-preview';
  fillTradePreview(ctx, previewGrid, market);
  controlsSection.append(previewGrid);
  const liqPriceRow = el('div', 'liq-price-row');
  liqPriceRow.id = 'orderLiqPriceRow';
  fillOrderLiqPriceRow(ctx, market, liqPriceRow);
  controlsSection.append(liqPriceRow);
  const guardInfo = evaluateUnsafeActionGuard(ctx, market);
  const unsafeRow = el('div', 'status-line error order-unsafe-guard');
  unsafeRow.id = 'orderUnsafeGuard';
  unsafeRow.hidden = guardInfo === null;
  if (guardInfo) {
    unsafeRow.append(el('span', undefined, guardInfo.message));
    const addCollateralBtn = button(
      guardInfo.buttonLabel,
      'btn-glass sm',
      'orderAddCollateralBtn'
    );
    addCollateralBtn.append(buildArrowSvg('right'));
    addCollateralBtn.addEventListener('click', () => {
      ctx.state.pendingTradeTx = null;
      ctx.onActionSelect('deposit_col');
    });
    unsafeRow.append(addCollateralBtn);
  }
  controlsSection.append(unsafeRow);
  const pendingTx = ctx.state.pendingTradeTx;
  if (pendingTx && pendingTx.marketId === market.marketId) {
    controlsSection.append(buildPendingTradeBanner(ctx, pendingTx));
  }
  card.append(controlsSection);

  const primaryCta = button(ctx.primaryActionLabel(market), 'btn-ceramic tx-primary-cta', 'orderPrimaryCta');
  primaryCta.disabled = isOrderPrimaryDisabled(ctx, market, guardInfo);
  primaryCta.addEventListener('click', () => ctx.onPrimaryAction());
  const actions = el('div', 'form-actions terminal-actions');
  actions.append(primaryCta);
  card.append(actions);

  const receipt = buildTxReceiptCard(ctx, market);
  if (receipt && !ctx.state.inlinePqPrompt) card.append(receipt);

  if (ctx.state.buildError) {
    card.append(statusLine(humanizePreSignError(ctx, ctx.state.buildError), 'error'));
  }
  if (ctx.state.signError) {
    card.append(statusLine(humanizePreSignError(ctx, ctx.state.signError), 'error'));
  }
  if (ctx.state.inlinePqPrompt && !ctx.state.unlockedKeystore) {
    card.append(buildInlinePqPrompt(ctx));
  }
  const posInitGate = evaluatePosInitRequirement(ctx, market);
  let renderedPosInitPrompt: HTMLElement | null = null;
  if (guardInfo === null && posInitGate.required) {
    const posInitPrompt = buildPosInitPrompt(ctx, market);
    if (posInitPrompt) {
      if (posInitGate.needsDepositFirst) {
        let posInitActions =
          typeof posInitPrompt.querySelector === 'function'
            ? (posInitPrompt.querySelector('.pos-init-actions') as HTMLElement | null)
            : null;
        if (!posInitActions) {
          posInitActions = el('div', 'pos-init-actions');
          posInitPrompt.append(posInitActions);
        }
        const quickSwitchTarget: TxAction =
          ctx.state.action === 'withdraw_sup' ? 'supply' : 'deposit_col';
        const quickSwitchBtn = button(
          quickSwitchTarget === 'supply'
            ? ctx.tr('Внести →', 'Supply →')
            : ctx.tr('Добавить залог →', 'Add collateral →'),
          'btn ghost sm pos-init-quick-switch',
          'btn-pos-init-quick-switch'
        );
        quickSwitchBtn.addEventListener('click', () => {
          ctx.state.pendingTradeTx = null;
          ctx.onActionSelect(quickSwitchTarget);
        });
        posInitActions.append(quickSwitchBtn);
      }
      card.append(posInitPrompt);
      renderedPosInitPrompt = posInitPrompt;
    }
  }
  const hasBlockingPrompt = Boolean(guardInfo || renderedPosInitPrompt);

  const inlineStatus = el(
    'div',
    `status-line order-inline-status${ctx.state.built && !ctx.state.busy ? ' ok' : ''}`
  );
  inlineStatus.id = 'orderStatusLine';
  if (ctx.state.busy) {
    inlineStatus.append(el('span', undefined, ctx.state.busy));
    const showCancelWalletBtn =
      typeof ctx.hasPendingWalletTx === 'function'
        ? ctx.hasPendingWalletTx()
        : Boolean(
            ctx.cancelPendingWalletTx &&
              /wallet|кошел|activat|активац|send|отправ/i.test(ctx.state.busy ?? '')
          );
    if (showCancelWalletBtn && typeof ctx.cancelPendingWalletTx === 'function') {
      const cancelBtn = button(
        ctx.tr('Отмена', 'Cancel'),
        'text-toggle order-inline-cancel',
        'btn-order-cancel-wallet'
      );
      cancelBtn.addEventListener('click', () => ctx.cancelPendingWalletTx?.());
      inlineStatus.append(document.createTextNode(' '), cancelBtn);
    }
  } else if (ctx.state.built) {
    const builtLabel = `${ctx.actionDisplayLabel(ctx.state.built.action)} · ${ctx.tr('Рынок', 'Market')} #${
      ctx.state.built.marketId
    } · ${
      ctx.state.localTestApplied
        ? ctx.tr('применено локально', 'applied locally')
        : ctx.state.lastTxSent
          ? ctx.tr('отправлено', 'sent')
          : ctx.state.built.signed
            ? ctx.tr('подписано', 'signed')
            : ctx.tr('готово', 'ready')
    }`;
    inlineStatus.append(el('span', undefined, builtLabel));
    const historyBtn = button(ctx.tr('История TX', 'Tx history'), 'text-toggle', 'btn-open-tx-history');
    historyBtn.append(buildArrowSvg('right'));
    historyBtn.addEventListener('click', () => ctx.onTxHistoryLink());
    inlineStatus.append(document.createTextNode(' '), historyBtn);
  } else if (ctx.state.buildError || ctx.state.signError) {
    inlineStatus.textContent = ctx.tr('Исправьте ошибку и повторите.', 'Fix the error and try again.');
  } else if (hasBlockingPrompt) {
    inlineStatus.hidden = true;
    inlineStatus.textContent = '';
  } else {
    const idle = resolveIdleOrderStatusMessage(ctx);
    inlineStatus.hidden = idle.hidden;
    inlineStatus.textContent = idle.text;
  }
  card.append(inlineStatus);

  const toggles = el('div', 'row wrap');
  const panelToggle = (key: string, labelKey: string, id: string): HTMLButtonElement => {
    const open = ctx.state.openPanels.has(key);
    const btn = button(`${open ? '−' : '+'} ${ctx.t(labelKey)}`, `text-toggle${open ? ' active' : ''}`, id);
    btn.setAttribute('aria-expanded', open ? 'true' : 'false');
    btn.addEventListener('click', () => ctx.onPanelToggle(key));
    return btn;
  };
  if (devMode) {
    toggles.append(panelToggle('advanced', 'panel_advanced', 'toggle-advanced-panel'));
  }
  if (ctx.state.built !== null) {
    const resetBtn = button(ctx.t('modal_reset'), 'btn ghost sm', 'btn-reset-draft');
    resetBtn.disabled = ctx.state.busy !== null;
    resetBtn.addEventListener('click', () => ctx.onResetDraft());
    toggles.append(resetBtn);
  }
  if (toggles.childElementCount > 0) card.append(toggles);

  if (devMode && ctx.state.openPanels.has('advanced')) {
    const panel = el('div', 'trade-subpanel stack');
    const credRow = el(
      'div',
      'status-line',
      `${ctx.state.unlockedKeystore ? ctx.t('modal_unlocked') : ctx.t('modal_locked')} · ${ctx.t(
        'wasm_label'
      )}: ${localizedWasmStatus(ctx.state.lang, ctx.state.wasmStatus)}`
    );
    const guardUsed =
      ctx.state.action === 'borrow' || isShareAction(ctx.state.action);
    const guardLabel =
      ctx.state.action === 'borrow'
        ? ctx.t('modal_guard_borrow')
        : isShareAction(ctx.state.action)
          ? ctx.t('modal_guard_share')
          : ctx.t('modal_guard_unused');
    const guardInput = textInput('guard-input', ctx.state.guardInput, '0', 'field-input mono');
    guardInput.inputMode = 'decimal';
    guardInput.autocomplete = 'off';
    guardInput.addEventListener('input', () => {
      const sanitized = sanitizeAmountInput(guardInput.value);
      ctx.state.guardInput = sanitized;
      if (guardInput.value !== sanitized) guardInput.value = sanitized;
      ctx.invalidateDraft();
    });
    const advGrid = el('div', 'form-grid');
    const recipientInput = textInput(
      'recipient-address-input',
      ctx.state.recipientInput,
      ctx.tr(
        'Необязательный адрес получателя / onBehalf в Basechain',
        'Optional distinct recipient / onBehalf Basechain address'
      ),
      'field-input mono'
    );
    recipientInput.autocomplete = 'off';
    recipientInput.addEventListener('input', () => {
      ctx.state.recipientInput = recipientInput.value;
      ctx.state.migrationStep1 = null;
      ctx.state.migrationStep2 = null;
      ctx.state.migrationStep1Sent = false;
      ctx.state.migrationStep2Sent = false;
      ctx.state.migrationError = null;
      ctx.invalidateDraft();
    });
    const defaultPool =
      ctx.resolveSelectedPoolAddress(market.marketId) ??
      (ctx.state.mode === 'demo' ? safeDefaultPoolAddressRaw(market.marketId) : '');
    const poolInput = textInput(
      'pool-address-input',
      ctx.state.poolAddressInput,
      defaultPool ||
        ctx.tr(
          'Активный адрес IsolatedPool (из ProtocolRegistry)',
          'Active IsolatedPool address (from ProtocolRegistry)'
        ),
      'field-input mono'
    );
    poolInput.autocomplete = 'off';
    poolInput.addEventListener('input', () => {
      ctx.state.poolAddressInput = poolInput.value;
      ctx.invalidateDraft();
    });
    const defaultPos =
      ctx.resolveActivePositionRecord(market.marketId)?.positionAddress ??
      (ctx.state.mode === 'demo' ? safeDefaultUserPositionAddressRaw(market.marketId) : '');
    const posPlaceholder =
      defaultPos ||
      (devMode
        ? ctx.tr(
            'Определяется автоматически из /api/v1/positions/:owner',
            'Auto-resolved from /api/v1/positions/:owner'
          )
        : ctx.tr(
            'Определяется автоматически из индексера',
            'Resolved automatically from indexer'
          ));
    const posInput = textInput(
      'userpos-address-input',
      ctx.state.userPositionAddressInput,
      posPlaceholder,
      'field-input mono'
    );
    posInput.autocomplete = 'off';
    posInput.addEventListener('input', () => {
      ctx.state.userPositionAddressInput = posInput.value;
      ctx.invalidateDraft();
    });
    const userJettonInput = textInput(
      'user-jetton-wallet-input',
      ctx.state.userJettonWalletAddressInput,
      ctx.tr(
        'Необязательный явный адрес jetton-кошелька пользователя',
        'Optional explicit user jetton wallet address override'
      ),
      'field-input mono'
    );
    userJettonInput.autocomplete = 'off';
    userJettonInput.addEventListener('input', () => {
      ctx.state.userJettonWalletAddressInput = userJettonInput.value;
      ctx.invalidateDraft();
    });
    const wtonMasterInputEl = textInput(
      'wton-master-input',
      ctx.state.wtonMasterInput,
      ctx.state.registry?.wtonMasterAddr ||
        ctx.tr('Адрес мастера wTON (ProtocolRegistry или явно)', 'wTON master address (ProtocolRegistry or explicit)'),
      'field-input mono'
    );
    wtonMasterInputEl.autocomplete = 'off';
    wtonMasterInputEl.addEventListener('input', () => {
      ctx.state.wtonMasterInput = wtonMasterInputEl.value;
      ctx.invalidateDraft();
    });
    const slotSelect = selectInput(
      'signing-slot-select',
      [0, 1, 2, 3].map((slot) => ({
        value: String(slot),
        label: ctx.tr(
          `Слот ${slot} · след. лист #${ctx.slotLeafNext(slot)}`,
          `Slot ${slot} · next leaf #${ctx.slotLeafNext(slot)}`
        ),
      })),
      String(ctx.state.selectedSlot)
    );
    slotSelect.addEventListener('change', () => {
      const next = Number(slotSelect.value);
      if (Number.isInteger(next) && next >= 0 && next <= 3) ctx.onSelectSlot(next);
    });
    const fields: HTMLElement[] = [];
    if (devMode || guardUsed) {
      fields.push(field(guardLabel, guardInput, undefined, true));
    }
    fields.push(
      field(ctx.t('modal_recipient'), recipientInput, ctx.t('modal_recipient_hint'), true),
      field(
        ctx.t('modal_pool'),
        poolInput,
        devMode ? ctx.t('modal_pool_hint') : undefined,
        true
      ),
      field(
        ctx.t('modal_userpos'),
        posInput,
        devMode ? ctx.t('modal_userpos_hint') : undefined,
        true
      ),
      field(ctx.t('modal_userjetton'), userJettonInput, ctx.t('modal_userjetton_hint'), true),
      field(ctx.t('modal_wton'), wtonMasterInputEl, ctx.t('modal_wton_hint'), true),
      field(ctx.t('modal_slot'), slotSelect, undefined, true)
    );
    advGrid.append(...fields);
    panel.append(credRow, advGrid);
    card.append(panel);
  }
  return card;
}

function isNativeGramMarketSymbol(symbol: string): boolean {
  const normalized = typeof symbol === 'string' ? symbol.trim().toUpperCase() : '';
  return normalized === 'TON' || normalized === 'GRAM';
}

function formatTickerPrice(
  market: MarketTelemetry,
  metrics: MarketMetrics,
  ctx?: TradeViewContext
): string {
  if (ctx) {
    const live = resolveLiveMarketPricesUsd(ctx, market);
    if (!live) return '—';
    const pair = live.loanPriceUsd > 0 ? live.colPriceUsd / live.loanPriceUsd : 0;
    return formatMarketPairPrice(market, pair);
  }
  return formatMarketPairPrice(market, metrics.oraclePairPrice);
}

export function buildExchangeTickerBar(ctx: TradeViewContext, market: MarketTelemetry | null): HTMLElement {
  const bar = el('section', 'glass-card exchange-ticker-bar');
  const markets = ctx.sortedMarkets();

  const dropdownWrap = el('div', 'pair-dropdown-wrap');
  const dropdownBtn = button('', 'pair-dropdown-btn', 'pairDropdownBtn');
  dropdownBtn.setAttribute('aria-haspopup', 'menu');
  dropdownBtn.setAttribute('aria-expanded', ctx.state.pairDropdownOpen ? 'true' : 'false');
  dropdownBtn.setAttribute('aria-controls', 'pairDropdownMenu');
  if (market) {
    dropdownBtn.append(
      buildTokenPairIcon(market.colSymbol, market.loanSymbol),
      el('span', undefined, displayPairLabel(market.colSymbol, market.loanSymbol)),
      buildChevronSvg('pair-dropdown-chevron')
    );
  } else {
    const unavailable = markets.length === 0 && Boolean(ctx.state.dataError);
    dropdownBtn.append(
      el(
        'span',
        undefined,
        unavailable
          ? ctx.tr('Рынки недоступны', 'Markets unavailable')
          : ctx.t('hero_market_loading')
      ),
      buildChevronSvg()
    );
  }
  dropdownBtn.disabled = ctx.state.busy !== null;
  dropdownBtn.addEventListener('click', (event) => {
    event.stopPropagation();
    if (ctx.state.busy !== null) return;
    ctx.onPairDropdownToggle();
  });
  dropdownWrap.append(dropdownBtn);

  if (ctx.state.pairDropdownOpen) {
    const menu = el('div', 'pair-dropdown-menu');
    menu.id = 'pairDropdownMenu';
    menu.setAttribute('role', 'menu');
    if (markets.length === 0) {
      if (ctx.state.dataError) {
        menu.append(buildMarketsLoadError(ctx, 'pair-dropdown-error'));
      } else {
        menu.append(el('div', 'small muted', ctx.t('hero_market_loading')));
      }
    }
    for (const m of markets) {
      const metrics = ctx.currentMetrics(m);
      const active = market !== null && m.marketId === market.marketId;
      const item = button(
        '',
        `pair-dropdown-item${active ? ' active' : ''}`,
        `pair-dropdown-item-${m.marketId}`
      );
      item.setAttribute('role', 'menuitem');
      item.setAttribute('aria-selected', active ? 'true' : 'false');
      const ident = el('span', 'row');
      ident.append(
        buildTokenPairIcon(m.colSymbol, m.loanSymbol),
        el('strong', undefined, displayPairLabel(m.colSymbol, m.loanSymbol))
      );
      const info = el('span', 'row mono small');
      info.append(
        el('span', undefined, formatTickerPrice(m, metrics, ctx)),
        el('span', 'muted', formatFinitePercent(metrics.supplyAprPct)),
        el('span', 'muted', ctx.state.livePrices || ctx.state.mode === 'demo' ? formatUsd(metrics.tvlUsd) : '—')
      );
      item.append(ident, info);
      item.addEventListener('click', () => {
        if (ctx.state.busy !== null) return;
        ctx.state.pendingTradeTx = null;
        ctx.onOpenTrade(m.marketId);
      });
      menu.append(item);
    }
    dropdownWrap.append(menu);
  }
  bar.append(dropdownWrap);
  if (markets.length === 0 && ctx.state.dataError) {
    bar.append(buildMarketsLoadError(ctx, 'ticker-error-state'));
  }

  if (market) {
    const metrics = ctx.currentMetrics(market);
    const liveReady = ctx.state.livePrices !== null || ctx.state.mode === 'demo';
    const loanDecimals = marketLoanDecimals(market);
    const availableUnits =
      metrics.tvlLoanUnits > metrics.borrowedLoanUnits
        ? metrics.tvlLoanUnits - metrics.borrowedLoanUnits
        : 0n;
    const availableUsd = unitsToNumber(availableUnits, loanDecimals) * metrics.oracleLoanPriceUsd;

    const priceBlock = el('div', 'ticker-price-block');
    priceBlock.append(el('div', 'ticker-price-main', formatTickerPrice(market, metrics, ctx)));
    const diffPct = market24hDiffPct(ctx, market);
    const diffEl = el(
      'div',
      `ticker-price-diff${diffPct !== null ? (diffPct >= 0 ? ' delta-pos' : ' delta-neg') : ''}`,
      diffPct !== null
        ? `${diffPct >= 0 ? '+' : ''}${diffPct.toFixed(2)}% (24h)`
        : '— (24h)'
    );
    priceBlock.append(diffEl);
    bar.append(priceBlock);

    const stats = el('div', 'ticker-stats');
    const addStat = (label: string, value: string): void => {
      const cell = el('div', 'ticker-stat');
      cell.append(el('span', 'ticker-stat-label', label), el('strong', 'ticker-stat-value', value));
      stats.append(cell);
    };
    addStat(ctx.tr('Доходность (APR)', 'Supply APR'), formatFinitePercent(metrics.supplyAprPct));
    addStat(ctx.tr('Ставка займа (APR)', 'Borrow APR'), formatFinitePercent(metrics.borrowAprPct));
    addStat(ctx.tr('TVL пула', 'Pool TVL'), liveReady ? formatUsd(metrics.tvlUsd) : '—');
    addStat(
      ctx.tr('Доступно', 'Available'),
      `${formatUnitsCompact(availableUnits, loanDecimals)} ${displayTokenSymbol(market.loanSymbol)} · ${
        liveReady ? formatUsd(availableUsd) : '—'
      }`
    );
    addStat(ctx.tr('Загрузка', 'Utilization'), `${metrics.utilizationPct.toFixed(1)}%`);
    bar.append(stats);

    if (ctx.state.registryConfigured === false) {
      const previewBadge = badge(PREVIEW_BADGE_LABEL, 'neutral');
      previewBadge.classList.add('ticker-preview-badge');
      previewBadge.title = PREVIEW_CAPTION;
      bar.append(previewBadge);
    }

    if (ctx.state.registryConfigured === true && ctx.state.mode !== 'demo') {
      const registryMarket = ctx.state.registry?.markets.find(
        (entry) => entry.marketId === market.marketId
      );
      const poolUrl = tonExplorerAddressUrl(
        registryMarket?.activePoolAddr,
        explorerNetworkForMode(ctx.state.mode)
      );
      if (poolUrl && registryMarket) {
        const contractLink = el('a', 'ticker-contract-link', 'Active pool contract');
        contractLink.append(buildArrowSvg('up-right'));
        contractLink.href = poolUrl;
        contractLink.target = '_blank';
        contractLink.rel = 'noopener noreferrer';
        contractLink.title = registryMarket.activePoolAddr;
        bar.append(contractLink);
      }
    }
  }
  return bar;
}

const QUICK_CHART_TIMEFRAMES: ReadonlyArray<{
  tf: LineChartTimeframe;
  labelRu: string;
  labelEn: string;
}> = [
  { tf: '24h', labelRu: '24Ч', labelEn: '24H' },
  { tf: '7d', labelRu: '7Д', labelEn: '7D' },
  { tf: '30d', labelRu: '1М', labelEn: '1M' },
];

const CHART_TF_GROUPS: ReadonlyArray<{
  titleRu: string;
  titleEn: string;
  items: ReadonlyArray<{ tf: LineChartTimeframe; labelRu: string; labelEn: string }>;
}> = [
  {
    titleRu: 'ЧАСЫ',
    titleEn: 'HOURS',
    items: [
      { tf: '1h', labelRu: '1Ч', labelEn: '1H' },
      { tf: '4h', labelRu: '4Ч', labelEn: '4H' },
      { tf: '24h', labelRu: '24Ч', labelEn: '24H' },
    ],
  },
  {
    titleRu: 'ДНИ И МЕСЯЦЫ',
    titleEn: 'DAYS & MONTHS',
    items: [
      { tf: '7d', labelRu: '7Д', labelEn: '7D' },
      { tf: '30d', labelRu: '1М', labelEn: '1M' },
      { tf: '90d', labelRu: '3М', labelEn: '3M' },
      { tf: '1y', labelRu: '1Г', labelEn: '1Y' },
    ],
  },
];

function timeframeDisplayLabel(ctx: TradeViewContext, tf: LineChartTimeframe): string {
  const ru = ctx.state.lang === 'ru';
  for (const group of CHART_TF_GROUPS) {
    const found = group.items.find((item) => item.tf === tf);
    if (found) return ru ? found.labelRu : found.labelEn;
  }
  return tf;
}

function lineStyleDisplayLabel(ctx: TradeViewContext, style: PoolChartLineStyle): string {
  if (style === 'line') return ctx.tr('Линия', 'Line');
  if (style === 'step') return ctx.tr('Ступ.', 'Step');
  if (style === 'candles') return ctx.tr('Свечи', 'Candles');
  if (style === 'hollow') return ctx.tr('Полые', 'Hollow');
  if (style === 'bars') return ctx.tr('Бары', 'Bars');
  return ctx.tr('Область', 'Area');
}

function isQuickChartTimeframe(tf: LineChartTimeframe): boolean {
  return QUICK_CHART_TIMEFRAMES.some((item) => item.tf === tf);
}

export function buildExchangeChartCard(ctx: TradeViewContext, market: MarketTelemetry | null): HTMLElement {
  const card = el('article', 'glass-card exchange-chart-card');
  const head = el('div', 'chart-card-head');

  const metricTabs = el('div', 'chart-metric-tabs');
  const demoMode = ctx.state.mode === 'demo';
  const metricDefs: Array<[TradeChartMode, string, string]> = [
    ['price', ctx.tr('Цена', 'Price'), 'chart-metric-price'],
    ['tvl', ctx.tr('Депозиты (TVL)', 'Deposits (TVL)'), 'chart-metric-tvl'],
    ['apy', ctx.tr('Доходность', 'Yield'), 'chart-metric-apy'],
    ['irm', ctx.tr('Кривая ставок', 'Rate curve'), 'chart-metric-irm'],
  ];
  for (const [metricKey, label, id] of metricDefs) {
    const active = ctx.state.chartMetric === metricKey;
    const btn = button(label, `chart-metric-tab${active ? ' active' : ''}`, id);
    btn.setAttribute('aria-pressed', active ? 'true' : 'false');
    btn.addEventListener('click', (event) => {
      event.stopPropagation();
      if (ctx.state.chartMetric === metricKey) return;
      ctx.onChartModeSelect(metricKey);
    });
    metricTabs.append(btn);
  }
  if (demoMode && (ctx.state.chartMetric === 'tvl' || ctx.state.chartMetric === 'apy')) {
    metricTabs.append(el('span', 'chart-demo-model-tag', ctx.tr('Демо-модель', 'Demo model')));
  }
  head.append(metricTabs);

  if (ctx.state.chartMetric !== 'irm') {
    const controls = el('div', 'chart-controls-right');
    const tfPills = el('div', 'chart-tf-pills');
    for (const item of QUICK_CHART_TIMEFRAMES) {
      const tfKey = item.tf;
      const label = ctx.state.lang === 'ru' ? item.labelRu : item.labelEn;
      const active = ctx.state.chartTimeframe === tfKey;
      const btn = button(
        label,
        `chart-tf-pill${active ? ' active' : ''}`,
        `chart-tf-${tfKey}`
      );
      btn.setAttribute('aria-pressed', active ? 'true' : 'false');
      btn.addEventListener('click', (event) => {
        event.stopPropagation();
        if (ctx.state.chartTimeframe === tfKey) return;
        ctx.onTimeframeSelect(tfKey);
      });
      tfPills.append(btn);
    }
    controls.append(tfPills);

    const openPopover = ctx.state.chartOpenPopover;

    const tfWrap = el('div', 'chart-dropdown-wrap');
    const tfOther = !isQuickChartTimeframe(ctx.state.chartTimeframe);
    const tfBtn = button(
      tfOther ? timeframeDisplayLabel(ctx, ctx.state.chartTimeframe) : '',
      `chart-icon-btn chart-tf-more-btn${tfOther ? ' active' : ''}`,
      'chartTimeframeDropdownBtn'
    );
    tfBtn.append(buildChevronSvg('ink-chevron'));
    tfBtn.setAttribute('aria-haspopup', 'menu');
    tfBtn.setAttribute('aria-expanded', openPopover === 'tf' ? 'true' : 'false');
    tfBtn.setAttribute('aria-label', ctx.tr('Все таймфреймы', 'All timeframes'));
    tfBtn.addEventListener('click', (event) => {
      event.stopPropagation();
      ctx.onChartPopoverToggle('tf');
    });
    tfWrap.append(tfBtn);
    if (openPopover === 'tf') {
      const menu = el('div', 'chart-popover-menu');
      menu.id = 'chartTimeframeMenu';
      menu.setAttribute('role', 'menu');
      CHART_TF_GROUPS.forEach((group, groupIndex) => {
        if (groupIndex > 0) menu.append(el('div', 'chart-tf-divider'));
        menu.append(el('div', 'chart-tf-group-title', ctx.tr(group.titleRu, group.titleEn)));
        for (const item of group.items) {
          const active = ctx.state.chartTimeframe === item.tf;
          const label = ctx.state.lang === 'ru' ? item.labelRu : item.labelEn;
          const opt = button(
            label,
            `chart-tf-opt${active ? ' active' : ''}`,
            `chart-tf-opt-${item.tf}`
          );
          opt.setAttribute('role', 'menuitemradio');
          opt.setAttribute('aria-checked', active ? 'true' : 'false');
          opt.addEventListener('click', (event) => {
            event.stopPropagation();
            ctx.onTimeframeSelect(item.tf);
          });
          menu.append(opt);
        }
      });
      tfWrap.append(menu);
    }
    controls.append(tfWrap);

    const styleWrap = el('div', 'chart-dropdown-wrap');
    const styleBtn = button(
      lineStyleDisplayLabel(ctx, ctx.state.chartLineStyle),
      `chart-icon-btn${openPopover === 'style' ? ' active' : ''}`,
      'chartStyleBtn'
    );
    styleBtn.append(buildChevronSvg('ink-chevron'));
    styleBtn.setAttribute('aria-haspopup', 'menu');
    styleBtn.setAttribute('aria-expanded', openPopover === 'style' ? 'true' : 'false');
    styleBtn.setAttribute('aria-label', ctx.tr('Стиль графика', 'Chart style'));
    styleBtn.addEventListener('click', (event) => {
      event.stopPropagation();
      ctx.onChartPopoverToggle('style');
    });
    styleWrap.append(styleBtn);
    if (openPopover === 'style') {
      const menu = el('div', 'chart-popover-menu align-left');
      menu.id = 'chartStyleMenu';
      menu.setAttribute('role', 'menu');
      const styleOptions: Array<[PoolChartLineStyle, string]> = [
        ['area', ctx.tr('Область', 'Area')],
        ['line', ctx.tr('Линия', 'Line')],
        ['step', ctx.tr('Ступ.', 'Step')],
        ['candles', ctx.tr('Свечи', 'Candles')],
        ['hollow', ctx.tr('Полые', 'Hollow')],
        ['bars', ctx.tr('Бары', 'Bars')],
      ];
      for (const [style, label] of styleOptions) {
        const active = ctx.state.chartLineStyle === style;
        const opt = button(
          label,
          `chart-tf-opt${active ? ' active' : ''}`,
          `chart-style-opt-${style}`
        );
        opt.setAttribute('role', 'menuitemradio');
        opt.setAttribute('aria-checked', active ? 'true' : 'false');
        opt.addEventListener('click', (event) => {
          event.stopPropagation();
          ctx.onChartLineStyleSelect(style);
        });
        menu.append(opt);
      }
      styleWrap.append(menu);
    }
    controls.append(styleWrap);

    const addToggleRow = (
      menu: HTMLElement,
      label: string,
      on: boolean,
      key: ChartOptionKey,
      id: string
    ): void => {
      const row = button('', `chart-toggle-row${on ? ' active' : ''}`, id);
      row.setAttribute('role', 'switch');
      row.setAttribute('aria-checked', on ? 'true' : 'false');
      row.setAttribute('aria-pressed', on ? 'true' : 'false');
      row.append(
        el('span', undefined, label),
        el('span', `chart-toggle-state${on ? ' on' : ''}`, on ? ctx.tr('Вкл', 'On') : ctx.tr('Выкл', 'Off'))
      );
      row.addEventListener('click', (event) => {
        event.stopPropagation();
        ctx.onChartOptionToggle(key);
      });
      menu.append(row);
    };

    const fxWrap = el('div', 'chart-dropdown-wrap');
    const fxActive = ctx.state.chartShowMa7 || ctx.state.chartShowEma20;
    const fxBtn = button(
      'fx',
      `chart-icon-btn${openPopover === 'fx' || fxActive ? ' active' : ''}`,
      'chartFxBtn'
    );
    fxBtn.setAttribute('aria-haspopup', 'menu');
    fxBtn.setAttribute('aria-expanded', openPopover === 'fx' ? 'true' : 'false');
    fxBtn.setAttribute('aria-label', ctx.tr('Индикаторы', 'Indicators'));
    fxBtn.addEventListener('click', (event) => {
      event.stopPropagation();
      ctx.onChartPopoverToggle('fx');
    });
    fxWrap.append(fxBtn);
    if (openPopover === 'fx') {
      const menu = el('div', 'chart-popover-menu align-left');
      menu.id = 'chartFxMenu';
      menu.setAttribute('role', 'menu');
      addToggleRow(menu, 'MA-7', ctx.state.chartShowMa7, 'showMa7', 'chart-toggle-ma7');
      addToggleRow(menu, 'EMA-20', ctx.state.chartShowEma20, 'showEma20', 'chart-toggle-ema20');
      fxWrap.append(menu);
    }
    controls.append(fxWrap);

    const gearWrap = el('div', 'chart-dropdown-wrap');
    const gearActive =
      ctx.state.chartLogScale ||
      (ctx.state.chartMetric !== 'price' && !ctx.state.chartShowVolume) ||
      !ctx.state.chartShowGrid ||
      !ctx.state.chartShowLastLine;
    const gearBtn = button(
      '',
      `chart-icon-btn${openPopover === 'gear' || gearActive ? ' active' : ''}`,
      'chartGearBtn'
    );
    gearBtn.append(buildSettingsGearSvg('ink-gear'));
    gearBtn.setAttribute('aria-haspopup', 'menu');
    gearBtn.setAttribute('aria-expanded', openPopover === 'gear' ? 'true' : 'false');
    gearBtn.setAttribute('aria-label', ctx.tr('Настройки графика', 'Chart settings'));
    gearBtn.addEventListener('click', (event) => {
      event.stopPropagation();
      ctx.onChartPopoverToggle('gear');
    });
    gearWrap.append(gearBtn);
    if (openPopover === 'gear') {
      const menu = el('div', 'chart-popover-menu');
      menu.id = 'chartGearMenu';
      menu.setAttribute('role', 'menu');
      addToggleRow(
        menu,
        ctx.tr('Логарифмическая шкала', 'Logarithmic scale'),
        ctx.state.chartLogScale,
        'logScale',
        'chart-toggle-log'
      );
      if (ctx.state.chartMetric !== 'price') {
        addToggleRow(
          menu,
          ctx.tr('Гистограмма притоков', 'Net flow histogram'),
          ctx.state.chartShowVolume,
          'showVolume',
          'chart-toggle-volume'
        );
      }
      addToggleRow(
        menu,
        ctx.tr('Сетка', 'Grid'),
        ctx.state.chartShowGrid,
        'showGrid',
        'chart-toggle-grid'
      );
      addToggleRow(
        menu,
        ctx.tr('Линия последней цены', 'Last price line'),
        ctx.state.chartShowLastLine,
        'showLastLine',
        'chart-toggle-lastline'
      );
      menu.append(el('div', 'chart-tf-divider'));
      const resetZoomBtn = button(
        ctx.tr('Сбросить масштаб', 'Reset zoom'),
        'chart-reset-btn',
        'chartResetZoomBtn'
      );
      resetZoomBtn.disabled =
        ctx.state.chartViewStart === null && ctx.state.chartViewEnd === null;
      resetZoomBtn.addEventListener('click', (event) => {
        event.stopPropagation();
        ctx.onChartResetView();
      });
      menu.append(resetZoomBtn);
      menu.append(
        el(
          'div',
          'chart-zoom-hint',
          ctx.tr(
            'Колесо — масштаб · перетаскивание — сдвиг · двойной клик — сброс',
            'Wheel to zoom · drag to pan · double-click to reset'
          )
        )
      );
      gearWrap.append(menu);
    }
    controls.append(gearWrap);

    head.append(controls);
  }
  card.append(head);

  if (ctx.state.chartMetric === 'irm') {
    if (!market) {
      card.append(buildMarketPlaceholder(ctx, ctx.t('hero_market_loading')));
      return card;
    }
    const kinkPct = resolveMarketKinkPct(market.marketId, irmRawMetadata(market));
    const wrap = el('div', 'irm-inline-wrap');
    wrap.id = 'irmInlineWrap';
    wrap.append(
      el(
        'div',
        'irm-explain',
        ctx.tr(
          `До ${kinkPct}% ставки стабильны. Выше ${kinkPct}% ставка резко растёт, чтобы в пуле всегда оставались деньги на вывод.`,
          `Below ${kinkPct}% rates stay steady. Above ${kinkPct}% rates climb sharply so depositors can always withdraw.`
        )
      )
    );
    const canvas = el('canvas', 'irm-inline-canvas');
    canvas.id = 'irmCanvas';
    canvas.setAttribute('aria-label', ctx.tr('Кривая ставок IRM math.tolk', 'math.tolk IRM rate curve'));
    wrap.append(canvas);

    const controls = el('div', 'irm-inline-controls');
    const sliderRow = el('div', 'irm-inline-slider-row');
    const sliderLabel = el('span', 'micro-label', `${ctx.t('fig01_util')} `);
    const sliderValue = el('strong', 'mono', `${market.utilizationPct.toFixed(1)}%`);
    sliderValue.id = 'irmInlineUtilVal';
    const slider = el('input', 'aegis-range');
    slider.id = 'irmInlineSlider';
    slider.type = 'range';
    slider.min = '0';
    slider.max = '100';
    slider.step = '1';
    slider.value = String(
      Math.round(
        Math.max(
          0,
          Math.min(
            100,
            ctx.state.irmUtilPct === null ? market.utilizationPct : ctx.state.irmUtilPct
          )
        )
      )
    );
    slider.setAttribute('aria-label', `${ctx.t('fig01_util')} %`);
    slider.addEventListener('input', () => {
      const value = Number(slider.value);
      ctx.state.irmUtilPct = Number.isFinite(value) ? Math.max(0, Math.min(100, value)) : 0;
      redrawInlineIrmChart(ctx);
    });
    sliderRow.append(sliderLabel, slider, sliderValue);

    const readouts = el('div', 'irm-inline-readouts');
    const borrowSpan = el('span');
    borrowSpan.append(document.createTextNode(`${ctx.t('fig01_borrow')} `));
    const borrowValue = el('strong', undefined, '—');
    borrowValue.id = 'irmInlineBorrowVal';
    borrowSpan.append(borrowValue);
    const supplySpan = el('span');
    supplySpan.append(document.createTextNode(`${ctx.t('fig01_supply')} `));
    const supplyValue = el('strong', undefined, '—');
    supplyValue.id = 'irmInlineSupplyVal';
    supplySpan.append(supplyValue);
    readouts.append(borrowSpan, supplySpan);
    controls.append(sliderRow, readouts);
    wrap.append(controls);
    card.append(wrap);
    return card;
  }

  const readout = el('div', 'chart-readout-bar');
  readout.id = 'chartReadoutValues';
  const initialPriceUiState =
    ctx.state.chartMetric === 'price' ? priceHistoryUiState(ctx, market) : 'ready';
  const initialPrimary =
    ctx.state.chartMetric === 'price' && market !== null && initialPriceUiState === 'loading'
      ? ctx.tr('Загрузка реальной истории…', 'Loading price history…')
      : ctx.state.chartMetric === 'price' && market !== null && initialPriceUiState === 'error'
        ? ctx.tr('История временно недоступна', 'Price history temporarily unavailable')
        : '—';
  const primary = el('span', 'chart-readout-primary', initialPrimary);
  primary.id = 'chartPrimaryValue';
  const delta = el('span', 'delta-pos', '—');
  delta.id = 'chartDeltaPill';
  const flow = el('span', undefined, '');
  flow.id = 'chartFlowValue';
  const hoverTime = el('span', 'mono', '');
  hoverTime.id = 'chartHoverTime';
  const liveDot = el('span', 'chart-live-dot');
  liveDot.setAttribute('aria-hidden', 'true');
  const source = el('span', 'chart-source-tag', poolChartSourceText(ctx, market));
  source.id = 'chartSourceTag';
  readout.append(primary, delta, flow, hoverTime, liveDot, source);
  card.append(readout);

  const wrap = el('div', 'pool-chart-wrap');
  wrap.id = 'poolChartWrap';
  const canvas = el('canvas', 'pool-chart-canvas');
  canvas.id = 'poolExchangeCanvas';
  canvas.setAttribute('aria-label', ctx.tr('Интерактивный график пула', 'Interactive pool chart'));
  const overlay = el('div', 'chart-state-overlay');
  overlay.id = 'poolChartStateOverlay';
  overlay.setAttribute('role', 'status');
  overlay.setAttribute('aria-live', 'polite');
  populatePriceHistoryOverlay(overlay, ctx, market);
  wrap.append(canvas, overlay);
  card.append(wrap);
  if (!market) card.append(buildMarketPlaceholder(ctx, ctx.t('hero_market_loading')));

  const TOUCH_PAN_INTENT_PX = 8;
  let dragState: {
    pointerId: number;
    pointerType: string;
    startX: number;
    startY: number;
    start: number;
    end: number;
    active: boolean;
    captured: boolean;
    isZoomed: boolean;
  } | null = null;
  const captureDragPointer = (pointerId: number): void => {
    if (typeof canvas.setPointerCapture === 'function') {
      try {
        canvas.setPointerCapture(pointerId);
      } catch {
        // Pointer capture can be unavailable in synthetic events.
      }
    }
  };
  canvas.addEventListener('pointerdown', (event) => {
    if (event.pointerType === 'mouse' && event.button !== 0) return;
    const length = poolChartLastSeriesLength;
    if (length < 3) return;
    const bounds = chartViewBounds(ctx, length);
    const span = bounds.end - bounds.start;
    const isZoomed = span > 0 && span < length - 1;
    const touchLike = event.pointerType === 'touch' || event.pointerType === 'pen';
    dragState = {
      pointerId: event.pointerId,
      pointerType: event.pointerType || 'mouse',
      startX: event.clientX,
      startY: typeof event.clientY === 'number' ? event.clientY : 0,
      start: bounds.start,
      end: bounds.end,
      active: !touchLike,
      captured: false,
      isZoomed,
    };
    if (touchLike && !isZoomed) {
      const normX = chartPointerNormX(canvas, event.clientX);
      if (normX !== null) {
        ctx.state.chartHoverNormX = normX;
        redrawExchangeChart(ctx);
      }
    }
    if (!touchLike) {
      dragState.captured = true;
      captureDragPointer(event.pointerId);
    }
  });
  canvas.addEventListener(
    'pointermove',
    (event) => {
      const rect = canvas.getBoundingClientRect();
      if (rect.width <= 0) return;
      const isTouchLikeEvent = event.pointerType === 'touch' || event.pointerType === 'pen';
      if (isTouchLikeEvent && !dragState) return;
      if (dragState && event.pointerId === dragState.pointerId) {
        if (!dragState.active) {
          const dx = event.clientX - dragState.startX;
          const dy =
            (typeof event.clientY === 'number' ? event.clientY : 0) - dragState.startY;
          const absDx = Math.abs(dx);
          const absDy = Math.abs(dy);
          if (absDx < TOUCH_PAN_INTENT_PX && absDy < TOUCH_PAN_INTENT_PX) return;
          if (absDy >= absDx) {
            // Vertical motion belongs to page scrolling; abandon chart panning.
            dragState = null;
            ctx.state.chartHoverNormX = null;
            redrawExchangeChart(ctx);
            return;
          }
          dragState.active = true;
          if (!dragState.captured) {
            dragState.captured = true;
            captureDragPointer(event.pointerId);
          }
        }
        if (event.cancelable) event.preventDefault();
        if (dragState.isZoomed) {
          const length = poolChartLastSeriesLength;
          const span = dragState.end - dragState.start;
          const dx = event.clientX - dragState.startX;
          const dxFraction = poolChartLastGeometry
            ? poolChartClientDxToPlotFraction(poolChartLastGeometry, dx, rect.width)
            : dx / rect.width;
          let nextStart: number | null = null;
          const timeBounds = chartSeriesTimeBounds(
            poolChartLastSeries,
            dragState.start,
            dragState.end
          );
          if (timeBounds) {
            const desiredStartSec =
              timeBounds.startSec -
              dxFraction * (timeBounds.endSec - timeBounds.startSec);
            const maxStart = Math.max(0, length - 1 - span);
            let bestStart: number | null = null;
            let bestDist = Infinity;
            for (let s = 0; s <= maxStart; s++) {
              const t = poolChartLastSeries[s]?.timestampSec;
              if (typeof t !== 'number' || !Number.isFinite(t) || t <= 0) continue;
              const dist = Math.abs(t - desiredStartSec);
              if (dist < bestDist) {
                bestDist = dist;
                bestStart = s;
              }
            }
            if (bestStart !== null) nextStart = bestStart;
          }
          if (nextStart === null) {
            const shift = -dxFraction * span;
            nextStart = Math.round(dragState.start + shift);
            nextStart = Math.max(0, Math.min(length - 1 - span, nextStart));
          }
          setChartView(ctx, nextStart, nextStart + span, length);
          ctx.state.chartHoverNormX = null;
          redrawExchangeChart(ctx);
        } else {
          const normX = chartPointerNormX(canvas, event.clientX);
          if (normX !== null) {
            ctx.state.chartHoverNormX = normX;
            redrawExchangeChart(ctx);
          }
        }
        return;
      }
      const normX = chartPointerNormX(canvas, event.clientX);
      if (normX === null) return;
      ctx.state.chartHoverNormX = normX;
      redrawExchangeChart(ctx);
    },
    { passive: false }
  );
  const endDrag = (event: PointerEvent): void => {
    if (!dragState || event.pointerId !== dragState.pointerId) return;
    const captured = dragState.captured;
    const wasTouchLike = dragState.pointerType === 'touch' || dragState.pointerType === 'pen';
    dragState = null;
    if (captured && typeof canvas.releasePointerCapture === 'function') {
      try {
        canvas.releasePointerCapture(event.pointerId);
      } catch {
        // Pointer capture may already be released.
      }
    }
    if (wasTouchLike && ctx.state.chartHoverNormX !== null) {
      ctx.state.chartHoverNormX = null;
      redrawExchangeChart(ctx);
    }
  };
  canvas.addEventListener('pointerup', endDrag);
  canvas.addEventListener('pointercancel', endDrag);
  canvas.addEventListener('pointerleave', () => {
    if (dragState) return;
    if (ctx.state.chartHoverNormX === null) return;
    ctx.state.chartHoverNormX = null;
    redrawExchangeChart(ctx);
  });
  canvas.addEventListener(
    'wheel',
    (event) => {
      if (ctx.state.chartMetric === 'irm') return;
      const rect = canvas.getBoundingClientRect();
      if (rect.width <= 0) return;
      event.preventDefault();
      const normX = chartPointerNormX(canvas, event.clientX);
      if (normX === null) return;
      zoomChartAt(ctx, normX, event.deltaY < 0);
    },
    { passive: false }
  );
  canvas.addEventListener('dblclick', (event) => {
    event.preventDefault();
    ctx.state.chartViewStart = null;
    ctx.state.chartViewEnd = null;
    const resetBtn = document.getElementById('chartResetZoomBtn');
    if (resetBtn instanceof HTMLButtonElement) resetBtn.disabled = true;
    redrawExchangeChart(ctx);
  });
  return card;
}

function buildPositionTabContent(ctx: TradeViewContext, market: MarketTelemetry | null): HTMLElement {
  const wrap = el('div', 'stack');
  if (!market) {
    wrap.append(el('div', 'empty-state', ctx.t('fig03_no_market')));
    return wrap;
  }
  const snapshot = buildUiSnapshot(ctx, market);
  const presentation = computeHfPresentation(ctx, market, snapshot);
  const record = snapshot.record;
  const colDec = marketColDecimals(market);
  const loanDec = marketLoanDecimals(market);
  const colUnits = record ? parseIndexedUnits(record.colAmount, colDec) : 0n;
  const supUnits = record ? parseIndexedUnits(record.supAmount, loanDec) : 0n;
  const debtUnits = record ? parseIndexedUnits(record.debtAmount, loanDec) : 0n;

  const grid = el('div', 'position-grid');
  const add = makeAddPositionItem(grid);
  add(ctx.tr('Залог', 'Collateral'), record ? `${formatUnitsCompact(colUnits, colDec)} ${displayTokenSymbol(market.colSymbol)}` : '—');
  add(ctx.tr('Внесено', 'Supplied'), record ? `${formatUnitsCompact(supUnits, loanDec)} ${displayTokenSymbol(market.loanSymbol)}` : '—');
  add(ctx.tr('Долг', 'Debt'), record ? `${formatUnitsCompact(debtUnits, loanDec)} ${displayTokenSymbol(market.loanSymbol)}` : '—');
  let liqText = '—';
  let liqClass = '';
  if (record && presentation.liquidationPriceInLoan !== null) {
    const priceText = formatLiquidationPriceInLoan(market, presentation.liquidationPriceInLoan);
    const buffer = formatLiquidationBufferText(ctx, presentation.metrics);
    liqText = buffer.text ? `${priceText} (${buffer.text})` : priceText;
    liqClass =
      buffer.kind === 'danger'
        ? 'liq-buffer-risk'
        : buffer.kind === 'warn'
          ? 'liq-buffer-warn'
          : buffer.kind === 'ok'
            ? 'liq-buffer-safe'
            : '';
  }
  const liqItem = el('div', 'position-item');
  const liqValueEl = el('strong', liqClass || 'mono', liqText);
  liqValueEl.id = 'tradeLiqPriceValue';
  liqItem.append(
    el('span', 'micro-label', ctx.tr('Цена ликвидации', 'Liquidation price')),
    liqValueEl
  );
  grid.append(liqItem);
  wrap.append(grid);
  if (!record) wrap.append(el('div', 'hint', ctx.t('fig03_no_position')));

  const hfBox = el('div', 'sim-block');
  const hfHead = el('div', 'row between');
  hfHead.append(el('span', 'micro-label', ctx.t('portfolio_hf')));
  const hfStatus = badge(presentation.statusLabel, presentation.statusKind);
  hfStatus.id = 'tradeHfStatus';
  const hfValue = el(
    'strong',
    'mono',
    presentation.live.value === null ? '—' : formatHfNumber(presentation.live.value)
  );
  hfValue.id = 'tradeHfValue';
  const hfHeadRight = el('span', 'row');
  hfHeadRight.append(hfStatus, hfValue);
  hfHead.append(hfHeadRight);
  const hfMax = Math.max(2, (presentation.hfTarget ?? 1.05) * 2);
  const hfBar = progressBar(
    presentation.live.value === null
      ? 0
      : !Number.isFinite(presentation.live.value)
        ? hfMax
        : Math.min(presentation.live.value, hfMax),
    hfMax,
    presentation.hfKind || 'white-fill'
  );
  hfBar.id = 'tradeHfBar';
  const hfMeta = el('div', 'hf-delta-line mono');
  const hfLtv = el(
    'span',
    'mono',
    presentation.ltvPct === null ? 'LTV —' : `LTV ${presentation.ltvPct.toFixed(1)}%`
  );
  hfLtv.id = 'tradeHfLtv';
  hfMeta.append(
    hfLtv,
    document.createTextNode(' · '),
    el(
      'span',
      'hint',
      ctx.tr('ликвидация при HF < 1', 'liquidation when HF < 1')
    )
  );
  const hfDelta = el('div', 'hf-delta-line mono', ctx.buildPostTradeHfDelta(market, snapshot));
  hfDelta.id = 'tradeHfDelta';
  hfBox.append(hfHead, hfBar, hfMeta, hfDelta);
  wrap.append(hfBox);

  if (record) {
    const refundCUnits = parseIndexedUnits(record.refundC ?? '0', colDec);
    const refundLUnits = parseIndexedUnits(record.refundL ?? '0', loanDec);
    if (refundCUnits > 0n || refundLUnits > 0n) {
      const refundRow = el('div', 'form-actions');
      if (refundCUnits > 0n) {
        const claimCBtn = button(
          `${ctx.tr('Возврат обеспечения', 'Collateral refund')} (${formatUnitsCompact(refundCUnits, colDec)} ${displayTokenSymbol(market.colSymbol)})`,
          'btn-glass sm',
          'btn-claim-refund-c'
        );
        claimCBtn.disabled = ctx.state.busy !== null;
        claimCBtn.addEventListener('click', () => ctx.onClaimRefund(true));
        refundRow.append(claimCBtn);
      }
      if (refundLUnits > 0n) {
        const claimLBtn = button(
          `${ctx.tr('Возврат займа', 'Loan refund')} (${formatUnitsCompact(refundLUnits, loanDec)} ${displayTokenSymbol(market.loanSymbol)})`,
          'btn-glass sm',
          'btn-claim-refund-l'
        );
        claimLBtn.disabled = ctx.state.busy !== null;
        claimLBtn.addEventListener('click', () => ctx.onClaimRefund(false));
        refundRow.append(claimLBtn);
      }
      wrap.append(refundRow);
    }
  }
  return wrap;
}

function resolveOracleEpochId(ctx: TradeViewContext): string | null {
  const state = ctx.state as unknown as {
    health?: { epochId?: string | null } | null;
    marketsResp?: { epochId?: string | null } | null;
  };
  const raw = state.health?.epochId ?? state.marketsResp?.epochId ?? null;
  if (typeof raw !== 'string') return null;
  const trimmed = raw.trim();
  return trimmed.length > 0 && trimmed !== '0' ? trimmed : null;
}

function buildLiquidityTabContent(ctx: TradeViewContext, market: MarketTelemetry | null): HTMLElement {
  const wrap = el('div', 'stack');
  if (!market) {
    wrap.append(el('div', 'empty-state', ctx.t('fig03_no_market')));
    return wrap;
  }
  const metrics = ctx.currentMetrics(market);
  const liveReady = ctx.state.livePrices !== null || ctx.state.mode === 'demo';
  const loanDec = marketLoanDecimals(market);
  const colDec = marketColDecimals(market);
  const guards = metrics.securityGuards;
  const availableUnits =
    metrics.tvlLoanUnits > metrics.borrowedLoanUnits
      ? metrics.tvlLoanUnits - metrics.borrowedLoanUnits
      : 0n;
  const borrowedUsd = unitsToNumber(metrics.borrowedLoanUnits, loanDec) * metrics.oracleLoanPriceUsd;
  const availableUsd = unitsToNumber(availableUnits, loanDec) * metrics.oracleLoanPriceUsd;
  const grid = el('div', 'depth-grid');
  const addDepth = (label: string, value: string): void => {
    const cell = el('div', 'depth-item');
    cell.append(el('span', 'micro-label', label), el('strong', undefined, value));
    grid.append(cell);
  };
  addDepth(
    ctx.tr('Всего внесено', 'Total supplied'),
    `${formatUnitsCompact(metrics.tvlLoanUnits, loanDec)} ${displayTokenSymbol(market.loanSymbol)} · ${
      liveReady ? formatUsd(metrics.tvlUsd) : '—'
    }`
  );
  addDepth(
    ctx.tr('Выдано займов', 'Borrowed'),
    `${formatUnitsCompact(metrics.borrowedLoanUnits, loanDec)} ${displayTokenSymbol(market.loanSymbol)} · ${
      liveReady ? formatUsd(borrowedUsd) : '—'
    }`
  );
  addDepth(
    ctx.tr('Свободно к выводу', 'Available to withdraw'),
    `${formatUnitsCompact(availableUnits, loanDec)} ${displayTokenSymbol(market.loanSymbol)} · ${
      liveReady ? formatUsd(availableUsd) : '—'
    }`
  );
  addDepth(ctx.tr('Загрузка', 'Utilization'), `${metrics.utilizationPct.toFixed(1)}%`);
  if (liveReady && metrics.guardedTvlCapUsd !== null && metrics.guardedTvlCapProgressPct !== null) {
    addDepth(
      ctx.tr('Лимит TVL', 'TVL cap'),
      `${formatUsd(metrics.tvlUsd)} / ${formatUsd(metrics.guardedTvlCapUsd)} · ${metrics.guardedTvlCapProgressPct.toFixed(0)}%`
    );
  }
  // On-chain a zero cap disables the per-tx guard (unlimited). Nonzero caps
  // are raw base units of the asset checked by the pool contract.
  const capParts = formatPerTxCaps(
    guards?.maxSingleBorrow,
    guards?.maxSingleWithdraw,
    {
      colDecimals: colDec,
      loanDecimals: loanDec,
      colSymbol: displayTokenSymbol(market.colSymbol),
      loanSymbol: displayTokenSymbol(market.loanSymbol),
    },
    (ru, en) => ctx.tr(ru, en)
  );
  if (capParts.length > 0) {
    addDepth(ctx.tr('Капы за 1 транзакцию', 'Per-tx caps'), capParts.join(' · '));
  }
  const mode = ctx.state.mode;
  const freshnessMode = resolveFreshnessModeForMarket(mode, market);
  const isTestnetFreshness = freshnessMode === 'testnet';
  const freshness = resolveOracleFreshness(metrics.oracleAgeSec, freshnessMode);
  const freshLabel =
    isTestnetFreshness
      ? freshness === 'stale'
        ? ctx.tr('ПРОСРОЧЕНО', 'STALE')
        : ctx.tr('СИНХРОНИЗИРОВАНО', 'SYNCED')
      : freshness === 'fresh'
        ? ctx.tr('СВЕЖИЕ', 'FRESH')
        : freshness === 'aging'
          ? ctx.tr('УСТАРЕВАЮТ', 'AGING')
          : ctx.tr('ПРОСРОЧЕНЫ', 'STALE');
  const ageRaw = metrics.oracleAgeSec;
  let ageText: string;
  if (isTestnetFreshness) {
    if (!Number.isFinite(ageRaw) || ageRaw < 0) ageText = '—';
    else if (ageRaw < 60) ageText = `${Math.floor(ageRaw)}${ctx.tr('с', 's')} ago`;
    else if (ageRaw < 3_600) ageText = `${Math.max(1, Math.floor(ageRaw / 60))}m ago`;
    else if (ageRaw < 86_400) ageText = `${Math.floor(ageRaw / 3_600)}h ago`;
    else ageText = `${Math.floor(ageRaw / 86_400)}d ago`;
  } else {
    ageText = `${ageRaw}${ctx.tr('с', 's')}`;
  }
  const epochId = resolveOracleEpochId(ctx);
  const epochPrefix = epochId ? `Epoch #${epochId} · ` : '';

  // On-chain oracle epoch price (strictly the contract-reported price) is kept
  // separate from the live off-chain spot price feed. Live Mode must never
  // render synthetic DEFAULT_ORACLE_PRICES values as an epoch price.
  let oracleEpochPriceText = '—';
  if (ctx.state.mode === 'demo') {
    const epochPrice = computeMarketMetrics(market, freshnessMode).oraclePairPrice;
    if (Number.isFinite(epochPrice) && epochPrice > 0) {
      oracleEpochPriceText = formatMarketPairPrice(market, epochPrice);
    }
  } else {
    const finitePositive = (value: number | undefined): number | null =>
      typeof value === 'number' && Number.isFinite(value) && value > 0 ? value : null;
    const actualPair = finitePositive(market.pairPrice);
    const actualOracleUsd = finitePositive(market.oraclePriceUsd);
    if (actualPair !== null) {
      oracleEpochPriceText = formatMarketPairPrice(market, actualPair);
    } else if (actualOracleUsd !== null) {
      if (marketQuotesInLoanSymbol(market)) {
        const loanUsd = resolveLiveTokenPriceUsd(ctx.state.livePrices, market.loanSymbol);
        if (loanUsd !== null && loanUsd > 0) {
          oracleEpochPriceText = formatMarketPairPrice(market, actualOracleUsd / loanUsd);
        }
      } else {
        oracleEpochPriceText = fmtPriceUsd(actualOracleUsd);
      }
    }
  }
  addDepth(
    ctx.tr('Цена эпохи оракула', 'Oracle epoch price'),
    `${oracleEpochPriceText} · ${freshLabel} · ${epochPrefix}${ageText}`
  );

  const livePrices = resolveLiveMarketPricesUsd(ctx, market);
  const livePairPrice =
    livePrices && livePrices.loanPriceUsd > 0
      ? livePrices.colPriceUsd / livePrices.loanPriceUsd
      : null;
  const liveSpotPriceText =
    livePairPrice === null || !Number.isFinite(livePairPrice) || livePairPrice <= 0
      ? '—'
      : formatMarketPairPrice(market, livePairPrice);
  addDepth(ctx.tr('Живая спот-цена (вне сети)', 'Live spot price (off-chain)'), liveSpotPriceText);
  wrap.append(grid);
  return wrap;
}

export function formatOnchainEventTime(timestampSec: number): string {
  if (!Number.isFinite(timestampSec) || timestampSec <= 0) return '—';
  const d = new Date(timestampSec * 1000);
  if (!Number.isFinite(d.getTime())) return '—';
  const shortLabel = formatTimeShort(timestampSec, 'en');
  if (shortLabel.includes(':')) return shortLabel;
  const hh = String(d.getHours()).padStart(2, '0');
  const mm = String(d.getMinutes()).padStart(2, '0');
  return `${shortLabel} ${hh}:${mm}`;
}

type TxTapeScope = 'onchain' | 'session';
type TxTapeFilter = 'all' | 'inflow' | 'outflow' | 'liquidation';
type TxTapeTimeMode = 'clock' | 'ago';

const txTapeState = {
  scope: 'onchain' as TxTapeScope,
  filter: 'all' as TxTapeFilter,
  timeMode: 'clock' as TxTapeTimeMode,
  lastMarketId: null as number | null,
  lastMode: null as 'mainnet' | 'testnet' | 'demo' | null,
};

const TX_TAPE_MONTHS = [
  'JAN',
  'FEB',
  'MAR',
  'APR',
  'MAY',
  'JUN',
  'JUL',
  'AUG',
  'SEP',
  'OCT',
  'NOV',
  'DEC',
];

const TX_TAPE_ACTION_SHORT: Readonly<Record<string, string>> = {
  supply: 'SUPPLY',
  'deposit collateral': 'COLLATERAL',
  borrow: 'BORROW',
  'borrow request': 'BORROW',
  repay: 'REPAY',
  'withdraw supply': 'WITHDRAW',
  'withdraw collateral': 'WD COLLATERAL',
  liquidation: 'LIQUIDATE',
  'emergency exit': 'EXIT',
  'position init': 'POSITION',
  'retry release': 'RETRY',
  'recover lock': 'RECOVER',
  'claim refund': 'REFUND',
};

function resolveTapePoolAddress(ctx: TradeViewContext, market: MarketTelemetry | null): string {
  if (!market) return '';
  try {
    return (ctx.resolveSelectedPoolAddress(market.marketId) ?? '').trim();
  } catch {
    return '';
  }
}

function formatTapeDateChip(timestampSec: number): string {
  if (!Number.isFinite(timestampSec) || timestampSec <= 0) return '—';
  const d = new Date(timestampSec * 1000);
  if (!Number.isFinite(d.getTime())) return '—';
  const month = TX_TAPE_MONTHS[d.getMonth()] ?? '';
  return `${month} ${String(d.getDate()).padStart(2, '0')}`;
}

function formatTapeClock(timestampSec: number): string {
  if (!Number.isFinite(timestampSec) || timestampSec <= 0) return '—';
  const d = new Date(timestampSec * 1000);
  if (!Number.isFinite(d.getTime())) return '—';
  const hh = String(d.getHours()).padStart(2, '0');
  const mm = String(d.getMinutes()).padStart(2, '0');
  const ss = String(d.getSeconds()).padStart(2, '0');
  return `${hh}:${mm}:${ss}`;
}

function formatTapeAgo(timestampSec: number, pending: boolean): string {
  if (pending) return 'Pending';
  if (!Number.isFinite(timestampSec) || timestampSec <= 0) return '—';
  const d = new Date(timestampSec * 1000);
  if (!Number.isFinite(d.getTime())) return '—';
  const nowSec = Math.floor(Date.now() / 1000);
  const diff = Math.max(0, nowSec - timestampSec);
  if (diff < 60) return 'Just now';
  if (diff < 3_600) return `${Math.floor(diff / 60)}m ago`;
  if (diff < 86_400) return `${Math.floor(diff / 3_600)}h ago`;
  return `${Math.floor(diff / 86_400)}d ago`;
}

function shortTapeActionLabel(label: string): string {
  const key = label.trim().toLowerCase().replace(/\s+/g, ' ');
  const mapped = TX_TAPE_ACTION_SHORT[key];
  if (mapped) return mapped;
  const upper = label.trim().toUpperCase();
  if (!upper) return '—';
  return upper.length > 16 ? `${upper.slice(0, 15)}…` : upper;
}

function formatTapeUsdValue(value: number | null): { text: string; className: string } {
  if (value === null || !Number.isFinite(value) || value <= 0) {
    return { text: '—', className: 'tx-val-empty' };
  }
  const abs = Math.abs(value);
  if (abs >= 1_000_000_000) {
    return { text: `$${(abs / 1_000_000_000).toFixed(2)}B`, className: 'tx-val-lg' };
  }
  if (abs >= 1_000_000) {
    return { text: `$${(abs / 1_000_000).toFixed(2)}M`, className: 'tx-val-lg' };
  }
  if (abs >= 1_000) {
    const grouped = Math.round(abs).toString().replace(/\B(?=(\d{3})+(?!\d))/g, ',');
    return { text: `$${grouped}`, className: 'tx-val-lg' };
  }
  if (abs >= 10) return { text: `$${abs.toFixed(2)}`, className: 'tx-val-md' };
  if (abs >= 0.01) return { text: `$${abs.toFixed(2)}`, className: 'tx-val-sm' };
  return { text: '<$0.01', className: 'tx-val-sm' };
}

function resolveTapeTokenPriceUsd(
  ctx: TradeViewContext,
  market: MarketTelemetry | null,
  tokenSymbol: string
): number | null {
  const upper = normalizeMarketTokenSymbol(tokenSymbol);
  if (!upper) return null;
  const snapshot = ctx.state.livePrices;
  if (upper === 'GRAM' || upper === 'TON') {
    const live = resolveLiveTokenPriceUsd(snapshot, 'TON');
    if (live !== null) return live;
  } else if (upper === 'TSTON') {
    const live = resolveLiveTokenPriceUsd(snapshot, 'tsTON');
    if (live !== null) return live;
  } else if (upper === 'USDT') {
    return resolveLiveTokenPriceUsd(snapshot, 'USDT') ?? 1.0;
  } else if (upper === 'STON') {
    const live = resolveLiveTokenPriceUsd(snapshot, 'STON');
    if (live !== null) return live;
  } else {
    return null;
  }
  if (!market) return null;
  try {
    const metrics = ctx.currentMetrics(market);
    const wantsTon = upper === 'GRAM' || upper === 'TON';
    const matches = (symbol: string): boolean => {
      const normalized = symbol.trim().toUpperCase();
      return normalized === upper || (wantsTon && (normalized === 'TON' || normalized === 'GRAM'));
    };
    if (matches(market.colSymbol)) {
      const price = metrics.oracleColPriceUsd;
      if (Number.isFinite(price) && price > 0) return price;
    }
    if (matches(market.loanSymbol)) {
      const price = metrics.oracleLoanPriceUsd;
      if (Number.isFinite(price) && price > 0) return price;
    }
  } catch {
    // Oracle metrics unavailable; USD value stays blank.
  }
  return null;
}

function resolveTapeEntryUsd(
  ctx: TradeViewContext,
  market: MarketTelemetry | null,
  item: OnchainHistoryEntry
): number | null {
  if (item.amountNum === null || !Number.isFinite(item.amountNum) || item.amountNum <= 0) {
    return null;
  }
  if (!item.tokenSymbol) return null;
  const price = resolveTapeTokenPriceUsd(ctx, market, item.tokenSymbol);
  if (price === null || !Number.isFinite(price) || price <= 0) return null;
  const usd = item.amountNum * price;
  return Number.isFinite(usd) && usd > 0 ? usd : null;
}

function filterTapeEntries(
  entries: OnchainHistoryEntry[],
  filter: TxTapeFilter
): OnchainHistoryEntry[] {
  if (filter === 'all') return entries;
  return entries.filter((entry) => entry.direction === filter);
}

function buildTapeTable(headers: Array<{ label: string; className: string }>): {
  table: HTMLTableElement;
  tbody: HTMLTableSectionElement;
} {
  const table = el('table', 'tx-tape-table');
  const thead = el('thead');
  const headRow = el('tr');
  for (const header of headers) {
    const th = el('th', header.className, header.label);
    th.setAttribute('scope', 'col');
    headRow.append(th);
  }
  thead.append(headRow);
  const tbody = el('tbody');
  table.append(thead, tbody);
  return { table, tbody };
}

function buildTapeTimeCell(
  timestampSec: number,
  pending: boolean,
  timeMode: TxTapeTimeMode
): HTMLTableCellElement {
  const td = el('td', 'tx-col-time');
  const wrap = el('span', 'tx-time-wrap');
  const hasTime = Number.isFinite(timestampSec) && timestampSec > 0;
  const chipText = hasTime ? formatTapeDateChip(timestampSec) : pending ? 'PENDING' : '—';
  const chip = el('span', `tx-date-chip${hasTime ? '' : ' is-empty'}`, chipText);
  const timeText =
    timeMode === 'ago' ? formatTapeAgo(timestampSec, pending) : formatTapeClock(timestampSec);
  wrap.append(chip, el('span', 'tx-time-text', timeText));
  td.append(wrap);
  return td;
}

function buildOnchainTapeRow(
  ctx: TradeViewContext,
  market: MarketTelemetry | null,
  item: OnchainHistoryEntry,
  timeMode: TxTapeTimeMode
): HTMLTableRowElement {
  const row = el('tr', `tx-tape-row is-${item.direction}`);
  row.append(buildTapeTimeCell(item.timestampSec, item.pending, timeMode));

  const typeTd = el('td', 'tx-col-type');
  const pill = el('span', `tx-action-pill is-${item.direction}`, shortTapeActionLabel(item.actionLabel));
  pill.title = item.actionLabel;
  typeTd.append(pill);
  row.append(typeTd);

  const amountTd = el(
    'td',
    `tx-col-amount tx-amount-cell${item.amountText ? '' : ' tx-muted-dash'}`,
    item.amountText || '—'
  );
  row.append(amountTd);

  const usdText = formatTapeUsdValue(resolveTapeEntryUsd(ctx, market, item));
  const valueTd = el(
    'td',
    `tx-col-value tx-value-cell ${usdText.className}`,
    usdText.text
  );
  row.append(valueTd);

  const actorTd = el('td', 'tx-col-account');
  if (item.actorAddress && item.actorExplorerUrl) {
    const actor = el('a', 'tx-actor-link', shortAddr(item.actorAddress, 4, 4)) as HTMLAnchorElement;
    actor.href = item.actorExplorerUrl;
    actor.target = '_blank';
    actor.rel = 'noopener noreferrer';
    actor.title = item.actorAddress;
    actorTd.append(actor);
  } else {
    actorTd.append(el('span', 'tx-muted-dash', '—'));
  }
  row.append(actorTd);

  const txTd = el('td', 'tx-col-tx');
  const txWrap = el('span', 'tx-tx-wrap');
  const statusKind = item.pending ? 'is-pending' : item.success ? 'is-ok' : 'is-failed';
  const statusTitle = item.pending ? 'Pending' : item.success ? 'Confirmed' : 'Failed';
  const dot = el('span', `tx-status-dot ${statusKind}`);
  dot.title = statusTitle;
  dot.setAttribute('role', 'img');
  dot.setAttribute('aria-label', statusTitle);
  txWrap.append(dot);
  const explorer = el('a', 'tx-explorer-btn') as HTMLAnchorElement;
  explorer.append(buildArrowSvg('up-right'));
  explorer.href = item.explorerUrl;
  explorer.target = '_blank';
  explorer.rel = 'noopener noreferrer';
  explorer.title = 'Open transaction in explorer';
  explorer.setAttribute('aria-label', 'Open transaction in explorer');
  txWrap.append(explorer);
  txTd.append(txWrap);
  row.append(txTd);
  return row;
}

function buildSessionTapeRow(
  item: TradeSessionTx,
  timeMode: TxTapeTimeMode
): HTMLTableRowElement {
  const row = el('tr', 'tx-tape-row is-neutral');
  row.append(buildTapeTimeCell(item.timeSec, false, timeMode));
  row.append(el('td', 'tx-col-market', item.marketLabel || '—'));

  const typeTd = el('td', 'tx-col-type');
  typeTd.append(el('span', 'tx-session-type', item.actionLabel || '—'));
  row.append(typeTd);

  const amountTd = el(
    'td',
    `tx-col-amount tx-amount-cell${item.amountText ? '' : ' tx-muted-dash'}`,
    item.amountText || '—'
  );
  row.append(amountTd);

  const statusTd = el('td', 'tx-col-status');
  const signed = Boolean(item.signed);
  statusTd.append(
    el('span', `tx-session-pill ${signed ? 'is-signed' : 'is-built'}`, signed ? 'signed' : 'built')
  );
  row.append(statusTd);

  row.append(el('td', 'tx-col-hash tx-mono-cell', item.hashShort || '—'));
  return row;
}

function buildTapeEmptyFrame(message: string, action?: HTMLElement): HTMLElement {
  const frame = el('div', 'tx-tape-frame');
  const empty = el('div', 'tx-tape-empty');
  empty.append(el('span', 'tx-tape-empty-text', message));
  if (action) empty.append(action);
  frame.append(empty);
  return frame;
}

function buildHistoryTabContent(ctx: TradeViewContext, market: MarketTelemetry | null): HTMLElement {
  const wrap = el('div', 'stack');
  const poolAddr = resolveTapePoolAddress(ctx, market);
  const hasOnchain = Boolean(market && ctx.state.mode !== 'demo' && poolAddr);

  if (
    market &&
    (txTapeState.lastMarketId !== market.marketId || txTapeState.lastMode !== ctx.state.mode)
  ) {
    txTapeState.lastMarketId = market.marketId;
    txTapeState.lastMode = ctx.state.mode;
    txTapeState.scope = hasOnchain ? 'onchain' : 'session';
    txTapeState.filter = 'all';
  }
  // Demo / pool-less markets always render local session rows only.
  const scope: TxTapeScope = hasOnchain && txTapeState.scope === 'onchain' ? 'onchain' : 'session';

  let onchainState: OnchainHistoryUiState = { status: 'unavailable', entries: [] };
  if (hasOnchain && market) {
    ensureOnchainMarketHistory(ctx, market);
    onchainState = getOnchainMarketHistoryState(ctx, market);
  }
  const onchainEntries = onchainState.status === 'ready' ? onchainState.entries : [];
  const sessionEntries = ctx.state.sessionTxHistory ?? [];
  const hasLiquidation = onchainEntries.some((entry) => entry.direction === 'liquidation');

  const toolbar = el('div', 'tx-tape-toolbar');

  const seg = el('div', 'tx-tape-seg');
  seg.setAttribute('role', 'tablist');
  seg.setAttribute('aria-label', 'Activity source');
  const makeScopeButton = (key: TxTapeScope, label: string, count: number): HTMLButtonElement => {
    const active = scope === key;
    const btn = button(`${label} (${count})`, `tx-tape-seg-btn${active ? ' active' : ''}`);
    btn.setAttribute('aria-pressed', active ? 'true' : 'false');
    btn.addEventListener('click', () => {
      if (txTapeState.scope === key) return;
      txTapeState.scope = key;
      ctx.rerender();
    });
    return btn;
  };
  if (hasOnchain) {
    seg.append(makeScopeButton('onchain', 'On-chain', onchainEntries.length));
  }
  seg.append(makeScopeButton('session', 'Session', sessionEntries.length));
  toolbar.append(seg);

  if (scope === 'onchain') {
    const filters = el('div', 'tx-tape-filters');
    const defs: Array<[TxTapeFilter, string]> = [
      ['all', 'All'],
      ['inflow', 'Inflows'],
      ['outflow', 'Outflows'],
    ];
    if (hasLiquidation || txTapeState.filter === 'liquidation') {
      defs.push(['liquidation', 'Liquidations']);
    }
    for (const [key, label] of defs) {
      const active = txTapeState.filter === key;
      const chip = button(label, `tx-tape-chip${active ? ' active' : ''}`);
      chip.setAttribute('aria-pressed', active ? 'true' : 'false');
      chip.addEventListener('click', () => {
        if (txTapeState.filter === key) return;
        txTapeState.filter = key;
        ctx.rerender();
      });
      filters.append(chip);
    }
    toolbar.append(filters);
  }

  const controls = el('div', 'tx-tape-controls');
  const timeToggle = el('div', 'tx-tape-time');
  const makeTimeButton = (mode: TxTapeTimeMode, label: string): HTMLButtonElement => {
    const active = txTapeState.timeMode === mode;
    const btn = button(label, `tx-tape-ctrl${active ? ' active' : ''}`);
    btn.setAttribute('aria-pressed', active ? 'true' : 'false');
    btn.addEventListener('click', () => {
      if (txTapeState.timeMode === mode) return;
      txTapeState.timeMode = mode;
      ctx.rerender();
    });
    return btn;
  };
  timeToggle.append(makeTimeButton('clock', 'Clock'), makeTimeButton('ago', 'Ago'));
  controls.append(timeToggle);
  if (hasOnchain && market) {
    const refresh = button('↻', 'tx-tape-ctrl tx-tape-refresh');
    refresh.title = 'Refresh on-chain activity';
    refresh.setAttribute('aria-label', 'Refresh on-chain activity');
    refresh.addEventListener('click', () => {
      ensureOnchainMarketHistory(ctx, market, true);
      ctx.rerender();
    });
    controls.append(refresh);
  }
  toolbar.append(controls);
  wrap.append(toolbar);

  if (scope === 'session') {
    if (sessionEntries.length === 0) {
      wrap.append(
        buildTapeEmptyFrame('No built or signed transactions in this session yet.')
      );
    } else {
      const { table, tbody } = buildTapeTable([
        { label: 'TIME', className: 'tx-col-time' },
        { label: 'MARKET', className: 'tx-col-market' },
        { label: 'TYPE', className: 'tx-col-type' },
        { label: 'AMOUNT', className: 'tx-col-amount' },
        { label: 'STATUS', className: 'tx-col-status' },
        { label: 'HASH', className: 'tx-col-hash' },
      ]);
      for (let i = sessionEntries.length - 1; i >= 0; i--) {
        tbody.append(buildSessionTapeRow(sessionEntries[i], txTapeState.timeMode));
      }
      const frame = el('div', 'tx-tape-frame');
      const scroll = el('div', 'tx-tape-scroll');
      scroll.append(table);
      frame.append(scroll);
      wrap.append(frame);
    }
  } else if (onchainState.status === 'ready') {
    if (onchainEntries.length === 0) {
      wrap.append(
        buildTapeEmptyFrame(
          onchainState.rawEventCount > 0
            ? 'No user transactions in recent on-chain events (system events only).'
            : 'No on-chain activity for this market yet.'
        )
      );
    } else {
      const filtered = filterTapeEntries(onchainEntries, txTapeState.filter);
      if (filtered.length === 0) {
        wrap.append(buildTapeEmptyFrame('No matching activity for this filter.'));
      } else {
        const { table, tbody } = buildTapeTable([
          { label: 'TIME', className: 'tx-col-time' },
          { label: 'TYPE', className: 'tx-col-type' },
          { label: 'AMOUNT', className: 'tx-col-amount' },
          { label: 'VALUE', className: 'tx-col-value' },
          { label: 'ACCOUNT', className: 'tx-col-account' },
          { label: 'TX', className: 'tx-col-tx' },
        ]);
        for (const item of filtered) {
          tbody.append(buildOnchainTapeRow(ctx, market, item, txTapeState.timeMode));
        }
        const frame = el('div', 'tx-tape-frame');
        const scroll = el('div', 'tx-tape-scroll');
        scroll.append(table);
        frame.append(scroll);
        wrap.append(frame);
      }
    }
  } else if (onchainState.status === 'error') {
    const retry = button('Retry', 'tx-tech-toggle', 'onchainHistoryRetry');
    retry.addEventListener('click', () => {
      if (!market) return;
      ensureOnchainMarketHistory(ctx, market, true);
      ctx.rerender();
    });
    wrap.append(buildTapeEmptyFrame('On-chain history temporarily unavailable.', retry));
  } else {
    wrap.append(buildTapeEmptyFrame('Loading on-chain activity…'));
  }

  if (market && ctx.state.lastSign) {
    const sigRow = el('div', 'badge-row');
    sigRow.append(
      badge(
        ctx.state.lastSign.verified ? ctx.t('sig_verified') : ctx.t('sig_unverified'),
        ctx.state.lastSign.verified ? 'ok' : 'danger'
      ),
      badge(`opId ${ctx.state.lastSign.opId.toString()}`, 'neutral')
    );
    wrap.append(sigRow);
  }

  if (tradeDevModeAvailable(ctx)) {
    const openPanels = ctx.state.openPanels;
    const outOpen = Boolean(openPanels && typeof openPanels.has === 'function' && openPanels.has('output'));
    const outToggle = button(
      'Technical details (BOC)',
      `tx-tech-toggle${outOpen ? ' active' : ''}`,
      'toggle-output-panel'
    );
    outToggle.setAttribute('aria-expanded', outOpen ? 'true' : 'false');
    outToggle.addEventListener('click', () => ctx.onPanelToggle('output'));
    wrap.append(outToggle);
    if (outOpen) {
      const outputBody = el('div', 'output-body stack');
      outputBody.id = 'output-panel-body';
      outputBody.append(buildOutputBody(ctx));
      wrap.append(outputBody);
    }
  }
  return wrap;
}

export function buildExchangeBottomCard(ctx: TradeViewContext, market: MarketTelemetry | null): HTMLElement {
  const card = el('article', 'glass-card exchange-bottom-card');
  const tablist = el('div', 'seg-tabs exchange-bottom-tabs');
  tablist.setAttribute('role', 'tablist');
  tablist.setAttribute('aria-label', ctx.tr('Детали позиции и пула', 'Position and pool details'));
  const tabDefs: Array<['position' | 'liquidity' | 'history', string, string]> = [
    ['position', ctx.tr('Моя позиция', 'My position'), 'trade-tab-position'],
    ['liquidity', ctx.tr('Ликвидность пула', 'Pool liquidity'), 'trade-tab-liquidity'],
    ['history', ctx.tr('История TX', 'Tx history'), 'trade-tab-history'],
  ];
  for (const [tabKey, label, id] of tabDefs) {
    const active = ctx.state.tradeBottomTab === tabKey;
    const btn = button(label, `seg-tab${active ? ' active' : ''}`, id);
    btn.setAttribute('role', 'tab');
    btn.setAttribute('aria-selected', String(active));
    btn.addEventListener('click', () => {
      if (ctx.state.tradeBottomTab === tabKey) return;
      ctx.onBottomTabSelect(tabKey);
    });
    tablist.append(btn);
  }
  card.append(tablist);

  if (ctx.state.tradeBottomTab === 'liquidity') card.append(buildLiquidityTabContent(ctx, market));
  else if (ctx.state.tradeBottomTab === 'history') card.append(buildHistoryTabContent(ctx, market));
  else card.append(buildPositionTabContent(ctx, market));
  return card;
}

export function buildTradePage(ctx: TradeViewContext): HTMLElement[] {
  const market = ctx.currentMarket();
  const markets = typeof ctx.sortedMarkets === 'function' ? ctx.sortedMarkets() : [];
  if (markets.length === 0 && ctx.state.dataError) {
    return [buildMarketsLoadError(ctx, 'trade-error-page')];
  }
  if (ctx.state.pendingTradeTx && market && ctx.state.pendingTradeTx.marketId !== market.marketId) {
    ctx.state.pendingTradeTx = null;
  }
  const ticker = buildExchangeTickerBar(ctx, market);
  const grid = el('div', 'exchange-grid');
  const mainCol = el('div', 'exchange-main-col');
  mainCol.append(buildExchangeChartCard(ctx, market), buildExchangeBottomCard(ctx, market));
  const orderCol = el('div', 'exchange-order-col');
  orderCol.append(buildTerminalBuilderCard(ctx));
  grid.append(mainCol, orderCol);
  return [ticker, grid];
}

// Re-export a couple of format helpers used by sibling modules for convenience.
export { fmtCompactUsd, fmtPriceUsd, parseIndexedUnits, shortAddr, unitsToNumber };

// ---------------------------------------------------------------------------
// Trade action controller (build / sign / TON Connect send / claim refund)
// ---------------------------------------------------------------------------

export interface TradeActionsController {
  handleBuild(preview?: boolean): Promise<void>;
  handleSignAndBuild(): Promise<void>;
  finishPrimaryAction(): Promise<void>;
  handlePrimaryAction(): Promise<void>;
  handleInlinePqSubmit(mode: 'unlock' | 'create', password: string): Promise<void>;
  handleClaimRefund(isCol: boolean): Promise<void>;
  handleTonConnectSend(): Promise<void>;
  primaryActionLabel(market: MarketTelemetry): string;
  previewLeafIdx(): number;
}

// ---------------------------------------------------------------------------
// Session transaction tracking (cleared on wallet disconnect/switch)
// ---------------------------------------------------------------------------

const recordedSessionOps = new Map<string, TradeSessionTx>();
const recordedFlowOps = new Set<string>();

/** Clears module-level dedup state when the wallet session ends or switches. */
export function resetTradeSessionTracking(): void {
  recordedSessionOps.clear();
  recordedFlowOps.clear();
}

export function createTradeActions(ctx: TradeViewContext): TradeActionsController {
  const state = ctx.state;
  const tr = ctx.tr;
  const t = ctx.t;
  const render = ctx.rerender;
  const showToast = ctx.showToast;
  const currentMarket = ctx.currentMarket;
  const currentMetrics = ctx.currentMetrics;
  const sortedMarkets = ctx.sortedMarkets;
  const resolveActivePositionRecord = ctx.resolveActivePositionRecord;
  const resolveSelectedPoolAddress = ctx.resolveSelectedPoolAddress;
  const fetchAccount = ctx.fetchAccount;
  const nextOpId = ctx.nextOpId;
  const runKytScreenedAction = ctx.runKytScreenedAction;
  const syncLeafTrackerFromKeystore = ctx.syncLeafTrackerFromKeystore;
  const reconcileKeystoreFromVault = ctx.reconcileKeystoreFromVault;
  const hasLiveStoredKeystore = ctx.hasLiveStoredKeystore;
  const keystoreVault = ctx.keystoreVault;
  const openWalletModal = ctx.openWalletModal;
  const currentNetworkId = ctx.currentNetworkId;
  const unlockKeystore = ctx.unlockKeystore;
  const createEncryptedKeystore = ctx.createEncryptedKeystore;
  const actionDisplayLabel = ctx.actionDisplayLabel;
  const tradeCtx = (): TradeViewContext => ctx;
  const leafTracker = {
    getNextLeafIndex: (slot: number): number => ctx.slotLeafNext(slot),
  };
  const walletAdapter = {
    get address(): { raw: string } | null {
      const raw = ctx.walletAddressRaw();
      return raw ? { raw } : null;
    },
    get mode(): 'watch' | 'tonconnect' | null {
      return ctx.walletMode;
    },
    get sendTransaction(): ((tx: TonConnectRequest) => Promise<{ boc?: string } | void>) | null {
      return ctx.walletSendTransaction;
    },
    get connectedChain(): string | null {
      return typeof ctx.walletConnectedChain === 'function' ? ctx.walletConnectedChain() : null;
    },
  };
  interface DraftSnapshot {
    marketId: number;
    action: TxAction;
    amountInput: string;
    recipientInput: string;
    ownerRaw: string | null;
    guardInput: string;
    exitIsCol: boolean;
    claimIsCol: boolean;
    oneClickDepositCol: boolean;
  }
  const captureDraftSnapshot = (marketId?: number): DraftSnapshot => ({
    marketId: marketId ?? state.selectedMarketId,
    action: state.action,
    amountInput: state.amountInput,
    recipientInput: state.recipientInput,
    ownerRaw: ctx.ownerRaw(),
    guardInput: state.guardInput,
    exitIsCol: state.exitIsCol,
    claimIsCol: state.claimIsCol,
    oneClickDepositCol: state.oneClickDepositCol,
  });
  const draftSnapshotMatches = (snapshot: DraftSnapshot): boolean =>
    state.selectedMarketId === snapshot.marketId &&
    state.action === snapshot.action &&
    state.amountInput === snapshot.amountInput &&
    state.recipientInput === snapshot.recipientInput &&
    ctx.ownerRaw() === snapshot.ownerRaw &&
    state.guardInput === snapshot.guardInput &&
    state.exitIsCol === snapshot.exitIsCol &&
    state.claimIsCol === snapshot.claimIsCol &&
    state.oneClickDepositCol === snapshot.oneClickDepositCol;
  const draftChangedMessage = (): string =>
    tr(
      'Черновик транзакции изменился во время проверки — действие отменено. Повторите сборку.',
      'Transaction draft changed during verification — action aborted. Please rebuild.'
    );
  const abortStaleDraft = (sink: 'build' | 'sign' | 'both' = 'both'): false => {
    const message = draftChangedMessage();
    state.built = null;
    if (sink === 'build' || sink === 'both') state.buildError = message;
    if (sink === 'sign' || sink === 'both') state.signError = message;
    state.inlinePqPrompt = false;
    return false;
  };
  const draftStillMatches = (
    snapshot: DraftSnapshot,
    sink: 'build' | 'sign' | 'both' = 'both'
  ): boolean => {
    if (draftSnapshotMatches(snapshot)) return true;
    abortStaleDraft(sink);
    return false;
  };
  const actionDecimals = (market: MarketTelemetry): number =>
    actionDecimalsFor(market, state.action, state.exitIsCol);
  const actionSymbol = (market: MarketTelemetry): string =>
    actionSymbolFor(market, state.action, state.exitIsCol);
  const nowMs = (): number => {
    if (typeof performance !== 'undefined' && typeof performance.now === 'function') {
      return performance.now();
    }
    return Date.now();
  };
  const bytesToHexLowerLocal = (bytes: Uint8Array): string => {
    let out = '';
    for (let i = 0; i < bytes.length; i++) out += bytes[i].toString(16).padStart(2, '0');
    return out;
  };
  const isLocalTestMode = (): boolean =>
    typeof ctx.isLocalTestMode === 'function' ? ctx.isLocalTestMode() : false;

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

async function handleBuild(preview = true): Promise<void> {
  if (state.busy) return;
  const pendingMarketForBuild = currentMarket();
  if (pendingMarketForBuild && isPendingTradeTxDuplicate(tradeCtx(), pendingMarketForBuild)) {
    return;
  }
  const lastSentBeforeBuild = state.lastTxSent;
  state.signError = null;
  state.buildError = null;
  state.lastTxSent = false;
  state.localTestApplied = false;
  const market = currentMarket();
  if (!market) {
    state.buildError = tr('Рынок не выбран.', 'No market selected.');
    render();
    return;
  }
  if (isTradeWalletChainMismatch(tradeCtx())) {
    state.built = null;
    state.buildError = walletChainMismatchMessage(tradeCtx());
    state.inlinePqPrompt = false;
    showToast(t('toast_error'));
    render();
    return;
  }
  const buildPlaceholderError = livePlaceholderGuardError(
    tradeCtx(),
    market,
    actionRequiresPqSignature(state.action)
      ? resolveEffectiveUserPositionAddress(tradeCtx(), market)
      : undefined
  );
  if (buildPlaceholderError) {
    state.built = null;
    state.buildError = buildPlaceholderError;
    state.inlinePqPrompt = false;
    showToast(t('toast_error'));
    render();
    return;
  }
  if (state.account !== null) {
    const posGate = evaluatePosInitRequirement(tradeCtx(), market);
    if (posGate.required) {
      state.built = null;
      state.buildError = posInitRequiredMessage(tradeCtx(), posGate);
      state.inlinePqPrompt = false;
      showToast(t('toast_error'));
      render();
      return;
    }
  }
  const buildGuard = evaluateUnsafeActionGuard(tradeCtx(), market);
  if (buildGuard) {
    state.built = null;
    state.buildError = buildGuard.message;
    state.inlinePqPrompt = false;
    showToast(t('toast_error'));
    render();
    return;
  }
  const buildBalanceCheck = checkAmountAgainstAvailableBalance(tradeCtx(), market);
  if (buildBalanceCheck.insufficient) {
    state.built = null;
    state.buildError = buildBalanceCheck.message;
    state.inlinePqPrompt = false;
    showToast(t('toast_error'));
    render();
    return;
  }
  const snapshot = captureDraftSnapshot(market.marketId);
  const owner = snapshot.ownerRaw;
  const recipientRaw = snapshot.recipientInput.trim();
  const actors: string[] = [];
  if (owner) actors.push(owner);
  if (recipientRaw) actors.push(recipientRaw);
  else if (owner) actors.push(owner);
  state.busy = tr('Сборка payload…', 'Building payload…');
  render();
  try {
    const gate = await runKytScreenedAction(
      actors,
      tr('сборка транзакции', 'transaction build'),
      async () => {
        if (!draftStillMatches(snapshot, 'build')) return;
        if (walletAdapter.address && !state.account) {
          await fetchAccount();
          if (!draftStillMatches(snapshot, 'build')) return;
        }
        if (isTradeWalletChainMismatch(tradeCtx())) {
          state.built = null;
          state.buildError = walletChainMismatchMessage(tradeCtx());
          return;
        }
        const livePlaceholderError = livePlaceholderGuardError(
          tradeCtx(),
          market,
          actionRequiresPqSignature(state.action)
            ? resolveEffectiveUserPositionAddress(tradeCtx(), market)
            : undefined
        );
        if (livePlaceholderError) {
          state.built = null;
          state.buildError = livePlaceholderError;
          return;
        }
        {
          const posGate = evaluatePosInitRequirement(tradeCtx(), market);
          if (posGate.required) {
            state.built = null;
            state.buildError = posInitRequiredMessage(tradeCtx(), posGate);
            state.inlinePqPrompt = false;
            return;
          }
        }
        const liveBuildBalanceCheck = checkAmountAgainstAvailableBalance(tradeCtx(), market);
        if (liveBuildBalanceCheck.insufficient) {
          state.built = null;
          state.buildError = liveBuildBalanceCheck.message;
          return;
        }
        const opId =
          state.built && !state.built.signed && !lastSentBeforeBuild
            ? state.built.opId
            : nextOpId();
        const validUntil = Math.floor(Date.now() / 1000) + 600;
        const prepared = await prepareBuildParams(tradeCtx(), {
          market,
          opId,
          leafIdx: previewLeafIdx(),
          validUntil,
          preview,
        });
        if (!draftStillMatches(snapshot, 'build')) return;
        if (!prepared.params || prepared.error) {
          state.buildError = humanizePreSignError(
            tradeCtx(),
            prepared.error ?? tr('Некорректные параметры сборки', 'Invalid build parameters')
          );
          state.built = null;
          return;
        }
        try {
          const buildKeystore = resolveLocalPqKeystore(tradeCtx());
          state.built = buildTransaction({
            ...prepared.params,
            ...(buildKeystore ? { signatureHeight: buildKeystore.public.height } : {}),
          });
          state.buildError = null;
          recordSessionTransaction(state.built, false);
        } catch (err) {
          state.built = null;
          state.buildError = humanizePreSignError(
            tradeCtx(),
            errorMessage(
              err,
              tr('Не удалось собрать payload транзакции', 'Failed to build transaction payload')
            )
          );
        }
      }
    );
    if (!draftSnapshotMatches(snapshot)) {
      abortStaleDraft('build');
    } else if (!gate.allowed) {
      state.built = null;
      state.buildError = humanizePreSignError(
        tradeCtx(),
        gate.error ??
          tr('KYT-проверка отклонила сборку транзакции', 'KYT screening refused transaction build')
      );
    }
  } catch (err) {
    if (!draftSnapshotMatches(snapshot)) {
      abortStaleDraft('build');
    } else {
      state.built = null;
      state.buildError = humanizePreSignError(
        tradeCtx(),
        errorMessage(
          err,
          tr('Не удалось собрать payload транзакции', 'Failed to build transaction payload')
        )
      );
    }
  } finally {
    state.busy = null;
  }
  if (state.buildError) showToast(t('toast_error'));
  else if (state.built) showToast(t('toast_payload_built'));
  render();
}

async function handleSignAndBuild(): Promise<void> {
  if (state.busy) return;
  const pendingMarketForSign = currentMarket();
  if (pendingMarketForSign && isPendingTradeTxDuplicate(tradeCtx(), pendingMarketForSign)) {
    return;
  }
  if (state.localTestApplied) {
    showToast(
      tr('Операция уже применена локально', 'Operation already applied locally')
    );
    return;
  }
  if (state.built?.signed === true) {
    if (state.lastTxSent) {
      showToast(tr('Операция уже отправлена', 'Transaction already sent'));
      return;
    }
    state.signError = null;
    state.buildError = null;
    state.inlinePqPrompt = false;
    if (isLocalTestMode()) {
      await applyLocalTestBuiltAction();
      return;
    }
    await handleTonConnectSend();
    return;
  }
  const lastSentBeforeSign = state.lastTxSent;
  const guardMarket = currentMarket();
  if (guardMarket) {
    const guard = evaluateUnsafeActionGuard(tradeCtx(), guardMarket);
    if (guard) {
      state.built = null;
      state.buildError = guard.message;
      state.signError = null;
      state.inlinePqPrompt = false;
      showToast(t('toast_error'));
      render();
      return;
    }
    if (isTradeWalletChainMismatch(tradeCtx())) {
      state.built = null;
      state.buildError = walletChainMismatchMessage(tradeCtx());
      state.signError = state.buildError;
      state.inlinePqPrompt = false;
      showToast(t('toast_error'));
      render();
      return;
    }
    const signPlaceholderError = livePlaceholderGuardError(
      tradeCtx(),
      guardMarket,
      actionRequiresPqSignature(state.action)
        ? resolveEffectiveUserPositionAddress(tradeCtx(), guardMarket)
        : undefined
    );
    if (signPlaceholderError) {
      state.built = null;
      state.buildError = signPlaceholderError;
      state.signError = signPlaceholderError;
      state.inlinePqPrompt = false;
      showToast(t('toast_error'));
      render();
      return;
    }
    if (state.account !== null) {
      const posGate = evaluatePosInitRequirement(tradeCtx(), guardMarket);
      if (posGate.required) {
        state.built = null;
        state.buildError = posInitRequiredMessage(tradeCtx(), posGate);
        state.signError = state.buildError;
        state.inlinePqPrompt = false;
        showToast(t('toast_error'));
        render();
        return;
      }
    }
    const signBalanceCheck = checkAmountAgainstAvailableBalance(tradeCtx(), guardMarket);
    if (signBalanceCheck.insufficient) {
      state.built = null;
      state.buildError = signBalanceCheck.message;
      state.signError = null;
      state.inlinePqPrompt = false;
      showToast(t('toast_error'));
      render();
      return;
    }
  }
  state.signError = null;
  state.buildError = null;
  state.lastTxSent = false;
  state.localTestApplied = false;
  const snapshot = captureDraftSnapshot();
  const requiresPq = actionRequiresPqSignature(state.action);
  if (!requiresPq) {
    state.inlinePqPrompt = false;
    await handleBuild(false);
    if (!draftSnapshotMatches(snapshot)) {
      abortStaleDraft('both');
      showToast(t('toast_error'));
      render();
      return;
    }
    if (state.built && !state.buildError) {
      state.signError = null;
      showToast(t('toast_direct_built'));
    }
    return;
  }
  const keystore = state.unlockedKeystore;
  const passphrase = resolveUnlockedPassphraseCredential(state);
  if (!keystore || !passphrase) {
    if (typeof ctx.onRequestPqAuth === 'function' && ctx.onRequestPqAuth()) {
      return;
    }
    state.inlinePqPrompt = true;
    ctx.setPendingFocus('inline-pq-password');
    render();
    return;
  }
  state.inlinePqPrompt = false;
  const market = currentMarket();
  if (!market) {
    state.signError = tr('Рынок не выбран.', 'No market selected.');
    render();
    return;
  }
  const initialRootMismatch = resolveActiveMarketPqRootMismatch(tradeCtx(), market);
  if (initialRootMismatch) {
    const expShort = shortRootKeyId(initialRootMismatch.expectedRootHex);
    const locShort = shortRootKeyId(initialRootMismatch.localRootHex);
    state.signError = tr(
      `Этот рынок привязан к Quantum Key ${expShort}, но в браузере открыт ${locShort}. Восстановите копию ключа ${expShort} перед подписью.`,
      `This market is locked to Quantum Key ${expShort}, but this browser has ${locShort}. Restore your backup for ${expShort} before signing.`
    );
    render();
    return;
  }
  let slot = state.selectedSlot;
  if (keystoreVault && !keystoreVault.isBackupConfirmed(keystore)) {
    state.signError = tr(
      'Сначала сохраните резервную копию Quantum Key и подтвердите её в окне бэкапа — подпись заблокирована до подтверждения.',
      'Back up your Quantum Key recovery kit and confirm it in the backup gate before signing.'
    );
    render();
    return;
  }
  const owner = snapshot.ownerRaw;
  const recipientRaw = snapshot.recipientInput.trim();
  const actors: string[] = [];
  if (owner) actors.push(owner);
  if (recipientRaw) actors.push(recipientRaw);
  else if (owner) actors.push(owner);

  state.busy = tr('Проверка KYT и подготовка подписи…', 'KYT check & signing preflight…');
  render();
  try {
    const gate = await runKytScreenedAction(
      actors,
      tr('подпись PQ', 'PQ signing'),
      async () => {
        if (!draftStillMatches(snapshot, 'both')) return;
        if (walletAdapter.address && !state.account) {
          await fetchAccount();
          if (!draftStillMatches(snapshot, 'both')) return;
        }
        if (isTradeWalletChainMismatch(tradeCtx())) {
          state.built = null;
          state.buildError = walletChainMismatchMessage(tradeCtx());
          state.signError = state.buildError;
          return;
        }
        const signLivePlaceholderError = livePlaceholderGuardError(
          tradeCtx(),
          market,
          resolveEffectiveUserPositionAddress(tradeCtx(), market)
        );
        if (signLivePlaceholderError) {
          state.built = null;
          state.buildError = signLivePlaceholderError;
          state.signError = signLivePlaceholderError;
          return;
        }
        {
          const posGate = evaluatePosInitRequirement(tradeCtx(), market);
          if (posGate.required) {
            state.built = null;
            state.buildError = posInitRequiredMessage(tradeCtx(), posGate);
            state.signError = state.buildError;
            state.inlinePqPrompt = false;
            return;
          }
        }
        const liveBalanceCheck = checkAmountAgainstAvailableBalance(tradeCtx(), market);
        if (liveBalanceCheck.insufficient) {
          state.built = null;
          state.buildError = liveBalanceCheck.message;
          state.signError = liveBalanceCheck.message;
          return;
        }
        const keyVault = keystoreVault;
        let workingKeystore = keystore;
        let liveVerifiedRootHex: string | null = null;
        if (state.mode !== 'demo') {
          if (!keyVault) {
            const vaultErr = tr(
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
              positionAddress: resolveEffectiveUserPositionAddress(tradeCtx(), market),
              indexerBaseUrl: tradeCtx().state.client?.baseUrl ?? null,
            });
            if (!reconciled.onchain.initialized) {
              // The live UserPosition is not PQ-initialized: signing would burn
              // the first WOTS+C leaf. Fail closed with the activation prompt
              // (including deposit-first copy when the gate requires it).
              const posInitGate = evaluatePosInitRequirement(tradeCtx(), market);
              const posInitMsg = posInitRequiredMessage(tradeCtx(), posInitGate);
              state.built = null;
              state.buildError = posInitMsg;
              state.signError = posInitMsg;
              state.inlinePqPrompt = false;
              return;
            }
            const liveRootHex = normalizeRootHex64(reconciled.onchain.xmssRootHex);
            const activeRootHex = normalizeRootHex64(reconciled.keystore.public.root_hex);
            if (!liveRootHex || !activeRootHex || liveRootHex !== activeRootHex) {
              const expShort = shortRootKeyId(liveRootHex ?? '');
              const locShort = shortRootKeyId(activeRootHex ?? '');
              const mismatchErr = tr(
                `Этот рынок привязан к Quantum Key ${expShort}, но в браузере открыт ${locShort}. Восстановите копию ключа ${expShort} перед подписью.`,
                `This market is locked to Quantum Key ${expShort}, but this browser has ${locShort}. Restore your backup for ${expShort} before signing.`
              );
              state.built = null;
              state.buildError = mismatchErr;
              state.signError = mismatchErr;
              return;
            }
            liveVerifiedRootHex = liveRootHex;
            workingKeystore = reconciled.keystore;
            if (reconciled.updated) {
              state.unlockedKeystore = reconciled.keystore;
              syncLeafTrackerFromKeystore(reconciled.keystore);
            }
          } catch (err) {
            const msg = humanizePreSignError(
              tradeCtx(),
              errorMessage(
                err,
                tr(
                  'Не удалось сверить PQ-слоты с ончейн-состоянием',
                  'Failed to reconcile PQ slots with on-chain state'
                )
              )
            );
            state.built = null;
            state.buildError = msg;
            state.signError = msg;
            return;
          }
        }
        const rootMismatch = liveVerifiedRootHex
          ? null
          : resolveActiveMarketPqRootMismatch(tradeCtx(), market);
        if (rootMismatch) {
          const expShort = shortRootKeyId(rootMismatch.expectedRootHex);
          const locShort = shortRootKeyId(rootMismatch.localRootHex);
          const mismatchErr = tr(
            `Этот рынок привязан к Quantum Key ${expShort}, но в браузере открыт ${locShort}. Восстановите копию ключа ${expShort} перед подписью.`,
            `This market is locked to Quantum Key ${expShort}, but this browser has ${locShort}. Restore your backup for ${expShort} before signing.`
          );
          state.built = null;
          state.buildError = mismatchErr;
          state.signError = mismatchErr;
          return;
        }
        if (needsPqKeyAutoRenewal(workingKeystore, PQ_ROTATION_RESERVE_LEAVES)) {
          const autoRenew = ctx.onAutoRenewPqKey ?? tradeCtx().onAutoRenewPqKey;
          if (typeof autoRenew === 'function') {
            state.built = null;
            state.buildError = null;
            state.signError = null;
            state.busy = null;
            const renewed = await autoRenew({ resumeAction: true });
            if (!renewed) {
              const renewError =
                typeof state.pqModalError === 'string' && state.pqModalError.trim().length > 0
                  ? state.pqModalError
                  : tr(
                      'Обновление Quantum Key не завершено — обновите ключ, чтобы продолжить.',
                      'Quantum Key renewal did not complete — renew your key to continue.'
                    );
              state.built = null;
              state.buildError = renewError;
              state.signError = renewError;
              if (!state.pqModalOpen && !state.recoveryModalOpen) {
                showToast(renewError);
              }
              render();
            }
            return;
          }
          const reserveErr = tr(
            'Осталось 8 резервных подписей — обновите Quantum Key, чтобы продолжить.',
            'Only 8 reserved signatures left — renew your Quantum Key to continue.'
          );
          state.built = null;
          state.buildError = reserveErr;
          state.signError = reserveErr;
          return;
        }
        const slotResolution = resolveAvailableSigningSlot(workingKeystore, slot);
        if (!slotResolution) {
          const slotErr = tr(
            'Все 4 096 подписей этого Quantum Key использованы.',
            'All 4,096 signatures on this Quantum Key are used.'
          );
          state.built = null;
          state.buildError = slotErr;
          state.signError = slotErr;
          return;
        }
        if (slotResolution.rolledOver) {
          saveSelectedPqSlot(keyVault?.backingStorage(), slotResolution.slot);
          slot = slotResolution.slot;
          state.selectedSlot = slotResolution.slot;
          syncLeafTrackerFromKeystore(workingKeystore);
          // Live rollover stays silent; local demo retains its existing hint.
          if (state.mode === 'demo') {
            showToast(
              tr(
                `Переключено на слот устройства ${slotResolution.slot + 1} (в предыдущем закончились подписи).`,
                `Switched to Device slot ${slotResolution.slot + 1} because the previous slot had 0 signatures left.`
              )
            );
          }
        }
        const height = workingKeystore.public.height;
        const capacity = 1 << (height - 2);
        const slotInfo = workingKeystore.public.slots[slot];
        if (!slotInfo || slotInfo.next_leaf >= capacity) {
          const slotErr = tr(
            `Слот устройства ${slot} исчерпан; выберите другой слот или ротируйте ключ.`,
            `Device slot ${slot} is exhausted; rotate or choose another slot.`
          );
          state.built = null;
          state.buildError = slotErr;
          state.signError = slotErr;
          return;
        }
        const leafIdx = slot * capacity + slotInfo.next_leaf;
        const validUntil = Math.floor(Date.now() / 1000) + 600;
        const opId =
          state.built && !state.built.signed && !lastSentBeforeSign
            ? state.built.opId
            : nextOpId();
        const prepared = await prepareBuildParams(tradeCtx(), {
          market,
          opId,
          leafIdx,
          validUntil,
          preview: true,
        });
        if (!draftStillMatches(snapshot, 'both')) return;
        if (!prepared.params || prepared.error) {
          const buildParamsError = humanizePreSignError(
            tradeCtx(),
            prepared.error ?? tr('Некорректные параметры сборки', 'Invalid build parameters')
          );
          state.buildError = buildParamsError;
          state.signError = prepared.error ? buildParamsError : null;
          state.built = null;
          return;
        }
        const signHasDebt = positionHasDebt(
          resolveActivePositionRecord(market.marketId),
          marketLoanDecimals(market)
        );
        const signNowSec = Math.floor(Date.now() / 1000);
        const signPriceDependent =
          state.action === 'borrow' ||
          (state.action === 'withdraw_col' && signHasDebt);
        const signPriceGuard = signPriceDependent
          ? resolveGuardMarketPricesUsd(tradeCtx(), market, prepared.proof ?? null, signNowSec)
          : null;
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
          priceGuardError: signPriceDependent ? signPriceGuard?.error ?? null : null,
          market,
        });
        if (preSignRefusal) {
          const friendlyRefusal = humanizePreSignError(tradeCtx(), preSignRefusal);
          state.signError = friendlyRefusal;
          state.buildError = friendlyRefusal;
          state.built = null;
          return;
        }
        let preview: BuiltTransaction;
        try {
          preview = buildTransaction({
            ...prepared.params,
            signatureHeight: workingKeystore.public.height,
          });
        } catch (err) {
          state.buildError = humanizePreSignError(
            tradeCtx(),
            errorMessage(
              err,
              tr('Не удалось собрать payload транзакции', 'Failed to build transaction payload')
            )
          );
          state.signError = state.buildError;
          state.built = null;
          return;
        }
        if (!preview.requiresPqSignature || !preview.pqMessage) {
          state.buildError = tr(
            'PQ-действие не сформировало PQ-сообщение.',
            'PQ action did not produce a PQ message.'
          );
          return;
        }
        if (isTradeWalletChainMismatch(tradeCtx())) {
          state.built = null;
          state.buildError = walletChainMismatchMessage(tradeCtx());
          state.signError = state.buildError;
          return;
        }
        const freshProofError = validateOracleProofFreshness(
          tradeCtx(),
          market,
          prepared.proof ?? null,
          state.action,
          signHasDebt,
          signNowSec
        );
        if (freshProofError) {
          const friendlyProofError = humanizePreSignError(tradeCtx(), freshProofError);
          state.built = null;
          state.buildError = friendlyProofError;
          state.signError = friendlyProofError;
          return;
        }
        state.busy = tr(
          'Подпись WOTS+C-256-Fast в WASM (commit-before-sign)…',
          'Signing WOTS+C-256-Fast in WASM (commit-before-sign)…'
        );
        render();
        const contractAddr = hexToBytesStrict(preview.pqMessage.contractAddrHex, 'contractAddr', 32);
        const payloadHash = preview.pqMessage.payloadHash;
        const started = nowMs();
        try {
          if (!keyVault) throw new Error('Persistent keystore vault is unavailable');
          const result = await signWithAegisPqKeystoreFromVault({
            vault: keyVault,
            expectedKeystore: workingKeystore,
            passphrase,
            slot,
            validUntil,
            message: {
              workchain: 0,
              contractAddr,
              networkId: preview.pqMessage.networkId,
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
          if (!draftStillMatches(snapshot, 'both')) {
            state.unlockedKeystore = result.keystore;
            syncLeafTrackerFromKeystore(result.keystore);
            return;
          }
          const signedAt = nowMs();
          const verified = await verifyAegisPqSignature({
            keystore: result.keystore,
            msgHash: result.msgHash,
            leafIdx: result.reservation.leafIdx,
            signature: result.signature,
          });
          if (!draftStillMatches(snapshot, 'both')) {
            state.unlockedKeystore = result.keystore;
            syncLeafTrackerFromKeystore(result.keystore);
            return;
          }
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
          recordSessionTransaction(signedBuild, true);
          const signatureHex = bytesToHexLowerLocal(result.signature.signature);
          const signaturePreview =
            signatureHex.length > 96
              ? `${signatureHex.slice(0, 96)}… (${result.signature.signature.length} ${tr('байт', 'bytes')})`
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
          if (!draftSnapshotMatches(snapshot)) {
            abortStaleDraft('both');
            showToast(t('toast_error'));
            return;
          }
          state.signError = humanizePreSignError(
            tradeCtx(),
            tr(
              `Ошибка подписи PQ: ${errorMessage(err, 'неизвестная ошибка')}`,
              `PQ signing failed: ${errorMessage(err, 'unknown error')}`
            )
          );
          showToast(t('toast_error'));
        } finally {
          reconcileKeystoreFromVault();
        }
      }
    );
    if (!draftSnapshotMatches(snapshot)) {
      abortStaleDraft('both');
      showToast(t('toast_error'));
    } else if (!gate.allowed) {
      state.built = null;
      state.signError = humanizePreSignError(
        tradeCtx(),
        gate.error ?? tr('KYT-проверка отклонила подпись PQ', 'KYT screening refused PQ signing')
      );
      state.buildError = state.signError;
    }
  } catch (err) {
    if (!draftSnapshotMatches(snapshot)) {
      abortStaleDraft('both');
    } else {
      state.signError = humanizePreSignError(
        tradeCtx(),
        tr(
          `Ошибка подписи PQ: ${errorMessage(err, 'неизвестная ошибка')}`,
          `PQ signing failed: ${errorMessage(err, 'unknown error')}`
        )
      );
    }
    showToast(t('toast_error'));
  } finally {
    state.busy = null;
    render();
  }
}

async function applyLocalTestBuiltAction(): Promise<void> {
  const built = state.built;
  const market = currentMarket();
  if (!built || !market || state.localTestApplied) return;
  const livePrices = resolveLiveMarketPricesUsd(ctx, market);
  if (!livePrices) {
    const message = tr(
      'Живые цены ещё загружаются — повторите через секунду.',
      'Live prices are still loading — try again in a moment.'
    );
    state.buildError = message;
    state.signError = message;
    showToast(t('toast_error'));
    render();
    return;
  }
  const isOneClickWrap = built.action === 'wton_wrap' && built.oneClickWtonSubOp !== null;
  const attemptedAction = effectiveLocalTestAction(built);
  const details = sessionBuiltAmountDetails(built, market, state.exitIsCol);
  const appliedIsCol =
    attemptedAction === 'deposit_col' ||
    attemptedAction === 'withdraw_col' ||
    (attemptedAction === 'emergency_exit' && state.exitIsCol);
  const appliedDecimals = isOneClickWrap
    ? actionDecimalsFor(market, attemptedAction, appliedIsCol)
    : details.decimals;
  const assetAmount = resolveBuiltAssetAmount(
    built,
    market,
    state.amountInput,
    state.exitIsCol
  );
  const amountHuman =
    assetAmount !== null && assetAmount > 0n
      ? unitsToNumber(assetAmount, appliedDecimals)
      : 0;
  const result = ctx.applyLocalTestAction(
    market,
    attemptedAction,
    amountHuman,
    livePrices.colPriceUsd,
    livePrices.loanPriceUsd,
    state.exitIsCol
  );
  if (!result.ok) {
    const message = tr(
      result.errorRu ?? 'Не удалось применить операцию локально',
      result.errorEn ?? 'Failed to apply operation locally'
    );
    state.buildError = message;
    state.signError = null;
    state.localTestApplied = false;
    state.built = null;
    showToast(t('toast_error'));
    render();
    return;
  }
  state.localTestApplied = true;
  state.lastTxSent = false;
  state.buildError = null;
  state.signError = null;
  recordSessionTransaction(built, true, { flowUsdDelta: result.flowUsdDelta });
  const noticeAction = isOneClickWrap ? attemptedAction : built.action;
  state.walletNotice = tr(
    `Операция применена локально (тест): ${actionDisplayLabel(noticeAction)} · ${displayPairLabel(market.colSymbol, market.loanSymbol)}`,
    `Operation applied locally (test): ${actionDisplayLabel(noticeAction)} · ${displayPairLabel(market.colSymbol, market.loanSymbol)}`
  );
  showToast(tr('Применено локально (тест) ✓', 'Applied locally (test) ✓'));
  render();
}

async function finishPrimaryAction(): Promise<void> {
  if (!state.built) return;
  if (state.built.signed === true && !state.lastTxSent && !state.localTestApplied) {
    state.signError = null;
    state.buildError = null;
  } else if (state.buildError || state.signError) {
    return;
  }
  if (isLocalTestMode()) {
    await applyLocalTestBuiltAction();
    return;
  }
  if (!state.lastTxSent && walletAdapter.mode === 'tonconnect' && walletAdapter.address) {
    await handleTonConnectSend();
  }
  render();
}

async function handlePrimaryAction(): Promise<void> {
  if (state.busy) return;
  if (!walletAdapter.address) {
    openWalletModal();
    return;
  }
  const market = currentMarket();
  if (market) {
    const guard = evaluateUnsafeActionGuard(tradeCtx(), market);
    if (guard) {
      state.built = null;
      state.buildError = guard.message;
      state.signError = null;
      state.inlinePqPrompt = false;
      showToast(t('toast_error'));
      render();
      return;
    }
  }
  if (state.localTestApplied) {
    showToast(
      tr('Операция уже применена локально', 'Operation already applied locally')
    );
    return;
  }
  if (state.built?.signed === true && !state.lastTxSent) {
    state.signError = null;
    state.buildError = null;
    state.inlinePqPrompt = false;
    await handleSignAndBuild();
    render();
    return;
  }
  const snapshot = captureDraftSnapshot();
  await handleSignAndBuild();
  if (!draftSnapshotMatches(snapshot)) {
    abortStaleDraft('both');
    showToast(t('toast_error'));
    render();
    return;
  }
  if (
    state.inlinePqPrompt ||
    (actionRequiresPqSignature(state.action) &&
      (!state.unlockedKeystore || !resolveUnlockedPassphraseCredential(state)))
  ) {
    return;
  }
  await finishPrimaryAction();
  if (!state.lastTxSent && !state.localTestApplied && !draftSnapshotMatches(snapshot)) {
    abortStaleDraft('both');
    showToast(t('toast_error'));
    render();
  }
}

function primaryActionVerb(): string {
  switch (state.action) {
    case 'supply':
      return tr('Внести', 'Supply');
    case 'borrow':
      return tr('Занять', 'Borrow');
    case 'deposit_col':
      return tr('Пополнить залог', 'Add collateral');
    case 'repay':
      return tr('Погасить', 'Repay');
    case 'withdraw_col':
    case 'withdraw_sup':
      return tr('Вывести', 'Withdraw');
    case 'emergency_exit':
      return tr('Экстренный выход', 'Emergency exit');
    case 'claim_refund':
      return tr('Забрать возврат', 'Claim refund');
    case 'wton_wrap':
      return tr('Обернуть GRAM', 'Wrap GRAM');
    default:
      return tr('Выполнить', 'Submit');
  }
}

function primaryActionLabel(market: MarketTelemetry): string {
  if (!walletAdapter.address) return t('nav_connect_wallet');
  const verb = primaryActionVerb();
  if (state.action === 'claim_refund') return verb;
  const decimals = actionDecimals(market);
  const symbol = actionSymbol(market);
  const parsed = parseDecimalUnits(state.amountInput, decimals);
  if (parsed === null || parsed <= 0n) return verb;
  const amount = unitsToNumber(parsed, decimals);
  if (!Number.isFinite(amount) || amount <= 0) return verb;
  return `${verb} ${formatNumberAmount(amount)} ${symbol}`;
}

async function handleInlinePqSubmit(mode: 'unlock' | 'create', password: string): Promise<void> {
  if (state.busy) return;
  if (!password) {
    state.ksStatus = 'Enter a password (never persisted to storage).';
    state.ksStatusKind = 'error';
    ctx.setPendingFocus('inline-pq-password');
    render();
    return;
  }
  if (mode === 'create') {
    const passwordError = newKeystorePasswordError(password);
    if (passwordError) {
      state.ksStatus = passwordError;
      state.ksStatusKind = 'error';
      ctx.setPendingFocus('inline-pq-password');
      render();
      return;
    }
  }
  if (mode === 'unlock') {
    if (!hasLiveStoredKeystore()) {
      state.hasStoredKeystore = false;
      state.ksStatus = 'No encrypted Tinta PQ Keystore v1 stored yet.';
      state.ksStatusKind = 'error';
      ctx.setPendingFocus('inline-pq-password');
      render();
      return;
    }
    state.hasStoredKeystore = true;
    await unlockKeystore(password);
  } else {
    if (!keystoreVault) {
      state.ksStatus = 'Persistent local storage is unavailable.';
      state.ksStatusKind = 'error';
      ctx.setPendingFocus('inline-pq-password');
      render();
      return;
    }
    let existing: AegisPqKeystoreV1 | null = null;
    try {
      existing = keystoreVault.loadKeystore();
    } catch {
      state.hasStoredKeystore = true;
      state.ksStatus = 'Stored encrypted keystore is corrupted. Import a valid backup.';
      state.ksStatusKind = 'error';
      ctx.setPendingFocus('inline-pq-password');
      render();
      return;
    }
    if (existing) {
      state.hasStoredKeystore = true;
      state.ksStatus =
        'Encrypted Tinta PQ Keystore v1 found in local storage. Enter password to unlock.';
      state.ksStatusKind = 'info';
      ctx.setPendingFocus('inline-pq-password');
      render();
      return;
    }
    await createEncryptedKeystore(password);
    if (state.recoveryModalOpen) {
      // Mandatory first-key backup gate takes precedence over signing flow.
      state.inlinePqPrompt = false;
      state.ksStatusKind = 'ok';
      render();
      return;
    }
  }
  if (state.unlockedKeystore && resolveUnlockedPassphraseCredential(state)) {
    state.inlinePqPrompt = false;
    state.signError = null;
    state.buildError = null;
    render();
    const resendingSigned = state.built?.signed === true && !state.lastTxSent;
    await handleSignAndBuild();
    if (!state.inlinePqPrompt && !resendingSigned) await finishPrimaryAction();
  } else {
    ctx.setPendingFocus('inline-pq-password');
    render();
  }
}

async function handleClaimRefund(isCol: boolean): Promise<void> {
  if (state.busy) return;
  state.pendingTradeTx = null;
  state.action = 'claim_refund';
  state.claimIsCol = isCol;
  state.built = null;
  state.buildError = null;
  state.signError = null;
  state.localTestApplied = false;
  await handleBuild();
  if (state.built && isLocalTestMode()) {
    await applyLocalTestBuiltAction();
    return;
  }
  if (state.built && walletAdapter.mode === 'tonconnect') {
    await handleTonConnectSend();
  }
  render();
}

function resolveTonConnectDestination(built: BuiltTransaction): {
  address: Address | null;
  error: string | null;
} {
  if (isJettonAction(built.action)) {
    if (!built.userJettonWalletAddress) {
      return {
        address: null,
        error:
          'userJettonWalletAddress is missing — configure market jetton metadata (master/walletCode/layout) or provide an explicit userJettonWalletAddress before TON Connect Send; jetton transfers must never be sent to the Pool contract.',
      };
    }
    return { address: built.userJettonWalletAddress, error: null };
  }
  if (isDirectPoolAction(built.action)) {
    if (!built.poolAddress) {
      return { address: null, error: 'Refund destination address is missing.' };
    }
    return { address: built.poolAddress, error: null };
  }
  if (built.action === 'wton_wrap') {
    if (!built.wtonMasterAddress) {
      return { address: null, error: 'wTON master address is missing for wton_wrap.' };
    }
    return { address: built.wtonMasterAddress, error: null };
  }
  if (!built.userPositionAddress) {
    return { address: null, error: 'UserPosition address is missing for PQ action.' };
  }
  if (
    state.mode !== 'demo' &&
    isDeterministicUserPositionPlaceholder(built.userPositionAddress, built.marketId)
  ) {
    return {
      address: null,
      error:
        'Deterministic UserPosition placeholder 0xb0… is forbidden in Live Mode; load the real indexed UserPosition address before TON Connect Send.',
    };
  }
  return { address: built.userPositionAddress, error: null };
}

async function handleTonConnectSend(): Promise<void> {
  if (state.busy) return;
  const pendingCheckMarket = currentMarket();
  if (pendingCheckMarket && isPendingTradeTxDuplicate(tradeCtx(), pendingCheckMarket)) {
    return;
  }
  state.signError = null;
  state.buildError = null;
  state.lastTxSent = false;
  const sendFn = walletAdapter.sendTransaction?.bind(walletAdapter);
  if (walletAdapter.mode !== 'tonconnect' || !sendFn) {
    state.signError = tr(
      'Подключите кошелёк перед отправкой через TON Connect.',
      'Connect a wallet before using TON Connect Send.'
    );
    render();
    return;
  }
  const owner = ctx.walletAddressRaw();
  if (!owner) {
    state.signError = tr(
      'Подключите кошелёк перед отправкой через TON Connect.',
      'Connect a wallet before using TON Connect Send.'
    );
    render();
    return;
  }
  const market = currentMarket();
  if (!market) {
    state.signError = tr('Рынок не выбран.', 'No market selected.');
    render();
    return;
  }
  const snapshot = captureDraftSnapshot(market.marketId);
  const connectedChain = walletAdapter.connectedChain;
  const expectedChain =
    state.mode === 'demo'
      ? String(currentNetworkId())
      : expectedChainForMode(state.mode);
  if (
    (!connectedChain || connectedChain !== expectedChain) &&
    (state.mode === 'demo' || isWalletChainMismatch(state.mode, connectedChain))
  ) {
    state.signError = tr(
      'Кошелёк подключён к другой сети TON — переключите сеть в кошельке или в настройках',
      'Wallet is connected to a different TON network — switch networks in your wallet or settings'
    );
    showToast(t('toast_error'));
    render();
    return;
  }
  const recipientRaw = snapshot.recipientInput.trim() || owner;
  const actors = [owner, recipientRaw];
  let sentSuccessfully = false;
  let sentInfo: {
    marketId: number;
    action: TradeAction;
    amountInput: string;
    amountLabel: string;
  } | null = null;
  state.busy = tr('Отправка через TON Connect…', 'Sending via TON Connect…');
  render();
  try {
    const gate = await runKytScreenedAction(
      actors,
      tr('отправка TON Connect', 'TON Connect Send'),
      async () => {
        if (!draftStillMatches(snapshot, 'both')) return;
        if (!state.account) {
          await fetchAccount();
          if (!draftStillMatches(snapshot, 'both')) return;
        }
        let built =
          state.built && (state.built.signed || !state.built.requiresPqSignature) ? state.built : null;
        if (!built) {
          const opId = nextOpId();
          const validUntil = Math.floor(Date.now() / 1000) + 600;
          const prepared = await prepareBuildParams(tradeCtx(), {
            market,
            opId,
            leafIdx: previewLeafIdx(),
            validUntil,
            preview: true,
          });
          if (!draftStillMatches(snapshot, 'both')) return;
          if (!prepared.params || prepared.error) {
            state.signError = humanizePreSignError(
              tradeCtx(),
              prepared.error ?? tr('Некорректные параметры отправки', 'Invalid send parameters')
            );
            return;
          }
          try {
            const sendKeystore = resolveLocalPqKeystore(tradeCtx());
            const preview = buildTransaction({
              ...prepared.params,
              ...(sendKeystore ? { signatureHeight: sendKeystore.public.height } : {}),
            });
            if (preview.requiresPqSignature && !preview.signed) {
              state.signError = humanizePreSignError(
                tradeCtx(),
                tr(
                  'Подпишите это PQ-действие ключом WOTS+C перед отправкой через TON Connect.',
                  'Sign this PQ action with the WOTS+C keystore before TON Connect Send.'
                )
              );
              return;
            }
            built = preview;
          } catch (err) {
            state.signError = humanizePreSignError(
              tradeCtx(),
              errorMessage(
                err,
                tr('Не удалось собрать payload TON Connect', 'Failed to build TON Connect payload')
              )
            );
            return;
          }
        }
        if (built.owner.toRawString().toLowerCase() !== owner.toLowerCase()) {
          state.built = null;
          state.signError = tr(
            'Черновик транзакции собран для другого кошелька — пересоберите его перед отправкой.',
            'This transaction draft was built for a different wallet — rebuild it before sending.'
          );
          return;
        }
        if (isJettonAction(built.action) && !built.userJettonWalletAddress) {
          state.signError = humanizePreSignError(
            tradeCtx(),
            (state.mode !== 'demo'
              ? tr('Live Mode TON Connect Send отклонён: ', 'Live Mode TON Connect Send refused: ')
              : '') +
              tr(
                'адрес userJettonWalletAddress отсутствует — настройте метаданные jetton рынка (master/walletCode/layout) или укажите userJettonWalletAddress; переводы jetton никогда не отправляются на контракт пула.',
                'userJettonWalletAddress is missing — configure market jetton metadata (master/walletCode/layout) or provide an explicit userJettonWalletAddress; jetton transfers must never be sent to the Pool contract.'
              )
          );
          return;
        }
        if (state.mode !== 'demo') {
          const poolRaw =
            built.poolAddress?.toRawString() ?? resolvePoolAddressForGuard(tradeCtx(), market);
          const builtDestRaw = built.destinationAddress?.toRawString() ?? '';
          if (
            isPlaceholderAddress(poolRaw) ||
            (builtDestRaw.length > 0 && isPlaceholderAddress(builtDestRaw))
          ) {
            state.signError = contractAddressNotConfiguredMessage(tradeCtx());
            return;
          }
        }
        const dest = resolveTonConnectDestination(built);
        if (!dest.address) {
          state.signError = humanizePreSignError(
            tradeCtx(),
            dest.error ??
              tr('Некорректный адрес TON Connect.', 'Invalid TON Connect Send destination.')
          );
          return;
        }
        if (state.mode !== 'demo') {
          const destRaw = dest.address.toRawString();
          const poolRaw =
            built.poolAddress?.toRawString() ?? resolvePoolAddressForGuard(tradeCtx(), market);
          if (isPlaceholderAddress(destRaw) || isPlaceholderAddress(poolRaw)) {
            state.signError = contractAddressNotConfiguredMessage(tradeCtx());
            return;
          }
        }
        if (!draftStillMatches(snapshot, 'both')) return;
        const networkId = built.pqMessage?.networkId ?? currentNetworkId();
        const request = toTonConnectRequest({
          destination: dest.address.toRawString(),
          amountNano: built.attachedTonNano,
          payloadBase64: built.bocBase64,
          network: String(networkId),
        });
        const liveConnectedChain = walletAdapter.connectedChain;
        if (
          (!liveConnectedChain || liveConnectedChain !== expectedChain) &&
          (state.mode === 'demo' ||
            isWalletChainMismatch(state.mode, liveConnectedChain))
        ) {
          state.signError = tr(
            'Кошелёк подключён к другой сети TON — переключите сеть в кошельке или в настройках',
            'Wallet is connected to a different TON network — switch networks in your wallet or settings'
          );
          showToast(t('toast_error'));
          return;
        }
        // Bind pending-send metadata to the draft that produced the submitted
        // request, not a mid-confirmation input edit.
        const pendingAction: TradeAction = snapshot.action;
        const pendingAmountInput = snapshot.amountInput;
        const pendingExitIsCol = snapshot.exitIsCol;
        try {
          await sendFn(request);
          const details = sessionBuiltAmountDetails(built, market, pendingExitIsCol);
          const assetAmount = resolveBuiltAssetAmount(
            built,
            market,
            pendingAmountInput,
            pendingExitIsCol
          );
          let amountLabel: string;
          if (assetAmount !== null && assetAmount > 0n) {
            amountLabel = `${formatUnitsCompact(assetAmount, details.decimals)} ${details.symbol}`;
          } else if (pendingAction === 'claim_refund') {
            const sideSymbol = displayTokenSymbol(
              snapshot.claimIsCol ? market.colSymbol : market.loanSymbol
            );
            amountLabel = tr(`Возврат ${sideSymbol}`, `Refund ${sideSymbol}`);
          } else {
            amountLabel = `${pendingAmountInput} ${actionSymbol(market)}`;
          }
          const explorerUrlRaw = owner
            ? tonviewerAddressUrl(explorerNetworkForMode(state.mode), owner)
            : '';
          state.pendingTradeTx = {
            marketId: market.marketId,
            action: pendingAction,
            amountInput: pendingAmountInput,
            amountLabel,
            sentAtMs: Date.now(),
            explorerUrl: explorerUrlRaw || null,
          };
          recordSessionTransaction(built, true);
          state.lastTxSent = true;
          state.built = null;
          state.walletNotice = tr(
            `TON Connect Send отправлен (${actionDisplayLabel(built.action)}, рынок #${built.marketId}, сеть ${networkId}).`,
            `TON Connect Send submitted (${built.actionLabel}, market #${built.marketId}, network ${networkId}).`
          );
          sentSuccessfully = true;
          sentInfo = {
            marketId: market.marketId,
            action: pendingAction,
            amountInput: pendingAmountInput,
            amountLabel,
          };
          showToast(
            tr(
              'Отправлено в кошелёк — ожидаем подтверждение сети',
              'Submitted to wallet — awaiting on-chain confirmation'
            )
          );
        } catch (err) {
          state.signError = friendlyWalletError(err, ctx.tr);
          showToast(t('toast_error'));
        }
      }
    );
    if (!draftSnapshotMatches(snapshot)) {
      abortStaleDraft('both');
      showToast(t('toast_error'));
    } else if (!gate.allowed) {
      state.signError = humanizePreSignError(
        tradeCtx(),
        gate.error ??
          tr('KYT-проверка отклонила отправку TON Connect', 'KYT screening refused TON Connect Send')
      );
      showToast(t('toast_error'));
    }
  } catch (err) {
    if (!draftSnapshotMatches(snapshot)) {
      abortStaleDraft('both');
    } else {
      state.signError = friendlyWalletError(err, ctx.tr);
    }
    showToast(t('toast_error'));
  } finally {
    state.busy = null;
    if (sentSuccessfully) {
      if (sentInfo && typeof ctx.onTradeTxSent === 'function') {
        try {
          ctx.onTradeTxSent(sentInfo);
        } catch {
          // Consumer notification is best-effort.
        }
      }
      void ctx.refreshWalletAfterSend?.();
    }
    render();
  }
}

// ---------------------------------------------------------------------------
// Session transaction tracking
// ---------------------------------------------------------------------------

function sessionFlowDeltaUsd(built: BuiltTransaction, market: MarketTelemetry): number {
  const effectiveAction = effectiveSessionAction(built);
  const assetAmount = resolveBuiltAssetAmount(
    built,
    market,
    state.amountInput,
    state.exitIsCol
  );
  if (assetAmount === null || assetAmount <= 0n) return 0;
  const isInflow = effectiveAction === 'supply' || effectiveAction === 'deposit_col';
  const isOutflow =
    effectiveAction === 'withdraw_sup' ||
    effectiveAction === 'withdraw_col' ||
    effectiveAction === 'emergency_exit';
  if (!isInflow && !isOutflow) return 0;
  const metrics = currentMetrics(market);
  const details = sessionBuiltAmountDetails(built, market, state.exitIsCol);
  const tokenPriceUsd = details.isColToken
    ? metrics.oracleColPriceUsd
    : metrics.oracleLoanPriceUsd;
  const usd = unitsToNumber(assetAmount, details.decimals) * tokenPriceUsd;
  if (!Number.isFinite(usd) || usd <= 0) return 0;
  return isInflow ? usd : -usd;
}

function addRecordedSessionFlow(opKey: string, marketId: number, delta: number): void {
  if (!Number.isFinite(delta) || delta === 0) return;
  if (recordedFlowOps.has(opKey)) return;
  recordedFlowOps.add(opKey);
  state.sessionFlowsUsd[marketId] = (state.sessionFlowsUsd[marketId] ?? 0) + delta;
}

function recordSessionTransaction(
  built: BuiltTransaction,
  signed: boolean,
  options?: { flowUsdDelta?: number }
): void {
  const market = sortedMarkets().find((m) => m.marketId === built.marketId);
  if (!market) return;
  const key = built.opId.toString();
  const existing = recordedSessionOps.get(key);
  if (existing) {
    existing.signed = existing.signed || signed;
    if (options && options.flowUsdDelta !== undefined) {
      addRecordedSessionFlow(key, market.marketId, options.flowUsdDelta);
    }
    return;
  }
  const effectiveAction = effectiveSessionAction(built);
  const details = sessionBuiltAmountDetails(built, market, state.exitIsCol);
  const assetAmount = resolveBuiltAssetAmount(
    built,
    market,
    state.amountInput,
    state.exitIsCol
  );
  const amountText =
    assetAmount !== null && assetAmount > 0n
      ? `${formatUnitsCompact(assetAmount, details.decimals)} ${details.symbol}`
      : effectiveAction === 'claim_refund'
        ? tr('возврат', 'refund')
        : '—';
  const hashSource = built.payloadHashHex || built.bocHex || '';
  const entry: TradeSessionTx = {
    timeSec: Math.floor(Date.now() / 1000),
    marketLabel: displayPairLabel(market.colSymbol, market.loanSymbol),
    actionLabel: actionDisplayLabel(effectiveAction),
    amountText,
    signed,
    hashShort: hashSource ? `${hashSource.slice(0, 10)}…` : '—',
  };
  recordedSessionOps.set(key, entry);
  state.sessionTxHistory.push(entry);
  while (state.sessionTxHistory.length > 20) {
    const removed = state.sessionTxHistory.shift();
    if (!removed) break;
    for (const [opKey, value] of recordedSessionOps) {
      if (value === removed) {
        recordedSessionOps.delete(opKey);
        recordedFlowOps.delete(opKey);
        break;
      }
    }
  }
  if (options && options.flowUsdDelta !== undefined) {
    addRecordedSessionFlow(key, market.marketId, options.flowUsdDelta);
  } else if (!isLocalTestMode()) {
    addRecordedSessionFlow(key, market.marketId, sessionFlowDeltaUsd(built, market));
  }
}


  return {
    handleBuild,
    handleSignAndBuild,
    finishPrimaryAction,
    handlePrimaryAction,
    handleInlinePqSubmit,
    handleClaimRefund,
    handleTonConnectSend,
    primaryActionLabel,
    previewLeafIdx,
  };
}

export function resolveTonConnectDestinationFor(
  built: BuiltTransaction,
  mode: 'mainnet' | 'testnet' | 'demo'
): { address: Address | null; error: string | null } {
  if (isJettonAction(built.action)) {
    if (!built.userJettonWalletAddress) {
      return {
        address: null,
        error:
          'userJettonWalletAddress is missing — configure market jetton metadata (master/walletCode/layout) or provide an explicit userJettonWalletAddress before TON Connect Send; jetton transfers must never be sent to the Pool contract.',
      };
    }
    return { address: built.userJettonWalletAddress, error: null };
  }
  if (isDirectPoolAction(built.action)) {
    if (!built.poolAddress) {
      return { address: null, error: 'Refund destination address is missing.' };
    }
    return { address: built.poolAddress, error: null };
  }
  if (built.action === 'wton_wrap') {
    if (!built.wtonMasterAddress) {
      return { address: null, error: 'wTON master address is missing for wton_wrap.' };
    }
    return { address: built.wtonMasterAddress, error: null };
  }
  if (!built.userPositionAddress) {
    return { address: null, error: 'UserPosition address is missing for PQ action.' };
  }
  if (mode !== 'demo' && isDeterministicUserPositionPlaceholder(built.userPositionAddress, built.marketId)) {
    return {
      address: null,
      error:
        'Deterministic UserPosition placeholder 0xb0… is forbidden in Live Mode; load the real indexed UserPosition address before TON Connect Send.',
    };
  }
  return { address: built.userPositionAddress, error: null };
}


// ---------------------------------------------------------------------------
// Market data helpers (state-backed, shared with appMain)
// ---------------------------------------------------------------------------

export interface MarketDataState {
  marketsResp: { markets: MarketTelemetry[] } | null;
  livePrices: LiveMarketPricesSnapshot | null;
  mode?: 'mainnet' | 'testnet' | 'demo';
  selectedMarketId: number;
  account: { positions?: UserPositionRecord[] } | null;
  poolAddressInput: string;
  registry: ProtocolRegistryResponse | null;
}

export interface MarketDataHelpers {
  sortedMarkets(): MarketTelemetry[];
  currentMarket(): MarketTelemetry | null;
  currentMetrics(market: MarketTelemetry): MarketMetrics;
  resolveSelectedPoolAddress(marketId: number): string | null;
  resolveActivePositionRecord(marketId: number): UserPositionRecord | null;
  normalizeAddressKey(raw: string | undefined | null): string;
}

export function createMarketDataHelpers(state: MarketDataState): MarketDataHelpers {
  const sortedMarkets = (): MarketTelemetry[] =>
    [...(state.marketsResp?.markets ?? [])].sort((a, b) => a.marketId - b.marketId);
  const currentMarket = (): MarketTelemetry | null =>
    sortedMarkets().find((m) => m.marketId === state.selectedMarketId) ?? null;
  const liveTokenEntry = (symbol: string): { priceUsd: number; diff24hPct: number | null } | null => {
    const normalized = normalizeMarketTokenSymbol(symbol);
    const snapshot = state.livePrices;
    if (!snapshot) {
      if (state.mode === 'demo') {
        const fallback = DEMO_OFFLINE_PRICES_USD[normalized];
        if (fallback !== undefined) return { priceUsd: fallback, diff24hPct: 0 };
      }
      return null;
    }
    return resolveLiveSnapshotTokenEntry(snapshot, symbol);
  };
  const currentMetrics = (market: MarketTelemetry): MarketMetrics => {
    const freshnessMode = resolveFreshnessModeForMarket(state.mode, market);
    const base = computeMarketMetrics(market, freshnessMode);
    const liveColPriceUsd = liveTokenEntry(market.colSymbol)?.priceUsd ?? null;
    const liveLoanPriceUsd = liveTokenEntry(market.loanSymbol)?.priceUsd ?? null;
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
  };
  const resolveSelectedPoolAddress = (marketId: number): string | null => {
    const explicit = state.poolAddressInput.trim();
    if (explicit) return explicit;
    const registryPool = state.registry?.markets.find((m) => m.marketId === marketId)?.activePoolAddr;
    if (typeof registryPool === 'string' && registryPool.trim()) return registryPool.trim();
    return null;
  };
  const normalizeAddressKey = (raw: string | undefined | null): string => {
    if (typeof raw !== 'string') return '';
    const trimmed = raw.trim();
    if (!trimmed) return '';
    try {
      return canonicalizeTonAddress(trimmed).raw.toLowerCase();
    } catch {
      return trimmed.toLowerCase();
    }
  };
  const resolveActivePositionRecord = (marketId: number): UserPositionRecord | null => {
    const positions = state.account?.positions ?? [];
    const candidates = positions.filter((p) => p.marketId === marketId);
    const activePoolKey = normalizeAddressKey(resolveSelectedPoolAddress(marketId));
    if (activePoolKey) {
      const exact = candidates.find((p) => normalizeAddressKey(p.poolAddress) === activePoolKey);
      if (exact) return exact;
    }
    return candidates.find((p) => p.isSunset !== true) ?? null;
  };
  return {
    sortedMarkets,
    currentMarket,
    currentMetrics,
    resolveSelectedPoolAddress,
    resolveActivePositionRecord,
    normalizeAddressKey,
  };
}
