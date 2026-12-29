/**
 * Quantum Key modal for the standalone Tinta app.
 *
 * A compact, solid-filled consumer surface for the post-quantum signing key
 * stored encrypted in the browser. Three calm states share one card:
 *   - setup: no key stored yet, one password field + Create key.
 *   - locked: encrypted key on disk, unlock with password + recovery actions.
 *   - active: unlocked key, one solid summary block with remaining signatures,
 *     Key ID and inline per-market activation, plus filled actions.
 *
 * Built exclusively through the pure DOM helpers in `./dom`: textContent and
 * explicit attributes only, no inline style access, no markup sinks and no
 * external URLs. Every helper is Node-import-safe.
 */

import { el, button } from './dom';
import {
  resolveAegisPqSignatureMeters,
  type AegisPqKeystoreV1,
} from '../pqKeystore';

export type PqKeyModalState = 'setup' | 'locked' | 'active';

export interface PqKeyMarketActivation {
  marketId: number;
  label: string;
  activated: boolean;
  confirming?: boolean;
  mismatchedRoot?: boolean;
  expectedKeyId?: string | null;
}

export interface PqKeyModalProps {
  /** UI language; defaults to English (`'en'`). */
  lang?: 'ru' | 'en';
  /** Stored keystore metadata (available while locked) or null when none. */
  keystore: AegisPqKeystoreV1 | null;
  /** Unlocked keystore, when the user has entered the password. */
  unlockedKeystore: AegisPqKeystoreV1 | null;
  /** True when an encrypted key exists in browser storage. */
  hasStoredKeystore: boolean;
  /** Deployed-position markets available for one-time PQ activation. */
  markets: PqKeyMarketActivation[];
  /** Currently selected device signing slot (0..3). */
  selectedSlot?: number;
  /** True when the app runs in local demo mode. */
  isDemoMode?: boolean;
  /** True when this key protects initialized on-chain positions. */
  hasActiveOnchainPositions?: boolean;
  /** In-flight operation (create / unlock / activation). */
  busy: boolean;
  /** Clean busy copy shown while an operation is in flight. */
  busyLabel?: string | null;
  /** Inline error (password, wallet, activation). */
  error?: string | null;
  /** Inline calm status / confirmation note. */
  status?: string | null;
  onClose: () => void;
  onCreate: (password: string) => void;
  onUnlock: (password: string) => void;
  onLock: () => void;
  onSaveBackup: () => void;
  onRestore: () => void;
  onReplace: () => void;
  onActivateMarket: (marketId: number) => void;
  onSelectSlot?: (slot: number) => void;
  /** Present while a cancelable wallet transaction is in flight. */
  onCancelPendingTx?: () => void;
}

type Translate = (ru: string, en: string) => string;

function formatSignatureCount(value: number): string {
  const safe = Number.isFinite(value) && value > 0 ? Math.trunc(value) : 0;
  return String(safe).replace(/\B(?=(\d{3})+(?!\d))/g, ',');
}

function shortKeyId(rootHex: string | null | undefined): string | null {
  if (typeof rootHex !== 'string') return null;
  const trimmed = rootHex.trim().replace(/^0x/i, '');
  if (!trimmed) return null;
  if (trimmed.length <= 13) return trimmed;
  return `${trimmed.slice(0, 6)}…${trimmed.slice(-6)}`;
}

function buildHeader(
  tr: Translate,
  state: PqKeyModalState,
  busy: boolean,
  onClose: () => void
): HTMLElement {
  const head = el('header', 'pq-modal-head');
  const title = el('h2', 'pq-modal-title', tr('Quantum Key', 'Quantum Key'));
  title.id = 'pqKeyModalTitle';
  const tagClass =
    state === 'setup' ? 'setup' : state === 'locked' ? 'locked' : 'ready';
  const tagLabel =
    state === 'setup'
      ? tr('Не настроен', 'Not set up')
      : state === 'locked'
        ? tr('Заблокирован', 'Locked')
        : tr('Готов', 'Ready');
  const tag = el('span', `pq-status-tag ${tagClass}`, tagLabel);
  head.append(title, tag);

  const closeBtn = button('×', 'pq-modal-close', 'pqKeyModalClose');
  closeBtn.setAttribute('aria-label', tr('Закрыть', 'Close'));
  closeBtn.title = tr('Закрыть', 'Close');
  closeBtn.disabled = busy;
  closeBtn.addEventListener('click', () => onClose());
  head.append(closeBtn);
  return head;
}

function buildSummaryCard(
  props: PqKeyModalProps,
  tr: Translate,
  state: PqKeyModalState,
  opts: { includeMarkets: boolean }
): HTMLElement {
  const ks = state === 'active' ? props.unlockedKeystore ?? props.keystore : props.keystore;
  const card = el('div', 'pq-summary-card');
  const meters = resolveAegisPqSignatureMeters(ks, props.selectedSlot ?? 0);
  const keyId = shortKeyId(ks?.public?.root_hex);
  const keyIdText = keyId ?? (state === 'locked' ? '••••••' : '—');
  const signaturesText = ks
    ? `${formatSignatureCount(meters.remaining)} ${tr('осталось', 'left')}`
    : '—';

  const stats = el('div', 'pq-summary-stats');
  const sigCell = el('div', 'pq-summary-cell');
  sigCell.append(
    el('span', 'pq-summary-label', tr('Подписи', 'Signatures')),
    el('span', 'pq-summary-value mono', signaturesText)
  );
  const keyCell = el('div', 'pq-summary-cell');
  const keyValue = el('span', 'pq-summary-value mono', keyIdText);
  if (keyId && ks?.public?.root_hex) {
    keyValue.title = `0x${ks.public.root_hex.replace(/^0x/i, '')}`;
  }
  keyCell.append(el('span', 'pq-summary-label', tr('Key ID', 'Key ID')), keyValue);
  stats.append(sigCell, keyCell);
  card.append(stats);

  if (
    state === 'active' &&
    ks &&
    meters.slotCount > 1 &&
    typeof props.onSelectSlot === 'function'
  ) {
    const slotDetails = el('details', 'pq-slot-details');
    slotDetails.open = meters.slotRemaining <= 0;
    const slotSummary = el('summary', 'pq-slot-summary');
    slotSummary.append(
      el('span', 'pq-summary-label', tr('Несколько устройств', 'Multiple devices')),
      el(
        'span',
        'pq-slot-active-note mono',
        `D${meters.slotIndex + 1} · ${formatSignatureCount(meters.slotRemaining)} ${tr('ост.', 'left')}`
      ),
      el('span', 'pq-slot-chevron', '▾')
    );
    const slotSection = el('div', 'pq-slot-section');
    slotSection.append(
      el(
        'p',
        'pq-slot-hint',
        tr(
          'Выберите отдельный слот на каждом устройстве (телефон, ПК), чтобы подписи с одного бэкапа не пересекались.',
          'Pick a different slot on each phone or computer so devices sharing one backup never overlap.'
        )
      )
    );
    const slotGrid = el('div', 'pq-slot-grid');
    for (const slotEntry of meters.slots) {
      const active = slotEntry.slot === meters.slotIndex;
      const exhausted = slotEntry.remaining <= 0;
      const pill = button(
        `D${slotEntry.slot + 1} · ${formatSignatureCount(slotEntry.remaining)}`,
        `pq-slot-pill mono${active ? ' active' : ''}${exhausted ? ' exhausted' : ''}`,
        `pqSlotBtn-${slotEntry.slot}`
      );
      pill.disabled = props.busy;
      pill.setAttribute('aria-pressed', active ? 'true' : 'false');
      const slotStateLabel =
        active || exhausted
          ? tr(
              [active ? 'активен' : '', exhausted ? 'исчерпан' : '']
                .filter((part) => part.length > 0)
                .join(', '),
              [active ? 'active' : '', exhausted ? 'exhausted' : '']
                .filter((part) => part.length > 0)
                .join(', ')
            )
          : tr('доступен', 'available');
      pill.setAttribute(
        'aria-label',
        tr(
          `Слот устройства ${slotEntry.slot + 1}: ${formatSignatureCount(slotEntry.remaining)} / ${formatSignatureCount(slotEntry.capacity)} подписей осталось, ${slotStateLabel}`,
          `Device slot ${slotEntry.slot + 1}: ${formatSignatureCount(slotEntry.remaining)} / ${formatSignatureCount(slotEntry.capacity)} signatures left, ${slotStateLabel}`
        )
      );
      pill.title = tr(
        `Слот устройства ${slotEntry.slot + 1}: ${formatSignatureCount(slotEntry.remaining)} / ${formatSignatureCount(slotEntry.capacity)}`,
        `Device slot ${slotEntry.slot + 1}: ${formatSignatureCount(slotEntry.remaining)} / ${formatSignatureCount(slotEntry.capacity)}`
      );
      pill.addEventListener('click', () => {
        if (props.busy) return;
        props.onSelectSlot?.(slotEntry.slot);
      });
      slotGrid.append(pill);
    }
    slotSection.append(slotGrid);
    slotDetails.append(slotSummary, slotSection);
    card.append(slotDetails);
  }

  const mismatchedMarkets = props.markets.filter((item) => item.mismatchedRoot === true);
  if (mismatchedMarkets.length > 0) {
    const expectedIds = Array.from(
      new Set(
        mismatchedMarkets
          .map((item) => (typeof item.expectedKeyId === 'string' ? item.expectedKeyId.trim() : ''))
          .filter((value) => value.length > 0)
      )
    );
    const banner = el(
      'p',
      'pq-mismatch-banner',
      expectedIds.length > 0
        ? tr(
            `Локальный ключ не совпадает с рынками on-chain (${expectedIds.join(', ')}). Восстановите нужную резервную копию, чтобы подписывать операции.`,
            `This browser key does not match your active on-chain markets (${expectedIds.join(', ')}). Restore the matching backup before signing.`
          )
        : tr(
            'Локальный ключ не совпадает с одним или несколькими рынками on-chain. Восстановите нужную резервную копию, чтобы подписывать операции.',
            'This browser key does not match one or more active on-chain markets. Restore the matching backup before signing.'
          )
    );
    banner.id = 'pqKeyMismatchBanner';
    banner.setAttribute('role', 'alert');
    card.append(banner);
  }

  if (!opts.includeMarkets) return card;

  const list = el('div', 'pq-market-list');
  if (props.markets.length === 0) {
    list.append(
      el(
        'p',
        'pq-market-empty',
        props.isDemoMode === true
          ? tr(
              'Демо-режим — Quantum Key подписывает тестовые займы и выводы локально.',
              'Demo mode — Quantum Key signs test borrows and withdrawals locally.'
            )
          : tr(
              'Внесите поставку или залог на рынок, чтобы активировать его здесь.',
              'Supply or add collateral on a market to activate it here.'
            )
      )
    );
  } else {
    for (const item of props.markets) {
      const row = el(
        'div',
        `pq-market-row${item.mismatchedRoot ? ' mismatch' : item.activated ? ' active' : ''}${item.confirming ? ' confirming' : ''}`
      );
      row.dataset.marketId = String(item.marketId);
      row.append(el('span', 'pq-market-label', item.label));
      if (item.mismatchedRoot) {
        const expected =
          typeof item.expectedKeyId === 'string' && item.expectedKeyId.trim().length > 0
            ? ` · ${item.expectedKeyId.trim()}`
            : '';
        row.append(
          el(
            'span',
            'pq-market-state mismatch',
            tr(`Другой ключ${expected}`, `Different key${expected}`)
          )
        );
      } else if (item.activated) {
        row.append(el('span', 'pq-market-state active', tr('Активен', 'Active')));
      } else if (item.confirming) {
        row.append(
          el('span', 'pq-market-state confirming', tr('Подтверждение…', 'Confirming…'))
        );
      } else {
        const activateBtn = button(
          tr('Активировать', 'Activate'),
          'btn pq-market-activate',
          `pqActivateMarketBtn-${item.marketId}`
        );
        activateBtn.disabled = props.busy;
        activateBtn.addEventListener('click', () => {
          if (props.busy) return;
          props.onActivateMarket(item.marketId);
        });
        row.append(activateBtn);
      }
      list.append(row);
    }
  }
  card.append(list);
  return card;
}

function buildStatusArea(props: PqKeyModalProps, tr: Translate): HTMLElement | null {
  const hasBusy = props.busy;
  const hasError = typeof props.error === 'string' && props.error.trim().length > 0;
  const hasStatus = typeof props.status === 'string' && props.status.trim().length > 0;
  if (!hasBusy && !hasError && !hasStatus) return null;

  const wrap = el('div', 'pq-modal-status-area');
  if (hasBusy) {
    const busyLine = el('div', 'pq-modal-busy status-line');
    busyLine.id = 'pqKeyModalBusy';
    busyLine.setAttribute('role', 'status');
    busyLine.append(
      el(
        'span',
        undefined,
        props.busyLabel && props.busyLabel.trim().length > 0
          ? props.busyLabel
          : tr('Подождите…', 'Working…')
      )
    );
    if (typeof props.onCancelPendingTx === 'function') {
      busyLine.append(document.createTextNode(' '));
      const cancelBtn = button(
        tr('Отмена', 'Cancel'),
        'text-toggle pq-modal-cancel',
        'pqKeyCancelTxBtn'
      );
      cancelBtn.addEventListener('click', () => props.onCancelPendingTx?.());
      busyLine.append(cancelBtn);
    }
    wrap.append(busyLine);
  }
  if (hasError) {
    const errorLine = el('p', 'status-line error pq-modal-error', props.error ?? '');
    errorLine.id = 'pqKeyModalError';
    errorLine.setAttribute('role', 'alert');
    wrap.append(errorLine);
  } else if (hasStatus && !hasBusy) {
    const statusLine = el('p', 'status-line pq-modal-status', props.status ?? '');
    statusLine.id = 'pqKeyModalStatus';
    statusLine.setAttribute('role', 'status');
    wrap.append(statusLine);
  }
  return wrap;
}

function buildPasswordInput(
  tr: Translate,
  opts: {
    id: string;
    placeholder: string;
    autocomplete: string;
    busy: boolean;
    ariaLabel: string;
    onSubmit: () => void;
  }
): HTMLInputElement {
  const input = el('input', 'pq-password-input');
  input.id = opts.id;
  input.type = 'password';
  input.setAttribute('autocomplete', opts.autocomplete);
  input.placeholder = opts.placeholder;
  input.disabled = opts.busy;
  input.setAttribute('aria-label', opts.ariaLabel);
  input.addEventListener('keydown', (event) => {
    if (event.key === 'Enter') {
      event.preventDefault();
      opts.onSubmit();
    }
  });
  return input;
}

function wrapPasswordInput(
  tr: Translate,
  input: HTMLInputElement,
  busy: boolean
): HTMLDivElement {
  const wrap = el('div', 'pq-password-wrap');
  const toggle = button(tr('Показать', 'Show'), 'pq-password-toggle');
  toggle.setAttribute('aria-label', tr('Показать пароль', 'Show password'));
  toggle.setAttribute('aria-pressed', 'false');
  toggle.disabled = busy;
  toggle.addEventListener('click', () => {
    const reveal = input.type === 'password';
    input.type = reveal ? 'text' : 'password';
    toggle.textContent = reveal ? tr('Скрыть', 'Hide') : tr('Показать', 'Show');
    toggle.setAttribute('aria-pressed', reveal ? 'true' : 'false');
    toggle.setAttribute(
      'aria-label',
      reveal ? tr('Скрыть пароль', 'Hide password') : tr('Показать пароль', 'Show password')
    );
  });
  wrap.append(input, toggle);
  return wrap;
}

function buildConfirmBar(
  tr: Translate,
  busy: boolean,
  hasActiveOnchainPositions: boolean,
  onReplace: () => void,
  onDismiss: () => void
): HTMLElement {
  const bar = el('div', 'pq-confirm-bar');
  bar.id = 'pqKeyReplaceConfirmBar';
  bar.setAttribute('role', 'region');
  bar.setAttribute(
    'aria-label',
    tr('Подтверждение замены ключа', 'Replace key confirmation')
  );
  const warning = el(
    'p',
    'pq-confirm-warning',
    hasActiveOnchainPositions
      ? tr(
          'Этот ключ защищает активные on-chain позиции. Удаление без резервной копии навсегда заблокирует средства. Сначала сохраните копию или используйте «Восстановить».',
          'This key protects active on-chain positions. Removing it without a saved backup permanently locks your funds. Save a backup first or use Restore.'
        )
      : tr(
          'Заменить ключ? Зашифрованный ключ в этом браузере будет удалён. Сначала сохраните резервную копию.',
          'Replace key? This removes the encrypted key stored in this browser. Make sure you have a backup first.'
        )
  );
  warning.setAttribute('role', 'alert');
  bar.append(warning);

  const confirmBtn = button(
    tr('Заменить ключ', 'Replace key'),
    'btn sm pq-confirm-submit',
    'pqKeyReplaceConfirmBtn'
  );
  let ackCheckbox: HTMLInputElement | null = null;
  if (hasActiveOnchainPositions) {
    const checkRow = el('div', 'pq-confirm-check-row');
    const checkbox = el('input', 'pq-confirm-checkbox');
    checkbox.type = 'checkbox';
    checkbox.id = 'pqKeyReplaceDangerCheck';
    checkbox.checked = false;
    checkbox.disabled = busy;
    checkbox.addEventListener('change', () => {
      confirmBtn.disabled = busy || !checkbox.checked;
    });
    const label = el(
      'label',
      'pq-confirm-check-label',
      tr(
        'У меня есть проверенная копия ключа, я понимаю риск',
        'I have a verified backup and understand funds will lock without it'
      )
    );
    label.htmlFor = 'pqKeyReplaceDangerCheck';
    checkRow.append(checkbox, label);
    bar.append(checkRow);
    ackCheckbox = checkbox;
  }

  confirmBtn.disabled = busy || (hasActiveOnchainPositions && ackCheckbox?.checked !== true);
  confirmBtn.addEventListener('click', () => {
    if (confirmBtn.disabled) return;
    onReplace();
  });

  const actions = el('div', 'pq-confirm-actions');
  const cancelBtn = button(
    tr('Отмена', 'Cancel'),
    'btn sm pq-confirm-cancel',
    'pqKeyReplaceCancelBtn'
  );
  cancelBtn.disabled = busy;
  cancelBtn.addEventListener('click', () => onDismiss());
  actions.append(confirmBtn, cancelBtn);
  bar.append(actions);
  return bar;
}

function attachReplaceConfirmToggle(
  tr: Translate,
  busy: boolean,
  hasActiveOnchainPositions: boolean,
  replaceBtn: HTMLButtonElement,
  host: HTMLElement,
  onReplace: () => void
): void {
  replaceBtn.setAttribute('aria-expanded', 'false');
  replaceBtn.addEventListener('click', () => {
    if (busy) return;
    if (host.childElementCount > 0) {
      host.replaceChildren();
      replaceBtn.setAttribute('aria-expanded', 'false');
      return;
    }
    const bar = buildConfirmBar(
      tr,
      busy,
      hasActiveOnchainPositions,
      () => {
        host.replaceChildren();
        replaceBtn.setAttribute('aria-expanded', 'false');
        onReplace();
      },
      () => {
        host.replaceChildren();
        replaceBtn.setAttribute('aria-expanded', 'false');
      }
    );
    host.append(bar);
    replaceBtn.setAttribute('aria-expanded', 'true');
  });
}

function buildSetupBody(props: PqKeyModalProps, tr: Translate): HTMLElement {
  const body = el('div', 'pq-modal-body stack');
  body.append(
    el(
      'p',
      'pq-modal-sub',
      tr(
        'Подписывает займы и выводы постквантовой криптографией. Шифруется локально в вашем браузере.',
        'Signs borrows and withdrawals with post-quantum cryptography. Encrypted locally in your browser.'
      )
    )
  );

  const mismatch = el(
    'p',
    'pq-modal-inline-error',
    tr('Пароли не совпадают', 'Passwords do not match')
  );
  mismatch.id = 'pqKeyCreatePasswordMismatch';
  mismatch.setAttribute('role', 'alert');
  mismatch.hidden = true;
  let submit: () => void = () => undefined;
  const input = buildPasswordInput(tr, {
    id: 'pqKeyCreatePassword',
    placeholder: tr('Минимум 8 символов', 'Min. 8 characters'),
    autocomplete: 'new-password',
    busy: props.busy,
    ariaLabel: tr('Новый пароль (минимум 8 символов)', 'New password (min. 8 characters)'),
    onSubmit: () => submit(),
  });
  const confirmInput = buildPasswordInput(tr, {
    id: 'pqKeyCreatePasswordConfirm',
    placeholder: tr('Повторите пароль', 'Confirm password'),
    autocomplete: 'new-password',
    busy: props.busy,
    ariaLabel: tr('Повторите пароль', 'Confirm password'),
    onSubmit: () => submit(),
  });
  submit = (): void => {
    if (props.busy) return;
    if (input.value.length === 0) {
      mismatch.textContent = tr('Введите пароль.', 'Enter a password.');
      mismatch.hidden = false;
      if (typeof input.focus === 'function') input.focus();
      return;
    }
    if (input.value.length < 8) {
      mismatch.textContent = tr('Минимум 8 символов.', 'Use at least 8 characters.');
      mismatch.hidden = false;
      if (typeof input.focus === 'function') input.focus();
      return;
    }
    if (input.value !== confirmInput.value) {
      mismatch.textContent = tr('Пароли не совпадают', 'Passwords do not match');
      mismatch.hidden = false;
      if (typeof confirmInput.focus === 'function') confirmInput.focus();
      return;
    }
    mismatch.hidden = true;
    props.onCreate(input.value);
  };
  input.addEventListener('input', () => {
    mismatch.hidden = true;
  });
  confirmInput.addEventListener('input', () => {
    mismatch.hidden = true;
  });
  const passwordNote = el(
    'p',
    'pq-password-note',
    tr(
      'Запомните пароль — сбросить его нельзя. Без него ключ не расшифровать.',
      'Remember this password — it cannot be reset. Without it your key cannot be unlocked.'
    )
  );
  const cta = button(
    tr('Создать ключ', 'Create key'),
    'btn pq-primary-cta',
    'pqKeyCreateBtn'
  );
  cta.disabled = props.busy;
  cta.addEventListener('click', submit);
  body.append(
    wrapPasswordInput(tr, input, props.busy),
    wrapPasswordInput(tr, confirmInput, props.busy),
    passwordNote,
    mismatch,
    cta
  );

  const status = buildStatusArea(props, tr);
  if (status) body.append(status);

  const foot = el('div', 'pq-modal-foot');
  const restoreLink = button(
    tr('Восстановить из копии', 'Restore from backup'),
    'pq-foot-link',
    'pqKeyRestoreFromSetupBtn'
  );
  restoreLink.disabled = props.busy;
  restoreLink.addEventListener('click', () => props.onRestore());
  foot.append(restoreLink);
  body.append(foot);
  return body;
}

function buildLockedBody(props: PqKeyModalProps, tr: Translate): HTMLElement {
  const body = el('div', 'pq-modal-body stack');
  body.append(buildSummaryCard(props, tr, 'locked', { includeMarkets: false }));

  const submit = (): void => {
    if (props.busy) return;
    props.onUnlock(input.value);
  };
  const input = buildPasswordInput(tr, {
    id: 'pqKeyUnlockPassword',
    placeholder: tr('Введите пароль', 'Enter password'),
    autocomplete: 'current-password',
    busy: props.busy,
    ariaLabel: tr('Пароль', 'Password'),
    onSubmit: submit,
  });
  const cta = button(
    tr('Разблокировать', 'Unlock'),
    'btn pq-primary-cta',
    'pqKeyUnlockBtn'
  );
  cta.disabled = props.busy;
  cta.addEventListener('click', submit);
  body.append(wrapPasswordInput(tr, input, props.busy), cta);

  const status = buildStatusArea(props, tr);
  if (status) body.append(status);

  const foot = el('div', 'pq-modal-foot');
  const backupBtn = button(tr('Копия', 'Back up'), 'pq-foot-link', 'pqKeyBackupBtn');
  backupBtn.disabled = props.busy;
  backupBtn.addEventListener('click', () => props.onSaveBackup());

  const restoreBtn = button(tr('Восстановить', 'Restore'), 'pq-foot-link', 'pqKeyRestoreBtn');
  restoreBtn.disabled = props.busy;
  restoreBtn.addEventListener('click', () => props.onRestore());

  const replaceBtn = button(tr('Заменить ключ', 'Replace key'), 'pq-foot-link', 'pqKeyReplaceBtn');
  replaceBtn.disabled = props.busy;
  const confirmHost = el('div', 'pq-confirm-host');
  attachReplaceConfirmToggle(
    tr,
    props.busy,
    props.hasActiveOnchainPositions === true,
    replaceBtn,
    confirmHost,
    () => props.onReplace()
  );

  foot.append(backupBtn, restoreBtn, replaceBtn);
  body.append(foot, confirmHost);
  return body;
}

function buildActiveBody(props: PqKeyModalProps, tr: Translate): HTMLElement {
  const body = el('div', 'pq-modal-body stack');
  body.append(buildSummaryCard(props, tr, 'active', { includeMarkets: true }));

  const status = buildStatusArea(props, tr);
  if (status) body.append(status);

  const actions = el('div', 'pq-key-actions');
  const saveBackupBtn = button(
    tr('Сохранить копию', 'Save backup'),
    'btn pq-btn-primary pq-action-btn',
    'pqKeySaveBackupBtn'
  );
  saveBackupBtn.disabled = props.busy;
  saveBackupBtn.addEventListener('click', () => props.onSaveBackup());
  const lockBtn = button(
    tr('Заблокировать', 'Lock'),
    'btn pq-btn-secondary pq-action-btn',
    'pqKeyLockBtn'
  );
  lockBtn.disabled = props.busy;
  lockBtn.addEventListener('click', () => props.onLock());
  actions.append(saveBackupBtn, lockBtn);
  body.append(actions);

  const foot = el('div', 'pq-modal-foot');
  const restoreBtn = button(tr('Восстановить', 'Restore'), 'pq-foot-link', 'pqKeyRestoreBtn');
  restoreBtn.disabled = props.busy;
  restoreBtn.addEventListener('click', () => props.onRestore());
  const replaceBtn = button(tr('Заменить ключ', 'Replace key'), 'pq-foot-link', 'pqKeyReplaceBtn');
  replaceBtn.disabled = props.busy;
  const confirmHost = el('div', 'pq-confirm-host');
  attachReplaceConfirmToggle(
    tr,
    props.busy,
    props.hasActiveOnchainPositions === true,
    replaceBtn,
    confirmHost,
    () => props.onReplace()
  );
  foot.append(restoreBtn, replaceBtn);
  body.append(foot, confirmHost);
  return body;
}

export function buildPqKeyModal(props: PqKeyModalProps): HTMLElement {
  const tr: Translate = (ru, en) => (props.lang === 'ru' ? ru : en);
  const state: PqKeyModalState = props.unlockedKeystore
    ? 'active'
    : props.hasStoredKeystore || props.keystore
      ? 'locked'
      : 'setup';

  const backdrop = el('div', 'pq-modal-backdrop');
  const card = el('section', 'pq-modal-card');
  card.id = 'pqKeyModalCard';
  card.setAttribute('role', 'dialog');
  card.setAttribute('aria-modal', 'true');
  card.setAttribute('aria-labelledby', 'pqKeyModalTitle');
  if (props.busy) card.setAttribute('aria-busy', 'true');
  card.tabIndex = -1;

  card.append(buildHeader(tr, state, props.busy, props.onClose));

  if (state === 'active') {
    card.append(buildActiveBody(props, tr));
  } else if (state === 'locked') {
    card.append(buildLockedBody(props, tr));
  } else {
    card.append(buildSetupBody(props, tr));
  }

  card.addEventListener('click', (event) => event.stopPropagation());
  card.addEventListener('keydown', (event) => {
    if (event.key !== 'Escape') return;
    event.preventDefault();
    event.stopPropagation();
    if (!props.busy) props.onClose();
  });

  backdrop.addEventListener('click', (event) => {
    if (event.target !== backdrop) return;
    if (props.busy) return;
    props.onClose();
  });

  backdrop.append(card);
  return backdrop;
}
