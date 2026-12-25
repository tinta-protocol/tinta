/**
 * Quantum Key modal for the standalone Tinta app.
 *
 * A compact, consumer-grade surface for the post-quantum signing key stored
 * encrypted in the browser. Three calm states share one card:
 *   - setup: no key stored yet, one password field + Create Quantum Key.
 *   - locked: encrypted key on disk, unlock with password + recovery actions.
 *   - active: unlocked key, remaining signatures + per-market activation.
 *
 * Built exclusively through the pure DOM helpers in `./dom`: textContent and
 * explicit attributes only, no inline style access, no markup sinks and no
 * external URLs. Every helper is Node-import-safe.
 */

import { el, button, svgNode } from './dom';
import type { AegisPqKeystoreV1 } from '../pqKeystore';

export type PqKeyModalState = 'setup' | 'locked' | 'active';

export interface PqKeyMarketActivation {
  marketId: number;
  label: string;
  activated: boolean;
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
  /** Present while a cancelable wallet transaction is in flight. */
  onCancelPendingTx?: () => void;
}

type Translate = (ru: string, en: string) => string;

function buildQuantumShieldSvg(): SVGSVGElement {
  const svg = svgNode('svg', {
    width: '20',
    height: '20',
    viewBox: '0 0 24 24',
    fill: 'none',
    'aria-hidden': 'true',
  });
  svg.append(
    svgNode('path', {
      d: 'M12 2.75L4.75 5.75V11.5C4.75 16.1 7.8 20.05 12 21.5C16.2 20.05 19.25 16.1 19.25 11.5V5.75L12 2.75Z',
      stroke: 'currentColor',
      'stroke-width': '1.6',
      'stroke-linejoin': 'round',
    }),
    svgNode('circle', {
      cx: '12',
      cy: '10.6',
      r: '1.7',
      stroke: 'currentColor',
      'stroke-width': '1.6',
    }),
    svgNode('path', {
      d: 'M12 12.3V15.6M12 14.35H13.75',
      stroke: 'currentColor',
      'stroke-width': '1.6',
      'stroke-linecap': 'round',
    })
  );
  return svg;
}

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

function resolveSignatureMeters(ks: AegisPqKeystoreV1 | null): {
  remaining: number;
  total: number;
} {
  if (!ks) return { remaining: 0, total: 0 };
  let remaining = 0;
  let total = 0;
  const fallbackCapacity = Number(ks.public.slot_capacity) || 0;
  for (const slot of ks.public.slots) {
    const capacity = Number.isFinite(slot.capacity) ? Number(slot.capacity) : fallbackCapacity;
    const nextLeaf = Number.isFinite(slot.next_leaf) ? Number(slot.next_leaf) : 0;
    if (capacity <= 0) continue;
    total += capacity;
    remaining += Math.max(0, capacity - Math.max(0, nextLeaf));
  }
  if (total <= 0) {
    const leafCount = Number(ks.public.leaf_count) || 0;
    total = leafCount;
    remaining = Math.max(0, leafCount);
  }
  return { remaining, total };
}

function buildHeader(
  tr: Translate,
  state: PqKeyModalState,
  busy: boolean,
  onClose: () => void
): HTMLElement {
  const head = el('header', 'pq-modal-head');
  const icon = el('span', 'pq-modal-icon');
  icon.append(buildQuantumShieldSvg());

  const title = el('h2', 'pq-modal-title', tr('Quantum Key', 'Quantum Key'));
  title.id = 'pqKeyModalTitle';
  head.append(icon, title);

  if (state === 'active') {
    const pill = el('span', 'pq-status-pill active');
    pill.append(el('span', 'tx-status-dot is-ok'));
    pill.append(document.createTextNode(tr('Активен', 'Active')));
    head.append(pill);
  } else if (state === 'locked') {
    head.append(el('span', 'pq-status-pill locked', tr('Заблокирован', 'Locked')));
  }

  const closeBtn = button('×', 'btn ghost sm pq-modal-close', 'pqKeyModalClose');
  closeBtn.setAttribute('aria-label', tr('Закрыть', 'Close'));
  closeBtn.title = tr('Закрыть', 'Close');
  closeBtn.disabled = busy;
  closeBtn.addEventListener('click', () => onClose());
  head.append(closeBtn);
  return head;
}

function buildIdentityStrip(ks: AegisPqKeystoreV1 | null, state: PqKeyModalState): HTMLElement {
  const strip = el('div', 'pq-identity-strip');
  const meters = resolveSignatureMeters(ks);
  const keyId = shortKeyId(ks?.public?.root_hex);
  const keyLabel = el('span', 'pq-key-id mono');
  if (keyId) {
    keyLabel.textContent = `Key ${keyId}`;
    const root = ks?.public?.root_hex ? `0x${ks.public.root_hex.replace(/^0x/i, '')}` : keyId;
    keyLabel.title = root;
  } else {
    keyLabel.textContent = state === 'locked' ? 'Key ••••••' : 'Key';
  }
  const quota = el(
    'span',
    'pq-key-quota mono muted',
    !ks
      ? '—'
      : state === 'active'
        ? `${formatSignatureCount(meters.remaining)} / ${formatSignatureCount(meters.total)} left`
        : `${formatSignatureCount(meters.remaining)} left`
  );
  strip.append(keyLabel, quota);
  return strip;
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
    onSubmit: () => void;
  }
): HTMLInputElement {
  const input = el('input', 'field-input pq-password-input');
  input.id = opts.id;
  input.type = 'password';
  input.setAttribute('autocomplete', opts.autocomplete);
  input.placeholder = opts.placeholder;
  input.disabled = opts.busy;
  input.setAttribute('aria-label', tr('Пароль', 'Password'));
  input.addEventListener('keydown', (event) => {
    if (event.key === 'Enter') {
      event.preventDefault();
      opts.onSubmit();
    }
  });
  return input;
}

function buildConfirmBar(
  tr: Translate,
  busy: boolean,
  onReplace: () => void,
  onDismiss: () => void
): HTMLElement {
  const bar = el('div', 'pq-confirm-bar');
  bar.id = 'pqKeyReplaceConfirmBar';
  const warning = el(
    'p',
    'hint pq-confirm-warning',
    tr(
      'Заменить ключ? Зашифрованный ключ в этом браузере будет удалён. Сначала сохраните резервную копию.',
      'Replace key? This removes the encrypted key stored in this browser. Make sure you have a backup first.'
    )
  );
  const actions = el('div', 'pq-confirm-actions form-actions');
  const confirmBtn = button(
    tr('Заменить ключ', 'Replace key'),
    'btn-ceramic sm pq-confirm-submit',
    'pqKeyReplaceConfirmBtn'
  );
  confirmBtn.disabled = busy;
  confirmBtn.addEventListener('click', () => onReplace());
  const cancelBtn = button(
    tr('Отмена', 'Cancel'),
    'btn ghost sm pq-confirm-cancel',
    'pqKeyReplaceCancelBtn'
  );
  cancelBtn.disabled = busy;
  cancelBtn.addEventListener('click', () => onDismiss());
  actions.append(confirmBtn, cancelBtn);
  bar.append(warning, actions);
  return bar;
}

function buildSetupBody(props: PqKeyModalProps, tr: Translate): HTMLElement {
  const body = el('div', 'pq-modal-body stack');
  body.append(
    el(
      'p',
      'hint pq-modal-sub',
      tr(
        'Подписывает займы и выводы постквантовой криптографией. Шифруется локально в вашем браузере.',
        'Signs borrows and withdrawals with post-quantum cryptography. Encrypted locally in your browser.'
      )
    )
  );

  const submit = (): void => {
    if (props.busy) return;
    props.onCreate(input.value);
  };
  const input = buildPasswordInput(tr, {
    id: 'pqKeyCreatePassword',
    placeholder: tr('Минимум 8 символов', 'Min. 8 characters'),
    autocomplete: 'new-password',
    busy: props.busy,
    onSubmit: submit,
  });
  const cta = button(
    tr('Создать Quantum Key', 'Create Quantum Key'),
    'btn-ceramic btn-block tx-primary-cta pq-primary-cta',
    'pqKeyCreateBtn'
  );
  cta.disabled = props.busy;
  cta.addEventListener('click', submit);
  body.append(input, cta);

  const status = buildStatusArea(props, tr);
  if (status) body.append(status);

  const foot = el('div', 'pq-modal-foot');
  const restoreLink = button(
    tr('Есть резервная копия? Восстановить', 'Have a backup? Restore'),
    'text-toggle pq-foot-link',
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
  body.append(buildIdentityStrip(props.keystore, 'locked'));

  const submit = (): void => {
    if (props.busy) return;
    props.onUnlock(input.value);
  };
  const input = buildPasswordInput(tr, {
    id: 'pqKeyUnlockPassword',
    placeholder: tr('Введите пароль', 'Enter password'),
    autocomplete: 'current-password',
    busy: props.busy,
    onSubmit: submit,
  });
  const cta = button(
    tr('Разблокировать', 'Unlock'),
    'btn-ceramic btn-block tx-primary-cta pq-primary-cta',
    'pqKeyUnlockBtn'
  );
  cta.disabled = props.busy;
  cta.addEventListener('click', submit);
  body.append(input, cta);

  const status = buildStatusArea(props, tr);
  if (status) body.append(status);

  const foot = el('div', 'pq-modal-foot');
  const sep = (): HTMLElement => el('span', 'pq-foot-sep muted', '·');

  const backupBtn = button(tr('Резервная копия', 'Back up'), 'text-toggle pq-foot-link', 'pqKeyBackupBtn');
  backupBtn.disabled = props.busy;
  backupBtn.addEventListener('click', () => props.onSaveBackup());

  const restoreBtn = button(tr('Восстановить', 'Restore'), 'text-toggle pq-foot-link', 'pqKeyRestoreBtn');
  restoreBtn.disabled = props.busy;
  restoreBtn.addEventListener('click', () => props.onRestore());

  const replaceBtn = button(tr('Заменить', 'Replace'), 'text-toggle pq-foot-link', 'pqKeyReplaceBtn');
  replaceBtn.disabled = props.busy;

  const confirmHost = el('div', 'pq-confirm-host');
  replaceBtn.addEventListener('click', () => {
    if (props.busy || confirmHost.childElementCount > 0) return;
    const bar = buildConfirmBar(
      tr,
      props.busy,
      () => {
        confirmHost.replaceChildren();
        props.onReplace();
      },
      () => {
        confirmHost.replaceChildren();
      }
    );
    confirmHost.append(bar);
  });

  foot.append(backupBtn, sep(), restoreBtn, sep(), replaceBtn);
  body.append(foot, confirmHost);
  return body;
}

function buildActiveBody(props: PqKeyModalProps, tr: Translate): HTMLElement {
  const body = el('div', 'pq-modal-body stack');
  body.append(buildIdentityStrip(props.unlockedKeystore, 'active'));

  if (props.markets.length === 0) {
    body.append(
      el(
        'p',
        'hint pq-market-empty',
        tr(
          'Внесите поставку или залог на рынок, чтобы активировать его здесь.',
          'Supply or add collateral on a market to activate it here.'
        )
      )
    );
  } else {
    const list = el('div', 'pq-market-list');
    for (const item of props.markets) {
      const row = el('div', `pq-market-row${item.activated ? ' active' : ''}`);
      row.dataset.marketId = String(item.marketId);
      const label = el('span', 'pq-market-label mono', item.label);
      row.append(label);
      if (item.activated) {
        row.append(
          el('span', 'badge ok pq-market-badge', tr('Активирован', 'Activated'))
        );
      } else {
        const activateBtn = button(
          tr('Активировать', 'Activate'),
          'btn-glass sm pq-market-activate',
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
    body.append(list);
  }

  const status = buildStatusArea(props, tr);
  if (status) body.append(status);

  const actions = el('div', 'pq-modal-actions pq-key-actions');
  const saveBackupBtn = button(
    tr('Сохранить копию', 'Save backup'),
    'btn-glass btn-block pq-action-btn',
    'pqKeySaveBackupBtn'
  );
  saveBackupBtn.disabled = props.busy;
  saveBackupBtn.addEventListener('click', () => props.onSaveBackup());
  const lockBtn = button(
    tr('Заблокировать', 'Lock'),
    'btn ghost btn-block pq-action-btn',
    'pqKeyLockBtn'
  );
  lockBtn.disabled = props.busy;
  lockBtn.addEventListener('click', () => props.onLock());
  actions.append(saveBackupBtn, lockBtn);
  body.append(actions);

  const foot = el('div', 'pq-modal-foot');
  const toggleBtn = button(
    tr('Восстановить или заменить ключ', 'Restore or replace key'),
    'text-toggle pq-foot-link',
    'pqKeyAdvancedToggle'
  );
  toggleBtn.setAttribute('aria-expanded', 'false');
  toggleBtn.disabled = props.busy;
  const advancedHost = el('div', 'pq-modal-advanced');

  toggleBtn.addEventListener('click', () => {
    if (props.busy) return;
    const expanded = advancedHost.childElementCount > 0;
    if (expanded) {
      advancedHost.replaceChildren();
      toggleBtn.setAttribute('aria-expanded', 'false');
      return;
    }
    const panel = el('div', 'pq-advanced-panel');
    const actionsRow = el('div', 'form-actions');
    const sep = el('span', 'pq-foot-sep muted', '·');
    const restoreBtn = button(
      tr('Восстановить', 'Restore'),
      'text-toggle pq-foot-link',
      'pqKeyRestoreBtn'
    );
    restoreBtn.addEventListener('click', () => props.onRestore());
    const replaceBtn = button(
      tr('Заменить', 'Replace'),
      'text-toggle pq-foot-link',
      'pqKeyReplaceBtn'
    );
    const confirmHost = el('div', 'pq-confirm-host');
    replaceBtn.addEventListener('click', () => {
      if (props.busy || confirmHost.childElementCount > 0) return;
      const bar = buildConfirmBar(
        tr,
        props.busy,
        () => {
          confirmHost.replaceChildren();
          props.onReplace();
        },
        () => {
          confirmHost.replaceChildren();
        }
      );
      confirmHost.append(bar);
    });
    actionsRow.append(restoreBtn, sep, replaceBtn);
    panel.append(actionsRow, confirmHost);
    advancedHost.append(panel);
    toggleBtn.setAttribute('aria-expanded', 'true');
  });

  foot.append(toggleBtn);
  body.append(foot, advancedHost);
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
