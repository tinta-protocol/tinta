/**
 * Tinta Quantum Key recovery & backup modal.
 *
 * Rendered as a centered overlay above the app (z-index 200). Three modes:
 *   - mandatory-backup: first-key backup gate (no close button, backdrop click
 *     swallowed, progress requires a saved copy + explicit confirmation).
 *   - backup: optional backup opened from Quantum Key (dismissible).
 *   - restore: restore from a `.json` recovery file or a `tinta-rk1:...` code
 *     (dismissible).
 *
 * CSP-safe by construction: every node is created through the pure helpers in
 * `./dom`, populated with `textContent` / explicit attributes only. There is
 * zero markup-string injection, zero inline-style access, and no external URL
 * anywhere in this module. All module-level helpers are pure and Node-safe at
 * import time.
 */

import { el, button, buildCloseSvg } from './dom';

export const RECOVERY_CODE_PREFIX = 'tinta-rk1:';

export type RecoveryModalMode = 'mandatory-backup' | 'backup' | 'restore';

export interface RecoveryModalProps {
  /** UI language; defaults to English (`'en'`). */
  lang?: 'ru' | 'en';
  mode: RecoveryModalMode;
  keystoreJson: string | null;
  rootHex: string | null;
  savedMethod: 'none' | 'file' | 'code';
  confirmed: boolean;
  codeRevealed: boolean;
  restoreInput: string;
  restoreError: string | null;
  backupError?: string | null;
  busy: boolean;
  onDownloadFile: () => void;
  onCopyCode: () => void;
  onToggleRevealCode: () => void;
  onToggleConfirm: (checked: boolean) => void;
  onRestoreInput: (value: string) => void;
  onRestoreFileSelected: (jsonText: string) => void;
  onRestoreFileError?: (message: string) => void;
  onSubmitRestore: () => void;
  onSwitchMode: (mode: 'backup' | 'restore') => void;
  onCompleteOrClose: () => void;
}

/* ==========================================================================
   Pure recovery-code codec (Node + browser safe)
   ========================================================================== */

interface BufferLike {
  readonly length: number;
  [index: number]: number;
  toString(encoding: string): string;
}

interface BufferConstructorLike {
  from(input: Uint8Array | string, encoding?: string): BufferLike;
}

/** Node.js `Buffer` accessor guarded so the browser bundle never requires it. */
function getNodeBuffer(): BufferConstructorLike | null {
  const candidate = (globalThis as unknown as { Buffer?: BufferConstructorLike }).Buffer;
  return candidate && typeof candidate.from === 'function' ? candidate : null;
}

/** Encode UTF-8 text into url-safe base64 without padding. */
function encodeUtf8Base64Url(text: string): string {
  const bytes = new TextEncoder().encode(text);
  let base64: string;
  if (typeof btoa === 'function') {
    let binary = '';
    for (let i = 0; i < bytes.length; i += 0x8000) {
      const chunk = bytes.subarray(i, i + 0x8000);
      for (let j = 0; j < chunk.length; j++) {
        binary += String.fromCharCode(chunk[j] as number);
      }
    }
    base64 = btoa(binary);
  } else {
    const buffer = getNodeBuffer();
    if (!buffer) throw new Error('No base64 encoder available in this runtime');
    base64 = buffer.from(bytes).toString('base64');
  }
  return base64.replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
}

/** Decode an unpadded url-safe base64 string into bytes, or null if malformed. */
function decodeBase64UrlToBytes(payload: string): Uint8Array | null {
  if (!/^[A-Za-z0-9_-]+$/.test(payload)) return null;
  const remainder = payload.length % 4;
  if (remainder === 1) return null;

  let padded = payload.replace(/-/g, '+').replace(/_/g, '/');
  if (remainder === 2) padded += '==';
  else if (remainder === 3) padded += '=';

  try {
    if (typeof atob === 'function') {
      const binary = atob(padded);
      const bytes = new Uint8Array(binary.length);
      for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
      return bytes;
    }
    const buffer = getNodeBuffer();
    if (!buffer) return null;
    const decoded = buffer.from(padded, 'base64');
    const bytes = new Uint8Array(decoded.length);
    for (let i = 0; i < decoded.length; i++) bytes[i] = decoded[i] as number;
    return bytes;
  } catch {
    return null;
  }
}

/** Strict UTF-8 decode so corrupted recovery codes are rejected, not garbled. */
function decodeUtf8Strict(bytes: Uint8Array): string | null {
  try {
    return new TextDecoder('utf-8', { fatal: true }).decode(bytes);
  } catch {
    return null;
  }
}

function hasRecoveryIdentity(parsed: object): boolean {
  const record = parsed as Record<string, unknown>;
  if (!Object.prototype.hasOwnProperty.call(record, 'version')) return false;
  const version = record.version;
  if (version === undefined || version === null || version === '') return false;

  // Top-level `root_hex` is the canonical recovery-kit shape.
  if (typeof record.root_hex === 'string' && record.root_hex.trim().length > 0) {
    return true;
  }
  // The encrypted `aegis-pq-keystore` JSON keeps the same field under `public`.
  const publicMeta = record.public;
  if (publicMeta !== null && typeof publicMeta === 'object' && !Array.isArray(publicMeta)) {
    const nestedRoot = (publicMeta as Record<string, unknown>).root_hex;
    if (typeof nestedRoot === 'string' && nestedRoot.trim().length > 0) return true;
  }
  return false;
}

/**
 * Encodes UTF-8 encrypted keystore JSON into a copy-pasteable recovery code:
 * `tinta-rk1:<base64url>` (url-safe alphabet, no padding).
 */
export function encodeRecoveryCode(keystoreJson: string): string {
  const text = typeof keystoreJson === 'string' ? keystoreJson : String(keystoreJson ?? '');
  return `${RECOVERY_CODE_PREFIX}${encodeUtf8Base64Url(text)}`;
}

/**
 * Decodes a `tinta-rk1:...` recovery code (whitespace ignored) or a raw JSON
 * object pasted directly for convenience. Validates that the JSON parses to
 * an object carrying `version` and `root_hex` (top-level or `public.root_hex`
 * in the native aegis-pq-keystore shape). Returns the normalized compact JSON
 * string, or null on any malformed input.
 */
export function decodeRecoveryCode(code: string): string | null {
  if (typeof code !== 'string') return null;
  const trimmed = code.replace(/^\uFEFF/, '').trim();
  if (!trimmed) return null;

  let jsonText: string | null = null;
  if (trimmed.startsWith(RECOVERY_CODE_PREFIX)) {
    const compact = trimmed.replace(/\s+/g, '');
    const payload = compact.slice(RECOVERY_CODE_PREFIX.length);
    if (!payload) return null;
    const bytes = decodeBase64UrlToBytes(payload);
    if (!bytes) return null;
    jsonText = decodeUtf8Strict(bytes);
  } else if (trimmed.startsWith('{')) {
    jsonText = trimmed;
  }
  if (!jsonText) return null;

  let parsed: unknown;
  try {
    parsed = JSON.parse(jsonText);
  } catch {
    return null;
  }
  if (parsed === null || typeof parsed !== 'object' || Array.isArray(parsed)) return null;
  if (!hasRecoveryIdentity(parsed)) return null;
  return JSON.stringify(parsed);
}

type Translate = (ru: string, en: string) => string;

/* ==========================================================================
   Backup view
   ========================================================================== */

function buildBackupPanel(
  props: RecoveryModalProps,
  tr: Translate,
  mandatory: boolean
): HTMLElement {
  const panel = el('div', 'recovery-panel recovery-backup-panel');
  const savedFile = props.savedMethod === 'file';
  const savedCode = props.savedMethod === 'code';
  const encodedCode =
    typeof props.keystoreJson === 'string' && props.keystoreJson.length > 0
      ? encodeRecoveryCode(props.keystoreJson)
      : '';

  // Side-by-side primary actions: download .json or copy the recovery code.
  const actionsRow = el('div', 'recovery-actions-row');
  const downloadBtn = button(
    savedFile
      ? tr('Скачивание начато ✓', 'Download started ✓')
      : tr('Скачать .json', 'Download .json'),
    `btn pq-btn-primary recovery-method-btn${savedFile ? ' saved' : ''}`,
    'recoveryDownloadBtn'
  );
  downloadBtn.disabled = props.busy;
  downloadBtn.addEventListener('click', () => props.onDownloadFile());

  const copyBtn = button(
    savedCode
      ? tr('Строка скопирована ✓', 'Backup copied ✓')
      : tr('Копировать строку', 'Copy backup string'),
    `btn pq-btn-secondary recovery-method-btn${savedCode ? ' saved' : ''}`,
    'recoveryCopyBtn'
  );
  copyBtn.disabled = props.busy;
  copyBtn.addEventListener('click', () => props.onCopyCode());
  actionsRow.append(downloadBtn, copyBtn);
  panel.append(actionsRow);

  if (typeof props.backupError === 'string' && props.backupError.trim().length > 0) {
    const errorLine = el('p', 'recovery-error', props.backupError);
    errorLine.id = 'recoveryBackupError';
    errorLine.setAttribute('role', 'alert');
    panel.append(errorLine);
  }

  if (savedFile && !savedCode) {
    panel.append(
      el(
        'p',
        'recovery-storage-note',
        tr(
          'Проверьте папку загрузок. Если файл не появился (iOS / Telegram WebView), откройте и скопируйте резервную строку ниже.',
          'Check your Downloads folder. If no file appeared (iOS / Telegram WebView), reveal and copy the backup string below.'
        )
      )
    );
  }

  // Subtle inline reveal toggle; the full encrypted string renders only while revealed.
  const revealRow = el('div', 'recovery-reveal-row form-actions');
  const revealBtn = button(
    props.codeRevealed
      ? tr('Скрыть резервную строку', 'Hide backup string')
      : tr('Показать резервную строку', 'Show backup string'),
    'text-toggle recovery-reveal-toggle',
    'recoveryRevealBtn'
  );
  revealBtn.disabled = props.busy || encodedCode.length === 0;
  revealBtn.setAttribute('aria-pressed', props.codeRevealed ? 'true' : 'false');
  revealBtn.addEventListener('click', () => props.onToggleRevealCode());
  revealRow.append(revealBtn);
  panel.append(revealRow);

  if (props.codeRevealed && encodedCode.length > 0) {
    const codeBox = el('div', 'recovery-code-box revealed');
    const codeHint = el(
      'p',
      'recovery-storage-note',
      tr(
        'Полная зашифрованная строка tinta-rk1:… (не короткая seed-фраза). Для восстановления нужен и пароль.',
        'Full encrypted tinta-rk1:… backup string (not a short seed phrase). You still need your password to decrypt it.'
      )
    );
    const codeValue = el('code', 'recovery-code-value mono', encodedCode);
    const codeMeta = el(
      'p',
      'recovery-code-meta',
      tr(
        `${encodedCode.length} символов · прокрутите вниз или нажмите «Копировать строку»`,
        `${encodedCode.length.toLocaleString('en-US')} characters · scroll to view all or use Copy above`
      )
    );
    codeBox.append(codeHint, codeValue, codeMeta);
    panel.append(codeBox);
  }

  panel.append(
    el(
      'p',
      'recovery-storage-note',
      tr(
        'Браузерное хранилище (особенно Safari/iOS) может очищаться при долгом простое. Держите копию и пароль отдельно от браузера.',
        'Browser storage (especially Safari/iOS) may clear after inactivity. Keep this backup and your password outside the browser.'
      )
    )
  );

  if (mandatory) {
    const footer = el('div', 'recovery-confirm-block');
    const confirmDisabled = props.busy || props.savedMethod === 'none';
    const confirmRow = el(
      'div',
      `recovery-confirm-row${confirmDisabled ? ' disabled' : ''}`
    );
    const checkbox = el('input', 'recovery-confirm-checkbox');
    checkbox.type = 'checkbox';
    checkbox.id = 'recoveryConfirmCheck';
    checkbox.checked = props.confirmed;
    checkbox.disabled = confirmDisabled;
    checkbox.addEventListener('change', () => props.onToggleConfirm(checkbox.checked));

    const confirmLabel = el(
      'label',
      'recovery-confirm-label',
      tr('Я сохранил копию', 'I saved a copy')
    );
    confirmLabel.htmlFor = 'recoveryConfirmCheck';
    confirmRow.append(checkbox, confirmLabel);
    footer.append(confirmRow);

    const continueBtn = button(
      tr('Продолжить', 'Continue'),
      'btn pq-primary-cta tx-primary-cta recovery-continue-btn',
      'recoveryContinueBtn'
    );
    continueBtn.disabled =
      props.busy || props.savedMethod === 'none' || props.confirmed !== true;
    continueBtn.addEventListener('click', () => props.onCompleteOrClose());
    footer.append(continueBtn);
    panel.append(footer);
  } else {
    const doneBtn = button(
      tr('Готово', 'Done'),
      'btn pq-primary-cta tx-primary-cta recovery-continue-btn',
      'recoveryDoneBtn'
    );
    doneBtn.disabled = props.busy;
    doneBtn.addEventListener('click', () => props.onCompleteOrClose());
    panel.append(doneBtn);
  }

  return panel;
}

/* ==========================================================================
   Restore view
   ========================================================================== */

function buildRestorePanel(props: RecoveryModalProps, tr: Translate): HTMLElement {
  const panel = el('div', 'recovery-panel recovery-restore-panel');

  const fileInput = el('input', 'recovery-file-input');
  fileInput.type = 'file';
  fileInput.accept = '.json,application/json';
  fileInput.id = 'recoveryRestoreFile';
  fileInput.tabIndex = -1;
  fileInput.disabled = props.busy;
  fileInput.setAttribute('aria-hidden', 'true');
  fileInput.addEventListener('change', () => {
    const file =
      fileInput.files && fileInput.files.length > 0 ? fileInput.files[0] : null;
    if (!file) return;
    if (typeof FileReader !== 'function') return;
    const maxRecoveryFileBytes = 128 * 1024;
    if (!Number.isFinite(file.size) || file.size > maxRecoveryFileBytes) {
      props.onRestoreFileError?.(
        tr(
          'Файл слишком большой (максимум 128 КБ).',
          'File is too large (maximum 128 KB).'
        )
      );
      fileInput.value = '';
      return;
    }
    const reader = new FileReader();
    reader.addEventListener('load', () => {
      if (typeof reader.result === 'string') props.onRestoreFileSelected(reader.result);
    });
    reader.addEventListener('error', () => {
      props.onRestoreFileError?.(
        tr(
          'Не удалось прочитать файл восстановления.',
          'Could not read the recovery file.'
        )
      );
    });
    reader.readAsText(file);
    fileInput.value = '';
  });

  const pickBtn = button(
    tr('Загрузить .json', 'Upload .json'),
    'btn pq-btn-secondary recovery-file-btn',
    'recoveryRestoreFileBtn'
  );
  pickBtn.disabled = props.busy;
  pickBtn.addEventListener('click', () => fileInput.click());

  const textarea = el('textarea', 'recovery-restore-textarea mono');
  textarea.id = 'recoveryRestoreInput';
  textarea.rows = 3;
  textarea.spellcheck = false;
  textarea.setAttribute('autocomplete', 'off');
  textarea.setAttribute('autocapitalize', 'off');
  textarea.setAttribute('autocorrect', 'off');
  textarea.setAttribute('aria-label', tr('Код восстановления или JSON', 'Recovery code or JSON'));
  textarea.placeholder = 'tinta-rk1:…';
  textarea.value = typeof props.restoreInput === 'string' ? props.restoreInput : '';
  textarea.disabled = props.busy;
  textarea.addEventListener('input', () => props.onRestoreInput(textarea.value));

  panel.append(fileInput, pickBtn, textarea);

  if (props.restoreError) {
    const errorLine = el('p', 'recovery-error', props.restoreError);
    errorLine.id = 'recoveryRestoreError';
    errorLine.setAttribute('role', 'alert');
    panel.append(errorLine);
  }

  const submitBtn = button(
    tr('Восстановить ключ', 'Restore key'),
    'btn pq-primary-cta tx-primary-cta recovery-submit-btn',
    'recoverySubmitRestoreBtn'
  );
  submitBtn.disabled = props.busy;
  submitBtn.addEventListener('click', () => props.onSubmitRestore());
  panel.append(submitBtn);

  return panel;
}

/* ==========================================================================
   Modal shell
   ========================================================================== */

export function buildRecoveryModal(props: RecoveryModalProps): HTMLElement {
  const tr: Translate = (ru, en) => (props.lang === 'ru' ? ru : en);
  const mandatory = props.mode === 'mandatory-backup';
  const restore = props.mode === 'restore';

  const backdrop = el('div', 'recovery-modal-backdrop');
  const card = el('section', 'recovery-modal recovery-modal-card');
  card.setAttribute('role', 'dialog');
  card.setAttribute('aria-modal', 'true');
  card.setAttribute('aria-labelledby', 'recoveryModalTitle');
  if (props.busy) card.setAttribute('aria-busy', 'true');

  const head = el('header', 'recovery-modal-head');
  const title = el(
    'h2',
    'recovery-modal-title',
    restore
      ? tr('Восстановите ключ', 'Restore your key')
      : tr('Сохраните ключ', 'Back up your key')
  );
  title.id = 'recoveryModalTitle';
  head.append(title);

  if (!mandatory) {
    const closeBtn = button('', 'recovery-modal-close', 'recoveryCloseBtn');
    closeBtn.append(buildCloseSvg());
    closeBtn.disabled = props.busy;
    closeBtn.setAttribute('aria-label', tr('Закрыть', 'Close'));
    closeBtn.title = tr('Закрыть', 'Close');
    closeBtn.addEventListener('click', () => props.onCompleteOrClose());
    head.append(closeBtn);
  }
  card.append(head);

  card.append(
    el(
      'p',
      'recovery-modal-sub',
      restore
        ? tr(
            'Вставьте .json копию или полную строку tinta-rk1:… (потребуется пароль от этого ключа).',
            'Paste a .json backup or full tinta-rk1:… backup string (your original password is required).'
          )
        : tr(
            'Зашифрован вашим паролем — для восстановления понадобятся и копия, и пароль.',
            'Encrypted with your password — you need both this backup and your password to recover positions.'
          )
    )
  );

  if (!mandatory) {
    const tabs = el('div', 'seg-tabs recovery-modal-tabs');
    tabs.setAttribute('role', 'tablist');

    const backupTab = button(
      tr('Копия', 'Back up'),
      `seg-tab${restore ? '' : ' active'}`,
      'recoveryTabBackup'
    );
    backupTab.setAttribute('role', 'tab');
    backupTab.setAttribute('aria-selected', restore ? 'false' : 'true');
    backupTab.disabled = props.busy;
    backupTab.addEventListener('click', () => props.onSwitchMode('backup'));

    const restoreTab = button(
      tr('Восстановить', 'Restore'),
      `seg-tab${restore ? ' active' : ''}`,
      'recoveryTabRestore'
    );
    restoreTab.setAttribute('role', 'tab');
    restoreTab.setAttribute('aria-selected', restore ? 'true' : 'false');
    restoreTab.disabled = props.busy;
    restoreTab.addEventListener('click', () => props.onSwitchMode('restore'));

    tabs.append(backupTab, restoreTab);
    card.append(tabs);
  }

  card.append(
    restore ? buildRestorePanel(props, tr) : buildBackupPanel(props, tr, mandatory)
  );

  // Clicks inside the card never dismiss the overlay.
  card.addEventListener('click', (event) => event.stopPropagation());

  // Mandatory gate swallows backdrop clicks entirely; optional modes close.
  backdrop.addEventListener('click', (event) => {
    if (mandatory) return;
    if (event.target === backdrop) props.onCompleteOrClose();
  });

  backdrop.append(card);
  return backdrop;
}
