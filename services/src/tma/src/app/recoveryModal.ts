/**
 * Proton Mail / 1Password-grade Key Recovery & Backup Modal.
 *
 * Rendered as a centered full-screen overlay above the entire page (z-index 95).
 * Supports three modes:
 *   - mandatory-backup: un-ignorable gate shown on first key creation (no close
 *     button, backdrop click is swallowed, progress requires a saved copy +
 *     explicit confirmation).
 *   - backup: optional backup opened later from Settings (dismissible).
 *   - restore: restore from a `.json` recovery file, a `tinta-rk1:...` code or
 *     raw keystore JSON (dismissible).
 *
 * CSP-safe by construction: every node is created through the pure helpers in
 * `./dom`, populated with `textContent` / explicit attributes only. There is
 * zero markup-string injection, zero inline-style access, and no external URL
 * anywhere in this module. All module-level helpers are pure and Node-safe at
 * import time.
 */

import { el, button, svgNode } from './dom';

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

const MASKED_RECOVERY_CODE = `${RECOVERY_CODE_PREFIX}••••••••••••`;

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

/* ==========================================================================
   Monochrome shield-key icon (pure SVG DOM nodes)
   ========================================================================== */

function buildRecoveryIconSvg(): SVGSVGElement {
  const svg = svgNode('svg', {
    width: '22',
    height: '22',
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

/* ==========================================================================
   Backup panel (mandatory-backup + optional backup)
   ========================================================================== */

type Translate = (ru: string, en: string) => string;

function buildBackupPanel(
  props: RecoveryModalProps,
  tr: Translate,
  mandatory: boolean
): HTMLElement {
  const panel = el('div', 'recovery-panel recovery-backup-panel');
  const savedFile = props.savedMethod === 'file';
  const savedCode = props.savedMethod === 'code';

  // --- Method 1: encrypted recovery file ---
  const fileCard = el('section', `recovery-method-card${savedFile ? ' saved' : ''}`);
  fileCard.append(
    el(
      'div',
      'recovery-method-tag',
      tr('Способ 1 · Рекомендуется', 'Method 1 · Recommended')
    ),
    el(
      'h3',
      'recovery-method-title',
      tr('Файл восстановления (.json)', 'Recovery file (.json)')
    ),
    el(
      'p',
      'recovery-method-desc',
      tr(
        'Зашифрованный AES-256-GCM файл. Сохраните на компьютер, флешку или в облачное хранилище.',
        'Encrypted AES-256-GCM file. Keep it on your computer, a USB drive, or in cloud storage.'
      )
    )
  );
  const downloadBtn = button(
    savedFile
      ? tr('Файл скачан ✓', 'File downloaded ✓')
      : tr('Скачать tinta-recovery-key.json', 'Download tinta-recovery-key.json'),
    `btn-glass recovery-method-btn${savedFile ? ' saved' : ''}`,
    'recoveryDownloadBtn'
  );
  downloadBtn.disabled = props.busy;
  downloadBtn.addEventListener('click', () => props.onDownloadFile());
  fileCard.append(downloadBtn);
  panel.append(fileCard);

  // --- Method 2: copy-paste recovery code ---
  const codeCard = el('section', `recovery-method-card${savedCode ? ' saved' : ''}`);
  codeCard.append(
    el(
      'div',
      'recovery-method-tag',
      tr('Способ 2 · Менеджер паролей', 'Method 2 · Password manager')
    ),
    el('h3', 'recovery-method-title', tr('Код восстановления', 'Recovery code')),
    el(
      'p',
      'recovery-method-desc',
      tr(
        'Скопируйте код в 1Password / Bitwarden / заметку с паролем или сохраните на бумаге.',
        'Copy the code into 1Password / Bitwarden / a secure note, or write it down on paper.'
      )
    )
  );

  const encodedCode =
    typeof props.keystoreJson === 'string' && props.keystoreJson.length > 0
      ? encodeRecoveryCode(props.keystoreJson)
      : '';
  const revealed = props.codeRevealed && encodedCode.length > 0;
  const codeBox = el('div', `recovery-code-box ${revealed ? 'revealed' : 'masked'}`);
  const codeValue = el(
    'code',
    'recovery-code-value mono',
    revealed ? encodedCode : MASKED_RECOVERY_CODE
  );
  const codeActions = el('div', 'recovery-code-actions');

  const revealBtn = button(
    props.codeRevealed ? tr('Скрыть', 'Hide') : tr('Показать', 'Show'),
    'btn-glass sm recovery-code-toggle',
    'recoveryRevealBtn'
  );
  revealBtn.disabled = props.busy;
  revealBtn.setAttribute('aria-pressed', props.codeRevealed ? 'true' : 'false');
  revealBtn.addEventListener('click', () => props.onToggleRevealCode());

  const copyBtn = button(
    savedCode
      ? tr('Код скопирован ✓', 'Code copied ✓')
      : tr('Копировать код', 'Copy code'),
    `btn-glass sm recovery-code-copy${savedCode ? ' saved' : ''}`,
    'recoveryCopyBtn'
  );
  copyBtn.disabled = props.busy;
  copyBtn.addEventListener('click', () => props.onCopyCode());

  codeActions.append(revealBtn, copyBtn);
  codeBox.append(codeValue, codeActions);
  codeCard.append(codeBox);
  panel.append(codeCard);

  // --- Mandatory confirmation footer (backup gate only) ---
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
      tr(
        'Я сохранил файл или код восстановления в надёжном месте',
        'I saved the recovery file or code in a safe place'
      )
    );
    confirmLabel.htmlFor = 'recoveryConfirmCheck';
    confirmRow.append(checkbox, confirmLabel);
    footer.append(confirmRow);

    if (props.savedMethod === 'none') {
      footer.append(
        el(
          'p',
          'recovery-confirm-hint hint',
          tr(
            'Сначала скачайте файл или скопируйте код выше',
            'First download the file or copy the code above'
          )
        )
      );
    }

    const continueBtn = button(
      tr('Продолжить', 'Continue'),
      'btn-ceramic tx-primary-cta recovery-continue-btn',
      'recoveryContinueBtn'
    );
    continueBtn.disabled =
      props.busy || props.savedMethod === 'none' || props.confirmed !== true;
    continueBtn.addEventListener('click', () => props.onCompleteOrClose());
    footer.append(continueBtn);
    panel.append(footer);
  } else {
    // Optional backup opened later from Settings can be closed explicitly.
    const doneBtn = button(
      tr('Готово', 'Done'),
      'btn-ceramic tx-primary-cta recovery-continue-btn',
      'recoveryDoneBtn'
    );
    doneBtn.disabled = props.busy;
    doneBtn.addEventListener('click', () => props.onCompleteOrClose());
    panel.append(doneBtn);
  }

  return panel;
}

/* ==========================================================================
   Restore panel
   ========================================================================== */

function buildRestorePanel(props: RecoveryModalProps, tr: Translate): HTMLElement {
  const panel = el('div', 'recovery-panel recovery-restore-panel');

  const fileInput = el('input', 'recovery-file-input');
  fileInput.type = 'file';
  fileInput.accept = '.json,application/json';
  fileInput.id = 'recoveryRestoreFile';
  fileInput.tabIndex = -1;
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
    tr('Загрузить tinta-recovery-key.json', 'Upload tinta-recovery-key.json'),
    'btn-glass recovery-file-btn',
    'recoveryRestoreFileBtn'
  );
  pickBtn.disabled = props.busy;
  pickBtn.addEventListener('click', () => fileInput.click());

  const fieldLabel = el(
    'label',
    'recovery-field-label',
    tr('Код восстановления или JSON', 'Recovery code or JSON')
  );
  fieldLabel.htmlFor = 'recoveryRestoreInput';

  const textarea = el('textarea', 'recovery-restore-textarea mono');
  textarea.id = 'recoveryRestoreInput';
  textarea.rows = 4;
  textarea.spellcheck = false;
  textarea.setAttribute('autocomplete', 'off');
  textarea.setAttribute('autocapitalize', 'off');
  textarea.setAttribute('autocorrect', 'off');
  textarea.setAttribute('aria-label', tr('Код восстановления или JSON', 'Recovery code or JSON'));
  textarea.placeholder = tr(
    'tinta-rk1:… или JSON резервной копии',
    'tinta-rk1:… or recovery JSON'
  );
  textarea.value = typeof props.restoreInput === 'string' ? props.restoreInput : '';
  textarea.disabled = props.busy;
  textarea.addEventListener('input', () => props.onRestoreInput(textarea.value));

  panel.append(fileInput, pickBtn);
  panel.append(
    el(
      'div',
      'recovery-restore-or',
      tr('или вставьте код вручную', 'or paste the code manually')
    )
  );
  panel.append(fieldLabel, textarea);

  if (props.restoreError) {
    const errorLine = el('p', 'recovery-error', props.restoreError);
    errorLine.id = 'recoveryRestoreError';
    errorLine.setAttribute('role', 'alert');
    panel.append(errorLine);
  }

  const submitBtn = button(
    tr('Восстановить ключ', 'Restore key'),
    'btn-ceramic tx-primary-cta recovery-submit-btn',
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

  // Header: icon + authoritative headline (+ close only when dismissible).
  const head = el('header', 'recovery-modal-head');
  const iconWrap = el('div', 'recovery-modal-icon');
  iconWrap.append(buildRecoveryIconSvg());
  const title = el(
    'h2',
    'recovery-modal-title',
    restore
      ? tr('Восстановление ключа подписи', 'Restore signing key')
      : tr('Сохраните резервную копию ключа', 'Save your key recovery kit')
  );
  title.id = 'recoveryModalTitle';
  head.append(iconWrap, title);

  if (!mandatory) {
    const closeBtn = button('✕', 'recovery-modal-close', 'recoveryCloseBtn');
    closeBtn.setAttribute('aria-label', tr('Закрыть', 'Close'));
    closeBtn.title = tr('Закрыть', 'Close');
    closeBtn.addEventListener('click', () => props.onCompleteOrClose());
    head.append(closeBtn);
  }
  card.append(head);

  const subtitle = el(
    'p',
    'recovery-modal-sub',
    tr(
      'Один постквантовый ключ (4 096 подписей) защищает ваши займы и выводы. Он хранится только в вашем браузере — Tinta не имеет к нему доступа и не сможет восстановить его за вас.',
      'One post-quantum key (4,096 signatures) protects your borrows and withdrawals. It stays only in your browser — Tinta cannot access or recover it for you.'
    )
  );
  card.append(subtitle);

  const rootHex = typeof props.rootHex === 'string' ? props.rootHex.trim() : '';
  if (rootHex) {
    const displayRoot = rootHex.startsWith('0x') ? rootHex : `0x${rootHex}`;
    const fingerprint = el('div', 'recovery-fingerprint');
    const fingerprintValue = el(
      'code',
      'recovery-fingerprint-value mono',
      displayRoot
    );
    fingerprintValue.title = displayRoot;
    fingerprint.append(
      el('span', 'recovery-fingerprint-label', tr('Отпечаток ключа', 'Key fingerprint')),
      fingerprintValue
    );
    card.append(fingerprint);
  }

  // Two-pill tab switcher on optional backup/restore entry points.
  if (!mandatory) {
    const tabs = el('div', 'seg-tabs recovery-modal-tabs');
    tabs.setAttribute('role', 'tablist');

    const backupTab = button(
      tr('Резервная копия', 'Backup'),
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
