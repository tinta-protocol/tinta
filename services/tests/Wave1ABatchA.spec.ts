import * as fs from 'fs';
import * as path from 'path';
import * as ts from 'typescript';
import * as vm from 'vm';
import {
  AEGIS_KEYSTORE_STORAGE_KEY,
  AegisPqKeystoreVault,
  PqOnchainReconciliationError,
  createAegisPqKeystore,
  saveAegisPqKeystoreToVaultLocked,
  signWithAegisPqKeystore,
  type AegisPqKeystoreV1,
  type AegisWasmLike,
  type StorageLike,
} from '../src/tma/src/pqKeystore';
import * as pqKeystoreModule from '../src/tma/src/pqKeystore';
import * as onchainHistory from '../src/tma/src/app/onchainHistory';
import { reconcileKeystoreForOnchainPosition } from '../src/tma/src/app/pqOnchainGate';
import { planPqKeyRenewal } from '../src/tma/src/pqKeystore';
import {
  buildTerminalBuilderCard,
  humanizePreSignError,
  resetTradeSessionTracking,
} from '../src/tma/src/app/tradeView';
import { buildRecoveryModal } from '../src/tma/src/app/recoveryModal';
import { actionUnlockKeystore } from '../src/tma/src/app/settingsPanels';
import { computeMarketMetrics, DEMO_MARKETS, parseUserPositionRecord } from '../src/tma/src/apiClient';

const tmaRoot = path.resolve(__dirname, '../src/tma/src');
const appMainSrc = fs.readFileSync(path.join(tmaRoot, 'appMain.ts'), 'utf8');
const mainSrc = fs.readFileSync(path.join(tmaRoot, 'main.ts'), 'utf8');
const tradeSrc = fs.readFileSync(path.join(tmaRoot, 'app/tradeView.ts'), 'utf8');
const settingsSrc = fs.readFileSync(path.join(tmaRoot, 'app/settingsPanels.ts'), 'utf8');
const dialogSrc = fs.readFileSync(path.join(tmaRoot, 'app/recoveryModal.ts'), 'utf8');

const PASS = 'wave1a-batch-a-passphrase';
const REAL_POSITION_ADDRESS = `0:${'63'.repeat(32)}`;

class MemoryStorage implements StorageLike {
  readonly items = new Map<string, string>();
  getItem(key: string): string | null {
    return this.items.has(key) ? this.items.get(key)! : null;
  }
  setItem(key: string, value: string): void {
    this.items.set(key, value);
  }
  removeItem(key: string): void {
    this.items.delete(key);
  }
}

const originalNavigatorDescriptor = Object.getOwnPropertyDescriptor(globalThis, 'navigator');

function setTestNavigator(value: unknown): void {
  Object.defineProperty(globalThis, 'navigator', {
    configurable: true,
    writable: true,
    value,
  });
}

function restoreTestNavigator(): void {
  if (originalNavigatorDescriptor) {
    Object.defineProperty(globalThis, 'navigator', originalNavigatorDescriptor);
  } else {
    delete (globalThis as { navigator?: unknown }).navigator;
  }
}

function installLocks(): void {
  const tails = new Map<string, Promise<unknown>>();
  const locks = {
    request<T>(name: string, callback: () => T | Promise<T>): Promise<T> {
      const previous = tails.get(name) ?? Promise.resolve();
      const run = previous.then(
        () => callback(),
        () => callback()
      );
      tails.set(
        name,
        run.then(
          () => undefined,
          () => undefined
        )
      );
      return run;
    },
  };
  setTestNavigator({ locks });
}

function fakeWasm(): AegisWasmLike {
  return {
    computeXmssRoot: (params) => {
      const out = new Uint8Array(32);
      out.fill((params.masterSeed[0] ?? 0x11) ^ (params.pkSeed[0] ?? 0x22));
      return out;
    },
    msgHash: (params) => {
      const out = new Uint8Array(32);
      out.fill(params.leafIdx & 0xff);
      return out;
    },
    signWots: (params) => ({
      leafIdx: params.leafIdx,
      validUntil: params.validUntil ?? 0,
      counter: 1,
      msgHash: params.msgHash,
      chains: Array.from({ length: 136 }, () => new Uint8Array(32)),
      authPath: Array.from({ length: params.height }, () => new Uint8Array(32)),
      signature: new Uint8Array(64),
    }),
    verifyWots: () => true,
  };
}

async function makeKeystore(seed = 0x11, height = 4): Promise<AegisPqKeystoreV1> {
  return createAegisPqKeystore({
    masterSeed: new Uint8Array(32).fill(seed),
    pkSeed: new Uint8Array(32).fill(seed + 1),
    height,
    passphrase: PASS,
    wasm: fakeWasm(),
  });
}

class FakeTextNode {
  constructor(readonly text: string) {}
}

class FakeElement {
  id = '';
  className = '';
  textContent = '';
  disabled = false;
  type = '';
  placeholder = '';
  value = '';
  checked = false;
  title = '';
  tabIndex = 0;
  hidden = false;
  htmlFor = '';
  autocomplete = '';
  inputMode = '';
  dataset: Record<string, string> = {};
  children: Array<FakeElement | FakeTextNode | string> = [];
  private attrs = new Map<string, string>();
  private listeners = new Map<string, Array<(event: unknown) => void>>();
  classList = {
    add: (...classes: string[]): void => {
      const current = new Set(this.className.split(/\s+/).filter(Boolean));
      for (const cls of classes) current.add(cls);
      this.className = [...current].join(' ');
    },
    remove: (...classes: string[]): void => {
      const remove = new Set(classes);
      this.className = this.className
        .split(/\s+/)
        .filter((cls) => cls && !remove.has(cls))
        .join(' ');
    },
    toggle: (cls: string): void => {
      if (this.classList.contains(cls)) this.classList.remove(cls);
      else this.classList.add(cls);
    },
    contains: (cls: string): boolean => this.className.split(/\s+/).includes(cls),
  };
  constructor(readonly tagName: string) {}
  get childElementCount(): number {
    return this.children.filter((child) => child instanceof FakeElement).length;
  }
  get firstChild(): FakeElement | FakeTextNode | string | null {
    return this.children.length > 0 ? this.children[0]! : null;
  }
  append(...nodes: Array<FakeElement | FakeTextNode | string | null | undefined | false>): void {
    for (const node of nodes) {
      if (node === null || node === undefined || node === false) continue;
      this.children.push(node);
    }
  }
  appendChild(node: FakeElement | FakeTextNode | string): unknown {
    this.children.push(node);
    return node;
  }
  removeChild(node: FakeElement | FakeTextNode | string): unknown {
    const index = this.children.indexOf(node);
    if (index >= 0) this.children.splice(index, 1);
    return node;
  }
  replaceChildren(
    ...nodes: Array<FakeElement | FakeTextNode | string | null | undefined | false>
  ): void {
    this.children = [];
    this.append(...nodes);
  }
  setAttribute(name: string, value: string): void {
    this.attrs.set(name, String(value));
  }
  getAttribute(name: string): string | null {
    return this.attrs.get(name) ?? null;
  }
  hasAttribute(name: string): boolean {
    return this.attrs.has(name);
  }
  remove(): void {}
  addEventListener(type: string, fn: (event: unknown) => void): void {
    const list = this.listeners.get(type) ?? [];
    list.push(fn);
    this.listeners.set(type, list);
  }
  removeEventListener(type: string, fn: (event: unknown) => void): void {
    const list = this.listeners.get(type) ?? [];
    this.listeners.set(
      type,
      list.filter((item) => item !== fn)
    );
  }
  dispatchEvent(type: string, extra: Record<string, unknown> = {}): void {
    const event = {
      type,
      target: this,
      currentTarget: this,
      preventDefault(): void {},
      stopPropagation(): void {},
      ...extra,
    };
    for (const fn of [...(this.listeners.get(type) ?? [])]) fn(event);
  }
  click(): void {
    if (this.disabled) return;
    this.dispatchEvent('click');
  }
}

function withFakeDom<T>(fn: () => T): T {
  const previous = (globalThis as { document?: unknown }).document;
  const prevHtml = {
    HTMLElement: (globalThis as any).HTMLElement,
    HTMLInputElement: (globalThis as any).HTMLInputElement,
    HTMLButtonElement: (globalThis as any).HTMLButtonElement,
    HTMLAnchorElement: (globalThis as any).HTMLAnchorElement,
  };
  (globalThis as { document?: unknown }).document = {
    createElement: (tag: string) => new FakeElement(tag),
    createElementNS: (_ns: string, tag: string) => new FakeElement(tag),
    createTextNode: (text: string) => new FakeTextNode(text),
    getElementById: () => null,
    querySelector: () => null,
    querySelectorAll: () => [],
  };
  (globalThis as any).HTMLElement = FakeElement;
  (globalThis as any).HTMLInputElement = FakeElement;
  (globalThis as any).HTMLButtonElement = FakeElement;
  (globalThis as any).HTMLAnchorElement = FakeElement;
  try {
    return fn();
  } finally {
    if (previous === undefined) delete (globalThis as { document?: unknown }).document;
    else (globalThis as { document?: unknown }).document = previous;
    for (const [key, value] of Object.entries(prevHtml)) {
      if (value === undefined) delete (globalThis as any)[key];
      else (globalThis as any)[key] = value;
    }
  }
}

function walk(node: unknown, out: unknown[] = []): unknown[] {
  out.push(node);
  if (node instanceof FakeElement) {
    for (const child of node.children) walk(child, out);
  }
  return out;
}

function collectText(node: unknown): string {
  if (node instanceof FakeTextNode) return node.text;
  if (typeof node === 'string') return node;
  if (node instanceof FakeElement) {
    let text = node.textContent ?? '';
    for (const child of node.children) text += collectText(child);
    return text;
  }
  return '';
}

function findById(root: unknown, id: string): FakeElement | null {
  for (const node of walk(root)) {
    if (node instanceof FakeElement && node.id === id) return node;
  }
  return null;
}

function findByClass(root: unknown, className: string): FakeElement | null {
  for (const node of walk(root)) {
    if (
      node instanceof FakeElement &&
      node.className.split(/\s+/).includes(className)
    ) {
      return node;
    }
  }
  return null;
}

describe('Wave 1A Batch A — PQ safety, state isolation & security', () => {
  afterEach(() => {
    restoreTestNavigator();
    jest.restoreAllMocks();
  });

  it('H-1: pre-sign gate verifies the fresh live root and tradeView fails closed before signing', async () => {
    const keyVaultIndex = tradeSrc.indexOf('const keyVault = keystoreVault;');
    const signCallIndex = tradeSrc.indexOf('signWithAegisPqKeystoreFromVault({', keyVaultIndex);
    expect(keyVaultIndex).toBeGreaterThan(-1);
    expect(signCallIndex).toBeGreaterThan(keyVaultIndex);
    const preSignGate = tradeSrc.slice(keyVaultIndex, signCallIndex);
    const initCheck = preSignGate.indexOf('if (!reconciled.onchain.initialized)');
    expect(initCheck).toBeGreaterThan(-1);
    const posInitGateEval = preSignGate.indexOf(
      'const posInitGate = evaluatePosInitRequirement(tradeCtx(), market);'
    );
    const posInitMsgCall = preSignGate.indexOf(
      'const posInitMsg = posInitRequiredMessage(tradeCtx(), posInitGate);'
    );
    expect(posInitGateEval).toBeGreaterThan(initCheck);
    expect(posInitMsgCall).toBeGreaterThan(posInitGateEval);
    expect(preSignGate).toContain('liveRootHex !== activeRootHex');
    expect(preSignGate).toContain('liveVerifiedRootHex = liveRootHex;');
    expect(preSignGate).toMatch(
      /liveVerifiedRootHex\s*\?\s*null\s*:\s*resolveActiveMarketPqRootMismatch\(tradeCtx\(\), market\)/
    );

    const keystore = await makeKeystore(0x31);
    const otherKeystore = await makeKeystore(0x32);
    const fetchSpy = jest.spyOn(onchainHistory, 'fetchOnchainPqState').mockResolvedValue({
      initialized: true,
      xmssRootHex: keystore.public.root_hex,
      xmssHeight: keystore.public.height,
      networkId: -239,
    });
    const reconcileSpy = jest
      .spyOn(pqKeystoreModule, 'reconcileAegisPqKeystoreWithOnchainStateFromVault')
      .mockResolvedValue({ keystore: otherKeystore, updated: false });
    await expect(
      reconcileKeystoreForOnchainPosition({
        vault: {} as AegisPqKeystoreVault,
        expectedKeystore: keystore,
        passphrase: PASS,
        mode: 'mainnet',
        positionAddress: REAL_POSITION_ADDRESS,
      })
    ).rejects.toBeInstanceOf(PqOnchainReconciliationError);
    expect(fetchSpy).toHaveBeenCalled();
    expect(reconcileSpy).toHaveBeenCalled();
  });

  it('H-2: planPqKeyRenewal only skips explicit false and fails closed on missing/zero roots', () => {
    const base = {
      mode: 'live' as const,
      accountLoaded: true,
      accountError: null,
      walletConnected: true,
      chainMismatch: false,
      walletAddressMatches: true,
      backupConfirmed: true,
      accountInitialized: false,
      localRootHex: 'ab'.repeat(32),
      remainingSignatures: 10,
    };
    const position = {
      positionAddress: REAL_POSITION_ADDRESS,
      canonicalKey: REAL_POSITION_ADDRESS,
      isSunset: false,
    };
    expect(
      planPqKeyRenewal({
        ...base,
        positions: [{ ...position, pqInitialized: undefined, onchainRootHex: null }],
      })
    ).toEqual({ ok: false, reason: 'unresolved-position' });
    expect(
      planPqKeyRenewal({
        ...base,
        positions: [
          { ...position, pqInitialized: undefined, onchainRootHex: '0x' + '0'.repeat(64) },
        ],
      })
    ).toEqual({ ok: false, reason: 'unresolved-position' });
    expect(
      planPqKeyRenewal({
        ...base,
        positions: [{ ...position, pqInitialized: false, onchainRootHex: null }],
      })
    ).toEqual({ ok: true, kind: 'local-only' });
    // An initialized live account with an empty position list must fail closed
    // instead of allowing a local-only key overwrite that strands on-chain roots.
    expect(
      planPqKeyRenewal({
        ...base,
        accountInitialized: true,
        positions: [],
      })
    ).toEqual({ ok: false, reason: 'unresolved-position' });
    expect(
      planPqKeyRenewal({
        ...base,
        accountInitialized: false,
        positions: [],
      })
    ).toEqual({ ok: true, kind: 'local-only' });
  });

  it('M-1: WASM load failure happens before commit and burns no leaf', async () => {
    const keystore = await makeKeystore(0x41);
    const commit = jest.fn(async () => undefined);
    await expect(
      signWithAegisPqKeystore({
        keystore,
        passphrase: PASS,
        slot: 0,
        msgHash: new Uint8Array(32).fill(0x55),
        validUntil: Math.floor(Date.now() / 1000) + 600,
        loadWasm: async () => {
          throw new Error('wasm fetch failed');
        },
        commit,
      })
    ).rejects.toThrow(/wasm fetch failed/);
    expect(commit).not.toHaveBeenCalled();
    expect(keystore.public.slots[0].next_leaf).toBe(0);
  });

  it('M-2: recovery restore is busy-guarded, re-checks overwrite, and blocks Escape while restoring', () => {
    const submitStart = appMainSrc.indexOf('async function submitRecoveryRestore(): Promise<void>');
    const submitEnd = appMainSrc.indexOf('\nfunction buildRecoveryModalNode', submitStart);
    expect(submitStart).toBeGreaterThan(-1);
    const submitSlice = appMainSrc.slice(submitStart, submitEnd);
    const busyIdx = submitSlice.indexOf(
      "state.busy = tr('Восстановление ключа…', 'Restoring key…');"
    );
    const precheckIdx = submitSlice.indexOf('await precheckRestoredKeystoreAgainstOnchain');
    expect(busyIdx).toBeGreaterThan(-1);
    expect(busyIdx).toBeLessThan(precheckIdx);
    expect(submitSlice).toContain('} finally {');
    expect(submitSlice).toContain('state.busy = null;');
    expect(submitSlice).toContain(
      'const overwriteConfirmed = state.confirmOverwriteRestore === true;'
    );
    expect(submitSlice).toContain('if (storedNow && !overwriteConfirmed)');
    expect(submitSlice).toContain('allowReplace: overwriteConfirmed,');

    const keydownStart = appMainSrc.indexOf("window.addEventListener('keydown', (event) => {");
    const keydownEnd = appMainSrc.indexOf('\ndocument.addEventListener', keydownStart);
    const keydownSlice = appMainSrc.slice(keydownStart, keydownEnd);
    expect(keydownSlice).toContain('if (state.busy !== null || state.recoveryClosing) return;');

    const closeStart = appMainSrc.indexOf('function closeRecoveryModal(): void');
    const closeEnd = appMainSrc.indexOf('\nfunction downloadRecoveryKeystoreFile', closeStart);
    expect(appMainSrc.slice(closeStart, closeEnd)).toContain('if (state.busy !== null) return;');
  });

  it('M-3/M-4: recovery modal honest download label, gated Continue, and inline copy error', () => {
    expect(dialogSrc).not.toContain('.json saved ✓');
    expect(dialogSrc).toContain("tr('Скачивание начато ✓', 'Download started ✓')");
    expect(dialogSrc).toContain('fileInput.disabled = props.busy;');
    expect(appMainSrc).toContain(
      "'Could not copy the backup string. Reveal it below and copy it manually or download the .json file.'"
    );
    expect(appMainSrc).toContain('state.recoveryCodeRevealed = true;');

    withFakeDom(() => {
      const baseProps: any = {
        lang: 'en',
        mode: 'mandatory-backup',
        keystoreJson: '{"version":1,"root_hex":"' + 'aa'.repeat(32) + '"}',
        rootHex: 'aa'.repeat(32),
        savedMethod: 'file',
        confirmed: false,
        codeRevealed: false,
        restoreInput: '',
        restoreError: null,
        backupError: 'Could not copy the backup string.',
        busy: false,
        onDownloadFile: jest.fn(),
        onCopyCode: jest.fn(),
        onToggleRevealCode: jest.fn(),
        onToggleConfirm: jest.fn(),
        onRestoreInput: jest.fn(),
        onRestoreFileSelected: jest.fn(),
        onSubmitRestore: jest.fn(),
        onSwitchMode: jest.fn(),
        onCompleteOrClose: jest.fn(),
      };
      const modal = buildRecoveryModal(baseProps) as unknown as FakeElement;
      const text = collectText(modal);
      expect(text).toContain('Download started ✓');
      expect(text).not.toContain('.json saved ✓');
      expect(findById(modal, 'recoveryContinueBtn')!.disabled).toBe(true);
      expect(findById(modal, 'recoveryBackupError')!.getAttribute('role')).toBe('alert');

      const confirmedModal = buildRecoveryModal({
        ...baseProps,
        confirmed: true,
        busy: true,
      }) as unknown as FakeElement;
      expect(findById(confirmedModal, 'recoveryContinueBtn')!.disabled).toBe(true);

      const restoreModal = buildRecoveryModal({
        ...baseProps,
        mode: 'restore',
        savedMethod: 'none',
        confirmed: false,
        backupError: null,
        busy: true,
      }) as unknown as FakeElement;
      expect(findById(restoreModal, 'recoverySubmitRestoreBtn')!.disabled).toBe(true);
      expect(findById(restoreModal, 'recoveryRestoreFileBtn')!.disabled).toBe(true);
      expect(findById(restoreModal, 'recoveryRestoreInput')!.disabled).toBe(true);
      expect(findByClass(restoreModal, 'recovery-file-input')!.disabled).toBe(true);
      expect(findById(restoreModal, 'recoveryCloseBtn')!.disabled).toBe(true);
    });
  });

  it('M-5: unlock distinguishes lock unavailability, storage corruption, missing vault and wrong password', async () => {
    const makeState = () => ({
      mode: 'demo',
      hasStoredKeystore: true,
      unlockedKeystore: null,
      unlockedPassphrase: '',
      unlockedPassphraseKey: null,
      busy: null,
      ksStatus: '',
      ksStatusKind: 'info',
      account: null,
      pqModalOpen: false,
    });
    const makeCtx = (state: any, vault: AegisPqKeystoreVault) => ({
      state,
      keystoreVault: vault,
      t: (k: string) => k,
      tr: (_ru: string, en: string) => en,
      rerender: jest.fn(),
      showToast: jest.fn(),
      syncLeafTrackerFromKeystore: jest.fn(),
      setLeafTrackerBroken: jest.fn(),
      currentNetworkId: () => -3,
    });

    setTestNavigator({});
    const lockState = makeState();
    const emptyVault = new AegisPqKeystoreVault(new MemoryStorage(), AEGIS_KEYSTORE_STORAGE_KEY);
    await actionUnlockKeystore(makeCtx(lockState, emptyVault) as any, PASS);
    expect(lockState.ksStatus).toMatch(/lock is unavailable/i);
    expect(lockState.ksStatus).not.toMatch(/invalid password/i);

    installLocks();
    const corruptStorage = new MemoryStorage();
    corruptStorage.setItem(AEGIS_KEYSTORE_STORAGE_KEY, '{bad json');
    const corruptState = makeState();
    const corruptVault = new AegisPqKeystoreVault(corruptStorage, AEGIS_KEYSTORE_STORAGE_KEY);
    await actionUnlockKeystore(makeCtx(corruptState, corruptVault) as any, PASS);
    expect(corruptState.ksStatus).toMatch(/could not be read/i);
    expect(corruptState.ksStatus).not.toMatch(/^Invalid password/i);

    const missingState = makeState();
    await actionUnlockKeystore(makeCtx(missingState, emptyVault) as any, PASS);
    expect(missingState.ksStatus).toBe('No encrypted Tinta PQ Keystore v1 stored yet.');

    const keystore = await makeKeystore(0x51);
    const storage = new MemoryStorage();
    const vault = new AegisPqKeystoreVault(storage, AEGIS_KEYSTORE_STORAGE_KEY);
    await saveAegisPqKeystoreToVaultLocked({
      vault,
      keystore,
      expectedKeystore: null,
      backupConfirmed: false,
    });
    const wrongState = makeState();
    await actionUnlockKeystore(makeCtx(wrongState, vault) as any, 'wrong-password');
    expect(wrongState.ksStatus).toBe('Invalid password or corrupted keystore.');

    const unlockStart = appMainSrc.indexOf('async function handlePqUnlock');
    const unlockEnd = appMainSrc.indexOf('\nfunction handlePqLock', unlockStart);
    const unlockSlice = appMainSrc.slice(unlockStart, unlockEnd);
    expect(unlockSlice).toContain(
      'const isWrongPassword = /^Invalid password or corrupted keystore\\.?$/i.test(status);'
    );
    expect(unlockSlice).not.toContain('/reconciliation/i.test(state.ksStatus)');
    expect(settingsSrc).toContain('loadErr instanceof KeystoreLockUnavailableError');
  });

  it('M-6: wallet reset clears session history/signature/migration drafts and module dedup state', () => {
    const clearStart = appMainSrc.indexOf('function clearWalletAsyncState(): void');
    const clearEnd = appMainSrc.indexOf('\nfunction resetWalletSessionState', clearStart);
    const clearSlice = appMainSrc.slice(clearStart, clearEnd);
    for (const expected of [
      'state.lastSign = null;',
      'state.sessionTxHistory = [];',
      'state.sessionFlowsUsd = {};',
      'state.migrationStep1 = null;',
      'state.migrationStep2 = null;',
      'state.migrationStep1Sent = false;',
      'state.migrationStep2Sent = false;',
      'state.migrationError = null;',
      'resetTradeSessionTracking();',
    ]) {
      expect(clearSlice).toContain(expected);
    }
    expect(tradeSrc).toContain('export function resetTradeSessionTracking(): void');
    expect(tradeSrc).toContain('recordedSessionOps.clear();');
    expect(tradeSrc).toContain('recordedFlowOps.clear();');
    expect(() => resetTradeSessionTracking()).not.toThrow();
  });

  it('M-7: POS_INIT confirmation polling is tracked per canonical position key', () => {
    expect(appMainSrc).toContain('const pendingPosInitPolls = new Map<string, PendingPosInitPoll>();');
    const start = appMainSrc.indexOf('function startPosInitConfirmationPoll(');
    const end = appMainSrc.indexOf('\nasync function verifyPosInitOnChain', start);
    const slice = appMainSrc.slice(start, end);
    expect(slice).toContain('pendingPosInitPolls.set(key, poll);');
    expect(slice).toContain('stopPosInitConfirmationPoll(key);');
    expect(slice).not.toContain('stopPosInitConfirmationPoll();');
    expect(slice).toContain('const isActive = (): boolean =>');
  });

  it('M-12: production humanize fallback + jetton mapping preserve raw detail only in dev mode', () => {
    const ctx: any = {
      tr: (_ru: string, en: string) => en,
      state: { devModeUnlocked: false },
      devModeAvailable: () => false,
    };
    const rawUnknown = 'TypeError: cannot read properties of undefined (reading /api/v1/internal)';
    expect(humanizePreSignError(ctx, rawUnknown)).toBe(
      'Could not prepare this action for signing. Check the details and try again.'
    );
    expect(
      humanizePreSignError(
        ctx,
        'userJettonWalletAddress is missing — configure market jetton metadata'
      )
    ).toContain('jetton wallet');
    const devCtx: any = {
      tr: (_ru: string, en: string) => en,
      state: { devModeUnlocked: true },
      devModeAvailable: () => true,
    };
    expect(humanizePreSignError(devCtx, rawUnknown)).toBe(rawUnknown);
    expect(tradeSrc).toContain('state.signError = humanizePreSignError(');

    expect(mainSrc).toContain('function isRawIndexerErrorMessage(message: string): boolean');
    expect(mainSrc).toContain('function indexerErrorForDisplay(message: string): string');
    expect(mainSrc).toContain('indexerErrorForDisplay(state.dataError)');
  });

  it('M-12: humanizePreSignError is idempotent across every branch and preserves friendly/localized copy', () => {
    const enCtx: any = {
      tr: (_ru: string, en: string) => en,
      state: { devModeUnlocked: false },
      devModeAvailable: () => false,
    };
    const ruCtx: any = {
      tr: (ru: string, _en: string) => ru,
      state: { devModeUnlocked: false },
      devModeAvailable: () => false,
    };
    const devCtx: any = {
      tr: (_ru: string, en: string) => en,
      state: { devModeUnlocked: true },
      devModeAvailable: () => true,
    };
    const genericEn = 'Could not prepare this action for signing. Check the details and try again.';
    const genericRu = 'Не удалось подготовить действие к подписанию. Проверьте параметры и повторите попытку.';
    const expectIdempotent = (
      ctx: any,
      input: string,
      expected?: string | RegExp
    ): string => {
      const once = humanizePreSignError(ctx, input);
      expect(humanizePreSignError(ctx, once)).toBe(once);
      if (typeof expected === 'string') expect(once).toBe(expected);
      else if (expected instanceof RegExp) expect(once).toMatch(expected);
      return once;
    };

    // Raw technical/developer branches map to friendly copy and stay stable.
    expectIdempotent(
      enCtx,
      'On-chain PQ root does not match the active local keystore root; refusing to sign',
      'This market is locked to a different Quantum Key. Restore the matching backup before signing.'
    );
    expectIdempotent(
      ruCtx,
      'On-chain PQ root does not match local keystore',
      'Этот рынок привязан к другому Quantum Key. Восстановите подходящую резервную копию перед подписью.'
    );
    expectIdempotent(
      enCtx,
      'Deterministic UserPosition placeholder 0xb0… is forbidden in Live Mode',
      'Your position for this market is not ready yet. Refresh and try again.'
    );
    expectIdempotent(
      enCtx,
      'userJettonWalletAddress is missing — configure market jetton metadata (master/walletCode/layout) or provide an explicit userJettonWalletAddress; jetton transfers must never be sent to the Pool contract.',
      /Could not resolve the jetton wallet for this market/
    );
    expectIdempotent(
      ruCtx,
      'адрес userJettonWalletAddress отсутствует — настройте метаданные jetton рынка',
      /Не удалось определить jetton-кошелёк для этого рынка/
    );
    expectIdempotent(
      enCtx,
      'Oracle dual Merkle proof unavailable for market #0: Failed to fetch',
      'Oracle price is updating. Wait a few seconds and try again.'
    );
    expectIdempotent(
      enCtx,
      'WOTS+C reservation failed',
      'This action cannot be signed yet. Please try again.'
    );
    expectIdempotent(
      enCtx,
      'Market is paused; borrow would be NACKed.',
      'This action is temporarily unavailable for this market. Check market status and try again later.'
    );
    expectIdempotent(
      enCtx,
      'Amount must be positive base units',
      'Invalid amount for this market. Check the amount and try again.'
    );
    expectIdempotent(
      enCtx,
      'Borrow amount 100 exceeds maxSingleBorrow cap 50.',
      "Amount exceeds this market's per-transaction limit."
    );
    expectIdempotent(
      enCtx,
      'validUntil must be a future unix timestamp before signing PQ actions.',
      'Signing session expired. Please try again.'
    );
    expectIdempotent(
      enCtx,
      'Explicit leafIdx is required before signing PQ actions.',
      'Signing session expired. Please try again.'
    );

    // Raw technical errors fall back to the generic production copy.
    for (const raw of [
      'TypeError: cannot read properties of undefined (reading /api/v1/internal)',
      'RangeError: offset is out of bounds',
      'SyntaxError: Unexpected token < in JSON at position 0',
      'Failed to fetch',
      'ERR_PQ_STATE_MISMATCH',
      'HTTP 503 Service Unavailable',
      'TonConnectUIError: [TON_CONNECT_SDK_ERROR] user rejected',
      'state.pendingLeaf is missing',
      'at sign (tradeView.ts:123:45)',
    ]) {
      expectIdempotent(enCtx, raw, genericEn);
    }
    expectIdempotent(ruCtx, 'Failed to fetch', genericRu);
    expect(humanizePreSignError(devCtx, 'TypeError: cannot read properties')).toBe(
      'TypeError: cannot read properties'
    );

    // Friendly / localized UI messages are preserved verbatim.
    const preservedEn = [
      'Activate your Quantum Key once before signing on this market.',
      'Deposit supply or collateral on this market first to deploy your position contract',
      'This market is locked to Quantum Key ab12cd…34ef56, but this browser has 99aa11…bbcc22. Restore your backup for ab12cd…34ef56 before signing.',
      'Connect a wallet before using TON Connect Send.',
      'This transaction draft was built for a different wallet — rebuild it before sending.',
      "Amount exceeds this market's per-transaction limit.",
      'Signing session expired. Please try again.',
      'KYT screening refused PQ signing: address is not clear',
      'Oracle proof epoch #3 does not match active epoch #4 — wait for a fresh oracle epoch push before signing (prevents wasting WOTS+C leaves).',
      'Sign this PQ action with the WOTS+C keystore before TON Connect Send.',
    ];
    for (const msg of preservedEn) {
      expectIdempotent(enCtx, msg, msg);
    }
    const preservedRu = [
      'Активируйте Quantum Key один раз перед подписанием на этом рынке.',
      'Сначала внесите поставку или залог на этот рынок, чтобы развернуть контракт позиции.',
      'Этот рынок привязан к Quantum Key ab12cd…34ef56, но в браузере открыт 99aa11…bbcc22. Восстановите копию ключа ab12cd…34ef56 перед подписью.',
      'Подключите кошелёк перед отправкой через TON Connect.',
      'Черновик транзакции собран для другого кошелька — пересоберите его перед отправкой.',
      'Сумма превышает лимит одной транзакции для этого рынка.',
      'Сессия подписи истекла. Повторите действие.',
      'KYT-скрининг отклонил действие «подпись PQ»: адрес не прошёл проверку',
      'Доказательство оракула устарело: эпоха #1 не совпадает с активной эпохой #2. Дождитесь нового пуша эпохи оракула перед подписью — лист WOTS+C не будет потрачен.',
    ];
    for (const msg of preservedRu) {
      expectIdempotent(ruCtx, msg, msg);
    }
  });

  it('M-12 render: root-mismatch and POS_INIT guidance survive card render humanization', () => {
    withFakeDom(() => {
      const market = DEMO_MARKETS[0]!;
      const rootMsg =
        'This market is locked to Quantum Key ab12cd…34ef56, but this browser has 99aa11…bbcc22. Restore your backup for ab12cd…34ef56 before signing.';
      const posInitMsg = 'Activate your Quantum Key once before signing on this market.';
      const state: any = {
        lang: 'en',
        mode: 'demo',
        selectedMarketId: market.marketId,
        action: 'supply',
        amountInput: '1',
        exitIsCol: true,
        claimIsCol: true,
        oneClickDepositCol: false,
        built: null,
        buildError: rootMsg,
        signError: posInitMsg,
        busy: null,
        inlinePqPrompt: false,
        unlockedKeystore: null,
        openPanels: new Set<string>(),
        terminalMoreOpen: false,
        kytScreening: null,
        livePrices: null,
        livePriceHistory: {},
        realPoolHistory: {},
        walletBalances: null,
        guardInput: '',
        recipientInput: '',
        poolAddressInput: '',
        userPositionAddressInput: '',
        userJettonWalletAddressInput: '',
        wtonMasterInput: '',
        priceDropPct: 0,
        wasmStatus: 'WASM ready',
        wasmReady: true,
        localTestApplied: false,
        lastTxSent: false,
        account: null,
        pendingTradeTx: null,
        selectedSlot: 0,
        lastSign: null,
        hasStoredKeystore: false,
        ksStatus: '',
        ksStatusKind: 'info',
        devModeUnlocked: false,
      };
      const ctx: any = {
        state,
        t: (key: string) => key,
        tr: (_ru: string, en: string) => en,
        sortedMarkets: () => [market],
        currentMarket: () => market,
        currentMetrics: (m: any) => computeMarketMetrics(m),
        resolveActivePositionRecord: () => null,
        resolveSelectedPoolAddress: () => null,
        ownerRaw: () => null,
        walletAddressRaw: () => null,
        walletMode: null,
        walletSendTransaction: null,
        walletConnectedChain: () => null,
        currentNetworkId: () => -239,
        devModeAvailable: () => false,
        keystoreVault: null,
        showToast: jest.fn(),
        rerender: jest.fn(),
        onOpenSettings: jest.fn(),
        cancelPendingWalletTx: jest.fn(),
        nextOpId: () => 1n,
        actionDisplayLabel: (a: string) => a,
        invalidateDraft: jest.fn(),
        presetAmountFor: () => '',
        modalMaxAmount: () => '',
        primaryActionLabel: () => 'Supply',
        onPrimaryAction: jest.fn(),
        onTxHistoryLink: jest.fn(),
        onResetDraft: jest.fn(),
        onPanelToggle: jest.fn(),
        onMoreToggle: jest.fn(),
        onActionSelect: jest.fn(),
        onDismissPendingTradeTx: jest.fn(),
        fetchOracleDualProof: async () => {
          throw new Error('unused');
        },
        runKytScreenedAction: async (
          _a: unknown,
          _l: unknown,
          fn: () => Promise<unknown>
        ) => ({ allowed: true, result: await fn() }),
        fetchAccount: async () => undefined,
        isLocalTestMode: () => false,
        isTestWallet: () => false,
        isLocalLoopback: () => false,
        onInlinePqSubmit: jest.fn(),
        onCancelInlinePq: jest.fn(),
        onClaimRefund: jest.fn(),
        onOpenTrade: jest.fn(),
        onPairDropdownToggle: jest.fn(),
        onChartModeSelect: jest.fn(),
        onTimeframeSelect: jest.fn(),
        onBottomTabSelect: jest.fn(),
        onOpenPqModal: jest.fn(),
        onChartPopoverToggle: jest.fn(),
        onChartLineStyleSelect: jest.fn(),
        onChartOptionToggle: jest.fn(),
        onChartResetView: jest.fn(),
        applyLocalTestAction: () => ({ applied: false, reason: 'stub' }),
        refreshWalletAfterSend: async () => undefined,
        hasLiveStoredKeystore: () => false,
        copyText: async () => true,
        syncLeafTrackerFromKeystore: jest.fn(),
        reconcileKeystoreFromVault: () => null,
        setPendingFocus: jest.fn(),
        openWalletModal: jest.fn(),
        createEncryptedKeystore: async () => undefined,
        unlockKeystore: async () => undefined,
        buildPostTradeHfDelta: () => '—',
        slotLeafNext: () => 0,
      };
      const card = buildTerminalBuilderCard(ctx) as unknown as FakeElement;
      const text = collectText(card);
      expect(text).toContain(rootMsg);
      expect(text).toContain(posInitMsg);
    });
  });

  it('M-7: pagehide clears active pendingPosInitPolls timers', () => {
    const stopStart = appMainSrc.indexOf('function stopPosInitConfirmationPoll(');
    const stopEnd = appMainSrc.indexOf('\nfunction hydrateAccountWithConfirmedPqCache', stopStart);
    expect(stopStart).toBeGreaterThan(-1);
    expect(stopEnd).toBeGreaterThan(stopStart);
    const posInitHelpers = appMainSrc.slice(stopStart, stopEnd);
    const pagehideStart = appMainSrc.indexOf("window.addEventListener('pagehide', () => {");
    const pagehideEnd = appMainSrc.indexOf('\n});', pagehideStart) + 4;
    expect(pagehideStart).toBeGreaterThan(-1);
    const pagehideSnippet = appMainSrc.slice(pagehideStart, pagehideEnd);
    expect(pagehideSnippet).toContain('clearPendingPosInitConfirmation();');

    const script = `
const pendingPosInitConfirm = new Set();
const pendingPosInitPolls = new Map();
const posInitProbeLastAt = new Map();
const confirmedPosPqCache = new Map();
let posInitPollGeneration = 0;
let posInitReconcileGeneration = 0;
let posInitReconcileInFlight = null;
let posInitReconcileInFlightGeneration = -1;
let posInitReconcileInFlightAccount = null;
const clearedTimers = [];
const clearTimeout = (id) => { clearedTimers.push(id); };
let pagehideHandler = null;
const window = {
  addEventListener: (type, cb) => { if (type === 'pagehide') pagehideHandler = cb; },
};
let dataRefreshTimer = 1;
let livePricesTimer = 2;
let toastTimer = null;
let toastClearTimer = null;
const clearInterval = () => {};
const clearPostSendRefreshTimers = () => {};
const keystoreAutoLock = { destroy: () => {} };
const clearUnlockedKeystoreMemory = () => {};
const shaderHandle = { destroy: () => {} };
${posInitHelpers}
${pagehideSnippet}
return {
  setPoll: (key, timer) => {
    const poll = { address: key, attempts: 0, timer, cancelled: false };
    pendingPosInitPolls.set(key, poll);
    return poll;
  },
  runPagehide: () => {
    if (typeof pagehideHandler !== 'function') throw new Error('missing pagehide handler');
    pagehideHandler();
  },
  hasPoll: (key) => pendingPosInitPolls.has(key),
  pollCount: () => pendingPosInitPolls.size,
  clearedTimers: () => clearedTimers.slice(),
};
`;
    const js = ts.transpileModule(`(function () {\n${script}\n})()`, {
      compilerOptions: {
        target: ts.ScriptTarget.ES2022,
        module: ts.ModuleKind.None,
      },
    }).outputText;
    const api = vm.runInNewContext(js, {});
    const poll = api.setPoll('0:abc', 77);
    api.runPagehide();
    expect(poll.cancelled).toBe(true);
    expect(api.hasPoll('0:abc')).toBe(false);
    expect(api.pollCount()).toBe(0);
    expect(api.clearedTimers()).toContain(77);
  });

  it('Wave0D #3: legacy main handleSignAndBuild fails closed on !reconciled.onchain.initialized before signing', () => {
    const fnStart = mainSrc.indexOf('async function handleSignAndBuild(): Promise<void>');
    expect(fnStart).toBeGreaterThan(-1);
    const fnEnd = mainSrc.indexOf('\nasync function handleClaimRefund', fnStart);
    expect(fnEnd).toBeGreaterThan(fnStart);
    const fnSlice = mainSrc.slice(fnStart, fnEnd);
    const reconcileIdx = fnSlice.indexOf('reconcileKeystoreForOnchainPosition({');
    const initCheckIdx = fnSlice.indexOf('if (!reconciled.onchain.initialized)');
    const workingIdx = fnSlice.indexOf('workingKeystore = reconciled.keystore;', reconcileIdx);
    const leafIdxAssign = fnSlice.indexOf(
      'const leafIdx = slot * capacity + slotInfo.next_leaf;',
      reconcileIdx
    );
    const signIdx = fnSlice.indexOf('signWithAegisPqKeystoreFromVault({', reconcileIdx);
    expect(reconcileIdx).toBeGreaterThan(-1);
    expect(initCheckIdx).toBeGreaterThan(reconcileIdx);
    expect(workingIdx).toBeGreaterThan(initCheckIdx);
    expect(leafIdxAssign).toBeGreaterThan(initCheckIdx);
    expect(signIdx).toBeGreaterThan(workingIdx);
    const gateSlice = fnSlice.slice(initCheckIdx, workingIdx);
    expect(gateSlice).toContain('evaluatePosInitRequirement(landingGuardContext(), market)');
    expect(gateSlice).toContain('posInitRequiredMessage(landingGuardContext(), posInitGate)');
    expect(gateSlice).toContain('state.built = null;');
    expect(gateSlice).toContain('state.buildError = posInitMsg;');
    expect(gateSlice).toContain('state.signError = posInitMsg;');
    expect(gateSlice).toContain('return;');
    expect(gateSlice).not.toContain('signWithAegisPqKeystoreFromVault');
    expect(gateSlice).not.toContain('resolveAvailableSigningSlot');
  });

  it('M-13: legacy #/keys, #/vault and #/migration deep links work in production', () => {
    const fnStart = appMainSrc.indexOf('function applyLegacyHashRoute(hash: string): boolean');
    expect(fnStart).toBeGreaterThan(-1);
    const fnEnd = appMainSrc.indexOf('\n}', fnStart);
    const fnSource = appMainSrc.slice(fnStart, fnEnd + 2);
    const js = ts.transpileModule(`(function () {\n${fnSource}\nreturn applyLegacyHashRoute;\n})()`, {
      compilerOptions: {
        target: ts.ScriptTarget.ES2022,
        module: ts.ModuleKind.None,
      },
    }).outputText;
    const makeState = () => ({
      route: 'home',
      settingsOpen: false,
      settingsTab: 'network',
      pqModalOpen: false,
      pqModalError: 'old' as string | null,
      pqModalNotice: 'old' as string | null,
      walletMenuOpen: true,
      terminalMoreOpen: true,
      inlinePqPrompt: true,
      mode: 'mainnet',
      demoSimulateUpgrade: false,
      registry: { some: 'upgrade-registry' } as unknown,
    });
    const upgradeAvailable = jest.fn(() => true);
    for (const hash of ['#/keys', '#/vault']) {
      const state = makeState();
      const apply = vm.runInNewContext(js, {
        state,
        canUseDevMode: () => false,
        hasUpgradeAvailable: upgradeAvailable,
      });
      expect(apply(hash)).toBe(true);
      expect(state.route).toBe('markets');
      expect(state.pqModalOpen).toBe(true);
      expect(state.settingsOpen).toBe(false);
      expect(state.pqModalError).toBeNull();
      expect(state.pqModalNotice).toBeNull();
    }
    const migrationState = makeState();
    migrationState.pqModalOpen = true;
    const applyMigration = vm.runInNewContext(js, {
      state: migrationState,
      canUseDevMode: () => false,
      hasUpgradeAvailable: upgradeAvailable,
    });
    expect(applyMigration('#/migration')).toBe(true);
    expect(upgradeAvailable).toHaveBeenCalledWith(migrationState.registry, false);
    expect(migrationState.settingsOpen).toBe(true);
    expect(migrationState.settingsTab).toBe('migration');
    expect(migrationState.pqModalOpen).toBe(false);

    const noUpgradeState = makeState();
    const applyNoUpgrade = vm.runInNewContext(js, {
      state: noUpgradeState,
      canUseDevMode: () => false,
      hasUpgradeAvailable: () => false,
    });
    expect(applyNoUpgrade('#/migration')).toBe(true);
    expect(noUpgradeState.settingsOpen).toBe(false);
  });

  it('M-14: legacy main restores wallet sessions and falls back to the official TON Connect modal', () => {
    expect(mainSrc).toContain('loadSessionWalletAddress');
    expect(mainSrc).toContain('saveSessionWalletAddress');
    expect(mainSrc).toContain('clearSessionWalletAddress');
    expect(mainSrc).toContain('restoreTonConnectSession');
    expect(mainSrc).toContain('async function restoreWalletSessionOnStartup()');
    expect(mainSrc).toContain('void restoreWalletSessionOnStartup();');
    expect(mainSrc).not.toContain('if (walletAdapter.tonConnectAvailable)');
    const tonConnectStart = mainSrc.indexOf('async function handleTonConnect(): Promise<void>');
    const tonConnectEnd = mainSrc.indexOf('function handleDisconnectWallet', tonConnectStart);
    const tonConnectSlice = mainSrc.slice(tonConnectStart, tonConnectEnd);
    expect(tonConnectSlice).toContain('await walletAdapter.openOfficialTonConnectModal(\'en\')');
    expect(tonConnectSlice).toContain('saveSessionWalletAddress(canonical.raw);');
    expect(mainSrc).toContain('if (nextRaw) saveSessionWalletAddress(nextRaw);');
    expect(mainSrc).toContain('else clearSessionWalletAddress();');
  });

  it('L-2: parseUserPositionRecord rejects masterchain poolAddress', () => {
    const base = {
      marketId: 0,
      marketName: 'TON / USDT',
      colAmount: '1',
      supAmount: '0',
      debtAmount: '0',
      healthFactor: 2,
      pendingWdCol: '0',
      pendingWdSup: '0',
    };
    expect(() =>
      parseUserPositionRecord({
        ...base,
        poolAddress: `-1:${'55'.repeat(32)}`,
      })
    ).toThrow(/poolAddress|Basechain|wc=0/i);
    expect(
      parseUserPositionRecord({
        ...base,
        poolAddress: `0:${'55'.repeat(32)}`,
      }).poolAddress
    ).toBe(`0:${'55'.repeat(32)}`);
  });
});
