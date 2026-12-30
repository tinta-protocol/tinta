import fs from 'fs';
import path from 'path';
import * as ts from 'typescript';
import * as vm from 'vm';
import {
  executePqKeyRenewalWorkflow,
  isPqKeyExhausted,
  isPqKeyLowSignatures,
  needsPqKeyAutoRenewal,
  planPqKeyRenewal,
  PQ_LOW_SIGNATURES_THRESHOLD,
  PQ_RENEWAL_MAX_ATOMIC_BATCH,
  PQ_ROTATION_RESERVE_LEAVES,
  type PqRenewalPlanInput,
  type PqRenewalPositionCandidate,
  type PqRenewalWorkflowDeps,
} from '../src/tma/src/pqKeystore';
import {
  buildPqKeyModal,
  scorePasswordStrength,
  type PqKeyModalProps,
} from '../src/tma/src/app/pqKeyModal';
import { buildCloseSvg } from '../src/tma/src/app/dom';
import {
  buildRecoveryModal,
  type RecoveryModalProps,
} from '../src/tma/src/app/recoveryModal';
import {
  createKeystoreAutoLock,
  KEYSTORE_IDLE_LOCK_MS,
} from '../src/tma/src/app/keystoreAutoLock';
import {
  DEMO_HEALTH,
  DEMO_MARKETS,
  formatHealthErrorSummary,
  parseHealthResponse,
  parseMarketTelemetry,
  resolveHealthState,
} from '../src/tma/src/apiClient';
import {
  buildTerminalBuilderCard,
  normalizeActionForCurrentMarket,
  type TradeViewContext,
} from '../src/tma/src/app/tradeView';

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
  open = false;
  htmlFor = '';
  dataset: Record<string, string> = {};
  children: Array<FakeElement | FakeTextNode | string> = [];
  private attributes = new Map<string, string>();
  private listeners = new Map<string, Array<(event: unknown) => void>>();
  constructor(readonly tagName: string) {}
  get childElementCount(): number {
    return this.children.filter((child) => child instanceof FakeElement).length;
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
  replaceChildren(...nodes: Array<FakeElement | FakeTextNode | string | null | undefined | false>): void {
    this.children = [];
    this.append(...nodes);
  }
  setAttribute(name: string, value: string): void {
    this.attributes.set(name, String(value));
  }
  getAttribute(name: string): string | null {
    return this.attributes.get(name) ?? null;
  }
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
  (globalThis as { document?: unknown }).document = {
    createElement: (tag: string) => new FakeElement(tag),
    createElementNS: (_ns: string, tag: string) => new FakeElement(tag),
    createTextNode: (text: string) => new FakeTextNode(text),
    getElementById: () => null,
    querySelector: () => null,
    querySelectorAll: () => [],
  };
  try {
    return fn();
  } finally {
    if (previous === undefined) delete (globalThis as { document?: unknown }).document;
    else (globalThis as { document?: unknown }).document = previous;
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

function byId(root: unknown, id: string): FakeElement | null {
  for (const node of walk(root)) {
    if (node instanceof FakeElement && node.id === id) return node;
  }
  return null;
}

function byClass(root: unknown, className: string): FakeElement[] {
  return walk(root).filter(
    (node): node is FakeElement =>
      node instanceof FakeElement && node.className.split(/\s+/).includes(className)
  );
}

function makeKs(remaining: number): any {
  const capacity = 4096;
  return {
    public: {
      root_hex: 'ab'.repeat(32),
      pk_seed_hex: 'cd'.repeat(32),
      fingerprint_sha256: 'ef'.repeat(32),
      height: 12,
      leaf_count: 4096,
      slot_capacity: capacity,
      slots: [
        {
          slot: 0,
          capacity,
          next_leaf: capacity - remaining,
          bitmap: '0x0000000000000000',
        },
      ],
    },
  };
}

function makeMultiSlotKs(remainingBySlot: number[]): any {
  const capacity = 1024;
  return {
    public: {
      root_hex: 'ab'.repeat(32),
      pk_seed_hex: 'cd'.repeat(32),
      fingerprint_sha256: 'ef'.repeat(32),
      height: 12,
      leaf_count: 4096,
      slot_capacity: capacity,
      slots: remainingBySlot.map((remaining, slot) => ({
        slot,
        capacity,
        next_leaf: capacity - remaining,
        bitmap: '0x0000000000000000',
      })),
    },
  };
}

function makeProps(overrides: Partial<PqKeyModalProps> = {}): PqKeyModalProps {
  return {
    lang: 'en',
    keystore: null,
    unlockedKeystore: null,
    hasStoredKeystore: false,
    markets: [],
    busy: false,
    onClose: jest.fn(),
    onCreate: jest.fn(),
    onUnlock: jest.fn(),
    onLock: jest.fn(),
    onSaveBackup: jest.fn(),
    onRestore: jest.fn(),
    onReplace: jest.fn(),
    onActivateMarket: jest.fn(),
    onSelectSlot: jest.fn(),
    ...overrides,
  };
}

describe('Quantum Key auto-renewal reserve helpers', () => {
  const cases = [
    { remaining: 0, autoRenew: false, low: false, exhausted: true },
    { remaining: 1, autoRenew: true, low: true, exhausted: false },
    { remaining: 8, autoRenew: true, low: true, exhausted: false },
    { remaining: 9, autoRenew: false, low: true, exhausted: false },
    { remaining: 400, autoRenew: false, low: true, exhausted: false },
    { remaining: 401, autoRenew: false, low: false, exhausted: false },
    { remaining: 4096, autoRenew: false, low: false, exhausted: false },
  ];

  it('keeps the documented reserve and low-signature thresholds', () => {
    expect(PQ_ROTATION_RESERVE_LEAVES).toBe(8);
    expect(PQ_LOW_SIGNATURES_THRESHOLD).toBe(400);
    expect(PQ_RENEWAL_MAX_ATOMIC_BATCH).toBe(4);
  });

  it.each(cases)(
    'remaining=$remaining -> autoRenew=$autoRenew, low=$low, exhausted=$exhausted',
    ({ remaining, autoRenew, low, exhausted }) => {
      const ks = makeKs(remaining);
      expect(needsPqKeyAutoRenewal(ks)).toBe(autoRenew);
      expect(isPqKeyLowSignatures(ks)).toBe(low);
      expect(isPqKeyExhausted(ks)).toBe(exhausted);
    }
  );

  it('is false for missing or contract-violating keystores', () => {
    expect(needsPqKeyAutoRenewal(null)).toBe(false);
    expect(needsPqKeyAutoRenewal(undefined)).toBe(false);
    expect(isPqKeyLowSignatures(null)).toBe(false);
    expect(isPqKeyLowSignatures(undefined)).toBe(false);
    expect(isPqKeyExhausted(null)).toBe(false);
    expect(isPqKeyExhausted(undefined)).toBe(false);
    expect(needsPqKeyAutoRenewal({} as any)).toBe(false);
    expect(isPqKeyLowSignatures({} as any)).toBe(false);
    expect(isPqKeyExhausted({} as any)).toBe(false);
  });

  it('treats an exhausted key as exhausted but neither low nor auto-renewable', () => {
    const ks = makeKs(0);
    expect(isPqKeyExhausted(ks)).toBe(true);
    expect(isPqKeyLowSignatures(ks)).toBe(false);
    expect(needsPqKeyAutoRenewal(ks)).toBe(false);
  });

  it('supports custom reserve and threshold overrides', () => {
    const ks = makeKs(9);
    expect(needsPqKeyAutoRenewal(ks, 8)).toBe(false);
    expect(needsPqKeyAutoRenewal(ks, 9)).toBe(true);
    expect(isPqKeyLowSignatures(ks, 9)).toBe(true);
    expect(isPqKeyLowSignatures(ks, 8)).toBe(false);
  });
});

describe('Quantum Key modal UX simplification', () => {
  it('active healthy state keeps More options collapsed and puts technical controls inside it', () => {
    withFakeDom(() => {
      const onRenewKey = jest.fn();
      const onSelectSlot = jest.fn();
      const ks = makeKs(4084);
      const modal = buildPqKeyModal(
        makeProps({
          keystore: ks,
          unlockedKeystore: ks,
          hasStoredKeystore: true,
          onRenewKey,
          onSelectSlot,
        })
      );
      const details = byId(modal, 'pqKeyMoreDetails');
      expect(details).not.toBeNull();
      expect(details!.tagName).toBe('details');
      expect(details!.open).toBe(false);
      expect(byId(modal, 'pqKeyRenewPrimaryBtn')).toBeNull();

      const summaryCard = byClass(modal, 'pq-summary-card')[0]!;
      const summaryText = collectText(summaryCard);
      expect(summaryText).toContain('Your borrows and withdrawals are protected.');
      expect(summaryText).toContain('Signatures');
      expect(summaryText).toContain('4,084 left');
      expect(summaryText).toContain('Key ID');
      expect(summaryText).toContain('ababab…ababab');
      expect(summaryText).not.toContain('Auto-renews');

      // Healthy meter, Key ID and secondary controls all live inside <details>.
      expect(byClass(details, 'pq-meter-block')).toHaveLength(1);
      expect(byId(details, 'pqKeyRenewBtn')).not.toBeNull();
      expect(byId(details, 'pqKeyLockBtn')).not.toBeNull();
      expect(byId(details, 'pqKeyRestoreBtn')).not.toBeNull();
      expect(byId(details, 'pqKeyReplaceBtn')).not.toBeNull();

      const saveBtn = byId(modal, 'pqKeySaveBackupBtn')!;
      expect(saveBtn.className).toContain('pq-primary-cta');
      expect(byId(details, 'pqKeySaveBackupBtn')).toBeNull();

      byId(modal, 'pqKeyRenewBtn')!.click();
      expect(onRenewKey).toHaveBeenCalledTimes(1);
    });
  });

  it('auto-opens More options when the active signing slot is exhausted', () => {
    withFakeDom(() => {
      const ks = makeMultiSlotKs([0, 1024, 1024, 1024]);
      const modal = buildPqKeyModal(
        makeProps({
          keystore: ks,
          unlockedKeystore: ks,
          hasStoredKeystore: true,
          selectedSlot: 0,
        })
      );
      const details = byId(modal, 'pqKeyMoreDetails');
      expect(details).not.toBeNull();
      expect(details!.open).toBe(true);
      expect(byId(modal, 'pqSlotBtn-0')).not.toBeNull();
      expect(byId(modal, 'pqSlotBtn-0')!.className).toContain('exhausted');
    });
  });

  it('low-signature state renders Renew key as the primary CTA above Save backup', () => {
    withFakeDom(() => {
      const onRenewKey = jest.fn();
      const ks = makeKs(400);
      const modal = buildPqKeyModal(
        makeProps({
          keystore: ks,
          unlockedKeystore: ks,
          hasStoredKeystore: true,
          onRenewKey,
        })
      );
      const details = byId(modal, 'pqKeyMoreDetails')!;
      expect(details.open).toBe(false);
      const renewPrimary = byId(modal, 'pqKeyRenewPrimaryBtn');
      expect(renewPrimary).not.toBeNull();
      expect(renewPrimary!.className).toContain('pq-primary-cta');
      expect(byId(details, 'pqKeyRenewPrimaryBtn')).toBeNull();
      const saveBtn = byId(modal, 'pqKeySaveBackupBtn')!;
      expect(saveBtn.className).toContain('pq-btn-secondary');
      expect(byId(details, 'pqKeySaveBackupBtn')).toBeNull();

      const card = byClass(modal, 'pq-summary-card')[0]!;
      expect(collectText(card)).toContain(
        'Running low — renew now for 4,096 fresh signatures'
      );
      expect(byClass(card, 'pq-meter-block')).toHaveLength(1);
      expect(byClass(details, 'pq-meter-block')).toHaveLength(0);
      expect(byClass(modal, 'pq-status-tag')[0]!.textContent).toBe('Low');

      renewPrimary!.click();
      expect(onRenewKey).toHaveBeenCalledTimes(1);
    });
  });

  it('setup strength meter transitions empty -> weak -> good -> strong without inline style', () => {
    withFakeDom(() => {
      const modal = buildPqKeyModal(makeProps());
      const input = byId(modal, 'pqKeyCreatePassword')!;
      const strength = byId(modal, 'pqKeyPasswordStrength')!;
      expect(strength).not.toBeNull();
      expect(strength.hidden).toBe(true);
      expect(strength.className.split(/\s+/)).not.toContain('weak');

      input.value = 'abc';
      input.dispatchEvent('input');
      expect(strength.hidden).toBe(false);
      expect(strength.className).toContain('weak');
      expect(collectText(strength)).toContain('Weak');

      input.value = 'password1';
      input.dispatchEvent('input');
      expect(strength.hidden).toBe(false);
      expect(strength.className).toContain('good');
      expect(collectText(strength)).toContain('Good');

      input.value = 'Password1234!';
      input.dispatchEvent('input');
      expect(strength.hidden).toBe(false);
      expect(strength.className).toContain('strong');
      expect(collectText(strength)).toContain('Strong');

      input.value = '';
      input.dispatchEvent('input');
      expect(strength.hidden).toBe(true);

      expect(byClass(strength, 'pq-strength-track')).toHaveLength(1);
      expect(byClass(strength, 'pq-strength-fill')).toHaveLength(1);
      for (const node of walk(modal)) {
        if (node instanceof FakeElement) {
          expect(node.getAttribute('style')).toBeNull();
          expect((node as unknown as { style?: unknown }).style).toBeUndefined();
        }
      }
    });
  });

  it('scorePasswordStrength classifies edge cases purely', () => {
    expect(scorePasswordStrength('')).toBe('empty');
    expect(scorePasswordStrength('short1')).toBe('weak');
    expect(scorePasswordStrength('aaaaaaaa')).toBe('weak');
    expect(scorePasswordStrength('password1')).toBe('good');
    expect(scorePasswordStrength('Password1')).toBe('good');
    expect(scorePasswordStrength('Password1234!')).toBe('strong');
    expect(scorePasswordStrength('aaaaaaaaaaaaaaaa')).toBe('strong');
  });

  it('locked state keeps mismatch banner and restore outside collapsed More options', () => {
    withFakeDom(() => {
      const ks = makeKs(4084);
      const modal = buildPqKeyModal(
        makeProps({
          keystore: ks,
          hasStoredKeystore: true,
          markets: [
            {
              marketId: 0,
              label: 'GRAM / USDT',
              activated: true,
              mismatchedRoot: true,
              expectedKeyId: '111111…222222',
            },
          ],
        })
      );
      const details = byId(modal, 'pqKeyMoreDetails')!;
      expect(details).not.toBeNull();
      expect(details.tagName).toBe('details');
      expect(details.open).toBe(false);

      const banner = byId(modal, 'pqKeyMismatchBanner');
      expect(banner).not.toBeNull();
      expect(banner!.getAttribute('role')).toBe('alert');
      expect(collectText(banner)).toContain('111111…222222');
      expect(walk(details).includes(banner)).toBe(false);

      const restore = byId(modal, 'pqKeyRestoreBtn');
      expect(restore).not.toBeNull();
      expect(walk(details).includes(restore)).toBe(false);

      const detailsText = collectText(details);
      expect(detailsText).toContain('Signatures');
      expect(detailsText).toContain('Key ID');
      const backup = byId(modal, 'pqKeyBackupBtn');
      const replace = byId(modal, 'pqKeyReplaceBtn');
      expect(backup).not.toBeNull();
      expect(replace).not.toBeNull();
      expect(walk(details).includes(backup)).toBe(true);
      expect(walk(details).includes(replace)).toBe(true);

      expect(collectText(modal)).toContain(
        'Enter your password to sign borrows and withdrawals.'
      );
      replace!.click();
      const confirmBar = byId(modal, 'pqKeyReplaceConfirmBar');
      expect(confirmBar).not.toBeNull();
      expect(walk(details).includes(confirmBar)).toBe(true);
      expect(confirmBar!.getAttribute('role')).toBe('region');
    });
  });

  it('modal source uses pure DOM helpers with zero markup sinks or inline style writes', () => {
    const src = fs.readFileSync(
      path.resolve(__dirname, '../src/tma/src/app/pqKeyModal.ts'),
      'utf8'
    );
    expect(src).not.toMatch(/\.style\s*[.[=]/);
    const htmlSuffix = 'HT' + 'ML';
    for (const sink of [
      'inner' + htmlSuffix,
      'outer' + htmlSuffix,
      'insertAdjacent' + htmlSuffix,
      'document' + '.write',
    ]) {
      expect(src).not.toContain(sink);
    }
    for (const forbidden of [
      'pqKeyAdvancedToggle',
      'pq-advanced-panel',
      'pq-modal-icon',
      'buildQuantumShieldSvg',
      'pq-status-pill',
    ]) {
      expect(src).not.toContain(forbidden);
    }
  });
});

describe('Branded close icon', () => {
  const svgClassTokens = (node: FakeElement): string[] =>
    (node.getAttribute('class') ?? node.className).split(/\s+/).filter(Boolean);
  const findInkCloseSvg = (root: unknown): FakeElement | null => {
    for (const node of walk(root)) {
      if (
        node instanceof FakeElement &&
        node.tagName.toLowerCase() === 'svg' &&
        svgClassTokens(node).includes('ink-close')
      ) {
        return node;
      }
    }
    return null;
  };

  it('buildCloseSvg renders the exact kr.svg paths without style tags and dedupes class', () => {
    withFakeDom(() => {
      const svg = buildCloseSvg() as unknown as FakeElement;
      expect(svg.tagName.toLowerCase()).toBe('svg');
      expect(svg.getAttribute('viewBox')).toBe('40 36 1000 1000');
      expect(svg.getAttribute('width')).toBe('12');
      expect(svg.getAttribute('height')).toBe('12');
      expect(svg.getAttribute('fill')).toBe('currentColor');
      expect(svg.getAttribute('class')).toBe('ink-close');
      expect(svg.getAttribute('aria-hidden')).toBe('true');
      const nodes = walk(svg).filter((node): node is FakeElement => node instanceof FakeElement);
      expect(nodes.some((node) => node.tagName.toLowerCase() === 'style')).toBe(false);
      const paths = nodes.filter((node) => node.tagName.toLowerCase() === 'path');
      expect(paths).toHaveLength(2);
      expect(paths[0]!.getAttribute('d')).toBe(
        'M759.052 908.887 C535.515 676.494 547.312 676.949 535.515 676.494 C524.305 676.06 535.515 676.494 313.402 908.887 C29.079 1206.37 219.205 403.506 521.743 403.506 C837.861 403.506 1058.058 1219.739 759.052 908.887 Z'
      );
      expect(paths[1]!.getAttribute('d')).toBe(
        'M318.119 159.555 C541.656 391.948 529.859 391.492 541.656 391.948 C552.866 392.382 541.656 391.948 763.769 159.555 C1048.092 -137.929 857.966 664.935 555.429 664.935 C239.311 664.935 19.114 -151.297 318.119 159.555 Z'
      );
      expect((buildCloseSvg('custom-cls') as unknown as FakeElement).getAttribute('class')).toBe(
        'ink-close custom-cls'
      );
      expect((buildCloseSvg('ink-close') as unknown as FakeElement).getAttribute('class')).toBe(
        'ink-close'
      );
      expect(
        (buildCloseSvg('foo ink-close bar') as unknown as FakeElement).getAttribute('class')
      ).toBe('foo ink-close bar');
    });
  });

  it('pq and recovery close buttons contain svg.ink-close, no cross text, and keep aria-label', () => {
    withFakeDom(() => {
      const pqModal = buildPqKeyModal(makeProps());
      const pqClose = byId(pqModal, 'pqKeyModalClose');
      expect(pqClose).not.toBeNull();
      expect(pqClose!.className.split(/\s+/)).toContain('pq-modal-close');
      expect(pqClose!.getAttribute('aria-label')).toBe('Close');
      expect(collectText(pqClose)).not.toContain('×');
      expect(collectText(pqClose)).not.toContain('✕');
      const pqSvg = findInkCloseSvg(pqClose);
      expect(pqSvg).not.toBeNull();
      expect(pqSvg!.tagName.toLowerCase()).toBe('svg');
      expect(pqSvg!.children.filter((child) => child instanceof FakeElement)).toHaveLength(2);

      const recoveryProps: RecoveryModalProps = {
        lang: 'en',
        mode: 'backup',
        keystoreJson: null,
        rootHex: null,
        savedMethod: 'none',
        confirmed: false,
        codeRevealed: false,
        restoreInput: '',
        restoreError: null,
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
      const recoveryModal = buildRecoveryModal(recoveryProps);
      const recoveryClose = byId(recoveryModal, 'recoveryCloseBtn');
      expect(recoveryClose).not.toBeNull();
      expect(recoveryClose!.className.split(/\s+/)).toContain('recovery-modal-close');
      expect(recoveryClose!.getAttribute('aria-label')).toBe('Close');
      expect(collectText(recoveryClose)).not.toContain('×');
      expect(collectText(recoveryClose)).not.toContain('✕');
      const recoverySvg = findInkCloseSvg(recoveryClose);
      expect(recoverySvg).not.toBeNull();
      expect(recoverySvg!.tagName.toLowerCase()).toBe('svg');
      expect(recoverySvg!.children.filter((child) => child instanceof FakeElement)).toHaveLength(2);
    });
  });
});

const PQ_PLAN_ROOT = 'ab'.repeat(32);
const PQ_PLAN_OTHER_ROOT = 'cd'.repeat(32);

function makePqPositionCandidate(
  index: number,
  overrides: Partial<PqRenewalPositionCandidate> = {}
): PqRenewalPositionCandidate {
  const raw = String(index).padStart(2, '0').repeat(32);
  return {
    positionAddress: `0:${raw}`,
    canonicalKey: `0:${raw}`,
    pqInitialized: true,
    onchainRootHex: PQ_PLAN_ROOT,
    isSunset: false,
    ...overrides,
  };
}

function makePqPlanInput(overrides: Partial<PqRenewalPlanInput> = {}): PqRenewalPlanInput {
  return {
    mode: 'live',
    accountLoaded: true,
    accountError: null,
    walletConnected: true,
    chainMismatch: false,
    walletAddressMatches: true,
    backupConfirmed: true,
    accountInitialized: true,
    localRootHex: PQ_PLAN_ROOT,
    positions: [],
    remainingSignatures: PQ_RENEWAL_MAX_ATOMIC_BATCH + 2,
    ...overrides,
  };
}

describe('planPqKeyRenewal preflight planner', () => {
  it('fails closed when the account is missing or has a load error', () => {
    expect(planPqKeyRenewal(makePqPlanInput({ accountLoaded: false }))).toEqual({
      ok: false,
      reason: 'account-unavailable',
    });
    expect(
      planPqKeyRenewal(
        makePqPlanInput({
          accountError: 'indexer failed',
          positions: [makePqPositionCandidate(1)],
        })
      )
    ).toEqual({ ok: false, reason: 'account-unavailable' });
  });

  it('fails closed when the wallet is disconnected, on another chain, or mismatched', () => {
    expect(planPqKeyRenewal(makePqPlanInput({ walletConnected: false }))).toEqual({
      ok: false,
      reason: 'wallet-disconnected',
    });
    expect(planPqKeyRenewal(makePqPlanInput({ chainMismatch: true }))).toEqual({
      ok: false,
      reason: 'chain-mismatch',
    });
    expect(planPqKeyRenewal(makePqPlanInput({ walletAddressMatches: false }))).toEqual({
      ok: false,
      reason: 'wallet-mismatch',
    });
  });

  it('requires backup confirmation in live mode even with zero active positions', () => {
    expect(planPqKeyRenewal(makePqPlanInput({ backupConfirmed: false }))).toEqual({
      ok: false,
      reason: 'backup-required',
    });
    expect(
      planPqKeyRenewal(
        makePqPlanInput({
          backupConfirmed: false,
          positions: [makePqPositionCandidate(1)],
        })
      )
    ).toEqual({ ok: false, reason: 'backup-required' });
  });

  it('fails closed for initialized positions with an unresolved on-chain root', () => {
    expect(
      planPqKeyRenewal(
        makePqPlanInput({
          positions: [
            makePqPositionCandidate(1, { pqInitialized: true, onchainRootHex: null }),
          ],
        })
      )
    ).toEqual({ ok: false, reason: 'unresolved-position' });
    expect(
      planPqKeyRenewal(
        makePqPlanInput({
          accountInitialized: true,
          positions: [
            makePqPositionCandidate(1, { pqInitialized: undefined, onchainRootHex: null }),
          ],
        })
      )
    ).toEqual({ ok: false, reason: 'unresolved-position' });
  });

  it('fails closed on a local/on-chain root mismatch', () => {
    expect(
      planPqKeyRenewal(
        makePqPlanInput({
          positions: [
            makePqPositionCandidate(1, { onchainRootHex: PQ_PLAN_OTHER_ROOT }),
          ],
        })
      )
    ).toEqual({ ok: false, reason: 'root-mismatch' });
    expect(
      planPqKeyRenewal(
        makePqPlanInput({
          localRootHex: null,
          positions: [makePqPositionCandidate(1)],
        })
      )
    ).toEqual({ ok: false, reason: 'root-mismatch' });
  });

  it('blocks more than 4 active positions before keygen, reservation, or send', () => {
    const positions = [1, 2, 3, 4, 5].map((index) => makePqPositionCandidate(index));
    expect(planPqKeyRenewal(makePqPlanInput({ positions }))).toEqual({
      ok: false,
      reason: 'too-many-positions',
    });
    expect(
      planPqKeyRenewal(makePqPlanInput({ positions, remainingSignatures: 0 }))
    ).toEqual({ ok: false, reason: 'too-many-positions' });
  });

  it('fails when there are fewer remaining signatures than rotation targets', () => {
    const positions = [1, 2, 3].map((index) => makePqPositionCandidate(index));
    expect(
      planPqKeyRenewal(makePqPlanInput({ positions, remainingSignatures: 2 }))
    ).toEqual({ ok: false, reason: 'insufficient-signatures' });
  });

  it('builds a deduplicated 3-position live rotation plan', () => {
    const positions = [
      makePqPositionCandidate(1),
      makePqPositionCandidate(2),
      makePqPositionCandidate(3),
      makePqPositionCandidate(1),
      makePqPositionCandidate(9, { isSunset: true }),
      makePqPositionCandidate(8, { pqInitialized: false, onchainRootHex: null }),
    ];
    const plan = planPqKeyRenewal(makePqPlanInput({ positions }));
    expect(plan.ok).toBe(true);
    if (plan.ok && plan.kind === 'live-rotate') {
      expect(plan.targets).toHaveLength(3);
      expect(plan.targets.map((target) => target.canonicalKey)).toEqual([
        makePqPositionCandidate(1).canonicalKey,
        makePqPositionCandidate(2).canonicalKey,
        makePqPositionCandidate(3).canonicalKey,
      ]);
      expect(plan.targets.every((target) => target.onchainRootHex === PQ_PLAN_ROOT)).toBe(
        true
      );
    } else {
      throw new Error('Expected a live-rotate plan');
    }
  });

  it('returns local-only for a live account with zero active positions', () => {
    expect(
      planPqKeyRenewal(
        makePqPlanInput({
          accountInitialized: false,
          positions: [
            makePqPositionCandidate(1, { pqInitialized: false, onchainRootHex: null }),
            makePqPositionCandidate(2, { isSunset: true }),
          ],
        })
      )
    ).toEqual({ ok: true, kind: 'local-only' });
  });

  it('fails closed when pqInitialized is missing and the on-chain root is missing or zero', () => {
    expect(
      planPqKeyRenewal(
        makePqPlanInput({
          accountInitialized: false,
          positions: [
            makePqPositionCandidate(1, { pqInitialized: undefined, onchainRootHex: null }),
          ],
        })
      )
    ).toEqual({ ok: false, reason: 'unresolved-position' });
    expect(
      planPqKeyRenewal(
        makePqPlanInput({
          accountInitialized: false,
          positions: [
            makePqPositionCandidate(1, {
              pqInitialized: undefined,
              onchainRootHex: '0x' + '0'.repeat(64),
            }),
          ],
        })
      )
    ).toEqual({ ok: false, reason: 'unresolved-position' });
  });

  it('returns local-only in demo mode without live preflight checks', () => {
    expect(
      planPqKeyRenewal(
        makePqPlanInput({
          mode: 'demo',
          accountLoaded: false,
          accountError: 'ignored',
          walletConnected: false,
          chainMismatch: true,
          walletAddressMatches: false,
          backupConfirmed: false,
          localRootHex: null,
          positions: [makePqPositionCandidate(1, { onchainRootHex: null })],
        })
      )
    ).toEqual({ ok: true, kind: 'local-only' });
  });
});

describe('executePqKeyRenewalWorkflow', () => {
  const oldKs = { public: { root_hex: PQ_PLAN_ROOT } } as any;
  const freshKs = { public: { root_hex: PQ_PLAN_OTHER_ROOT } } as any;
  const freshJson = '{"fresh":true}';
  type SignArgs = Parameters<PqRenewalWorkflowDeps['signRotation']>[0];
  type BatchMessage = { address: string; amount: string; payload: string };

  function livePlan(count = 3) {
    const plan = planPqKeyRenewal(
      makePqPlanInput({
        positions: Array.from({ length: count }, (_, index) =>
          makePqPositionCandidate(index + 1)
        ),
      })
    );
    if (!plan.ok || plan.kind !== 'live-rotate') {
      throw new Error('Expected a live-rotate plan');
    }
    return plan;
  }

  function localPlan() {
    const plan = planPqKeyRenewal(makePqPlanInput({ mode: 'demo' }));
    if (!plan.ok || plan.kind !== 'local-only') {
      throw new Error('Expected a local-only plan');
    }
    return plan;
  }

  function baseDeps(
    overrides: Partial<PqRenewalWorkflowDeps> = {}
  ): PqRenewalWorkflowDeps {
    return {
      plan: livePlan(3),
      oldKs,
      generateFreshKeystore: jest.fn(async () => freshKs),
      exportJson: jest.fn(() => freshJson),
      signRotation: jest.fn(async ({ index }: SignArgs) => ({
        keystore: { public: { root_hex: `committed-${index}` } } as any,
        message: {
          address: `addr-${index}`,
          amount: String(index + 1),
          payload: `payload-${index}`,
        },
      })),
      sendBatch: jest.fn(async () => undefined),
      saveNewKeystore: jest.fn(async () => undefined),
      ...overrides,
    };
  }

  it('leaves the vault untouched when the wallet rejects the batch', async () => {
    const sendBatch = jest.fn(async (_messages: BatchMessage[]) => {
      throw new Error('User rejected');
    });
    const saveNewKeystore = jest.fn(async () => undefined);
    const result = await executePqKeyRenewalWorkflow(
      baseDeps({ sendBatch, saveNewKeystore })
    );
    expect(sendBatch).toHaveBeenCalledTimes(1);
    expect(sendBatch.mock.calls[0][0]).toHaveLength(3);
    expect(saveNewKeystore).not.toHaveBeenCalled();
    expect(result).toMatchObject({ ok: false, phase: 'send', cancelled: true });
    if (!result.ok && result.phase === 'send') {
      expect(result.error).toBeInstanceOf(Error);
      expect(result.workingOldKs).toEqual({
        public: { root_hex: 'committed-2' },
      });
    } else {
      throw new Error('Expected send-phase failure');
    }
  });

  it('never broadcasts or saves when signing fails before send', async () => {
    const committedAfterFirst = { public: { root_hex: 'committed-0' } } as any;
    const signRotation = jest
      .fn()
      .mockResolvedValueOnce({
        keystore: committedAfterFirst,
        message: { address: 'addr-0', amount: '1', payload: 'payload-0' },
      })
      .mockRejectedValueOnce(new Error('signer unavailable'));
    const sendBatch = jest.fn(async () => undefined);
    const saveNewKeystore = jest.fn(async () => undefined);
    const result = await executePqKeyRenewalWorkflow(
      baseDeps({ signRotation, sendBatch, saveNewKeystore })
    );
    expect(signRotation).toHaveBeenCalledTimes(2);
    expect(sendBatch).not.toHaveBeenCalled();
    expect(saveNewKeystore).not.toHaveBeenCalled();
    expect(result).toMatchObject({
      ok: false,
      phase: 'sign',
      workingOldKs: committedAfterFirst,
    });
  });

  it('preserves fresh key and JSON when vault save fails after broadcast', async () => {
    const sendBatch = jest.fn(async () => undefined);
    const saveNewKeystore = jest.fn(async () => {
      throw new Error('storage full');
    });
    const result = await executePqKeyRenewalWorkflow(
      baseDeps({ sendBatch, saveNewKeystore })
    );
    expect(sendBatch).toHaveBeenCalledTimes(1);
    expect(saveNewKeystore).toHaveBeenCalledTimes(1);
    expect(result).toMatchObject({
      ok: false,
      phase: 'post-broadcast-save',
      freshKs,
      freshJson,
    });
    if (!result.ok && result.phase === 'post-broadcast-save') {
      expect(result.freshKs).toBe(freshKs);
      expect(result.freshJson).toBe(freshJson);
      expect(result.error).toBeInstanceOf(Error);
    } else {
      throw new Error('Expected post-broadcast-save failure');
    }
  });

  it('rotates 3 positions in one atomic batch and commits freshKs', async () => {
    const events: string[] = [];
    const committed = [0, 1, 2].map(
      (index) => ({ public: { root_hex: `committed-${index}` } }) as any
    );
    const signRotation = jest.fn(async ({ index, workingOldKs }: SignArgs) => {
      events.push(`sign-${index}`);
      if (index === 0) expect(workingOldKs).toBe(oldKs);
      if (index === 1) expect(workingOldKs).toBe(committed[0]);
      if (index === 2) expect(workingOldKs).toBe(committed[1]);
      return {
        keystore: committed[index],
        message: {
          address: `addr-${index}`,
          amount: String(index + 1),
          payload: `payload-${index}`,
        },
      };
    });
    const sendBatch = jest.fn(async (messages: BatchMessage[]) => {
      events.push(`send-${messages.length}`);
    });
    const saveNewKeystore = jest.fn(async (next: any, expected: any) => {
      events.push('save');
      expect(next).toBe(freshKs);
      expect(expected).toBe(committed[2]);
    });
    const generateFreshKeystore = jest.fn(async () => {
      events.push('generate');
      return freshKs;
    });
    const exportJson = jest.fn(() => {
      events.push('export');
      return freshJson;
    });
    const result = await executePqKeyRenewalWorkflow(
      baseDeps({
        generateFreshKeystore,
        exportJson,
        signRotation,
        sendBatch,
        saveNewKeystore,
      })
    );
    expect(result).toEqual({
      ok: true,
      kind: 'live-rotate',
      freshKs,
      freshJson,
      vaultSaved: true,
    });
    expect(signRotation).toHaveBeenCalledTimes(3);
    expect(sendBatch).toHaveBeenCalledTimes(1);
    expect(sendBatch.mock.calls[0][0]).toHaveLength(3);
    expect(saveNewKeystore).toHaveBeenCalledTimes(1);
    expect(events).toEqual(['generate', 'export', 'sign-0', 'sign-1', 'sign-2', 'send-3', 'save']);
  });

  it('rejects a fresh key with the same root before signing or sending', async () => {
    const generateFreshKeystore = jest.fn(async () => oldKs);
    const signRotation = jest.fn();
    const sendBatch = jest.fn();
    const saveNewKeystore = jest.fn();
    const result = await executePqKeyRenewalWorkflow(
      baseDeps({
        generateFreshKeystore,
        signRotation: signRotation as any,
        sendBatch: sendBatch as any,
        saveNewKeystore,
      })
    );
    expect(result).toMatchObject({ ok: false, phase: 'generate', workingOldKs: oldKs });
    expect(signRotation).not.toHaveBeenCalled();
    expect(sendBatch).not.toHaveBeenCalled();
    expect(saveNewKeystore).not.toHaveBeenCalled();
  });

  it('skips signing and send on local-only/demo path and saves freshKs', async () => {
    const signRotation = jest.fn();
    const sendBatch = jest.fn();
    const saveNewKeystore = jest.fn(async () => undefined);
    const result = await executePqKeyRenewalWorkflow(
      baseDeps({
        plan: localPlan(),
        signRotation: signRotation as any,
        sendBatch: sendBatch as any,
        saveNewKeystore,
      })
    );
    expect(signRotation).not.toHaveBeenCalled();
    expect(sendBatch).not.toHaveBeenCalled();
    expect(saveNewKeystore).toHaveBeenCalledWith(freshKs, oldKs);
    expect(result).toEqual({
      ok: true,
      kind: 'local-only',
      freshKs,
      freshJson,
      vaultSaved: true,
    });
  });

  it('returns save phase with the old key when local-only vault save fails', async () => {
    const saveNewKeystore = jest.fn(async () => {
      throw new Error('quota exceeded');
    });
    const result = await executePqKeyRenewalWorkflow(
      baseDeps({ plan: localPlan(), saveNewKeystore })
    );
    expect(result).toMatchObject({
      ok: false,
      phase: 'save',
      workingOldKs: oldKs,
    });
  });
});

describe('Quantum Key exhausted modal state', () => {
  it('renders Exhausted tag, non-healthy copy, meter outside details, and no renew buttons', () => {
    withFakeDom(() => {
      const onRenewKey = jest.fn();
      const onRestore = jest.fn();
      const onSaveBackup = jest.fn();
      const ks = makeKs(0);
      const modal = buildPqKeyModal(
        makeProps({
          keystore: ks,
          unlockedKeystore: ks,
          hasStoredKeystore: true,
          onRenewKey,
          onRestore,
          onSaveBackup,
        })
      );

      const tag = byClass(modal, 'pq-status-tag')[0]!;
      expect(tag.className.split(/\s+/)).toContain('exhausted');
      expect(tag.textContent).toBe('Exhausted');
      expect(tag.textContent).not.toBe('Ready');

      const summaryCard = byClass(modal, 'pq-summary-card')[0]!;
      const reassure = byClass(summaryCard, 'pq-reassure')[0]!;
      expect(reassure.className.split(/\s+/)).toContain('exhausted');
      expect(reassure.textContent).toBe(
        'All signatures on this key are used. Replace this key or restore a newer backup.'
      );
      expect(collectText(summaryCard)).not.toContain(
        'Your borrows and withdrawals are protected.'
      );

      const details = byId(modal, 'pqKeyMoreDetails')!;
      expect(details.open).toBe(true);
      expect(byClass(details, 'pq-meter-block')).toHaveLength(0);
      const meter = byClass(summaryCard, 'pq-meter-block')[0]!;
      expect(walk(details).includes(meter)).toBe(false);
      const meterSub = byClass(meter, 'pq-meter-sub')[0]!;
      expect(meterSub.className.split(/\s+/)).toContain('exhausted');
      expect(meterSub.textContent).toBe(
        '0 signatures left — this key can no longer sign or renew on-chain.'
      );

      expect(collectText(details)).toContain('Key ID');
      expect(byId(details, 'pqKeyLockBtn')).not.toBeNull();
      expect(byId(details, 'pqKeyRestoreBtn')).not.toBeNull();
      expect(byId(details, 'pqKeyReplaceBtn')).not.toBeNull();
      expect(byId(modal, 'pqKeyRenewPrimaryBtn')).toBeNull();
      expect(byId(modal, 'pqKeyRenewBtn')).toBeNull();

      const actions = byClass(modal, 'pq-key-actions')[0]!;
      const restorePrimary = byId(modal, 'pqKeyRestorePrimaryBtn')!;
      expect(restorePrimary).not.toBeNull();
      expect(walk(actions).includes(restorePrimary)).toBe(true);
      expect(restorePrimary.className).toContain('pq-primary-cta');
      const saveBackup = byId(modal, 'pqKeySaveBackupBtn')!;
      expect(saveBackup).not.toBeNull();
      expect(walk(actions).includes(saveBackup)).toBe(true);
      expect(saveBackup.className).toContain('pq-btn-secondary');
      expect(saveBackup.className).toContain('pq-action-btn');

      restorePrimary.click();
      expect(onRestore).toHaveBeenCalledTimes(1);
      saveBackup.click();
      expect(onSaveBackup).toHaveBeenCalledTimes(1);
      expect(onRenewKey).not.toHaveBeenCalled();
    });
  });
});

describe('tradeView auto-renew failure handling', () => {
  it('surfaces a false autoRenew result through signError/buildError and conditional toast', () => {
    const src = fs.readFileSync(
      path.resolve(__dirname, '../src/tma/src/app/tradeView.ts'),
      'utf8'
    );
    const marker = 'const renewed = await autoRenew({ resumeAction: true });';
    const start = src.indexOf(marker);
    expect(start).toBeGreaterThanOrEqual(0);
    const block = src.slice(start, start + 1500);
    expect(block).toMatch(/if\s*\(!renewed\)/);
    expect(block).toContain('state.pqModalError');
    expect(block).toContain('state.buildError = renewError');
    expect(block).toContain('state.signError = renewError');
    expect(block).toContain('if (!state.pqModalOpen && !state.recoveryModalOpen)');
    expect(block).toContain('showToast(renewError)');
    expect(block).toContain('render();');
    expect(block).toContain('Quantum Key renewal did not complete');
  });
});

function createFakeListenerTarget() {
  const listeners = new Map<string, Set<(event?: unknown) => void>>();
  return {
    addEventListener(type: string, fn: (event?: unknown) => void) {
      const set = listeners.get(type) ?? new Set<(event?: unknown) => void>();
      set.add(fn);
      listeners.set(type, set);
    },
    removeEventListener(type: string, fn: (event?: unknown) => void) {
      listeners.get(type)?.delete(fn);
    },
    emit(type: string) {
      for (const fn of [...(listeners.get(type) ?? [])]) fn({ type });
    },
    listenerCount(type?: string): number {
      if (type) return listeners.get(type)?.size ?? 0;
      let total = 0;
      for (const set of listeners.values()) total += set.size;
      return total;
    },
  };
}

describe('createKeystoreAutoLock timer wiring', () => {
  afterEach(() => {
    jest.useRealTimers();
  });

  it('locks after 15 minutes idle, defers while busy in renewal/backup, and cleans up on destroy', () => {
    jest.useFakeTimers();
    const win = createFakeListenerTarget();
    const doc = { ...createFakeListenerTarget(), hidden: false };
    let busyDuringRenewal = false;
    let recoveryModalOpen = false;
    const lock = jest.fn();
    const controller = createKeystoreAutoLock({
      win,
      doc,
      hasUnlocked: () => true,
      isBusy: () => busyDuringRenewal || recoveryModalOpen,
      lock,
    });

    expect(KEYSTORE_IDLE_LOCK_MS).toBe(15 * 60_000);
    jest.advanceTimersByTime(KEYSTORE_IDLE_LOCK_MS - 1);
    expect(lock).not.toHaveBeenCalled();
    jest.advanceTimersByTime(1);
    expect(lock).toHaveBeenCalledTimes(1);

    // Busy renewal defers lock; mandatory backup modal keeps deferring.
    lock.mockClear();
    controller.resetIdle();
    busyDuringRenewal = true;
    jest.advanceTimersByTime(KEYSTORE_IDLE_LOCK_MS);
    expect(lock).not.toHaveBeenCalled();
    busyDuringRenewal = false;
    recoveryModalOpen = true;
    jest.advanceTimersByTime(500);
    expect(lock).not.toHaveBeenCalled();
    recoveryModalOpen = false;
    jest.advanceTimersByTime(500);
    expect(lock).toHaveBeenCalledTimes(1);

    // User activity resets the idle timer.
    lock.mockClear();
    controller.resetIdle();
    jest.advanceTimersByTime(KEYSTORE_IDLE_LOCK_MS - 1);
    win.emit('pointerdown');
    jest.advanceTimersByTime(KEYSTORE_IDLE_LOCK_MS - 1);
    expect(lock).not.toHaveBeenCalled();
    jest.advanceTimersByTime(1);
    expect(lock).toHaveBeenCalledTimes(1);

    // destroy() clears timers and removes every listener.
    lock.mockClear();
    controller.resetIdle();
    expect(win.listenerCount()).toBeGreaterThan(0);
    expect(doc.listenerCount()).toBeGreaterThan(0);
    controller.destroy();
    expect(win.listenerCount()).toBe(0);
    expect(doc.listenerCount()).toBe(0);
    win.emit('pointerdown');
    jest.advanceTimersByTime(KEYSTORE_IDLE_LOCK_MS * 2);
    expect(lock).not.toHaveBeenCalled();
  });
});

function makeTradeMetrics(overrides: Record<string, unknown> = {}) {
  return {
    tvlUsd: 1_000_000,
    borrowedUsd: 200_000,
    supplyAprPct: 3.5,
    borrowAprPct: 5.4,
    utilizationPct: 50,
    maxLtvPct: 77,
    colPriceUsd: 0.74,
    loanPriceUsd: 1.0,
    oracleColPriceUsd: 0.74,
    oracleLoanPriceUsd: 1.0,
    oracleAgeSec: 10,
    freshness: 'fresh',
    ...overrides,
  };
}

function makeTradeCardCtx(
  overrides: Partial<TradeViewContext> = {},
  stateOverrides: Record<string, any> = {}
): TradeViewContext {
  const market = DEMO_MARKETS[0]!;
  return {
    state: {
      lang: 'en',
      mode: 'demo',
      selectedMarketId: 0,
      action: 'borrow',
      amountInput: '',
      guardInput: '0',
      recipientInput: '',
      userPositionAddressInput: '',
      userJettonWalletAddressInput: '',
      wtonMasterInput: '',
      oneClickDepositCol: false,
      exitIsCol: true,
      claimIsCol: true,
      selectedSlot: 0,
      terminalMoreOpen: false,
      inlinePqPrompt: false,
      openPanels: new Set<string>(),
      busy: null,
      built: null,
      buildError: null,
      signError: null,
      hasStoredKeystore: false,
      unlockedKeystore: null,
      unlockedPassphrase: '',
      ksStatus: '',
      ksStatusKind: 'info',
      lastSign: null,
      account: null,
      pairDropdownOpen: false,
      chartMetric: 'price',
      tradeChartMode: 'price',
      chartTimeframe: '7d',
      chartLineStyle: 'area',
      chartLogScale: false,
      chartShowVolume: true,
      chartShowGrid: true,
      chartShowLastLine: true,
      chartShowMa7: false,
      chartShowEma20: false,
      chartViewStart: null,
      chartViewEnd: null,
      chartOpenPopover: null,
      chartHoverNormX: null,
      tradeBottomTab: 'position',
      kytScreening: null,
      livePrices: null,
      livePriceHistory: {},
      realPoolHistory: {},
      sessionFlowsUsd: {},
      sessionTxHistory: [],
      lastTxSent: false,
      pendingTradeTx: null,
      localTestApplied: false,
      irmUtilPct: null,
      localLedger: { ton: 0, usdt: 0, tston: 0, ston: 0, positions: {} },
      walletBalances: null,
      devModeUnlocked: true,
      ...stateOverrides,
    } as any,
    t: (k: string) => k,
    tr: (_ru: string, en: string) => en,
    sortedMarkets: () => DEMO_MARKETS,
    currentMarket: () => market,
    currentMetrics: () => makeTradeMetrics() as any,
    resolveActivePositionRecord: () => null,
    resolveSelectedPoolAddress: () => null,
    ownerRaw: () => null,
    fetchOracleDualProof: async () => {
      throw new Error('unused');
    },
    currentNetworkId: () => -3,
    hasLiveStoredKeystore: () => false,
    copyText: async () => true,
    showToast: jest.fn(),
    rerender: jest.fn(),
    invalidateDraft: jest.fn(),
    actionDisplayLabel: (a) => a,
    onActionSelect: jest.fn(),
    onMoreToggle: jest.fn(),
    onPanelToggle: jest.fn(),
    onPrimaryAction: jest.fn(),
    onInlinePqSubmit: jest.fn(),
    onCancelInlinePq: jest.fn(),
    onClaimRefund: jest.fn(),
    onResetDraft: jest.fn(),
    onTxHistoryLink: jest.fn(),
    onOpenTrade: jest.fn(),
    onPairDropdownToggle: jest.fn(),
    onChartModeSelect: jest.fn(),
    onTimeframeSelect: jest.fn(),
    onBottomTabSelect: jest.fn(),
    onSelectSlot: jest.fn(),
    slotLeafNext: () => 0,
    modalMaxAmount: () => '100',
    presetAmountFor: () => '25',
    primaryActionLabel: () => 'Borrow 145.655 USDT',
    buildPostTradeHfDelta: () => '—',
    onOpenSettings: jest.fn(),
    onOpenPqModal: jest.fn(),
    keystoreVault: null,
    runKytScreenedAction: async (_a, _l, fn) =>
      ({ allowed: true, result: await fn() } as any),
    fetchAccount: async () => undefined,
    nextOpId: () => 1n,
    syncLeafTrackerFromKeystore: jest.fn(),
    reconcileKeystoreFromVault: () => null,
    setPendingFocus: jest.fn(),
    openWalletModal: jest.fn(),
    createEncryptedKeystore: async () => undefined,
    unlockKeystore: async () => undefined,
    walletAddressRaw: () => null,
    walletMode: null,
    walletSendTransaction: null,
    isTestWallet: () => false,
    isLocalLoopback: () => false,
    isLocalTestMode: () => false,
    applyLocalTestAction: () => ({ applied: false, reason: 'stub' } as any),
    refreshWalletAfterSend: async () => undefined,
    onChartPopoverToggle: jest.fn(),
    onChartLineStyleSelect: jest.fn(),
    onChartOptionToggle: jest.fn(),
    onChartResetView: jest.fn(),
    ...overrides,
  };
}

describe('Trade action card single-primary-blocker UX', () => {
  it('borrow with zero collateral shows only the guard, suppresses oracle/isolated noise, and calms PQ status', () => {
    withFakeDom(() => {
      const ctx = makeTradeCardCtx(
        {
          walletAddressRaw: () => `0:${'11'.repeat(32)}`,
          walletMode: 'tonconnect',
          currentMetrics: () => makeTradeMetrics({ oracleAgeSec: 120 }) as any,
        },
        {
          mode: 'testnet',
          action: 'borrow',
          amountInput: '',
        }
      );
      const card = buildTerminalBuilderCard(ctx) as unknown as FakeElement;

      const guard = byId(card, 'orderUnsafeGuard');
      expect(guard).not.toBeNull();
      expect(guard!.hidden).toBe(false);
      expect(collectText(guard)).toContain('Insufficient collateral for borrow');
      expect(byId(card, 'orderAddCollateralBtn')).not.toBeNull();

      expect(byId(card, 'pos-init-prompt')).toBeNull();
      expect(byId(card, 'oracleRefreshNotice')).toBeNull();
      expect(collectText(card)).not.toContain('Isolated market:');

      const pqCard = byId(card, 'tradePqStatusCard');
      expect(pqCard).not.toBeNull();
      const pqClasses = pqCard!.className.split(/\s+/);
      expect(pqClasses).toContain('muted');
      expect(pqClasses).not.toContain('warn');
      expect(collectText(pqCard)).toContain('Required · Set up');
      const pqStrong = walk(pqCard).find(
        (node): node is FakeElement =>
          node instanceof FakeElement && node.tagName === 'strong'
      );
      expect(pqStrong).toBeTruthy();
      expect(pqStrong!.className.split(/\s+/)).not.toContain('warn');

      const status = byId(card, 'orderStatusLine');
      expect(status).not.toBeNull();
      expect(status!.hidden).toBe(true);
      expect(status!.textContent).toBe('');
    });
  });

  it('renders deposit-first prompt with quick-switch actions and hides idle status when the guard is clear', () => {
    withFakeDom(() => {
      const onWithdrawActionSelect = jest.fn();
      const withdrawCtx = makeTradeCardCtx(
        {
          walletAddressRaw: () => `0:${'11'.repeat(32)}`,
          onActionSelect: onWithdrawActionSelect,
        },
        {
          mode: 'testnet',
          action: 'withdraw_sup',
          amountInput: '',
          pendingTradeTx: { marketId: 99 } as any,
        }
      );
      const withdrawCard = buildTerminalBuilderCard(withdrawCtx) as unknown as FakeElement;
      expect(byId(withdrawCard, 'orderUnsafeGuard')!.hidden).toBe(true);
      const withdrawPrompt = byId(withdrawCard, 'pos-init-prompt');
      expect(withdrawPrompt).not.toBeNull();
      expect(byClass(withdrawPrompt, 'pos-init-actions')).toHaveLength(1);
      const withdrawQuick = byId(withdrawPrompt, 'btn-pos-init-quick-switch');
      expect(withdrawQuick).not.toBeNull();
      expect(collectText(withdrawQuick)).toContain('Supply →');
      withdrawQuick!.click();
      expect(withdrawCtx.state.pendingTradeTx).toBeNull();
      expect(onWithdrawActionSelect).toHaveBeenCalledWith('supply');
      const withdrawStatus = byId(withdrawCard, 'orderStatusLine');
      expect(withdrawStatus!.hidden).toBe(true);
      expect(withdrawStatus!.textContent).toBe('');

      const onBorrowActionSelect = jest.fn();
      const collateralRecord = {
        marketId: 0,
        isSunset: false,
        colAmount: '1000000000000',
        supAmount: '0',
        debtAmount: '0',
        pendingWdCol: '0',
        pendingWdSup: '0',
      };
      const borrowCtx = makeTradeCardCtx(
        {
          walletAddressRaw: () => `0:${'11'.repeat(32)}`,
          resolveActivePositionRecord: () => collateralRecord as any,
          onActionSelect: onBorrowActionSelect,
        },
        {
          mode: 'testnet',
          action: 'borrow',
          amountInput: '10',
        }
      );
      const borrowCard = buildTerminalBuilderCard(borrowCtx) as unknown as FakeElement;
      expect(byId(borrowCard, 'orderUnsafeGuard')!.hidden).toBe(true);
      const borrowPrompt = byId(borrowCard, 'pos-init-prompt');
      expect(borrowPrompt).not.toBeNull();
      const borrowQuick = byId(borrowPrompt, 'btn-pos-init-quick-switch');
      expect(borrowQuick).not.toBeNull();
      expect(collectText(borrowQuick)).toContain('Add collateral →');
      borrowQuick!.click();
      expect(onBorrowActionSelect).toHaveBeenCalledWith('deposit_col');
      const borrowStatus = byId(borrowCard, 'orderStatusLine');
      expect(borrowStatus!.hidden).toBe(true);
      expect(borrowStatus!.textContent).toBe('');
    });
  });
});

describe('Health degraded/oracleFresh parity', () => {
  it('parseHealthResponse + resolveHealthState + formatHealthErrorSummary honor degraded flags', () => {
    const health = parseHealthResponse({
      ...DEMO_HEALTH,
      status: 'ok',
      ready: true,
      degraded: true,
      degradedReasons: ['oracle_stale'],
      oracleFresh: false,
      oracleAgeSec: 171805,
      kytReady: true,
    });
    expect(health.degraded).toBe(true);
    expect(health.degradedReasons).toEqual(['oracle_stale']);
    expect(health.oracleFresh).toBe(false);
    expect(health.oracleAgeSec).toBe(171805);
    expect(health.kytReady).toBe(true);
    expect(resolveHealthState('live', health)).toBe('degraded');
    const summary = formatHealthErrorSummary(health);
    expect(summary).not.toBeNull();
    expect(summary).toContain('oracle_stale');
    expect(summary).toContain('Indexer degraded');

    const healthy = parseHealthResponse({
      ...DEMO_HEALTH,
      ready: true,
      degraded: false,
      degradedReasons: [],
      oracleFresh: true,
      oracleAgeSec: 12,
      kytReady: true,
    });
    expect(resolveHealthState('live', healthy)).toBe('ok');
    expect(formatHealthErrorSummary(healthy)).toBeNull();
    expect(resolveHealthState('demo', health)).toBe('demo');
    expect(resolveHealthState('live', { ...health, status: 'booting' })).toBe('error');
  });

  it('parseHealthResponse validates bounded degradedReasons and oracleAgeSec', () => {
    expect(() =>
      parseHealthResponse({ ...DEMO_HEALTH, degradedReasons: 'oracle_stale' })
    ).toThrow();
    expect(() =>
      parseHealthResponse({ ...DEMO_HEALTH, degradedReasons: Array(17).fill('x') })
    ).toThrow();
    expect(() => parseHealthResponse({ ...DEMO_HEALTH, degradedReasons: [''] })).toThrow();
    expect(() => parseHealthResponse({ ...DEMO_HEALTH, oracleAgeSec: -1 })).toThrow();
    expect(() =>
      parseHealthResponse({ ...DEMO_HEALTH, oracleAgeSec: 1_000_000_001 })
    ).toThrow();
  });
});

describe('MarketTelemetry optional fields', () => {
  it('parseMarketTelemetry preserves optional oracle, rate, cap, network and decimals fields', () => {
    const parsed = parseMarketTelemetry({
      ...DEMO_MARKETS[0],
      oraclePriceUsd: 5.25,
      pairPrice: 5.25,
      supplyAprPct: 3.5,
      borrowAprPct: 5.4,
      guardedTvlCapUsd: 3_000_000,
      networkId: -3,
      colDecimals: 9,
      loanDecimals: 6,
    });
    expect(parsed.oraclePriceUsd).toBe(5.25);
    expect(parsed.pairPrice).toBe(5.25);
    expect(parsed.supplyAprPct).toBe(3.5);
    expect(parsed.borrowAprPct).toBe(5.4);
    expect(parsed.guardedTvlCapUsd).toBe(3_000_000);
    expect(parsed.networkId).toBe(-3);
    expect(parsed.colDecimals).toBe(9);
    expect(parsed.loanDecimals).toBe(6);
  });
});

describe('More actions stays collapsed for secondary actions', () => {
  it('normalizeActionForCurrentMarket never reopens the More actions menu', () => {
    const ctx = makeTradeCardCtx({}, { action: 'repay', terminalMoreOpen: false });
    normalizeActionForCurrentMarket(ctx);
    expect(ctx.state.action).toBe('repay');
    expect(ctx.state.terminalMoreOpen).toBe(false);
  });

  it('shows the active secondary action label on the collapsed More actions button', () => {
    withFakeDom(() => {
      const ctx = makeTradeCardCtx(
        { actionDisplayLabel: (action) => (action === 'repay' ? 'Repay' : action) },
        { action: 'repay', terminalMoreOpen: false }
      );
      const card = buildTerminalBuilderCard(ctx) as unknown as FakeElement;
      const moreToggle = byId(card, 'btn-terminal-more-actions');
      expect(moreToggle).not.toBeNull();
      expect(collectText(moreToggle!)).toContain('Repay');
      expect(moreToggle!.className.split(/\s+/)).toContain('active');
      expect(byClass(card, 'secondary-actions')).toHaveLength(0);

      const primaryCtx = makeTradeCardCtx({}, { action: 'supply', terminalMoreOpen: false });
      const primaryCard = buildTerminalBuilderCard(primaryCtx) as unknown as FakeElement;
      const primaryToggle = byId(primaryCard, 'btn-terminal-more-actions');
      expect(primaryToggle).not.toBeNull();
      expect(collectText(primaryToggle!)).toContain('modal_more_actions');
      expect(primaryToggle!.className.split(/\s+/)).not.toContain('active');
    });
  });

  it('never forces state.terminalMoreOpen = true in action normalization or selection', () => {
    const tmaRoot = path.resolve(__dirname, '../src/tma/src');
    const tradeSrc = fs.readFileSync(path.join(tmaRoot, 'app/tradeView.ts'), 'utf8');
    const appMainSrc = fs.readFileSync(path.join(tmaRoot, 'appMain.ts'), 'utf8');
    const mainSrc = fs.readFileSync(path.join(tmaRoot, 'main.ts'), 'utf8');

    const normalizeStart = tradeSrc.indexOf('export function normalizeActionForCurrentMarket');
    expect(normalizeStart).toBeGreaterThan(-1);
    const normalizeEnd = tradeSrc.indexOf('\n}', normalizeStart);
    const normalizeSlice = tradeSrc.slice(normalizeStart, normalizeEnd);
    expect(normalizeSlice).not.toMatch(/terminalMoreOpen\s*=\s*true/);

    expect(tradeSrc).not.toMatch(/terminalMoreOpen\s*=\s*true/);
    expect(appMainSrc).not.toMatch(/terminalMoreOpen\s*=\s*true/);
    expect(mainSrc).not.toMatch(/terminalMoreOpen\s*=\s*true/);
    expect(appMainSrc).toContain("action !== 'deposit_col'");
    expect(appMainSrc).toContain('state.terminalMoreOpen = false;');
  });
});

describe('More actions close UX', () => {
  const tmaRoot = path.resolve(__dirname, '../src/tma/src');
  const appMainSrc = fs.readFileSync(path.join(tmaRoot, 'appMain.ts'), 'utf8');
  const mainSrc = fs.readFileSync(path.join(tmaRoot, 'main.ts'), 'utf8');
  const tradeSrc = fs.readFileSync(path.join(tmaRoot, 'app/tradeView.ts'), 'utf8');

  class ClassListFakeElement extends FakeElement {
    readonly classList = {
      add: (...names: string[]) => {
        const current = new Set(this.className.split(/\s+/).filter(Boolean));
        for (const name of names) current.add(name);
        this.className = [...current].join(' ');
      },
    };
  }

  const makeStubElement = (tag: string, className?: string, text?: string): FakeElement => {
    const node = new ClassListFakeElement(tag);
    if (className) node.className = className;
    if (text !== undefined) node.textContent = text;
    return node;
  };
  const makeStubButton = (text: string, className?: string, id?: string): FakeElement => {
    const node = makeStubElement('button', className, text);
    if (id) node.id = id;
    return node;
  };

  const extractFunction = (src: string, signature: string): string => {
    const start = src.indexOf(signature);
    expect(start).toBeGreaterThan(-1);
    const end = src.indexOf('\n}', start);
    expect(end).toBeGreaterThan(start);
    return src.slice(start, end + 2);
  };

  const extractListener = (src: string, target: string, type: string): string => {
    const marker = `${target}.addEventListener('${type}', (event) => {`;
    const start = src.indexOf(marker);
    expect(start).toBeGreaterThan(-1);
    const end = src.indexOf('\n});', start);
    expect(end).toBeGreaterThan(start);
    return src.slice(start, end + 4);
  };

  const runSnippet = <T>(body: string, sandbox: Record<string, unknown>): T => {
    const js = ts.transpileModule(`(function () {\n${body}\n})()`, {
      compilerOptions: {
        target: ts.ScriptTarget.ES2022,
        module: ts.ModuleKind.None,
      },
    }).outputText;
    return vm.runInNewContext(js, sandbox) as T;
  };

  it('runtime DOM: stops moreToggle propagation, routes primary/secondary clicks, and never opens More actions from tabs', () => {
    withFakeDom(() => {
      const calls: string[] = [];
      const stopPropagation = jest.fn(() => calls.push('stop'));
      const onMoreToggle = jest.fn(() => calls.push('toggle'));
      const toggleCtx = makeTradeCardCtx({ onMoreToggle });
      const toggleCard = buildTerminalBuilderCard(toggleCtx) as unknown as FakeElement;
      const moreToggle = byId(toggleCard, 'btn-terminal-more-actions');
      expect(moreToggle).not.toBeNull();
      moreToggle!.dispatchEvent('click', { stopPropagation });
      expect(stopPropagation).toHaveBeenCalledTimes(1);
      expect(calls).toEqual(['stop', 'toggle']);
      expect(toggleCtx.state.terminalMoreOpen).toBe(false);

      const onPrimarySelect = jest.fn();
      const primaryCtx = makeTradeCardCtx(
        { onActionSelect: onPrimarySelect },
        { action: 'borrow', terminalMoreOpen: false }
      );
      const primaryCard = buildTerminalBuilderCard(primaryCtx) as unknown as FakeElement;
      const primaryActions: Array<[string, string]> = [
        ['modal-action-supply', 'supply'],
        ['modal-action-deposit_col', 'deposit_col'],
        ['modal-action-borrow', 'borrow'],
      ];
      for (const [id, action] of primaryActions) {
        const tab = byId(primaryCard, id);
        expect(tab).not.toBeNull();
        tab!.click();
        expect(onPrimarySelect).toHaveBeenLastCalledWith(action);
        expect(primaryCtx.state.terminalMoreOpen).toBe(false);
      }
      expect(onPrimarySelect).toHaveBeenCalledTimes(3);
      expect(byClass(primaryCard, 'secondary-actions')).toHaveLength(0);

      const onSecondarySelect = jest.fn();
      const secondaryCtx = makeTradeCardCtx(
        { onActionSelect: onSecondarySelect },
        { action: 'repay', terminalMoreOpen: true }
      );
      const secondaryCard = buildTerminalBuilderCard(secondaryCtx) as unknown as FakeElement;
      const secondaryGrids = byClass(secondaryCard, 'secondary-actions');
      expect(secondaryGrids).toHaveLength(1);
      const secondaryButtons = walk(secondaryGrids[0]).filter(
        (node): node is FakeElement =>
          node instanceof FakeElement && typeof node.dataset.action === 'string'
      );
      expect(secondaryButtons.length).toBeGreaterThan(0);
      for (const buttonNode of secondaryButtons) {
        const action = buttonNode.dataset.action;
        buttonNode.click();
        expect(onSecondarySelect).toHaveBeenLastCalledWith(action);
      }
      const activeSecondary = byId(secondaryCard, 'modal-action-repay');
      expect(activeSecondary).not.toBeNull();
      expect(activeSecondary!.className.split(/\s+/)).toContain('active');
      activeSecondary!.click();
      expect(onSecondarySelect).toHaveBeenLastCalledWith('repay');
      expect(secondaryCtx.state.terminalMoreOpen).toBe(true);
      expect(tradeSrc).not.toMatch(/terminalMoreOpen\s*=\s*true/);
    });
  });

  it('appMain handleActionSelect closes on same-action click even while busy (branch ordering verified)', () => {
    const handleSrc = extractFunction(appMainSrc, 'function handleActionSelect');
    const sameActionIndex = handleSrc.indexOf('if (state.action === action)');
    const busyIndex = handleSrc.indexOf('if (state.busy !== null)');
    expect(sameActionIndex).toBeGreaterThan(-1);
    expect(busyIndex).toBeGreaterThan(-1);
    expect(sameActionIndex).toBeLessThan(busyIndex);

    const state: Record<string, any> = {
      action: 'supply',
      terminalMoreOpen: true,
      busy: 'Building transaction…',
      guardInput: '25',
      built: { id: 'tx' },
      lastTxSent: false,
      localTestApplied: false,
      buildError: 'err',
      signError: 'err2',
      inlinePqPrompt: true,
      pendingPqActionResume: true,
    };
    const render = jest.fn();
    const normalizeActiveTradeAction = jest.fn();
    const getVisibleSecondaryActions = jest.fn(() => ['repay', 'withdraw_sup']);
    const tradeCtx = jest.fn(() => ({}));
    const currentMarket = jest.fn(() => ({ marketId: 0 }));
    const harness = runSnippet<{ handleActionSelect: (action: string) => void }>(
      `${handleSrc}\nreturn { handleActionSelect };`,
      { state, render, normalizeActiveTradeAction, getVisibleSecondaryActions, tradeCtx, currentMarket }
    );

    harness.handleActionSelect('supply');
    expect(state.terminalMoreOpen).toBe(false);
    expect(render).toHaveBeenCalledTimes(1);
    expect(state.busy).toBe('Building transaction…');
    expect(state.action).toBe('supply');
    expect(state.guardInput).toBe('25');
    expect(state.built).toEqual({ id: 'tx' });
    expect(normalizeActiveTradeAction).not.toHaveBeenCalled();
    expect(tradeCtx).not.toHaveBeenCalled();

    state.terminalMoreOpen = true;
    render.mockClear();
    harness.handleActionSelect('repay');
    expect(state.action).toBe('supply');
    expect(state.terminalMoreOpen).toBe(true);
    expect(render).not.toHaveBeenCalled();
    expect(normalizeActiveTradeAction).not.toHaveBeenCalled();

    state.busy = null;
    state.terminalMoreOpen = true;
    render.mockClear();
    harness.handleActionSelect('repay');
    expect(state.action).toBe('repay');
    expect(state.terminalMoreOpen).toBe(false);
    expect(normalizeActiveTradeAction).toHaveBeenCalledTimes(1);
    expect(render).toHaveBeenCalledTimes(1);

    state.action = 'repay';
    state.terminalMoreOpen = false;
    render.mockClear();
    harness.handleActionSelect('repay');
    expect(state.terminalMoreOpen).toBe(false);
    expect(render).toHaveBeenCalledTimes(1);
  });

  it('appMain openRecoveryModal and openMandatoryRecoveryBackup close More actions', () => {
    const recoverySrc = extractFunction(appMainSrc, 'function openRecoveryModal');
    const mandatorySrc = extractFunction(appMainSrc, 'function openMandatoryRecoveryBackup');
    const state: Record<string, any> = {
      terminalMoreOpen: true,
      walletMenuOpen: true,
      recoveryModalOpen: false,
      recoveryModalMode: 'none',
      recoverySavedMethod: 'none',
      recoveryConfirmed: false,
      recoveryCodeRevealed: false,
      recoveryRestoreInput: 'x',
      recoveryRestoreError: 'x',
      recoveryBackupError: 'x',
      confirmOverwriteRestore: true,
      recoveryKeystoreJson: null,
    };
    const render = jest.fn();
    const hideToast = jest.fn();
    const readStoredKeystoreJson = jest.fn(() => '{"stored":true}');
    const harness = runSnippet<{
      openRecoveryModal: (mode: string) => void;
      openMandatoryRecoveryBackup: (ks: string, opts?: Record<string, unknown>) => void;
      getPendingFocusId: () => string | null;
    }>(
      `let pendingFocusId = 'stale';\n${recoverySrc}\n${mandatorySrc}\nreturn { openRecoveryModal, openMandatoryRecoveryBackup, getPendingFocusId: () => pendingFocusId };`,
      { state, render, hideToast, readStoredKeystoreJson }
    );

    harness.openRecoveryModal('restore');
    expect(hideToast).toHaveBeenCalledTimes(1);
    expect(state.recoveryModalOpen).toBe(true);
    expect(state.recoveryModalMode).toBe('restore');
    expect(state.walletMenuOpen).toBe(false);
    expect(state.terminalMoreOpen).toBe(false);
    expect(harness.getPendingFocusId()).toBeNull();
    expect(render).toHaveBeenCalledTimes(1);

    state.terminalMoreOpen = true;
    state.walletMenuOpen = true;
    state.recoveryModalOpen = false;
    render.mockClear();
    readStoredKeystoreJson.mockClear();
    harness.openMandatoryRecoveryBackup('{"ks":1}', { preserveProgress: false, error: 'backup required' });
    expect(state.recoveryModalOpen).toBe(true);
    expect(state.recoveryModalMode).toBe('mandatory-backup');
    expect(state.recoveryKeystoreJson).toBe('{"ks":1}');
    expect(state.recoveryBackupError).toBe('backup required');
    expect(state.walletMenuOpen).toBe(false);
    expect(state.terminalMoreOpen).toBe(false);
    expect(harness.getPendingFocusId()).toBeNull();
    expect(readStoredKeystoreJson).not.toHaveBeenCalled();
  });

  it('appMain openWalletModal closes More actions in demo and connector paths', () => {
    const walletSrc = extractFunction(appMainSrc, 'function openWalletModal');
    const state: Record<string, any> = {
      mode: 'demo',
      walletMenuOpen: true,
      terminalMoreOpen: true,
      walletError: 'old',
    };
    const connectDemoTestWallet = jest.fn();
    const render = jest.fn();
    const walletAdapter = {
      openOfficialTonConnectModal: jest.fn(() => Promise.resolve()),
    };
    const showWalletErrorToast = jest.fn();
    const errorMessage = jest.fn((err: unknown) => String(err));
    const tr = jest.fn((_ru: string, en: string) => en);
    const harness = runSnippet<{ openWalletModal: () => void }>(
      `${walletSrc}\nreturn { openWalletModal };`,
      {
        state,
        connectDemoTestWallet,
        render,
        walletAdapter,
        showWalletErrorToast,
        errorMessage,
        tr,
        walletRequestGen: 0,
      }
    );

    harness.openWalletModal();
    expect(state.terminalMoreOpen).toBe(false);
    expect(state.walletMenuOpen).toBe(false);
    expect(connectDemoTestWallet).toHaveBeenCalledTimes(1);

    state.mode = 'testnet';
    state.walletMenuOpen = true;
    state.terminalMoreOpen = true;
    state.walletError = 'old';
    harness.openWalletModal();
    expect(state.terminalMoreOpen).toBe(false);
    expect(state.walletMenuOpen).toBe(false);
    expect(state.walletError).toBeNull();
    expect(walletAdapter.openOfficialTonConnectModal).toHaveBeenCalledWith('en');
  });

  it('appMain buildTopBar walletCta closes More actions before openWalletModal and when toggling the wallet menu', () => {
    const topBarSrc = extractFunction(appMainSrc, 'function buildTopBar');
    const state: Record<string, any> = {
      route: 'trade',
      mode: 'testnet',
      walletMenuOpen: false,
      networkMenuOpen: true,
      pairDropdownOpen: true,
      chartOpenPopover: 'tf',
      terminalMoreOpen: true,
    };
    const walletAdapter: { address: null | { friendly: string; raw: string } } = { address: null };
    const openWalletModal = jest.fn();
    const render = jest.fn();
    const navigate = jest.fn();
    const shortFriendly = jest.fn((friendly: string) => `short:${friendly}`);
    const harness = runSnippet<{ buildTopBar: () => FakeElement }>(
      `${topBarSrc}\nreturn { buildTopBar };`,
      {
        state,
        render,
        navigate,
        openWalletModal,
        walletAdapter,
        shortFriendly,
        el: makeStubElement,
        button: makeStubButton,
        resolveCanonicalSiteHref: () => './',
        tr: (_ru: string, en: string) => en,
        t: (key: string) => key,
        routeHref: (route: string) => `#/${route}`,
        buildBrandLogoImg: () => new ClassListFakeElement('img'),
        buildWalletPopover: () => new ClassListFakeElement('div'),
      }
    );

    const disconnectedBar = harness.buildTopBar();
    const disconnectedCta = byId(disconnectedBar, 'navWalletCta');
    expect(disconnectedCta).not.toBeNull();
    const stopPropagation = jest.fn();
    disconnectedCta!.dispatchEvent('click', { stopPropagation });
    expect(stopPropagation).toHaveBeenCalledTimes(1);
    expect(state.terminalMoreOpen).toBe(false);
    expect(openWalletModal).toHaveBeenCalledTimes(1);
    expect(render).not.toHaveBeenCalled();

    walletAdapter.address = { friendly: 'UQ-test', raw: '0:abc' };
    state.terminalMoreOpen = true;
    state.walletMenuOpen = false;
    state.networkMenuOpen = true;
    state.pairDropdownOpen = true;
    state.chartOpenPopover = 'tf';
    const connectedBar = harness.buildTopBar();
    const connectedCta = byId(connectedBar, 'navWalletCta');
    expect(connectedCta).not.toBeNull();
    connectedCta!.click();
    expect(state.terminalMoreOpen).toBe(false);
    expect(state.walletMenuOpen).toBe(true);
    expect(state.networkMenuOpen).toBe(false);
    expect(state.pairDropdownOpen).toBe(false);
    expect(state.chartOpenPopover).toBeNull();
    expect(render).toHaveBeenCalledTimes(1);
  });

  it('appMain Escape closes More actions and restores focus through pendingFocusId', () => {
    const focusSrc = extractFunction(appMainSrc, 'function focusById');
    const keydownBlock = extractListener(appMainSrc, 'window', 'keydown');
    class TestHTMLElement {
      id = '';
      focus = jest.fn();
    }
    class TestHTMLInputElement extends TestHTMLElement {}
    class TestHTMLTextAreaElement extends TestHTMLElement {}
    const moreBtn = new TestHTMLElement();
    moreBtn.id = 'btn-terminal-more-actions';
    const elements = new Map<string, TestHTMLElement>([
      ['btn-terminal-more-actions', moreBtn],
    ]);
    const documentStub = {
      getElementById: (id: string) => elements.get(id) ?? null,
    };
    const winListeners: Record<string, Array<(event: any) => void>> = {};
    const windowStub = {
      addEventListener: (type: string, fn: (event: any) => void) => {
        (winListeners[type] ||= []).push(fn);
      },
    };
    const state: Record<string, any> = {
      recoveryModalOpen: false,
      pqModalOpen: false,
      settingsOpen: false,
      chartOpenPopover: null,
      pairDropdownOpen: false,
      networkMenuOpen: false,
      walletMenuOpen: false,
      terminalMoreOpen: true,
    };
    const renderCalls: Array<string | null> = [];
    runSnippet(
      `
      let pendingFocusId: string | null = null;
      ${focusSrc}
      const render = () => {
        const pending = pendingFocusId;
        pendingFocusId = null;
        onRenderRef(pending);
        if (pending) focusById(pending, null);
      };
      ${keydownBlock}
      `,
      {
        state,
        window: windowStub,
        document: documentStub,
        HTMLElement: TestHTMLElement,
        HTMLInputElement: TestHTMLInputElement,
        HTMLTextAreaElement: TestHTMLTextAreaElement,
        onRenderRef: (id: string | null) => renderCalls.push(id),
      }
    );
    const keydown = winListeners.keydown?.[0];
    expect(keydown).toBeDefined();
    keydown!({ key: 'Escape', preventDefault: jest.fn() });
    expect(state.terminalMoreOpen).toBe(false);
    expect(renderCalls).toEqual(['btn-terminal-more-actions']);
    expect(moreBtn.focus).toHaveBeenCalledWith({ preventScroll: true });
  });

  it('appMain document click closes More actions outside and preserves clicks inside the toggle and secondary actions', () => {
    class TestElement {
      constructor(private readonly selectors: Set<string>) {}
      matches(selector: string): boolean {
        return this.selectors.has(selector);
      }
      closest(selector: string): TestElement | null {
        return this.selectors.has(selector) ? this : null;
      }
    }
    const docListeners: Record<string, Array<(event: any) => void>> = {};
    const documentStub = {
      addEventListener: (type: string, fn: (event: any) => void) => {
        (docListeners[type] ||= []).push(fn);
      },
    };
    const state: Record<string, any> = {
      chartOpenPopover: null,
      pairDropdownOpen: false,
      walletMenuOpen: false,
      networkMenuOpen: false,
      terminalMoreOpen: true,
    };
    const render = jest.fn();
    runSnippet(
      `let pendingFocusId: string | null = null;\n${extractListener(appMainSrc, 'document', 'click')}`,
      { state, render, document: documentStub, Element: TestElement }
    );
    const click = docListeners.click?.[0];
    expect(click).toBeDefined();
    const dispatch = (selectors: string[], path: TestElement[] = []): void => {
      const target = new TestElement(new Set(selectors));
      click!({ target, composedPath: () => path });
    };
    dispatch(['#btn-terminal-more-actions']);
    expect(state.terminalMoreOpen).toBe(true);
    expect(render).not.toHaveBeenCalled();
    dispatch(['.secondary-actions']);
    expect(state.terminalMoreOpen).toBe(true);
    expect(render).not.toHaveBeenCalled();
    dispatch([], [new TestElement(new Set(['#btn-terminal-more-actions']))]);
    expect(state.terminalMoreOpen).toBe(true);
    expect(render).not.toHaveBeenCalled();
    dispatch(['.somewhere-else']);
    expect(state.terminalMoreOpen).toBe(false);
    expect(render).toHaveBeenCalledTimes(1);
  });

  it('main.ts navigate, syncRouteFromHash, and selectMarket close More actions', () => {
    const navigateSrc = extractFunction(mainSrc, 'function navigate');
    const syncSrc = extractFunction(mainSrc, 'function syncRouteFromHash');
    const selectMarketSrc = extractFunction(mainSrc, 'function selectMarket');
    const state: Record<string, any> = {
      route: 'home',
      navMenuOpen: true,
      walletMenuOpen: true,
      terminalMoreOpen: true,
      selectedMarketId: 0,
      heroMarketId: 0,
      irmUtilPct: 42,
      poolAddressInput: 'pool',
      userPositionAddressInput: 'pos',
      userJettonWalletAddressInput: 'jw',
      wtonMasterInput: 'wton',
      recipientInput: 'rcpt',
      oneClickDepositCol: true,
      built: { id: 1 },
      buildError: 'e',
      signError: 'e2',
    };
    const render = jest.fn();
    const windowStub = {
      location: { hash: '#/home' },
      scrollTo: jest.fn(),
    };
    const harness = runSnippet<{
      navigate: (route: string) => void;
      syncRouteFromHash: () => void;
      selectMarket: (marketId: number) => void;
    }>(
      `${navigateSrc}\n${syncSrc}\n${selectMarketSrc}\nreturn { navigate, syncRouteFromHash, selectMarket };`,
      {
        state,
        render,
        window: windowStub,
        routeHref: (route: string) => `#/${route}`,
        parseRouteFromHash: (hash: string) => hash.replace(/^#\//, '').split('?')[0] || 'home',
        sortedMarkets: () => [],
        MAX_MARKET_ID: 31,
      }
    );

    harness.navigate('terminal');
    expect(state.route).toBe('terminal');
    expect(state.navMenuOpen).toBe(false);
    expect(state.walletMenuOpen).toBe(false);
    expect(state.terminalMoreOpen).toBe(false);
    expect(render).toHaveBeenCalledTimes(1);
    expect(windowStub.location.hash).toBe('#/terminal');
    expect(windowStub.scrollTo).toHaveBeenCalledWith(0, 0);

    state.route = 'terminal';
    state.navMenuOpen = true;
    state.walletMenuOpen = true;
    state.terminalMoreOpen = true;
    render.mockClear();
    windowStub.location.hash = '#/swap';
    harness.syncRouteFromHash();
    expect(state.route).toBe('swap');
    expect(state.navMenuOpen).toBe(false);
    expect(state.walletMenuOpen).toBe(false);
    expect(state.terminalMoreOpen).toBe(false);
    expect(render).toHaveBeenCalledTimes(1);
    expect(windowStub.scrollTo).toHaveBeenCalledWith(0, 0);

    state.route = 'swap';
    state.navMenuOpen = false;
    state.walletMenuOpen = false;
    state.terminalMoreOpen = true;
    render.mockClear();
    harness.syncRouteFromHash();
    expect(state.terminalMoreOpen).toBe(false);
    expect(render).not.toHaveBeenCalled();

    state.selectedMarketId = 0;
    state.heroMarketId = 0;
    state.terminalMoreOpen = true;
    state.built = { id: 99 };
    render.mockClear();
    harness.selectMarket(1);
    expect(state.selectedMarketId).toBe(1);
    expect(state.heroMarketId).toBe(1);
    expect(state.terminalMoreOpen).toBe(false);
    expect(state.built).toBeNull();
    expect(render).toHaveBeenCalledTimes(1);
  });

  it('main.ts nav status and wallet popover toggles close More actions and are mutually exclusive', () => {
    const buildNavSrc = extractFunction(mainSrc, 'function buildNav():');
    const state: Record<string, any> = {
      route: 'terminal',
      navMenuOpen: false,
      walletMenuOpen: false,
      terminalMoreOpen: true,
    };
    const render = jest.fn();
    const harness = runSnippet<{ buildNav: () => FakeElement }>(
      `${buildNavSrc}\nreturn { buildNav };`,
      {
        state,
        render,
        navigate: jest.fn(),
        scrollToLandingSection: jest.fn(),
        resolveAppHref: (href: string) => href,
        walletAdapter: { address: null },
        el: makeStubElement,
        button: makeStubButton,
        t: (key: string) => key,
        ui: (_ru: string, en: string) => en,
        routeHref: (route: string) => `#/${route}`,
        buildBrandLogoImg: () => new ClassListFakeElement('img'),
        navStatusInfo: () => ({ label: 'TESTNET', kind: 'ok', detail: '' }),
        walletCtaLabel: () => 'Connect',
        buildNavPopover: () => new ClassListFakeElement('div'),
        buildWalletMenuPopover: () => new ClassListFakeElement('div'),
      }
    );
    const nav = harness.buildNav();
    const statusBtn = byId(nav, 'navStatusBtn');
    const walletCta = byId(nav, 'navWalletCta');
    expect(statusBtn).not.toBeNull();
    expect(walletCta).not.toBeNull();

    statusBtn!.click();
    expect(state.navMenuOpen).toBe(true);
    expect(state.walletMenuOpen).toBe(false);
    expect(state.terminalMoreOpen).toBe(false);
    expect(render).toHaveBeenCalledTimes(1);

    state.navMenuOpen = true;
    state.walletMenuOpen = false;
    state.terminalMoreOpen = true;
    render.mockClear();
    walletCta!.click();
    expect(state.walletMenuOpen).toBe(true);
    expect(state.navMenuOpen).toBe(false);
    expect(state.terminalMoreOpen).toBe(false);
    expect(render).toHaveBeenCalledTimes(1);
  });

  it('main.ts moreToggle closes nav and wallet popovers when opening More actions', () => {
    const marker = "moreToggle.addEventListener('click', (event) => {";
    const start = mainSrc.indexOf(marker);
    expect(start).toBeGreaterThan(-1);
    const end = mainSrc.indexOf('\n  });', start);
    expect(end).toBeGreaterThan(start);
    const listenerSrc = mainSrc.slice(start, end + 6);
    class FakeButton {
      private readonly clickListeners: Array<(event: any) => void> = [];
      addEventListener(type: string, fn: (event: any) => void): void {
        if (type === 'click') this.clickListeners.push(fn);
      }
      click(event: any): void {
        for (const fn of this.clickListeners) fn(event);
      }
    }
    const moreToggle = new FakeButton();
    const state: Record<string, any> = {
      terminalMoreOpen: false,
      navMenuOpen: true,
      walletMenuOpen: true,
    };
    const render = jest.fn();
    runSnippet(listenerSrc, { moreToggle, state, render });
    const stopPropagation = jest.fn();
    moreToggle.click({ stopPropagation });
    expect(stopPropagation).toHaveBeenCalledTimes(1);
    expect(state.terminalMoreOpen).toBe(true);
    expect(state.navMenuOpen).toBe(false);
    expect(state.walletMenuOpen).toBe(false);
    expect(render).toHaveBeenCalledTimes(1);

    state.navMenuOpen = true;
    state.walletMenuOpen = true;
    render.mockClear();
    moreToggle.click({ stopPropagation: jest.fn() });
    expect(state.terminalMoreOpen).toBe(false);
    expect(state.navMenuOpen).toBe(true);
    expect(state.walletMenuOpen).toBe(true);
    expect(render).toHaveBeenCalledTimes(1);
  });

  it('main.ts Escape closes More actions and nav/wallet menus with focus restoration', () => {
    const closeNavSrc = extractFunction(mainSrc, 'function closeNavMenus');
    const keydownBlock = extractListener(mainSrc, 'window', 'keydown');
    class HarnessHTMLElement {
      focus = jest.fn();
      matches(_selector: string): boolean {
        return false;
      }
      closest(_selector: string): HarnessHTMLElement | null {
        return null;
      }
    }
    const winListeners: Record<string, Array<(event: any) => void>> = {};
    const docListeners: Record<string, Array<(event: any) => void>> = {};
    const nodes = new Map<string, HarnessHTMLElement>();
    const node = (id: string): HarnessHTMLElement => {
      const next = new HarnessHTMLElement();
      nodes.set(id, next);
      return next;
    };
    const moreBtn = node('btn-terminal-more-actions');
    const navStatusBtn = node('navStatusBtn');
    const navWalletCta = node('navWalletCta');
    const documentStub = {
      addEventListener: (type: string, fn: (event: any) => void) => {
        (docListeners[type] ||= []).push(fn);
      },
      getElementById: (id: string) => nodes.get(id) ?? null,
    };
    const windowStub = {
      addEventListener: (type: string, fn: (event: any) => void) => {
        (winListeners[type] ||= []).push(fn);
      },
    };
    const state: Record<string, any> = {
      navMenuOpen: false,
      walletMenuOpen: false,
      terminalMoreOpen: false,
    };
    const render = jest.fn();
    runSnippet(`${closeNavSrc}\n${keydownBlock}`, {
      state,
      render,
      window: windowStub,
      document: documentStub,
      HTMLElement: HarnessHTMLElement,
      Element: HarnessHTMLElement,
    });
    const keydown = winListeners.keydown?.[0];
    expect(keydown).toBeDefined();
    const pressEscape = (): { preventDefault: jest.Mock } => {
      const event = { key: 'Escape', preventDefault: jest.fn() };
      keydown!(event);
      return event;
    };

    state.terminalMoreOpen = true;
    let event = pressEscape();
    expect(event.preventDefault).toHaveBeenCalledTimes(1);
    expect(state.terminalMoreOpen).toBe(false);
    expect(render).toHaveBeenCalledTimes(1);
    expect(moreBtn.focus).toHaveBeenCalledTimes(1);
    expect(moreBtn.focus.mock.calls[0]).toEqual([]);

    moreBtn.focus.mockClear();
    render.mockClear();
    state.navMenuOpen = true;
    state.walletMenuOpen = false;
    state.terminalMoreOpen = false;
    event = pressEscape();
    expect(event.preventDefault).toHaveBeenCalledTimes(1);
    expect(state.navMenuOpen).toBe(false);
    expect(state.walletMenuOpen).toBe(false);
    expect(render).toHaveBeenCalledTimes(1);
    expect(navStatusBtn.focus).toHaveBeenCalledWith({ preventScroll: true });
    expect(moreBtn.focus).not.toHaveBeenCalled();

    navWalletCta.focus.mockClear();
    render.mockClear();
    state.navMenuOpen = false;
    state.walletMenuOpen = true;
    state.terminalMoreOpen = false;
    event = pressEscape();
    expect(event.preventDefault).toHaveBeenCalledTimes(1);
    expect(state.walletMenuOpen).toBe(false);
    expect(render).toHaveBeenCalledTimes(1);
    expect(navWalletCta.focus).toHaveBeenCalledWith({ preventScroll: true });
    expect(moreBtn.focus).not.toHaveBeenCalled();
  });

  it('main.ts pointerdown and click outside-close guard More actions toggle and secondary actions', () => {
    const closeNavSrc = extractFunction(mainSrc, 'function closeNavMenus');
    const pointerdownBlock = extractListener(mainSrc, 'document', 'pointerdown');
    const clickBlock = extractListener(mainSrc, 'document', 'click');
    class HarnessElement {
      matched = new Set<string>();
      focus = jest.fn();
      private matchesAny(selector: string): boolean {
        return selector
          .split(',')
          .map((part) => part.trim())
          .some((part) => this.matched.has(part));
      }
      matches(selector: string): boolean {
        return this.matchesAny(selector);
      }
      closest(selector: string): HarnessElement | null {
        return this.matchesAny(selector) ? this : null;
      }
    }
    const winListeners: Record<string, Array<(event: any) => void>> = {};
    const docListeners: Record<string, Array<(event: any) => void>> = {};
    const documentStub = {
      addEventListener: (type: string, fn: (event: any) => void) => {
        (docListeners[type] ||= []).push(fn);
      },
      getElementById: () => null,
    };
    const windowStub = {
      addEventListener: (type: string, fn: (event: any) => void) => {
        (winListeners[type] ||= []).push(fn);
      },
    };
    const state: Record<string, any> = {
      navMenuOpen: false,
      walletMenuOpen: false,
      terminalMoreOpen: false,
    };
    const render = jest.fn();
    runSnippet(`${closeNavSrc}\n${pointerdownBlock}\n${clickBlock}`, {
      state,
      render,
      window: windowStub,
      document: documentStub,
      Element: HarnessElement,
      HTMLElement: HarnessElement,
    });
    const handlers = [docListeners.pointerdown?.[0], docListeners.click?.[0]];
    expect(handlers[0]).toBeDefined();
    expect(handlers[1]).toBeDefined();
    const makeTarget = (selectors: string[]): HarnessElement => {
      const target = new HarnessElement();
      for (const selector of selectors) target.matched.add(selector);
      return target;
    };
    const dispatch = (
      handler: (event: any) => void,
      selectors: string[],
      path: HarnessElement[] = []
    ): void => {
      handler({ target: makeTarget(selectors), composedPath: () => path });
    };

    for (const handler of handlers as Array<(event: any) => void>) {
      state.navMenuOpen = false;
      state.walletMenuOpen = false;
      state.terminalMoreOpen = true;
      render.mockClear();
      dispatch(handler, ['#btn-terminal-more-actions']);
      expect(state.terminalMoreOpen).toBe(true);
      expect(render).not.toHaveBeenCalled();
      dispatch(handler, ['.secondary-actions']);
      expect(state.terminalMoreOpen).toBe(true);
      expect(render).not.toHaveBeenCalled();
      dispatch(handler, ['.unrelated']);
      expect(state.terminalMoreOpen).toBe(false);
      expect(render).toHaveBeenCalledTimes(1);

      state.navMenuOpen = true;
      state.walletMenuOpen = false;
      state.terminalMoreOpen = false;
      render.mockClear();
      dispatch(handler, ['#navStatusBtn']);
      expect(state.navMenuOpen).toBe(true);
      expect(render).not.toHaveBeenCalled();
      dispatch(handler, ['.unrelated']);
      expect(state.navMenuOpen).toBe(false);
      expect(render).toHaveBeenCalledTimes(1);
    }
  });

  it('closes More actions unconditionally on market switch, route change, and other overlay openers', () => {
    const actionAwareClose = (src: string, fnName: string): void => {
      const start = src.indexOf(`function ${fnName}`);
      expect(start).toBeGreaterThan(-1);
      const slice = src.slice(start, src.indexOf('\n}', start));
      expect(slice).toMatch(
        /if\s*\(opts\.action && TX_ACTIONS\.includes\(opts\.action\)\)\s*\{[^}]*\}\s*state\.terminalMoreOpen = false;/
      );
    };
    actionAwareClose(appMainSrc, 'openTradeForMarket');
    actionAwareClose(mainSrc, 'openTerminalModal');

    for (const [src, label] of [
      [appMainSrc, 'appMain'],
      [mainSrc, 'main'],
    ] as Array<[string, string]>) {
      for (const fn of ['function navigate(', 'function syncRouteFromHash(']) {
        const start = src.indexOf(fn);
        expect({ label, fn, found: start > -1 }).toEqual({ label, fn, found: true });
        expect(src.slice(start, src.indexOf('\n}', start))).toContain(
          'state.terminalMoreOpen = false;'
        );
      }
    }

    const appMainSlice = (needle: string, len: number): string => {
      const start = appMainSrc.indexOf(needle);
      expect(start).toBeGreaterThan(-1);
      return appMainSrc.slice(start, start + len);
    };
    expect(appMainSlice('walletCta.addEventListener', 500)).toContain(
      'state.terminalMoreOpen = false;'
    );
    expect(appMainSlice('const networkBtn = button', 900)).toContain(
      'state.terminalMoreOpen = false;'
    );
    expect(appMainSlice('onPairDropdownToggle:', 500)).toContain(
      'state.terminalMoreOpen = false;'
    );
    expect(appMainSlice('onChartPopoverToggle:', 600)).toContain(
      'state.terminalMoreOpen = false;'
    );
    expect(appMainSlice('function openSettings', 900)).toContain(
      'state.terminalMoreOpen = false;'
    );
    expect(appMainSlice('function openPqKeyModal', 700)).toContain(
      'state.terminalMoreOpen = false;'
    );
    const onMoreStart = appMainSrc.indexOf('onMoreToggle: () =>');
    expect(onMoreStart).toBeGreaterThan(-1);
    expect(appMainSrc.slice(onMoreStart, onMoreStart + 400)).toMatch(
      /state\.terminalMoreOpen = !state\.terminalMoreOpen;[\s\S]*if\s*\(state\.terminalMoreOpen\)\s*\{\s*state\.walletMenuOpen = false;\s*state\.networkMenuOpen = false;\s*state\.pairDropdownOpen = false;\s*state\.chartOpenPopover = null;\s*\}[\s\S]*render\(\);/
    );
  });

  it('keeps More actions close UX free of CSP-unsafe DOM sinks', () => {
    const banned = [
      /innerHTML/i,
      /outerHTML/i,
      /insertAdjacentHTML/i,
      /document\.write/i,
      /eval\s*\(/,
      /new\s+Function/i,
      /setAttribute\s*\(\s*['"]style['"]/i,
      /\.style\s*\./,
    ];
    for (const [label, src] of [
      ['appMain.ts', appMainSrc],
      ['main.ts', mainSrc],
      ['tradeView.ts', tradeSrc],
    ] as Array<[string, string]>) {
      for (const pattern of banned) {
        expect({ label, pattern: String(pattern), hit: pattern.test(src) }).toEqual({
          label,
          pattern: String(pattern),
          hit: false,
        });
      }
    }
  });
});

describe('Legal pages: PQ key slots, rotation reserve, and first-party indexer', () => {
  it('updates Terms of Use and Privacy Policy disclosures and moves Tinta Indexer out of the third-party list', () => {
    const tmaRoot = path.resolve(__dirname, '../src/tma');
    const terms = fs.readFileSync(path.join(tmaRoot, 'public/terms-of-use.html'), 'utf8');
    const privacy = fs.readFileSync(path.join(tmaRoot, 'public/privacy-policy.html'), 'utf8');

    expect(terms).toContain('Last updated: December 29, 2026');
    expect(privacy).toContain('Last updated: December 29, 2026');
    expect(terms).toContain('Toncenter');
    expect(privacy).toContain('Toncenter');
    expect(terms).toContain('D1–D4');
    expect(terms).toContain('4,096-signature key tree');
    expect(terms).toContain('8-signature safety reserve');
    expect(privacy).toContain('15 minutes');
    expect(privacy).toContain('session storage');
    expect(privacy).toContain('non-extractable WebCrypto key');

    const firstPartyApis = [
      '/api/v1/registry',
      '/api/v1/markets/*',
      '/api/v1/positions/:owner',
      '/api/v1/oracle/proof/:marketId',
      '/api/v1/kyt/screen/:address',
      '/api/v1/ohlcv/:market_id',
      '/api/v1/ton/pq-state/:address',
      '/api/v1/wallet/:address/balances',
    ];
    for (const apiPath of firstPartyApis) {
      expect(terms).toContain(apiPath);
      expect(privacy).toContain(apiPath);
    }
    expect(terms).not.toContain('/api/v1/account');
    expect(privacy).not.toContain('/api/v1/account');

    const lists = terms.match(/<ul>[\s\S]*?<\/ul>/g) ?? [];
    expect(lists.length).toBeGreaterThan(0);
    for (const list of lists) expect(list).not.toContain('Tinta Indexer');
  });
});
