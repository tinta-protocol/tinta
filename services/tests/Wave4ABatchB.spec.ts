import * as fs from 'fs';
import * as path from 'path';
import * as ts from 'typescript';
import * as vm from 'vm';
import {
  LeafExhaustedError,
  LeafReuseError,
  createAegisPqKeystore,
  executePqKeyRenewalWorkflow,
  planPqKeyRenewal,
  signWithAegisPqKeystore,
  type AegisPqKeystoreV1,
  type AegisWasmLike,
  type PqRenewalWorkflowDeps,
} from '../src/tma/src/pqKeystore';
import { actionRefreshData } from '../src/tma/src/app/settingsPanels';

const tmaRoot = path.resolve(__dirname, '../src/tma/src');
const appMainSrc = fs.readFileSync(path.join(tmaRoot, 'appMain.ts'), 'utf8');
const appCss = fs.readFileSync(path.join(tmaRoot, 'app.css'), 'utf8');
const PASS = 'wave4a-batch-b-passphrase';

function extractBalancedBlock(source: string, marker: string, fromLast = false): string {
  const start = fromLast ? source.lastIndexOf(marker) : source.indexOf(marker);
  if (start < 0) throw new Error(`Missing CSS block marker: ${marker}`);
  let depth = 0;
  let opened = false;
  for (let i = start; i < source.length; i += 1) {
    const ch = source[i];
    if (ch === '{') {
      depth += 1;
      opened = true;
    } else if (ch === '}') {
      depth -= 1;
      if (opened && depth === 0) return source.slice(start, i + 1);
    }
  }
  throw new Error(`Unterminated CSS block: ${marker}`);
}

function fakeWasm(): AegisWasmLike {
  return {
    computeXmssRoot: () => new Uint8Array(32).fill(0x42),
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

describe('Wave 4A Batch B — TMA a11y/render-loop/mobile CSS + Wave 0D #5/#6', () => {
  it('H-3: modal focus trap includes visible <summary> and excludes closed-<details> descendants', () => {
    const focusStart = appMainSrc.indexOf('const FOCUSABLE_SELECTOR =');
    const focusEnd = appMainSrc.indexOf('function getRecoveryModalCard', focusStart);
    expect(focusStart).toBeGreaterThan(-1);
    expect(focusEnd).toBeGreaterThan(focusStart);
    const focusSlice = appMainSrc.slice(focusStart, focusEnd);
    expect(focusSlice).toMatch(/const FOCUSABLE_SELECTOR =\s*'[\s\S]*summary[\s\S]*';/);
    expect(focusSlice).toContain("node.closest('details:not([open])')");
    expect(focusSlice).toContain("node.tagName === 'SUMMARY'");
    expect(focusSlice).toContain('node.parentElement === closedDetails');
    expect(focusSlice).toContain('getComputedStyle(node)');
    expect(focusSlice).toContain('node.getClientRects().length === 0');
    expect(appMainSrc).toContain('function recoveryFocusables(card: HTMLElement): HTMLElement[]');
    expect(appMainSrc).toContain('function pqKeyModalFocusables(card: HTMLElement): HTMLElement[]');
    expect(appMainSrc).not.toContain('node.tabIndex >= 0 && !node.hasAttribute(\'hidden\')');

    const fnStart = appMainSrc.indexOf('function isModalFocusableNode');
    const fnEnd = appMainSrc.indexOf('\nfunction modalFocusables', fnStart);
    expect(fnStart).toBeGreaterThan(-1);
    expect(fnEnd).toBeGreaterThan(fnStart);
    const fnSource = appMainSrc.slice(fnStart, fnEnd);
    const js = ts.transpileModule(`(function () {\n${fnSource}\nreturn isModalFocusableNode;\n})()`, {
      compilerOptions: {
        target: ts.ScriptTarget.ES2022,
        module: ts.ModuleKind.None,
      },
    }).outputText;
    const isFocusable = vm.runInNewContext(js, {
      getComputedStyle: () => ({ display: 'block', visibility: 'visible' }),
    }) as (node: any) => boolean;
    const closedDetails = { tagName: 'DETAILS' };
    const openDetails = { tagName: 'DETAILS', open: true };
    const makeNode = (overrides: Record<string, unknown>) => ({
      tagName: 'BUTTON',
      tabIndex: 0,
      hidden: false,
      hasAttribute: () => false,
      parentElement: { tagName: 'DIV' },
      closest: (selector: string) =>
        selector === 'details:not([open])' ? null : null,
      getClientRects: () => [{}],
      ...overrides,
    });
    const summary = makeNode({
      tagName: 'SUMMARY',
      parentElement: closedDetails,
      closest: (selector: string) =>
        selector === 'details:not([open])' ? closedDetails : null,
    });
    const collapsedButton = makeNode({
      tagName: 'BUTTON',
      parentElement: { tagName: 'DIV' },
      closest: (selector: string) =>
        selector === 'details:not([open])' ? closedDetails : null,
    });
    const openButton = makeNode({
      tagName: 'BUTTON',
      parentElement: openDetails,
      closest: () => null,
    });
    const hiddenButton = makeNode({
      hasAttribute: (name: string) => name === 'hidden',
    });
    expect(isFocusable(summary)).toBe(true);
    expect(isFocusable(collapsedButton)).toBe(false);
    expect(isFocusable(openButton)).toBe(true);
    expect(isFocusable(hiddenButton)).toBe(false);

    const renderStart = appMainSrc.indexOf('function render(): void {');
    const renderEnd = appMainSrc.indexOf('\n// App bootstrap', renderStart);
    expect(renderStart).toBeGreaterThan(-1);
    expect(renderEnd).toBeGreaterThan(renderStart);
    const renderSlice = appMainSrc.slice(renderStart, renderEnd);
    expect(renderSlice).toContain('state.pqModalOpen || state.recoveryModalOpen');
    expect(renderSlice).toContain("root.setAttribute('inert', '')");
    expect(renderSlice).toContain("root.setAttribute('aria-hidden', 'true')");
    expect(renderSlice).toContain("root.removeAttribute('inert')");
    expect(renderSlice).toContain("root.removeAttribute('aria-hidden')");
  });

  it('H-4: refreshData in-flight guard, demo poll skip, settings render deferral + scroll/focus restore', async () => {
    const refreshStart = appMainSrc.indexOf('async function refreshData(): Promise<void>');
    const refreshEnd = appMainSrc.indexOf('\nasync function refreshLivePrices', refreshStart);
    expect(refreshStart).toBeGreaterThan(-1);
    expect(refreshEnd).toBeGreaterThan(refreshStart);
    const refreshSlice = appMainSrc.slice(refreshStart, refreshEnd);
    expect(appMainSrc).toContain('let refreshDataInFlight = false;');
    expect(refreshSlice).toContain('if (refreshDataInFlight) return;');
    expect(refreshSlice).toContain('refreshDataInFlight = true;');
    expect(refreshSlice).toContain('refreshDataInFlight = false;');

    const timerStart = appMainSrc.indexOf('const dataRefreshTimer = window.setInterval');
    expect(timerStart).toBeGreaterThan(-1);
    const timerSlice = appMainSrc.slice(timerStart, timerStart + 220);
    expect(timerSlice).toMatch(/if \(state\.mode === 'demo'\) return;[\s\S]*refreshData\(\)/);

    const renderStart = appMainSrc.indexOf('function render(): void {');
    const renderEnd = appMainSrc.indexOf('\n// App bootstrap', renderStart);
    const renderSlice = appMainSrc.slice(renderStart, renderEnd);
    const renderHead = renderSlice.slice(0, 700);
    expect(renderHead).toContain('state.settingsOpen');
    expect(renderHead).toContain('deferredBackgroundRenderPending = true');
    expect(renderSlice).toContain('previousSettingsScrollTop');
    expect(renderSlice).toContain('restoredSettingsDrawer.scrollTop = previousSettingsScrollTop');
    expect(renderSlice).toContain('const focusSnapshot = captureFocusSnapshot();');
    const closeStart = appMainSrc.indexOf('function closeSettings(): void');
    const closeEnd = appMainSrc.indexOf('\nfunction closeWalletMenu', closeStart);
    expect(closeStart).toBeGreaterThan(-1);
    expect(closeEnd).toBeGreaterThan(closeStart);
    expect(appMainSrc.slice(closeStart, closeEnd)).toContain('flushDeferredBackgroundRender()');

    const raw = `0:${'11'.repeat(32)}`;
    const health = {
      status: 'ok',
      uptimeSec: 1,
      pqTlsRecommended: 'required',
      marketsCount: 1,
      epochId: '42',
      epochTs: 100,
      epochRootHex: 'ab'.repeat(32),
    };
    const markets = {
      epochId: '42',
      epochTs: 100,
      epochRootHex: 'ab'.repeat(32),
      markets: [],
    };
    const account = {
      address: raw,
      xmssHeight: 12,
      xmssRootHex: 'cd'.repeat(32),
      tep911BackupHash: null,
      slots: [],
      positions: [],
    };
    let healthResponse: any = health;
    const client: any = {
      mode: 'mainnet',
      baseUrl: 'https://indexer.example',
      getHealth: jest.fn(async () => healthResponse),
      getMarkets: jest.fn(async () => markets),
      getPositions: jest.fn(async () => account),
    };
    const state: any = {
      mode: 'mainnet',
      client,
      health: null,
      marketsResp: null,
      account: null,
      loading: false,
      dataError: null,
      healthState: 'loading',
      healthError: null,
      busy: null,
      selectedMarketId: 0,
      accountError: null,
      accountNotice: null,
    };
    const rerender = jest.fn();
    const ctx: any = {
      state,
      rerender,
      walletAddressRaw: () => raw,
      walletGeneration: () => 0,
    };
    await actionRefreshData(ctx);
    expect(rerender).toHaveBeenCalledTimes(1);
    rerender.mockClear();
    await actionRefreshData(ctx);
    expect(rerender).not.toHaveBeenCalled();
    healthResponse = { ...health, epochId: '43', epochTs: 101 };
    await actionRefreshData(ctx);
    expect(rerender).toHaveBeenCalledTimes(1);
  });

  it('M-4/M-8/M-9/M-10/M-11: mobile CSS rules for toast z-index, inputs, modal heights, tap targets and ticker stats', () => {
    const toastBlock = extractBalancedBlock(appCss, '.toast-pill {');
    expect(toastBlock).toMatch(/z-index:\s*300;/);

    const recoveryBackdrop = extractBalancedBlock(appCss, '.recovery-modal-backdrop {');
    expect(recoveryBackdrop).toContain('overflow-y: auto;');
    expect(recoveryBackdrop).toContain('overscroll-behavior: contain;');
    expect(recoveryBackdrop).toContain(
      'padding-bottom: calc(16px + env(safe-area-inset-bottom, 0px));'
    );
    const pqBackdrop = extractBalancedBlock(appCss, '.pq-modal-backdrop {');
    expect(pqBackdrop).toContain('overflow-y: auto;');
    expect(pqBackdrop).toContain('overscroll-behavior: contain;');
    expect(pqBackdrop).toContain(
      'padding-bottom: calc(16px + env(safe-area-inset-bottom, 0px));'
    );
    const pqCard = extractBalancedBlock(appCss, '.pq-modal-card {');
    expect(pqCard).toContain('max-height: calc(100vh - 20px);');
    expect(pqCard).toContain('max-height: calc(100dvh - 20px);');
    const recoveryCard = extractBalancedBlock(
      appCss,
      '.recovery-modal,\n.recovery-modal-card,\n.recovery-card {'
    );
    expect(recoveryCard).toContain('max-height: calc(100vh - 20px);');
    expect(recoveryCard).toContain('max-height: calc(100dvh - 20px);');

    const settingsBackdrop = extractBalancedBlock(appCss, '.settings-backdrop {');
    expect(settingsBackdrop).toContain('height: 100vh;');
    expect(settingsBackdrop).toContain('height: 100dvh;');
    expect(settingsBackdrop).toContain('max-height: 100dvh;');
    expect(settingsBackdrop).toContain('overscroll-behavior: contain;');
    const settingsDrawer = extractBalancedBlock(appCss, '.settings-drawer {');
    expect(settingsDrawer).toContain('height: 100vh;');
    expect(settingsDrawer).toContain('height: 100dvh;');
    expect(settingsDrawer).toContain('max-height: 100dvh;');
    expect(settingsDrawer).toContain('overscroll-behavior: contain;');
    expect(settingsDrawer).toContain('padding-bottom: calc(32px + env(safe-area-inset-bottom, 0px));');
    const media768 = extractBalancedBlock(appCss, '@media (max-width: 768px)');
    const mobileSettingsDrawer = extractBalancedBlock(media768, '.settings-drawer {');
    expect(mobileSettingsDrawer).toContain('padding-bottom: calc(26px + env(safe-area-inset-bottom, 0px));');

    const media680 = extractBalancedBlock(appCss, '@media (max-width: 680px)');
    const tickerStat = media680.slice(media680.indexOf('.ticker-stat'));
    expect(tickerStat).toContain('min-width: 0');
    expect(tickerStat).toContain('overflow: hidden');
    expect(tickerStat).toContain('text-overflow: ellipsis');
    expect(tickerStat).toContain('.ticker-stat-value');

    const media640 = extractBalancedBlock(appCss, '@media (max-width: 640px)', true);
    const appShell = extractBalancedBlock(appCss, '.app-shell {');
    expect(appShell).toContain('padding-bottom: calc(56px + env(safe-area-inset-bottom, 0px));');
    const bottomBar640 = extractBalancedBlock(media640, '.bottom-bar {');
    expect(bottomBar640).toContain('min-height: calc(44px + env(safe-area-inset-bottom, 0px));');
    expect(bottomBar640).toContain('height: calc(44px + env(safe-area-inset-bottom, 0px));');
    const tapTargets640 = extractBalancedBlock(media640, '.pq-modal-cancel,');
    expect(tapTargets640).toContain('.bottom-bar-btn,');
    expect(tapTargets640).toContain('.bottom-network-btn,');
    expect(tapTargets640).toContain('.bottom-settings-btn,');
    expect(tapTargets640).toContain('.bottom-bar-link,');
    expect(tapTargets640).toContain('min-height: 44px;');
    expect(media640).toMatch(
      /\.bottom-settings-btn,\s*\.bottom-bar-link\s*\{\s*display:\s*inline-flex;\s*align-items:\s*center;/
    );
    expect(media640).toContain('input:not([type="checkbox"]):not([type="radio"])');
    expect(media640).toContain('select,');
    expect(media640).toContain('textarea,');
    expect(media640).toContain('.field-input,');
    expect(media640).toContain('.input,');
    expect(media640).toContain('.pq-password-input,');
    expect(media640).toContain('.recovery-restore-textarea');
    expect(media640).toContain('font-size: 16px;');
    expect(media640).toContain('min-height: 44px;');
    expect(media640).toContain('min-width: 44px;');
    for (const selector of [
      '.pq-modal-cancel',
      '.pq-foot-link',
      '.bottom-bar-btn',
      '.bottom-network-btn',
      '.bottom-settings-btn',
      '.bottom-bar-link',
      '.pq-modal-close',
      '.btn.pq-modal-close',
      '.recovery-modal-close',
      '.pct-preset-btn',
      '.preset-btn',
      '.pq-slot-pill',
      '.action-more-toggle',
      '.pq-more-summary',
    ]) {
      expect(media640).toContain(selector);
    }
  });

  it('Wave 0D #5: live renewal reconciles before each rotation signature and gates vault swap on chain confirmation', async () => {
    const handleStart = appMainSrc.indexOf('async function handlePqRenewKey');
    const handleEnd = appMainSrc.indexOf('\nfunction pqModalBusyLabel', handleStart);
    expect(handleStart).toBeGreaterThan(-1);
    expect(handleEnd).toBeGreaterThan(handleStart);
    const handleSlice = appMainSrc.slice(handleStart, handleEnd);
    const signStart = handleSlice.indexOf('signRotation: async');
    const signEnd = handleSlice.indexOf('confirmRotations:', signStart);
    expect(signStart).toBeGreaterThan(-1);
    expect(signEnd).toBeGreaterThan(signStart);
    const signSlice = handleSlice.slice(signStart, signEnd);
    const reconcileIdx = signSlice.indexOf('reconcileKeystoreForOnchainPosition({');
    const initIdx = signSlice.indexOf('if (!reconciled.onchain.initialized)');
    const rootIdx = signSlice.indexOf('normalizeNonZeroRootHex(reconciled.onchain.xmssRootHex)');
    const activeIdx = signSlice.indexOf('const activeOldKs = reconciled.keystore;');
    const signCallIdx = signSlice.indexOf('signWithAegisPqKeystoreFromVault({');
    expect(reconcileIdx).toBeGreaterThan(-1);
    expect(signSlice.slice(reconcileIdx)).toContain('positionAddress: target.positionAddress');
    expect(initIdx).toBeGreaterThan(reconcileIdx);
    expect(rootIdx).toBeGreaterThan(initIdx);
    expect(signSlice).toContain('liveRootHex !== localRoot');
    expect(activeIdx).toBeGreaterThan(rootIdx);
    expect(signCallIdx).toBeGreaterThan(activeIdx);
    expect(signSlice).toContain('expectedKeystore: activeOldKs');
    expect(handleSlice).toContain('confirmRotations: async (): Promise<\'confirmed\' | \'timeout\' | \'mismatch\'> =>');
    expect(handleSlice).toContain('PQ_RENEWAL_CONFIRM_POLL_ATTEMPTS');
    expect(handleSlice).toContain('fetchOnchainPqState({');
    expect(handleSlice).toContain('return \'confirmed\';');
    expect(handleSlice).toContain('return \'mismatch\';');
    expect(handleSlice).toContain('return \'timeout\';');
    const confirmBranchStart = handleSlice.indexOf("if (result.phase === 'confirm')");
    expect(confirmBranchStart).toBeGreaterThan(-1);
    const confirmBranch = handleSlice.slice(confirmBranchStart);
    expect(confirmBranch).toContain('state.unlockedKeystore = result.workingOldKs;');
    expect(confirmBranch).toContain('openMandatoryRecoveryBackup(result.freshJson, { error: confirmWarning });');
    expect(confirmBranch).not.toContain('state.unlockedKeystore = result.freshKs');

    const oldRoot = 'aa'.repeat(32);
    const newRoot = 'bb'.repeat(32);
    const oldKs = { public: { root_hex: oldRoot } } as any;
    const freshKs = { public: { root_hex: newRoot } } as any;
    const freshJson = '{"fresh":true}';
    const committed = { public: { root_hex: oldRoot } } as any;
    const plan = planPqKeyRenewal({
      mode: 'live',
      accountLoaded: true,
      accountError: null,
      walletConnected: true,
      chainMismatch: false,
      walletAddressMatches: true,
      backupConfirmed: true,
      accountInitialized: false,
      localRootHex: oldRoot,
      positions: [
        {
          positionAddress: `0:${'22'.repeat(32)}`,
          pqInitialized: true,
          onchainRootHex: oldRoot,
          isSunset: false,
        },
      ],
      remainingSignatures: 10,
    });
    expect(plan.ok && plan.kind === 'live-rotate').toBe(true);
    if (!plan.ok || plan.kind !== 'live-rotate') throw new Error('Expected live rotation plan');

    const makeDeps = (
      confirmation: 'confirmed' | 'timeout' | 'mismatch'
    ): { deps: PqRenewalWorkflowDeps; events: string[]; saveNewKeystore: jest.Mock } => {
      const events: string[] = [];
      const saveNewKeystore = jest.fn(async () => {
        events.push('save');
      });
      const deps: PqRenewalWorkflowDeps = {
        plan,
        oldKs,
        generateFreshKeystore: jest.fn(async () => freshKs),
        exportJson: jest.fn(() => freshJson),
        signRotation: jest.fn(async () => {
          events.push('sign');
          return {
            keystore: committed,
            message: { address: 'addr', amount: '1', payload: 'payload' },
          };
        }),
        sendBatch: jest.fn(async () => {
          events.push('send');
        }),
        confirmRotations: jest.fn(async () => {
          events.push('confirm');
          return confirmation;
        }),
        saveNewKeystore,
      };
      return { deps, events, saveNewKeystore };
    };

    for (const confirmation of ['timeout', 'mismatch'] as const) {
      const { deps, events, saveNewKeystore } = makeDeps(confirmation);
      const result = await executePqKeyRenewalWorkflow(deps);
      expect(saveNewKeystore).not.toHaveBeenCalled();
      expect(events).toEqual(['sign', 'send', 'confirm']);
      expect(result).toMatchObject({
        ok: false,
        phase: 'confirm',
        freshKs,
        freshJson,
        workingOldKs: committed,
        confirmation,
      });
      if (!result.ok && result.phase === 'confirm') {
        expect(result.error).toBeInstanceOf(Error);
      } else {
        throw new Error('Expected confirm-phase failure result');
      }
    }

    const { deps, events, saveNewKeystore } = makeDeps('confirmed');
    const confirmed = await executePqKeyRenewalWorkflow(deps);
    expect(confirmed).toEqual({
      ok: true,
      kind: 'live-rotate',
      freshKs,
      freshJson,
      vaultSaved: true,
    });
    expect(saveNewKeystore).toHaveBeenCalledWith(freshKs, committed);
    expect(events).toEqual(['sign', 'send', 'confirm', 'save']);
  });

  it('Wave 0D #6: explicit skipped leaf at capacity succeeds while sequential allocation still exhausts', async () => {
    const wasm = fakeWasm();
    const keystore = await createAegisPqKeystore({
      masterSeed: new Uint8Array(32).fill(0x11),
      pkSeed: new Uint8Array(32).fill(0x22),
      height: 4,
      passphrase: PASS,
      wasm,
    });
    const validUntil = Math.floor(Date.now() / 1000) + 600;
    const sign = async (
      current: AegisPqKeystoreV1,
      opts: { slot?: number; leafIdx?: number; commit?: jest.Mock }
    ) =>
      signWithAegisPqKeystore({
        keystore: current,
        passphrase: PASS,
        wasm,
        ...(opts.slot !== undefined ? { slot: opts.slot } : {}),
        ...(opts.leafIdx !== undefined ? { leafIdx: opts.leafIdx } : {}),
        msgHash: new Uint8Array(32).fill(0x5a),
        validUntil,
        commit: opts.commit ?? (async () => undefined),
      });

    const leaf0 = await sign(keystore, { slot: 0 });
    const leaf1 = await sign(leaf0.keystore, { slot: 0 });
    const leaf3 = await sign(leaf1.keystore, { leafIdx: 3 });
    expect(leaf3.keystore.public.slots[0].next_leaf).toBe(4);
    expect(BigInt(leaf3.keystore.public.slots[0].bitmap)).toBe(0xdn);

    const commitSkip = jest.fn(async () => undefined);
    const skipped = await sign(leaf3.keystore, { leafIdx: 2, commit: commitSkip });
    expect(skipped.reservation).toEqual({ slot: 0, slotOffset: 2, leafIdx: 2 });
    expect(skipped.keystore.public.slots[0].next_leaf).toBe(4);
    expect(BigInt(skipped.keystore.public.slots[0].bitmap)).toBe(0xfn);
    expect(commitSkip).toHaveBeenCalledTimes(1);

    const commitReuse = jest.fn(async () => undefined);
    await expect(
      sign(skipped.keystore, { leafIdx: 1, commit: commitReuse })
    ).rejects.toBeInstanceOf(LeafReuseError);
    expect(commitReuse).not.toHaveBeenCalled();

    const commitExhausted = jest.fn(async () => undefined);
    await expect(
      sign(skipped.keystore, { slot: 0, commit: commitExhausted })
    ).rejects.toBeInstanceOf(LeafExhaustedError);
    expect(commitExhausted).not.toHaveBeenCalled();
  });
});
