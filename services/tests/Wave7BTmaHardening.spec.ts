import * as fs from 'fs';
import * as path from 'path';
import * as ts from 'typescript';
import * as vm from 'vm';
import {
  DEFAULT_TEST_WALLET_ADDRESS,
  WalletAdapterError,
  createWalletAdapter,
  withTimeout,
} from '../src/tma/src/walletAdapter';

const tmaRoot = path.resolve(__dirname, '../src/tma/src');
const appCss = fs.readFileSync(path.join(tmaRoot, 'app.css'), 'utf8');
const mainSrc = fs.readFileSync(path.join(tmaRoot, 'main.ts'), 'utf8');
const appMainSrc = fs.readFileSync(path.join(tmaRoot, 'appMain.ts'), 'utf8');
const tradeSrc = fs.readFileSync(path.join(tmaRoot, 'app/tradeView.ts'), 'utf8');

const NON_DEFAULT_WATCH = `0:${'22'.repeat(32)}`;

function extractBalancedBlock(source: string, marker: string, fromLast = false): string {
  const start = fromLast ? source.lastIndexOf(marker) : source.indexOf(marker);
  if (start < 0) throw new Error(`Missing block marker: ${marker}`);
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
  throw new Error(`Unterminated block: ${marker}`);
}

function transpileToScript(source: string): string {
  return ts.transpileModule(source, {
    compilerOptions: {
      target: ts.ScriptTarget.ES2022,
      module: ts.ModuleKind.None,
    },
  }).outputText;
}

function extractMainSubscribeFn(): string {
  const start = mainSrc.indexOf('function subscribeWalletChanges(): void {');
  const end = mainSrc.indexOf('\nasync function restoreWalletSessionOnStartup', start);
  if (start < 0 || end <= start) throw new Error('Unable to locate main subscribeWalletChanges');
  return mainSrc.slice(start, end);
}

function extractMainRestoreFn(): string {
  const start = mainSrc.indexOf(
    'async function restoreWalletSessionOnStartup(): Promise<void> {'
  );
  const end = mainSrc.indexOf('\nasync function handleKytWidgetCheck', start);
  if (start < 0 || end <= start) throw new Error('Unable to locate main restoreWalletSessionOnStartup');
  return mainSrc.slice(start, end);
}

function extractAppMainRestoreFn(): string {
  const start = appMainSrc.indexOf(
    'async function restoreWalletSessionOnStartup(): Promise<void> {'
  );
  const end = appMainSrc.indexOf('\nfunction handleDisconnectWallet', start);
  if (start < 0 || end <= start) {
    throw new Error('Unable to locate appMain restoreWalletSessionOnStartup');
  }
  return appMainSrc.slice(start, end);
}

interface MainRestoreOptions {
  mode: 'demo' | 'mainnet' | 'testnet';
  devModeUnlocked: boolean;
  canUseDevMode: boolean;
  savedWatch: string | null;
  restored: { raw: string; friendly: string } | null;
}

interface MainRestoreStats {
  state: {
    busy: string | null;
    mode: string;
    devModeUnlocked: boolean;
    walletInput: string;
    walletError: string | null;
    walletNotice: string | null;
  };
  connectWatchCalls: string[];
  saveCalls: string[];
  clearCalls: number;
  renderCount: number;
  refreshCount: number;
}

async function runMainRestore(options: MainRestoreOptions): Promise<MainRestoreStats> {
  const fnSource = extractMainRestoreFn();
  const script = `(function () {
    const options = ${JSON.stringify(options)};
    const defaultTestWatch = ${JSON.stringify(DEFAULT_TEST_WALLET_ADDRESS)};
    const state = {
      busy: null,
      mode: options.mode,
      devModeUnlocked: options.devModeUnlocked,
      walletInput: '',
      walletError: null,
      walletNotice: null,
    };
    let connectWatchCalls = [];
    let saveCalls = [];
    let clearCalls = 0;
    let renderCount = 0;
    let refreshCount = 0;
    const walletAdapter = {
      restoreTonConnectSession: async () => options.restored,
      connectWatch: (raw) => {
        connectWatchCalls.push(raw);
        return { raw, friendly: 'friendly:' + raw };
      },
    };
    const ui = (_ru, en) => en;
    const errorMessage = (err, fallback) => (err && err.message ? err.message : fallback);
    const loadSessionWalletAddress = () => options.savedWatch;
    const saveSessionWalletAddress = (raw) => { saveCalls.push(raw); return raw; };
    const clearSessionWalletAddress = () => { clearCalls += 1; return true; };
    const canUseDevMode = () => options.canUseDevMode;
    const isLandingDefaultTestWalletAddress = (address) =>
      String(address).trim().toLowerCase() === defaultTestWatch.trim().toLowerCase();
    const refreshWalletAfterConnect = async () => { refreshCount += 1; };
    const render = () => { renderCount += 1; };
    ${fnSource}
    return {
      run: restoreWalletSessionOnStartup,
      stats: () => ({
        state,
        connectWatchCalls: connectWatchCalls.slice(),
        saveCalls: saveCalls.slice(),
        clearCalls,
        renderCount,
        refreshCount,
      }),
    };
  })()`;
  const api = vm.runInNewContext(transpileToScript(script), {}) as {
    run: () => Promise<void>;
    stats: () => MainRestoreStats;
  };
  await api.run();
  return api.stats();
}

describe('Wave 7B — Tinta Protocol TMA hardening', () => {
  describe('CSS safe-area clearance and modal anti-clip', () => {
    it('raises mobile toast bottom to clear the safe-area bottom bar at 768px and 640px', () => {
      const media768 = extractBalancedBlock(appCss, '@media (max-width: 768px)');
      const toast768 = extractBalancedBlock(media768, '.toast-pill {');
      expect(toast768).toContain(
        'bottom: calc(44px + env(safe-area-inset-bottom, 0px));'
      );

      const media640 = extractBalancedBlock(appCss, '@media (max-width: 640px)', true);
      const toast640 = extractBalancedBlock(media640, '.toast-pill {');
      expect(toast640).toContain(
        'bottom: calc(52px + env(safe-area-inset-bottom, 0px));'
      );
    });

    it('applies safe-area bottom padding, margin auto centering and safe max-height to modal cards', () => {
      const recoveryBackdrop = extractBalancedBlock(appCss, '.recovery-modal-backdrop {');
      expect(recoveryBackdrop).toContain('overflow-y: auto;');
      expect(recoveryBackdrop).toContain(
        'padding-bottom: calc(16px + env(safe-area-inset-bottom, 0px));'
      );
      expect(recoveryBackdrop).not.toContain('padding-bottom: env(safe-area-inset-bottom, 0px);');

      const pqBackdrop = extractBalancedBlock(appCss, '.pq-modal-backdrop {');
      expect(pqBackdrop).toContain('overflow-y: auto;');
      expect(pqBackdrop).toContain(
        'padding-bottom: calc(16px + env(safe-area-inset-bottom, 0px));'
      );
      expect(pqBackdrop).not.toContain('padding-bottom: env(safe-area-inset-bottom, 0px);');

      const safeMaxHeight =
        'max-height: calc(100dvh - 20px - env(safe-area-inset-top, 0px) - env(safe-area-inset-bottom, 0px));';
      const recoveryCard = extractBalancedBlock(
        appCss,
        '.recovery-modal,\n.recovery-modal-card,\n.recovery-card {'
      );
      expect(recoveryCard).toContain('margin: auto;');
      expect(recoveryCard).toContain(safeMaxHeight);

      const pqCard = extractBalancedBlock(appCss, '.pq-modal-card {');
      expect(pqCard).toContain('margin: auto;');
      expect(pqCard).toContain(safeMaxHeight);

      const media480 = extractBalancedBlock(appCss, '@media (max-width: 480px)', true);
      expect(
        extractBalancedBlock(media480, '.recovery-modal-backdrop {')
      ).toContain('padding-bottom: calc(10px + env(safe-area-inset-bottom, 0px));');
      expect(extractBalancedBlock(media480, '.pq-modal-backdrop {')).toContain(
        'padding-bottom: calc(10px + env(safe-area-inset-bottom, 0px));'
      );
      expect(
        extractBalancedBlock(
          media480,
          '.recovery-modal, .recovery-modal-card, .recovery-card {'
        )
      ).toContain(safeMaxHeight);
      expect(extractBalancedBlock(media480, '.pq-modal-card {')).toContain(safeMaxHeight);
    });

    it('reserves the top safe area on the sticky app topbar', () => {
      const topbar = extractBalancedBlock(appCss, '.app-topbar {');
      expect(topbar).toContain('padding-top: env(safe-area-inset-top, 0px);');
      expect(topbar).toContain('min-height: 56px;');
      expect(topbar).toContain('position: sticky; top: 0;');
    });
  });

  describe('TON Connect UI bounded timeouts', () => {
    afterEach(() => {
      jest.useRealTimers();
    });

    it('clears the timer when a bounded operation resolves or rejects before the deadline', async () => {
      jest.useFakeTimers();
      await expect(
        withTimeout(Promise.resolve('ok'), 5_000, () => new Error('timed out'))
      ).resolves.toBe('ok');
      expect(jest.getTimerCount()).toBe(0);

      await expect(
        withTimeout(Promise.reject(new Error('boom')), 5_000, () => new Error('timed out'))
      ).rejects.toThrow('boom');
      expect(jest.getTimerCount()).toBe(0);
    });

    it('restoreTonConnectSession resolves null and clears its timer when connectionRestored hangs', async () => {
      jest.useFakeTimers();
      const adapter = createWalletAdapter({ win: {} });
      (adapter as unknown as { tonConnectUi: unknown }).tonConnectUi = {
        connectionRestored: new Promise<void>(() => undefined),
      };

      const pending = adapter.restoreTonConnectSession();
      expect(jest.getTimerCount()).toBeGreaterThan(0);
      jest.advanceTimersByTime(20_000);
      await expect(pending).resolves.toBeNull();
      expect(jest.getTimerCount()).toBe(0);
    });

    it('openOfficialTonConnectModal rejects cleanly and clears its timer when openModal hangs', async () => {
      jest.useFakeTimers();
      const adapter = createWalletAdapter({ win: {} });
      (adapter as unknown as { tonConnectUi: unknown }).tonConnectUi = {
        connected: false,
        account: null,
        wallet: null,
        openModal: () => new Promise<void>(() => undefined),
      };

      const outcome = adapter.openOfficialTonConnectModal('en').then(
        () => ({ ok: true as const }),
        (err: unknown) => ({ ok: false as const, err })
      );
      for (let i = 0; i < 5 && jest.getTimerCount() === 0; i += 1) {
        await Promise.resolve();
      }
      expect(jest.getTimerCount()).toBeGreaterThan(0);
      jest.advanceTimersByTime(20_000);
      const settled = await outcome;
      expect(settled.ok).toBe(false);
      if (settled.ok) throw new Error('Expected modal open timeout rejection');
      expect(settled.err).toBeInstanceOf(WalletAdapterError);
      expect((settled.err as Error).message).toMatch(/timed out/i);
      expect(jest.getTimerCount()).toBe(0);
    });
  });

  describe('Wallet session parity and stale watch cleanup', () => {
    it('main.ts dedupes wallet state on raw, chain and mode but re-renders on chain change', () => {
      const fnSource = extractMainSubscribeFn();
      expect(fnSource).toContain('lastChain');
      expect(fnSource).toContain('nextChain');
      expect(fnSource).toContain('nextChain === lastChain');

      const script = `(function () {
        let listener = null;
        const walletAdapter = {
          connectedChain: '-239',
          onWalletChange: (cb) => { listener = cb; },
        };
        let walletGeneration = 0;
        const saveCalls = [];
        const clearCalls = [];
        const saveSessionWalletAddress = (raw) => { saveCalls.push(raw); return raw; };
        const clearSessionWalletAddress = () => { clearCalls.push(true); return true; };
        const state = {
          walletInput: '',
          account: null,
          accountError: null,
          kytScreening: null,
          kytError: null,
          walletBalances: null,
          built: null,
          buildError: null,
          signError: null,
          lastSign: null,
          lastTxSent: false,
          pendingTradeTx: null,
          migrationStep1: null,
          migrationStep2: null,
          migrationStep1Sent: false,
          migrationStep2Sent: false,
          migrationError: null,
          busy: null,
        };
        let renderCount = 0;
        const render = () => { renderCount += 1; };
        const refreshWalletAfterConnect = async () => {};
        ${fnSource}
        subscribeWalletChanges();
        return {
          emit: (walletState) => listener(walletState),
          setChain: (chain) => { walletAdapter.connectedChain = chain; },
          stats: () => ({
            renderCount,
            walletGeneration,
            saveCalls: saveCalls.slice(),
            clearCalls: clearCalls.slice(),
          }),
        };
      })()`;
      const api = vm.runInNewContext(transpileToScript(script), {}) as {
        emit: (walletState: unknown) => void;
        setChain: (chain: string | null) => void;
        stats: () => {
          renderCount: number;
          walletGeneration: number;
          saveCalls: string[];
          clearCalls: boolean[];
        };
      };

      const connected = {
        connected: true,
        address: { raw: NON_DEFAULT_WATCH },
        mode: 'watch',
      };
      api.emit(connected);
      expect(api.stats().renderCount).toBe(1);
      expect(api.stats().walletGeneration).toBe(1);
      expect(api.stats().saveCalls).toEqual([NON_DEFAULT_WATCH]);

      api.emit(connected);
      expect(api.stats().renderCount).toBe(1);
      expect(api.stats().walletGeneration).toBe(1);

      api.setChain('-3');
      api.emit(connected);
      expect(api.stats().renderCount).toBe(2);
      expect(api.stats().walletGeneration).toBe(1);

      api.emit(connected);
      expect(api.stats().renderCount).toBe(2);
    });

    it('main.ts gates live watch restore and clears an ineligible saved watch address', async () => {
      const restoreFnSource = extractMainRestoreFn();
      expect(restoreFnSource).toContain('canUseDevMode()');
      expect(restoreFnSource).toContain('state.devModeUnlocked');
      expect(restoreFnSource).toContain('isLandingDefaultTestWalletAddress(savedWatch)');
      expect(restoreFnSource).toMatch(/else if \(savedWatch\)\s*\{\s*clearSessionWalletAddress\(\);/);

      const ineligibleLive = await runMainRestore({
        mode: 'mainnet',
        devModeUnlocked: false,
        canUseDevMode: true,
        savedWatch: NON_DEFAULT_WATCH,
        restored: null,
      });
      expect(Array.from(ineligibleLive.connectWatchCalls)).toEqual([]);
      expect(ineligibleLive.clearCalls).toBe(1);
      expect(Array.from(ineligibleLive.saveCalls)).toEqual([]);
      expect(ineligibleLive.state.busy).toBeNull();

      const defaultTestWalletLive = await runMainRestore({
        mode: 'testnet',
        devModeUnlocked: true,
        canUseDevMode: true,
        savedWatch: DEFAULT_TEST_WALLET_ADDRESS,
        restored: null,
      });
      expect(Array.from(defaultTestWalletLive.connectWatchCalls)).toEqual([]);
      expect(defaultTestWalletLive.clearCalls).toBe(1);

      const eligibleLive = await runMainRestore({
        mode: 'mainnet',
        devModeUnlocked: true,
        canUseDevMode: true,
        savedWatch: NON_DEFAULT_WATCH,
        restored: null,
      });
      expect(Array.from(eligibleLive.connectWatchCalls)).toEqual([NON_DEFAULT_WATCH]);
      expect(eligibleLive.clearCalls).toBe(0);
      expect(Array.from(eligibleLive.saveCalls)).toEqual([NON_DEFAULT_WATCH]);
      expect(eligibleLive.state.walletInput).toBe(`friendly:${NON_DEFAULT_WATCH}`);

      const demoWatch = await runMainRestore({
        mode: 'demo',
        devModeUnlocked: false,
        canUseDevMode: false,
        savedWatch: NON_DEFAULT_WATCH,
        restored: null,
      });
      expect(Array.from(demoWatch.connectWatchCalls)).toEqual([NON_DEFAULT_WATCH]);
      expect(demoWatch.clearCalls).toBe(0);
    });

    it('appMain.ts clears an ineligible saved live watch address instead of leaving it stale', async () => {
      const restoreFnSource = extractAppMainRestoreFn();
      expect(restoreFnSource).toMatch(
        /else if \(savedWatch\)\s*\{\s*clearSessionWalletAddress\(\);\s*\}/
      );

      const runAppMainRestore = async (options: {
        mode: 'demo' | 'mainnet' | 'testnet';
        devModeUnlocked: boolean;
        canUseDevMode: boolean;
        savedWatch: string | null;
        restored: { raw: string; friendly: string } | null;
      }) => {
        const script = `(function () {
          const options = ${JSON.stringify(options)};
          const defaultTestWatch = ${JSON.stringify(DEFAULT_TEST_WALLET_ADDRESS)};
          let walletRequestGen = 0;
          let pendingWalletConnectToast = null;
          let pendingWalletNotice = null;
          let walletSyncInitialized = false;
          let lastWalletSyncRaw = null;
          let lastWalletSyncChain = null;
          let lastWalletSyncMode = null;
          let connectWatchCalls = [];
          let saveCalls = [];
          let clearCalls = 0;
          let renderCount = 0;
          const state = {
            mode: options.mode,
            devModeUnlocked: options.devModeUnlocked,
            walletError: null,
            walletNotice: null,
            walletTestAddressInput: '',
          };
          const walletAdapter = {
            restoreTonConnectSession: async () => options.restored,
            connectWatch: (raw) => {
              connectWatchCalls.push(raw);
              return { raw, friendly: 'friendly:' + raw };
            },
            connectedChain: null,
            mode: null,
          };
          const saveSessionWalletAddress = (raw) => { saveCalls.push(raw); return raw; };
          const clearSessionWalletAddress = () => { clearCalls += 1; return true; };
          const loadSessionWalletAddress = () => options.savedWatch;
          const canUseDevMode = () => options.canUseDevMode;
          const isDefaultTestWalletAddress = (address) =>
            String(address).trim().toLowerCase() === defaultTestWatch.trim().toLowerCase();
          const resetWalletSessionState = () => {};
          const refreshWalletAccountAndKyt = async () => {};
          const tr = (_ru, en) => en;
          const errorMessage = (err, fallback) => (err && err.message ? err.message : fallback);
          const render = () => { renderCount += 1; };
          ${restoreFnSource}
          return {
            run: restoreWalletSessionOnStartup,
            stats: () => ({
              state,
              connectWatchCalls: connectWatchCalls.slice(),
              saveCalls: saveCalls.slice(),
              clearCalls,
              renderCount,
              walletRequestGen,
              pendingWalletConnectToast,
              pendingWalletNotice,
              walletSyncInitialized,
              lastWalletSyncRaw,
              lastWalletSyncChain,
              lastWalletSyncMode,
            }),
          };
        })()`;
        const api = vm.runInNewContext(transpileToScript(script), {}) as {
          run: () => Promise<void>;
          stats: () => {
            state: { walletTestAddressInput: string; walletError: string | null };
            connectWatchCalls: string[];
            saveCalls: string[];
            clearCalls: number;
          };
        };
        await api.run();
        return api.stats();
      };

      const ineligible = await runAppMainRestore({
        mode: 'mainnet',
        devModeUnlocked: false,
        canUseDevMode: true,
        savedWatch: NON_DEFAULT_WATCH,
        restored: null,
      });
      expect(Array.from(ineligible.connectWatchCalls)).toEqual([]);
      expect(ineligible.clearCalls).toBe(1);
      expect(Array.from(ineligible.saveCalls)).toEqual([]);

      const defaultTestWallet = await runAppMainRestore({
        mode: 'testnet',
        devModeUnlocked: true,
        canUseDevMode: true,
        savedWatch: DEFAULT_TEST_WALLET_ADDRESS,
        restored: null,
      });
      expect(Array.from(defaultTestWallet.connectWatchCalls)).toEqual([]);
      expect(defaultTestWallet.clearCalls).toBe(1);

      const eligible = await runAppMainRestore({
        mode: 'mainnet',
        devModeUnlocked: true,
        canUseDevMode: true,
        savedWatch: NON_DEFAULT_WATCH,
        restored: null,
      });
      expect(Array.from(eligible.connectWatchCalls)).toEqual([NON_DEFAULT_WATCH]);
      expect(eligible.clearCalls).toBe(0);
      expect(Array.from(eligible.saveCalls)).toEqual([]);
      expect(eligible.state.walletTestAddressInput).toBe(`friendly:${NON_DEFAULT_WATCH}`);
    });
  });

  it('RU oracle dualProofCell errors avoid leaking raw English inspection messages', () => {
    const start = tradeSrc.indexOf('let summary: ReturnType<typeof inspectOracleDualProofCell>;');
    const end = tradeSrc.indexOf('\n  if (\n    summary.col.feedId', start);
    expect(start).toBeGreaterThan(-1);
    expect(end).toBeGreaterThan(start);
    const slice = tradeSrc.slice(start, end);
    expect(slice).toContain("ctx.state.lang === 'ru'");
    expect(slice).toContain('ошибка проверки структуры доказательства');
    expect(slice).not.toMatch(/Некорректная структура dualProofCell: \$\{errorMessage/);
  });
});
