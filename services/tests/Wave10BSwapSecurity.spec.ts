import * as fs from 'fs';
import * as path from 'path';
import {
  buildStonFiSwapTx,
  clampStonFiSlippagePct,
  simulateStonFiSwap,
  STONFI_TOKENS,
  type StonFiSwapSimulation,
} from '../src/tma/src/stonfiClient';
import {
  buildSwapPage,
  cleanupSwapPairDropdown,
  clearSwapPostSendTimers,
  createSwapViewState,
  executeSwap,
  scheduleSwapSimulation,
  SWAP_PRICE_IMPACT_BLOCK_PCT,
  type SwapViewContext,
} from '../src/tma/src/app/swapView';
import * as stonfiClient from '../src/tma/src/stonfiClient';
import type { WalletTokenBalances } from '../src/tma/src/livePrices';

const OFFICIAL_V21_ROUTER = 'EQBjM7B2PKa82IPKrUFbMFaKeQDFGTMRnrvY1TmptC7Kxz7B';
const OFFICIAL_V21_PTON = 'EQBnGWMCf3-FZZq1W4IWcWiGAc3PHuZ0_H-7sad2oY00o83S';
const WALLET_RAW = `0:${'55'.repeat(32)}`;
const TX_ADDRESS = 'EQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAM9c';

function nowSec(): number {
  return Math.floor(Date.now() / 1000);
}

function makeSimulation(
  overrides: Partial<StonFiSwapSimulation> = {}
): StonFiSwapSimulation {
  return {
    offerToken: 'GRAM',
    askToken: 'USDT',
    offerAmount: 10,
    offerUnits: '10000000000',
    askAmount: 7.4,
    askUnits: '7400000',
    minAskAmount: 7.3,
    minAskUnits: '7300000',
    swapRate: 0.74,
    priceImpactPct: 1.2,
    feePct: 0.3,
    feeUnits: '21000000',
    forwardGasNano: '150000000',
    estimatedGasTon: 0.08,
    routerAddress: OFFICIAL_V21_ROUTER,
    routerMajorVersion: 2,
    routerMinorVersion: 1,
    ptonMasterAddress: OFFICIAL_V21_PTON,
    ptonVersion: '2.1',
    poolAddress: STONFI_TOKENS.tsTON.address,
    slippagePct: 1,
    simulatedAtSec: nowSec(),
    ...overrides,
  };
}

function makeSimulateBody(
  overrides: Record<string, unknown> = {}
): Record<string, unknown> {
  return {
    router_address: OFFICIAL_V21_ROUTER,
    router: {
      major_version: 2,
      minor_version: 1,
      pton_master_address: OFFICIAL_V21_PTON,
      pton_version: '2.1',
    },
    pool_address: STONFI_TOKENS.tsTON.address,
    offer_address: STONFI_TOKENS.GRAM.address,
    ask_address: STONFI_TOKENS.USDT.address,
    offer_units: '10000000000',
    ask_units: '7400000',
    min_ask_units: '7300000',
    swap_rate: '0.74',
    price_impact: '0.012',
    fee_percent: '0.003',
    fee_units: '21000000',
    gas_params: {
      forward_gas: '150000000',
      estimated_gas_consumption: '80000000',
    },
    slippage_tolerance: '0.01',
    ...overrides,
  };
}

function makeFetch(body: Record<string, unknown>): typeof fetch {
  return (async () => ({
    ok: true,
    status: 200,
    text: async () => JSON.stringify(body),
  })) as unknown as typeof fetch;
}

function makeBalances(ton: number): WalletTokenBalances {
  return {
    address: WALLET_RAW,
    ton,
    usdt: 10_000,
    tston: 100,
    ston: 100,
    source: 'tonapi',
    fetchedAtSec: nowSec(),
  };
}

function makeSwapExecCtx(options: {
  state?: ReturnType<typeof createSwapViewState>;
  mode?: 'mainnet' | 'testnet' | 'demo';
  balances?: WalletTokenBalances | null;
  walletAddress?: string | null;
  connectedChain?: string | null;
  runKytScreenedAction?: SwapViewContext['runKytScreenedAction'] | null;
  applyDemoSwap?: jest.Mock;
} = {}) {
  const state = options.state ?? createSwapViewState();
  state.offerInput = state.offerInput || '10';
  if (!state.simulation) state.simulation = makeSimulation();
  const mode = options.mode ?? 'mainnet';
  const balances = options.balances ?? makeBalances(100);
  const walletAddress =
    options.walletAddress !== undefined ? options.walletAddress : WALLET_RAW;
  const connectedChain =
    options.connectedChain !== undefined ? options.connectedChain : '-239';
  const sendTransaction = jest.fn(async () => ({ boc: 'boc' }));
  const applyDemoSwap = options.applyDemoSwap ?? jest.fn(() => ({ ok: true }));
  const showToast = jest.fn();
  const rerender = jest.fn();
  const kytDefault: NonNullable<SwapViewContext['runKytScreenedAction']> = async (
    _actors,
    _label,
    action
  ) => ({ allowed: true, result: await action() });
  const ctx: Record<string, unknown> = {
    state,
    lang: () => 'en',
    mode: () => mode,
    tr: (_ru: string, en: string) => en,
    livePrices: () => null,
    walletConnected: () => true,
    walletAddressRaw: () => walletAddress,
    walletMode: () => 'tonconnect',
    walletConnectedChain: () => connectedChain,
    walletSendTransaction: () => sendTransaction,
    walletBalances: () => balances,
    openWalletModal: jest.fn(),
    refreshWalletBalances: async () => undefined,
    applyDemoSwap,
    currentNetworkId: () => -239,
    showToast,
    rerender,
    fetchPriceHistory: jest.fn(async () => null),
  };
  if (options.runKytScreenedAction !== null) {
    ctx.runKytScreenedAction = options.runKytScreenedAction ?? kytDefault;
  }
  return {
    ctx: ctx as unknown as SwapViewContext,
    state,
    sendTransaction,
    applyDemoSwap,
    showToast,
    rerender,
    balances,
  };
}

async function flushAsync(): Promise<void> {
  await Promise.resolve();
  await Promise.resolve();
  await new Promise((resolve) => setTimeout(resolve, 10));
}

// Minimal DOM shim for building the swap ticket and clicking presets.
class FakeNode {
  tagName: string;
  id = '';
  className = '';
  textContent = '';
  hidden = false;
  disabled = false;
  title = '';
  href = '';
  target = '';
  rel = '';
  type = '';
  value = '';
  placeholder = '';
  autocomplete = '';
  inputMode = '';
  src = '';
  alt = '';
  decoding = '';
  loading = '';
  dataset: Record<string, string> = {};
  attributes = new Map<string, string>();
  children: Array<FakeNode | string> = [];
  parentNode: FakeNode | null = null;
  listeners = new Map<string, Array<(event: unknown) => void>>();
  classList = {
    add: () => undefined,
    remove: () => undefined,
    contains: () => false,
    toggle: () => undefined,
  };

  constructor(tag: string) {
    this.tagName = tag.toUpperCase();
  }

  get firstChild(): FakeNode | string | null {
    return this.children.length > 0 ? this.children[0]! : null;
  }

  get lastElementChild(): FakeNode | null {
    return this.children.length > 0
      ? (this.children[this.children.length - 1] as FakeNode)
      : null;
  }

  append(...nodes: Array<FakeNode | string>): void {
    for (const node of nodes) this.appendChild(node);
  }

  appendChild(node: FakeNode | string): FakeNode | string {
    if (node && typeof node === 'object') node.parentNode = this;
    this.children.push(node);
    return node;
  }

  removeChild(node: FakeNode | string): FakeNode | string {
    const index = this.children.indexOf(node);
    if (index >= 0) this.children.splice(index, 1);
    return node;
  }

  replaceChildren(...nodes: Array<FakeNode | string>): void {
    this.children = [];
    this.append(...nodes);
  }

  setAttribute(name: string, value: string): void {
    this.attributes.set(name, String(value));
    if (name === 'id') this.id = String(value);
    if (name === 'class') this.className = String(value);
  }

  getAttribute(name: string): string | null {
    return this.attributes.get(name) ?? null;
  }

  addEventListener(type: string, listener: (event: unknown) => void): void {
    const list = this.listeners.get(type) ?? [];
    list.push(listener);
    this.listeners.set(type, list);
  }

  removeEventListener(): void {
    return undefined;
  }

  dispatch(type: string, event: unknown): void {
    for (const listener of this.listeners.get(type) ?? []) listener(event);
  }

  getBoundingClientRect(): {
    x: number;
    y: number;
    left: number;
    top: number;
    right: number;
    bottom: number;
    width: number;
    height: number;
  } {
    return {
      x: 0,
      y: 0,
      left: 0,
      top: 0,
      right: 400,
      bottom: 220,
      width: 400,
      height: 220,
    };
  }
}

class FakeButton extends FakeNode {
  constructor() {
    super('button');
  }
}

class FakeCanvas extends FakeNode {
  width = 0;
  height = 0;
  constructor() {
    super('canvas');
  }
  getContext(): null {
    return null;
  }
}

interface FakeDom {
  restore(): void;
}

function installFakeDom(): FakeDom {
  const previous = {
    document: (globalThis as any).document,
    HTMLElement: (globalThis as any).HTMLElement,
    HTMLCanvasElement: (globalThis as any).HTMLCanvasElement,
    HTMLButtonElement: (globalThis as any).HTMLButtonElement,
    HTMLInputElement: (globalThis as any).HTMLInputElement,
    HTMLAnchorElement: (globalThis as any).HTMLAnchorElement,
  };
  const createElement = (tag: string): FakeNode => {
    const normalized = String(tag).toLowerCase();
    if (normalized === 'button') return new FakeButton();
    if (normalized === 'canvas') return new FakeCanvas();
    return new FakeNode(normalized);
  };
  const document = {
    hidden: true,
    createElement,
    createElementNS: (_ns: string, tag: string) => createElement(tag),
    createTextNode: (text: string) => {
      const node = new FakeNode('#text');
      node.textContent = String(text);
      return node;
    },
    getElementById: () => null,
    querySelector: () => null,
    querySelectorAll: () => [],
    addEventListener: () => undefined,
    removeEventListener: () => undefined,
  };
  (globalThis as any).document = document;
  (globalThis as any).HTMLElement = FakeNode;
  (globalThis as any).HTMLCanvasElement = FakeCanvas;
  (globalThis as any).HTMLButtonElement = FakeButton;
  (globalThis as any).HTMLInputElement = FakeNode;
  (globalThis as any).HTMLAnchorElement = FakeNode;
  return {
    restore() {
      for (const [key, value] of Object.entries(previous)) {
        if (value === undefined) delete (globalThis as any)[key];
        else (globalThis as any)[key] = value;
      }
    },
  };
}

function findFakeById(node: unknown, id: string): FakeNode | null {
  if (!node || typeof node === 'string') return null;
  const fake = node as FakeNode;
  if (fake.id === id) return fake;
  for (const child of fake.children ?? []) {
    const found = findFakeById(child, id);
    if (found) return found;
  }
  return null;
}

describe('Wave 10B — Tinta Protocol swap security hardening', () => {
  afterEach(() => {
    clearSwapPostSendTimers();
    cleanupSwapPairDropdown();
    jest.restoreAllMocks();
  });

  describe('HIGH #1 — fail-closed KYT screening gate before build/send', () => {
    it('wires runKytScreenedAction into appMain swapCtx', () => {
      const appMain = fs.readFileSync(
        path.resolve(__dirname, '../src/tma/src/appMain.ts'),
        'utf8'
      );
      const start = appMain.indexOf('function swapCtx');
      const end = appMain.indexOf('function settingsCtx', start);
      expect(start).toBeGreaterThan(-1);
      expect(end).toBeGreaterThan(start);
      const swapFn = appMain.slice(start, end);
      expect(swapFn).toContain('runKytScreenedAction');
    });

    it('blocks sanctioned/denied swaps before buildStonFiSwapTx and sendTransaction, resetting busy', async () => {
      const buildSpy = jest
        .spyOn(stonfiClient, 'buildStonFiSwapTx')
        .mockResolvedValue({ address: TX_ADDRESS, amount: '1', payload: 'te6cc' });
      const { ctx, state, sendTransaction, showToast } = makeSwapExecCtx({
        runKytScreenedAction: async () => ({
          allowed: false,
          error: 'KYT screening refused token swap: sanctioned address',
        }),
      });
      const res = await executeSwap(ctx);
      expect(res.ok).toBe(false);
      expect(res.blocked).toBe('kyt');
      expect(res.error).toMatch(/KYT|sanctioned/i);
      expect(buildSpy).not.toHaveBeenCalled();
      expect(sendTransaction).not.toHaveBeenCalled();
      expect(state.busy).toBe(false);
      expect(state.receipt?.kind).toBe('error');
      expect(showToast).toHaveBeenCalledWith(res.error);
    });

    it('fails closed when KYT screening throws/unavailable, resetting busy from inside the gate', async () => {
      const buildSpy = jest
        .spyOn(stonfiClient, 'buildStonFiSwapTx')
        .mockResolvedValue({ address: TX_ADDRESS, amount: '1', payload: 'te6cc' });
      let busyDuringGate = false;
      const { ctx, state, sendTransaction } = makeSwapExecCtx({
        runKytScreenedAction: async (_actors, _label, _action) => {
          busyDuringGate = state.busy;
          throw new Error('KYT gateway 503');
        },
      });
      const res = await executeSwap(ctx);
      expect(busyDuringGate).toBe(true);
      expect(res.ok).toBe(false);
      expect(res.blocked).toBe('kyt');
      expect(res.error).toMatch(/unavailable|fail-closed/i);
      expect(buildSpy).not.toHaveBeenCalled();
      expect(sendTransaction).not.toHaveBeenCalled();
      expect(state.busy).toBe(false);
    });

    it('fails closed when the KYT callback is missing entirely', async () => {
      const buildSpy = jest
        .spyOn(stonfiClient, 'buildStonFiSwapTx')
        .mockResolvedValue({ address: TX_ADDRESS, amount: '1', payload: 'te6cc' });
      const { ctx, state, sendTransaction } = makeSwapExecCtx({
        runKytScreenedAction: null,
      });
      expect(ctx.runKytScreenedAction).toBeUndefined();
      const res = await executeSwap(ctx);
      expect(res.ok).toBe(false);
      expect(res.blocked).toBe('kyt');
      expect(res.error).toMatch(/unavailable|fail-closed/i);
      expect(buildSpy).not.toHaveBeenCalled();
      expect(sendTransaction).not.toHaveBeenCalled();
      expect(state.busy).toBe(false);
    });

    it('gates demo applyDemoSwap behind KYT as well', async () => {
      const applyDemoSwap = jest.fn(() => ({ ok: true }));
      const { ctx, state } = makeSwapExecCtx({
        mode: 'demo',
        applyDemoSwap,
        runKytScreenedAction: async () => ({ allowed: false, error: 'KYT denied demo actor' }),
      });
      const res = await executeSwap(ctx);
      expect(res.ok).toBe(false);
      expect(res.blocked).toBe('kyt');
      expect(applyDemoSwap).not.toHaveBeenCalled();
      expect(state.busy).toBe(false);
    });

    it('proceeds to build/send and passes requested max slippage when KYT allows', async () => {
      const buildSpy = jest
        .spyOn(stonfiClient, 'buildStonFiSwapTx')
        .mockResolvedValue({ address: TX_ADDRESS, amount: '1000000000', payload: 'te6cc' });
      const gate = jest.fn(async (_actors, _label, action: () => Promise<unknown> | unknown) => ({
        allowed: true,
        result: await action(),
      }));
      const { ctx, state, sendTransaction } = makeSwapExecCtx({
        runKytScreenedAction: gate as SwapViewContext['runKytScreenedAction'],
      });
      const res = await executeSwap(ctx);
      expect(res.ok).toBe(true);
      expect(gate).toHaveBeenCalledTimes(1);
      expect(gate.mock.calls[0]![0]).toEqual([WALLET_RAW]);
      expect(buildSpy).toHaveBeenCalledTimes(1);
      expect(buildSpy).toHaveBeenCalledWith(
        expect.objectContaining({ maxSlippagePct: 1 })
      );
      expect(sendTransaction).toHaveBeenCalledTimes(1);
      expect(state.busy).toBe(false);
    });
  });

  describe('HIGH #2 — requested slippage is the sole authority', () => {
    it('rejects inflated response slippage_tolerance above requested 0.5%/1%', async () => {
      for (const requested of [0.5, 1]) {
        await expect(
          simulateStonFiSwap({
            offerToken: 'GRAM',
            askToken: 'USDT',
            offerAmount: 10,
            slippagePct: requested,
            fetchImpl: makeFetch(makeSimulateBody({ slippage_tolerance: '0.15' })),
          })
        ).rejects.toThrow(/slippage_tolerance.*exceeds requested slippage/i);
        await expect(
          simulateStonFiSwap({
            offerToken: 'GRAM',
            askToken: 'USDT',
            offerAmount: 10,
            slippagePct: requested,
            fetchImpl: makeFetch(makeSimulateBody({ slippage_tolerance: '0.015' })),
          })
        ).rejects.toThrow(/slippage_tolerance.*exceeds requested slippage/i);
      }
    });

    it('validates min_ask_units floor against requested slippage, not a lower response tolerance', async () => {
      await expect(
        simulateStonFiSwap({
          offerToken: 'GRAM',
          askToken: 'USDT',
          offerAmount: 10,
          slippagePct: 1,
          fetchImpl: makeFetch(
            makeSimulateBody({
              slippage_tolerance: '0.001',
              min_ask_units: '7000000',
            })
          ),
        })
      ).rejects.toThrow(/min_ask_units.*slippage floor/i);

      const sim = await simulateStonFiSwap({
        offerToken: 'GRAM',
        askToken: 'USDT',
        offerAmount: 10,
        slippagePct: 1,
        fetchImpl: makeFetch(
          makeSimulateBody({
            slippage_tolerance: '0.005',
            min_ask_units: '7300000',
          })
        ),
      });
      expect(sim.slippagePct).toBe(1);
      expect(sim.minAskUnits).toBe('7300000');
    });

    it('keeps simulation.slippagePct equal to the clamped requested value', async () => {
      const low = await simulateStonFiSwap({
        offerToken: 'GRAM',
        askToken: 'USDT',
        offerAmount: 10,
        slippagePct: 0,
        fetchImpl: makeFetch(
          makeSimulateBody({ slippage_tolerance: undefined, min_ask_units: '7392600' })
        ),
      });
      expect(low.slippagePct).toBe(0.1);
      expect(clampStonFiSlippagePct(0)).toBe(0.1);

      const mid = await simulateStonFiSwap({
        offerToken: 'GRAM',
        askToken: 'USDT',
        offerAmount: 10,
        slippagePct: 0.5,
        fetchImpl: makeFetch(
          makeSimulateBody({ slippage_tolerance: '0.005', min_ask_units: '7330000' })
        ),
      });
      expect(mid.slippagePct).toBe(0.5);
    });

    it('rejects swapView quotes whose simulation.slippagePct disagrees with requested slippage', async () => {
      const state = createSwapViewState();
      state.offerInput = '10';
      state.offerToken = 'GRAM';
      state.askToken = 'USDT';
      state.slippagePct = 1;
      const { ctx } = makeSwapExecCtx({ state, balances: makeBalances(100) });
      jest
        .spyOn(stonfiClient, 'simulateStonFiSwap')
        .mockResolvedValue(makeSimulation({ slippagePct: 5 }));
      scheduleSwapSimulation(ctx, 0);
      await flushAsync();
      expect(state.simulation).toBeNull();
      expect(state.simulationError).toMatch(/slippage/i);
    });

    it('buildStonFiSwapTx re-validates against the requested max slippage before SDK/network', async () => {
      const base = makeSimulation({ slippagePct: 2, minAskUnits: '7250000' });
      await expect(
        buildStonFiSwapTx({
          simulation: base,
          userWalletAddress: WALLET_RAW,
          maxSlippagePct: 1,
        })
      ).rejects.toThrow(/simulation\.slippagePct.*exceeds requested max slippage/i);

      await expect(
        buildStonFiSwapTx({
          simulation: makeSimulation({ slippagePct: 1, minAskUnits: '7000000' }),
          userWalletAddress: WALLET_RAW,
          requestedSlippagePct: 1,
        })
      ).rejects.toThrow(/slippage floor/i);

      await expect(
        buildStonFiSwapTx({
          simulation: makeSimulation({ slippagePct: 1, minAskUnits: '7300000' }),
          userWalletAddress: WALLET_RAW,
          slippagePct: 0.5,
        })
      ).rejects.toThrow(/exceeds requested max slippage/i);
    });

    it('executeSwap rejects a simulation whose slippagePct mismatches state slippage before build/send', async () => {
      const buildSpy = jest.spyOn(stonfiClient, 'buildStonFiSwapTx');
      const state = createSwapViewState();
      state.offerInput = '10';
      state.slippagePct = 1;
      state.simulation = makeSimulation({ slippagePct: 5 });
      const { ctx, sendTransaction } = makeSwapExecCtx({ state });
      const res = await executeSwap(ctx);
      expect(res.ok).toBe(false);
      expect(res.blocked).toBe('simulation');
      expect(res.error).toMatch(/slippage/i);
      expect(buildSpy).not.toHaveBeenCalled();
      expect(sendTransaction).not.toHaveBeenCalled();
    });
  });

  describe('MEDIUM #3 — native GRAM reserve covers forwardGasNano and built tx amount', () => {
    it('includes forwardGasNano in spendable balance pre-send checks', async () => {
      const buildSpy = jest
        .spyOn(stonfiClient, 'buildStonFiSwapTx')
        .mockResolvedValue({ address: TX_ADDRESS, amount: '700000000', payload: 'te6cc' });
      const state = createSwapViewState();
      state.offerInput = '0.75';
      state.simulation = makeSimulation({
        offerAmount: 0.75,
        offerUnits: '750000000',
        forwardGasNano: '100000000',
      });
      // 1.3 GRAM - 0.5 reserve - 0.1 forward gas = 0.7 GRAM spendable.
      const { ctx, sendTransaction } = makeSwapExecCtx({
        state,
        balances: makeBalances(1.3),
      });
      const res = await executeSwap(ctx);
      expect(res.ok).toBe(false);
      expect(res.blocked).toBe('balance');
      expect(buildSpy).not.toHaveBeenCalled();
      expect(sendTransaction).not.toHaveBeenCalled();
    });

    it('rejects native GRAM build output that would consume the 0.5 GRAM gas reserve', async () => {
      const buildSpy = jest
        .spyOn(stonfiClient, 'buildStonFiSwapTx')
        .mockResolvedValue({ address: TX_ADDRESS, amount: '1500000000', payload: 'te6cc' });
      const state = createSwapViewState();
      state.offerInput = '0.7';
      state.simulation = makeSimulation({
        offerAmount: 0.7,
        offerUnits: '700000000',
        forwardGasNano: '100000000',
      });
      const { ctx, sendTransaction } = makeSwapExecCtx({
        state,
        balances: makeBalances(1.3),
      });
      const res = await executeSwap(ctx);
      expect(res.ok).toBe(false);
      expect(res.blocked).toBe('balance');
      expect(res.error).toMatch(/reserve|GRAM/i);
      expect(buildSpy).toHaveBeenCalledTimes(1);
      expect(sendTransaction).not.toHaveBeenCalled();
      expect(state.busy).toBe(false);
    });

    it('allows a built tx whose amount plus 0.5 GRAM reserve equals the wallet balance', async () => {
      jest
        .spyOn(stonfiClient, 'buildStonFiSwapTx')
        .mockResolvedValue({ address: TX_ADDRESS, amount: '800000000', payload: 'te6cc' });
      const state = createSwapViewState();
      state.offerInput = '0.7';
      state.simulation = makeSimulation({
        offerAmount: 0.7,
        offerUnits: '700000000',
        forwardGasNano: '100000000',
      });
      const { ctx, sendTransaction } = makeSwapExecCtx({
        state,
        balances: makeBalances(1.3),
      });
      const res = await executeSwap(ctx);
      expect(res.ok).toBe(true);
      expect(sendTransaction).toHaveBeenCalledTimes(1);
    });
  });

  describe('MEDIUM #4 — MAX and preset amounts truncate downward', () => {
    it('formats 1.234567891 GRAM MAX as 0.734567891 without overshooting spendable balance', () => {
      jest.useFakeTimers();
      const dom = installFakeDom();
      try {
        const state = createSwapViewState();
        state.offerToken = 'GRAM';
        state.askToken = 'USDT';
        const { ctx } = makeSwapExecCtx({
          state,
          balances: makeBalances(1.234567891),
        });
        (ctx.state as { simulation: StonFiSwapSimulation | null }).simulation = null;
        const [page] = buildSwapPage(ctx);
        const maxButton = findFakeById(page, 'swap-preset-max');
        expect(maxButton).not.toBeNull();
        maxButton!.dispatch('click', {});
        expect(state.offerInput).toBe('0.734567891');
        expect(Number(state.offerInput)).toBeLessThanOrEqual(1.234567891 - 0.5);

        // 50% preset also floors downward instead of rounding up.
        state.simulation = null;
        const halfButton = findFakeById(page, 'swap-preset-50');
        expect(halfButton).not.toBeNull();
        halfButton!.dispatch('click', {});
        expect(Number(state.offerInput)).toBeLessThanOrEqual((1.234567891 - 0.5) / 2);
        expect(state.offerInput).toBe('0.367283945');

        // MAX also accounts for quote forwardGasNano when a quote is present.
        state.simulation = makeSimulation({ forwardGasNano: '185000000' });
        maxButton!.dispatch('click', {});
        expect(state.offerInput).toBe('0.549567891');
        expect(Number(state.offerInput)).toBeCloseTo(1.234567891 - 0.5 - 0.185, 9);
      } finally {
        jest.clearAllTimers();
        jest.useRealTimers();
        cleanupSwapPairDropdown();
        dom.restore();
      }
    });
  });

  describe('MEDIUM #5 — bounded price impact and swap_rate cross-check', () => {
    it('rejects malformed, extreme negative, or >=100% price_impact responses', async () => {
      for (const bad of ['1', '1.0', '-0.99', '-1.5', '1000', '-999', 'not-a-number', '0.5%']) {
        await expect(
          simulateStonFiSwap({
            offerToken: 'GRAM',
            askToken: 'USDT',
            offerAmount: 10,
            fetchImpl: makeFetch(makeSimulateBody({ price_impact: bad })),
          })
        ).rejects.toThrow(/price_impact/i);
      }
    });

    it('rejects wildly inconsistent swap_rate but accepts normal rounding', async () => {
      await expect(
        simulateStonFiSwap({
          offerToken: 'GRAM',
          askToken: 'USDT',
          offerAmount: 10,
          fetchImpl: makeFetch(makeSimulateBody({ swap_rate: '9.99' })),
        })
      ).rejects.toThrow(/swap_rate/i);

      const rounded = await simulateStonFiSwap({
        offerToken: 'GRAM',
        askToken: 'USDT',
        offerAmount: 10,
        fetchImpl: makeFetch(makeSimulateBody({ swap_rate: '0.7405' })),
      });
      expect(rounded.swapRate).toBe(0.7405);
    });

    it('accepts a realistic tiny negative price_impact and consistent swap_rate', async () => {
      const sim = await simulateStonFiSwap({
        offerToken: 'GRAM',
        askToken: 'USDT',
        offerAmount: 1,
        fetchImpl: makeFetch(
          makeSimulateBody({
            offer_units: '1000000000',
            ask_units: '676927',
            min_ask_units: '670157',
            swap_rate: '0.676927',
            price_impact: '-0.000000345',
            fee_units: '2040',
            gas_params: {
              forward_gas: '185000000',
              estimated_gas_consumption: '45000000',
            },
          })
        ),
      });
      expect(sim.offerAmount).toBe(1);
      expect(sim.askAmount).toBeCloseTo(0.676927, 9);
      expect(sim.swapRate).toBeCloseTo(0.676927, 9);
      expect(sim.priceImpactPct).toBeCloseTo(-0.0000345, 9);
      expect(sim.forwardGasNano).toBe('185000000');
    });

    it('warns clearly above 5% price impact while keeping moderate quotes usable', async () => {
      const state = createSwapViewState();
      state.offerInput = '10';
      state.offerToken = 'GRAM';
      state.askToken = 'USDT';
      state.slippagePct = 1;
      const { ctx } = makeSwapExecCtx({ state });
      jest
        .spyOn(stonfiClient, 'simulateStonFiSwap')
        .mockResolvedValue(makeSimulation({ priceImpactPct: 7, slippagePct: 1 }));
      scheduleSwapSimulation(ctx, 0);
      await flushAsync();
      expect(state.simulation).not.toBeNull();
      expect(state.simulationError).toBeNull();
      expect(state.quoteStatusNotice).toMatch(/price impact/i);
      expect(SWAP_PRICE_IMPACT_BLOCK_PCT).toBe(15);

      state.quoteStatusNotice = null;
      jest
        .spyOn(stonfiClient, 'simulateStonFiSwap')
        .mockResolvedValue(makeSimulation({ priceImpactPct: 1.2, slippagePct: 1 }));
      scheduleSwapSimulation(ctx, 0);
      await flushAsync();
      expect(state.simulationError).toBeNull();
      expect(state.quoteStatusNotice).toBeNull();
    });

    it('blocks executeSwap submission above 15% price impact before KYT/build/send', async () => {
      const buildSpy = jest.spyOn(stonfiClient, 'buildStonFiSwapTx');
      const state = createSwapViewState();
      state.offerInput = '10';
      state.simulation = makeSimulation({ priceImpactPct: 16 });
      const kyt = jest.fn(async () => ({ allowed: true, result: true }));
      const { ctx, sendTransaction } = makeSwapExecCtx({
        state,
        runKytScreenedAction: kyt as SwapViewContext['runKytScreenedAction'],
      });
      const res = await executeSwap(ctx);
      expect(res.ok).toBe(false);
      expect(res.blocked).toBe('simulation');
      expect(res.error).toMatch(/price impact/i);
      expect(kyt).not.toHaveBeenCalled();
      expect(buildSpy).not.toHaveBeenCalled();
      expect(sendTransaction).not.toHaveBeenCalled();
      expect(state.busy).toBe(false);
    });

    it('blocks executeSwap when price impact is non-finite or out of bounds', async () => {
      for (const impact of [Number.NaN, 100, -120]) {
        const buildSpy = jest.spyOn(stonfiClient, 'buildStonFiSwapTx');
        const state = createSwapViewState();
        state.simulation = makeSimulation({ priceImpactPct: impact });
        const { ctx, sendTransaction } = makeSwapExecCtx({ state });
        const res = await executeSwap(ctx);
        expect(res.ok).toBe(false);
        expect(res.blocked).toBe('simulation');
        expect(buildSpy).not.toHaveBeenCalled();
        expect(sendTransaction).not.toHaveBeenCalled();
        buildSpy.mockRestore();
      }
    });
  });
});
