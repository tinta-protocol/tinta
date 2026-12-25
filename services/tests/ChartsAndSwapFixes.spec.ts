import * as fs from 'fs';
import * as path from 'path';
import {
  computeMarketMetrics,
  DEMO_MARKETS,
  resolveOracleFreshness,
  type MarketTelemetry,
} from '../src/tma/src/apiClient';
import {
  clearLivePricesCache,
  fetchLivePairPriceHistory,
  type LiveMarketPricesSnapshot,
  type LivePriceHistoryResult,
} from '../src/tma/src/livePrices';
import {
  drawMiniSparkline,
  drawPoolChart,
  type PoolChartDrawOptions,
  type PoolChartPoint,
} from '../src/tma/src/poolChart';
import { drawMarketSparklines, type MarketsViewContext } from '../src/tma/src/app/marketsView';
import {
  buildSwapPage,
  createSwapViewState,
  maybeScheduleSwapQuote,
  redrawSwapChart,
  resetSwapHistoryCache,
  scheduleSwapSimulation,
  type SwapViewContext,
} from '../src/tma/src/app/swapView';
import {
  buildExchangeBottomCard,
  buildExchangeChartCard,
  createMarketDataHelpers,
  poolChartSourceText,
  priceSeriesForChart,
  redrawExchangeChart,
  type TradeViewContext,
} from '../src/tma/src/app/tradeView';
import {
  fetchTonApiMarketHistory,
  fetchTonApiMarketHistoryResult,
} from '../src/tma/src/app/onchainHistory';
import * as stonfiClient from '../src/tma/src/stonfiClient';

const TONAPI_CHART_PREFIX = 'https://tonapi.io/v2/rates/chart?';
const LLAMA_CHART_PREFIX = 'https://coins.llama.fi/chart/';
const TSTON_MASTER = 'EQC98_qAmNEptUtPc7W6xdHh_ZHrBUFpw5Ft_IzNU20QAJav';

function jsonResponse(body: unknown, init: { ok?: boolean; status?: number } = {}) {
  const ok = init.ok ?? true;
  return {
    ok,
    status: init.status ?? (ok ? 200 : 500),
    json: async () => body,
  };
}

function makeLiveHistory(
  timeframe: LivePriceHistoryResult['timeframe'],
  points: Array<[number, number]>,
  source = 'tonapi'
): LivePriceHistoryResult {
  return {
    timeframe,
    source,
    points: points.map(([timestampSec, price]) => ({ timestampSec, price })),
  };
}

function makeLiveSnapshot(
  ton: number,
  tston: number,
  usdt: number,
  fetchedAtSec: number
): LiveMarketPricesSnapshot {
  const entry = (symbol: string, priceUsd: number) => ({
    symbol,
    priceUsd,
    diff24hPct: null,
    diff7dPct: null,
    diff30dPct: null,
    sources: ['tonapi'],
    updatedAtSec: fetchedAtSec,
  });
  return {
    TON: entry('TON', ton),
    tsTON: entry('tsTON', tston),
    USDT: entry('USDT', usdt),
    tstonPerTon: tston / ton,
    sourcesUsed: ['tonapi'],
    fetchedAtSec,
  } as unknown as LiveMarketPricesSnapshot;
}

interface RecordingChartContext {
  ctx: CanvasRenderingContext2D;
  calls: {
    clearRect: Array<{ x: number; y: number; w: number; h: number }>;
    strokes: Array<{ path: Array<Record<string, number | string>> }>;
    fillRects: Array<{ x: number; y: number; w: number; h: number }>;
    fillTexts: string[];
    arcs: Array<{ x: number; y: number; r: number }>;
  };
}

function createRecordingChartContext(): RecordingChartContext {
  const calls: RecordingChartContext['calls'] = {
    clearRect: [],
    strokes: [],
    fillRects: [],
    fillTexts: [],
    arcs: [],
  };
  let currentPath: Array<Record<string, number | string>> = [];
  const gradient = { addColorStop: () => undefined };
  const ctx: Record<string, unknown> = {
    fillStyle: '',
    strokeStyle: '',
    lineWidth: 1,
    lineJoin: 'miter',
    lineCap: 'butt',
    font: '',
    textAlign: 'start',
    textBaseline: 'alphabetic',
    clearRect: (x: number, y: number, w: number, h: number) => {
      calls.clearRect.push({ x, y, w, h });
    },
    save: () => undefined,
    restore: () => undefined,
    setLineDash: () => undefined,
    beginPath: () => {
      currentPath = [];
    },
    closePath: () => undefined,
    moveTo: (x: number, y: number) => {
      currentPath.push({ type: 'move', x, y });
    },
    lineTo: (x: number, y: number) => {
      currentPath.push({ type: 'line', x, y });
    },
    quadraticCurveTo: (cx: number, cy: number, x: number, y: number) => {
      currentPath.push({ type: 'quad', cx, cy, x, y });
    },
    rect: (x: number, y: number, w: number, h: number) => {
      currentPath.push({ type: 'rect', x, y, w, h });
    },
    arc: (x: number, y: number, r: number) => {
      calls.arcs.push({ x, y, r });
      currentPath.push({ type: 'arc', x, y, r });
    },
    arcTo: () => undefined,
    roundRect: () => undefined,
    fill: () => undefined,
    stroke: () => {
      calls.strokes.push({ path: currentPath.slice() });
    },
    fillRect: (x: number, y: number, w: number, h: number) => {
      calls.fillRects.push({ x, y, w, h });
    },
    fillText: (text: unknown) => {
      calls.fillTexts.push(String(text));
    },
    measureText: (text: unknown) => ({ width: String(text).length * 6 }),
    createLinearGradient: () => gradient,
  };
  return { ctx: ctx as unknown as CanvasRenderingContext2D, calls };
}

function makePoolSeries(count: number): PoolChartPoint[] {
  return Array.from({ length: count }, (_, i) => ({
    timestampSec: 1_800_000_000 + i * 3_600,
    tvlUsd: 100 + i * 10,
    netFlowUsd: i === 0 ? 0 : 10,
    volumeUsd: 0,
    supplyAprPct: 4,
    borrowAprPct: 6,
    priceUsd: 5,
    utilizationPct: 70,
  }));
}

// ---------------------------------------------------------------------------
// Minimal DOM shim for view-level tests
// ---------------------------------------------------------------------------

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
  dataset: Record<string, string> = {};
  attributes = new Map<string, string>();
  children: Array<FakeNode | string> = [];
  parentNode: FakeNode | null = null;
  listeners = new Map<string, Array<(event: any) => void>>();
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
    return this.children.length > 0 ? (this.children[this.children.length - 1] as FakeNode) : null;
  }

  append(...nodes: Array<FakeNode | string>) {
    for (const node of nodes) this.appendChild(node);
  }

  appendChild(node: FakeNode | string) {
    if (node && typeof node === 'object') node.parentNode = this;
    this.children.push(node);
    return node;
  }

  removeChild(node: FakeNode | string) {
    const index = this.children.indexOf(node);
    if (index >= 0) this.children.splice(index, 1);
    return node;
  }

  replaceChildren(...nodes: Array<FakeNode | string>) {
    this.children = [];
    this.append(...nodes);
  }

  setAttribute(name: string, value: string) {
    this.attributes.set(name, String(value));
    if (name === 'id') this.id = String(value);
  }

  getAttribute(name: string): string | null {
    return this.attributes.get(name) ?? null;
  }

  addEventListener(type: string, listener: (event: any) => void) {
    const list = this.listeners.get(type) ?? [];
    list.push(listener);
    this.listeners.set(type, list);
  }

  removeEventListener() {
    return undefined;
  }

  dispatch(type: string, event: unknown) {
    for (const listener of this.listeners.get(type) ?? []) listener(event);
  }

  getBoundingClientRect() {
    return { x: 0, y: 0, left: 0, top: 0, right: 400, bottom: 220, width: 400, height: 220 };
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
  chartContext = createRecordingChartContext();
  constructor() {
    super('canvas');
  }
  getContext() {
    return this.chartContext.ctx;
  }
  setPointerCapture() {
    return undefined;
  }
  releasePointerCapture() {
    return undefined;
  }
}

interface FakeDom {
  elements: Map<string, FakeNode>;
  createElement(tag: string): FakeNode;
  restore(): void;
}

function installFakeDom(ids: Record<string, FakeNode> = {}): FakeDom {
  const elements = new Map<string, FakeNode>(Object.entries(ids));
  const previous = {
    document: (globalThis as any).document,
    window: (globalThis as any).window,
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
    getElementById: (id: string) => elements.get(id) ?? null,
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
    elements,
    createElement,
    restore() {
      for (const [key, value] of Object.entries(previous)) {
        if (value === undefined) delete (globalThis as any)[key];
        else (globalThis as any)[key] = value;
      }
    },
  };
}

function installSwapChartDom(): FakeDom {
  const dom = installFakeDom();
  const ids = [
    'swapChartCanvas',
    'swapChartWrap',
    'swapChartOverlay',
    'swapChartOverlayTitle',
    'swapChartOverlaySub',
    'swapChartPairLabel',
    'swapChartLiveRate',
    'swapChartSource',
  ];
  for (const id of ids) {
    const node = id === 'swapChartCanvas' ? new FakeCanvas() : new FakeNode('div');
    node.id = id;
    dom.elements.set(id, node);
  }
  return dom;
}

function collectText(node: unknown): string {
  if (node === null || node === undefined) return '';
  if (typeof node === 'string') return node;
  const n = node as FakeNode;
  let out = typeof n.textContent === 'string' ? n.textContent : '';
  for (const child of n.children ?? []) out += ` ${collectText(child)}`;
  return out;
}

function findById(node: unknown, id: string): FakeNode | null {
  if (!node || typeof node === 'string') return null;
  const n = node as FakeNode;
  if (n.id === id) return n;
  for (const child of n.children ?? []) {
    const found = findById(child, id);
    if (found) return found;
  }
  return null;
}

function makeSwapCtx(
  state: ReturnType<typeof createSwapViewState>,
  mode: 'mainnet' | 'testnet' | 'demo',
  fetchPriceHistory: jest.Mock
): SwapViewContext {
  return {
    state,
    lang: () => 'en',
    mode: () => mode,
    tr: (_ru: string, en: string) => en,
    livePrices: () => null,
    walletConnected: () => false,
    walletAddressRaw: () => null,
    walletMode: () => null,
    walletConnectedChain: () => null,
    walletSendTransaction: () => null,
    walletBalances: () => null,
    openWalletModal: () => undefined,
    refreshWalletBalances: async () => undefined,
    applyDemoSwap: () => ({ ok: true }),
    currentNetworkId: () => (mode === 'testnet' ? -3 : -239),
    showToast: () => undefined,
    rerender: () => undefined,
    fetchPriceHistory,
  } as unknown as SwapViewContext;
}

async function flushAsync(): Promise<void> {
  await Promise.resolve();
  await Promise.resolve();
  await new Promise((resolve) => setTimeout(resolve, 0));
}

// ---------------------------------------------------------------------------
// livePrices
// ---------------------------------------------------------------------------

describe('ChartsAndSwapFixes: livePrices', () => {
  afterEach(() => {
    clearLivePricesCache();
  });

  it('livePrices: stale 1y/90d tails fall back to TonAPI and keep best DeFiLlama series when TonAPI 429s', async () => {
    const cases = [
      { tf: '1y' as const, durationSec: 365 * 86_400, lagSec: 120 * 3_600 },
      { tf: '90d' as const, durationSec: 90 * 86_400, lagSec: 24 * 3_600 },
    ];
    for (const testCase of cases) {
      for (const tonApiFails of [false, true]) {
        clearLivePricesCache();
        const endSec = Math.floor(Date.now() / 1000);
        const llamaPrices = [
          { timestamp: endSec - testCase.durationSec, price: 5.0 },
          { timestamp: endSec - Math.floor(testCase.durationSec / 2), price: 5.1 },
          { timestamp: endSec - testCase.lagSec, price: 5.2 },
        ];
        const calls: string[] = [];
        let tonApiAttempts = 0;
        const fetchImpl = (async (input: unknown) => {
          const url = String(input);
          calls.push(url);
          if (url.startsWith(LLAMA_CHART_PREFIX)) {
            return jsonResponse({
              coins: { 'coingecko:the-open-network': { prices: llamaPrices } },
            });
          }
          if (url.startsWith(TONAPI_CHART_PREFIX)) {
            tonApiAttempts += 1;
            if (tonApiFails) return jsonResponse({}, { ok: false, status: 429 });
            return jsonResponse({
              points: [
                [endSec - 1_800, '5.8'],
                [endSec - 600, '5.9'],
                [endSec, '6.0'],
              ],
            });
          }
          throw new Error(`unexpected URL: ${url}`);
        }) as unknown as typeof fetch;

        const result = await fetchLivePairPriceHistory(0, testCase.tf, {
          fetchImpl,
          forceRefresh: true,
        });
        expect(result).not.toBeNull();
        if (tonApiFails) {
          expect(result!.source).toBe('defillama');
          expect(result!.points.map((p) => p.price)).toEqual([5.0, 5.1, 5.2]);
          expect(tonApiAttempts).toBe(2);
        } else {
          expect(result!.source).toBe('tonapi');
          expect(result!.points.map((p) => p.price)).toEqual([5.8, 5.9, 6.0]);
          expect(tonApiAttempts).toBe(1);
        }
        expect(calls.filter((u) => u.startsWith(LLAMA_CHART_PREFIX))).toHaveLength(1);
        expect(calls.some((u) => u.startsWith(TONAPI_CHART_PREFIX))).toBe(true);
      }
    }
  });

  it('livePrices: rejects a degenerate 1-point DeFiLlama intraday fallback instead of returning span 0', async () => {
    const endSec = Math.floor(Date.now() / 1000);
    const calls: string[] = [];
    const fetchImpl = (async (input: unknown) => {
      const url = String(input);
      calls.push(url);
      if (url.startsWith(TONAPI_CHART_PREFIX)) {
        return jsonResponse({}, { ok: false, status: 429 });
      }
      if (url.startsWith(LLAMA_CHART_PREFIX)) {
        return jsonResponse({
          coins: {
            'coingecko:the-open-network': {
              prices: [{ timestamp: endSec - 30, price: 5.5 }],
            },
          },
        });
      }
      throw new Error(`unexpected URL: ${url}`);
    }) as unknown as typeof fetch;

    const result = await fetchLivePairPriceHistory(0, '1h', {
      fetchImpl,
      forceRefresh: true,
    });
    expect(result).toBeNull();
    expect(calls.filter((u) => u.startsWith(TONAPI_CHART_PREFIX))).toHaveLength(2);
    expect(calls.filter((u) => u.startsWith(LLAMA_CHART_PREFIX))).toHaveLength(1);

    // A valid >=2-point fallback is still accepted.
    clearLivePricesCache();
    const goodFetch = (async (input: unknown) => {
      const url = String(input);
      if (url.startsWith(TONAPI_CHART_PREFIX)) {
        return jsonResponse({}, { ok: false, status: 429 });
      }
      if (url.startsWith(LLAMA_CHART_PREFIX)) {
        return jsonResponse({
          coins: {
            'coingecko:the-open-network': {
              prices: [
                { timestamp: endSec - 60, price: 5.5 },
                { timestamp: endSec - 10, price: 5.6 },
              ],
            },
          },
        });
      }
      throw new Error(`unexpected URL: ${url}`);
    }) as unknown as typeof fetch;
    const good = await fetchLivePairPriceHistory(0, '1h', {
      fetchImpl: goodFetch,
      forceRefresh: true,
    });
    expect(good).not.toBeNull();
    expect(good!.source).toBe('defillama');
    expect(good!.points.map((p) => p.price)).toEqual([5.5, 5.6]);
  });

  it('livePrices: market 2 rejects short-span DeFiLlama legs, retries TonAPI once, and keeps a valid fallback', async () => {
    // 4h: DeFiLlama legs span only 2h (< 3h required) -> TonAPI fallback.
    {
      clearLivePricesCache();
      const endSec = Math.floor(Date.now() / 1000);
      const tstonPrices = [
        { timestamp: endSec - 7_200, price: 5.4 },
        { timestamp: endSec - 3_600, price: 5.5 },
        { timestamp: endSec - 60, price: 5.6 },
      ];
      const tonPrices = [
        { timestamp: endSec - 7_200, price: 5.0 },
        { timestamp: endSec - 3_600, price: 5.0 },
        { timestamp: endSec - 60, price: 5.0 },
      ];
      const calls: string[] = [];
      const fetchImpl = (async (input: unknown) => {
        const url = String(input);
        calls.push(url);
        if (url.startsWith(LLAMA_CHART_PREFIX)) {
          if (url.includes(TSTON_MASTER)) {
            return jsonResponse({
              coins: { [`ton:${TSTON_MASTER}`]: { prices: tstonPrices } },
            });
          }
          if (url.includes('coingecko:the-open-network')) {
            return jsonResponse({
              coins: { 'coingecko:the-open-network': { prices: tonPrices } },
            });
          }
        }
        if (url.startsWith(TONAPI_CHART_PREFIX)) {
          if (url.includes('token=ton&')) {
            return jsonResponse({
              points: [
                [endSec - 3_600, '5.0'],
                [endSec - 1_800, '5.1'],
                [endSec, '5.2'],
              ],
            });
          }
          if (url.includes(`token=${TSTON_MASTER}`)) {
            return jsonResponse({
              points: [
                [endSec - 3_600, '5.5'],
                [endSec - 1_800, '5.6'],
                [endSec, '5.7'],
              ],
            });
          }
        }
        throw new Error(`unexpected URL: ${url}`);
      }) as unknown as typeof fetch;

      const result = await fetchLivePairPriceHistory(2, '4h', {
        fetchImpl,
        forceRefresh: true,
      });
      expect(result).not.toBeNull();
      expect(result!.source).toBe('tonapi');
      expect(result!.points).toHaveLength(3);
      expect(calls.filter((u) => u.startsWith(LLAMA_CHART_PREFIX))).toHaveLength(2);
      expect(calls.filter((u) => u.startsWith(TONAPI_CHART_PREFIX))).toHaveLength(2);
    }

    // 4h: TonAPI 429s on both legs -> fall back to the best >=2-point DeFiLlama ratio.
    {
      clearLivePricesCache();
      const endSec = Math.floor(Date.now() / 1000);
      const tstonPrices = [
        { timestamp: endSec - 7_200, price: 5.4 },
        { timestamp: endSec - 3_600, price: 5.5 },
        { timestamp: endSec - 60, price: 5.6 },
      ];
      const tonPrices = [
        { timestamp: endSec - 7_200, price: 5.0 },
        { timestamp: endSec - 3_600, price: 5.0 },
        { timestamp: endSec - 60, price: 5.0 },
      ];
      const calls: string[] = [];
      const fetchImpl = (async (input: unknown) => {
        const url = String(input);
        calls.push(url);
        if (url.startsWith(LLAMA_CHART_PREFIX)) {
          if (url.includes(TSTON_MASTER)) {
            return jsonResponse({
              coins: { [`ton:${TSTON_MASTER}`]: { prices: tstonPrices } },
            });
          }
          if (url.includes('coingecko:the-open-network')) {
            return jsonResponse({
              coins: { 'coingecko:the-open-network': { prices: tonPrices } },
            });
          }
        }
        if (url.startsWith(TONAPI_CHART_PREFIX)) {
          return jsonResponse({}, { ok: false, status: 429 });
        }
        throw new Error(`unexpected URL: ${url}`);
      }) as unknown as typeof fetch;

      const result = await fetchLivePairPriceHistory(2, '4h', {
        fetchImpl,
        forceRefresh: true,
      });
      expect(result).not.toBeNull();
      expect(result!.source).toBe('defillama');
      expect(result!.points).toHaveLength(3);
      expect(result!.points[0]!.price).toBeCloseTo(5.4 / 5.0, 9);
      expect(calls.filter((u) => u.startsWith(LLAMA_CHART_PREFIX))).toHaveLength(2);
      // 2 legs x 2 attempts (initial + one retry).
      expect(calls.filter((u) => u.startsWith(TONAPI_CHART_PREFIX))).toHaveLength(4);
    }

    // 1y: DeFiLlama legs only span 1h -> TonAPI retry once per leg on 429.
    {
      clearLivePricesCache();
      const endSec = Math.floor(Date.now() / 1000);
      const tstonPrices = [
        { timestamp: endSec - 3_600, price: 5.4 },
        { timestamp: endSec - 1_800, price: 5.5 },
        { timestamp: endSec - 60, price: 5.6 },
      ];
      const tonPrices = [
        { timestamp: endSec - 3_600, price: 5.0 },
        { timestamp: endSec - 1_800, price: 5.0 },
        { timestamp: endSec - 60, price: 5.0 },
      ];
      const attempts = new Map<string, number>();
      const calls: string[] = [];
      const fetchImpl = (async (input: unknown) => {
        const url = String(input);
        calls.push(url);
        if (url.startsWith(LLAMA_CHART_PREFIX)) {
          if (url.includes(TSTON_MASTER)) {
            return jsonResponse({
              coins: { [`ton:${TSTON_MASTER}`]: { prices: tstonPrices } },
            });
          }
          if (url.includes('coingecko:the-open-network')) {
            return jsonResponse({
              coins: { 'coingecko:the-open-network': { prices: tonPrices } },
            });
          }
        }
        if (url.startsWith(TONAPI_CHART_PREFIX)) {
          const key = url.includes('token=ton&') ? 'ton' : 'tston';
          const attempt = (attempts.get(key) ?? 0) + 1;
          attempts.set(key, attempt);
          if (attempt === 1) return jsonResponse({}, { ok: false, status: 429 });
          if (key === 'ton') {
            return jsonResponse({
              points: [
                [endSec - 3_600, '5.0'],
                [endSec - 1_800, '5.1'],
                [endSec, '5.2'],
              ],
            });
          }
          return jsonResponse({
            points: [
              [endSec - 3_600, '5.5'],
              [endSec - 1_800, '5.6'],
              [endSec, '5.7'],
            ],
          });
        }
        throw new Error(`unexpected URL: ${url}`);
      }) as unknown as typeof fetch;

      const result = await fetchLivePairPriceHistory(2, '1y', {
        fetchImpl,
        forceRefresh: true,
      });
      expect(result).not.toBeNull();
      expect(result!.source).toBe('tonapi');
      expect(result!.points).toHaveLength(3);
      expect(calls.filter((u) => u.startsWith(LLAMA_CHART_PREFIX))).toHaveLength(2);
      expect(calls.filter((u) => u.startsWith(TONAPI_CHART_PREFIX))).toHaveLength(4);
    }
  });

  it('livePrices: market 2 ratio linearly interpolates the denominator between bracketing points', async () => {
    clearLivePricesCache();
    const endSec = Math.floor(Date.now() / 1000);
    const tA = endSec - 14_000;
    const tB = endSec - 7_000;
    const tC = endSec - 100;
    const d1 = endSec - 14_050;
    const d2 = endSec - 6_010;
    const d3 = endSec - 5_920;
    const d4 = endSec - 200;
    const tstonPrices = [
      { timestamp: tA, price: 5.4 },
      { timestamp: tB, price: 5.5 },
      { timestamp: tC, price: 5.6 },
    ];
    const tonPrices = [
      { timestamp: d1, price: 4.8 },
      { timestamp: d2, price: 5.0 },
      { timestamp: d3, price: 5.02 },
      { timestamp: d4, price: 5.1 },
    ];
    const calls: string[] = [];
    const fetchImpl = (async (input: unknown) => {
      const url = String(input);
      calls.push(url);
      if (url.startsWith(LLAMA_CHART_PREFIX)) {
        if (url.includes(TSTON_MASTER)) {
          return jsonResponse({
            coins: { [`ton:${TSTON_MASTER}`]: { prices: tstonPrices } },
          });
        }
        if (url.includes('coingecko:the-open-network')) {
          return jsonResponse({
            coins: { 'coingecko:the-open-network': { prices: tonPrices } },
          });
        }
      }
      throw new Error(`unexpected URL: ${url}`);
    }) as unknown as typeof fetch;

    const result = await fetchLivePairPriceHistory(2, '4h', {
      fetchImpl,
      forceRefresh: true,
    });
    expect(result).not.toBeNull();
    expect(result!.source).toBe('defillama');
    expect(result!.points.map((p) => p.timestampSec)).toEqual([tA, tB, tC]);
    const expectedA = 5.4 / (4.8 + ((tA - d1) / (d2 - d1)) * (5.0 - 4.8));
    const expectedB = 5.5 / (4.8 + ((tB - d1) / (d2 - d1)) * (5.0 - 4.8));
    const expectedC = 5.6 / 5.1;
    expect(result!.points[0]!.price).toBeCloseTo(expectedA, 9);
    expect(result!.points[1]!.price).toBeCloseTo(expectedB, 9);
    expect(result!.points[2]!.price).toBeCloseTo(expectedC, 9);
    // Nearest-neighbor matching would have produced 5.5 / 5.0 = 1.1 at tB.
    expect(Math.abs(result!.points[1]!.price - 5.5 / 5.0)).toBeGreaterThan(0.004);
    expect(calls).toHaveLength(2);
    expect(calls.every((u) => u.startsWith(LLAMA_CHART_PREFIX))).toBe(true);
  });
});

// ---------------------------------------------------------------------------
// poolChart
// ---------------------------------------------------------------------------

describe('ChartsAndSwapFixes: poolChart', () => {
  function baseOptions(series: PoolChartPoint[]): PoolChartDrawOptions {
    return {
      width: 360,
      height: 200,
      series,
      metric: 'tvl',
      timeframe: '1h',
      lang: 'en',
      lineStyle: 'line',
      showVolume: false,
      showGrid: false,
      showLastLine: false,
    };
  }

  it('poolChart: zoomed visible-period net flow excludes the prior off-screen bucket (40 not 50)', () => {
    const series = makePoolSeries(8);
    const rec = createRecordingChartContext();
    const result = drawPoolChart(rec.ctx, {
      ...baseOptions(series),
      viewStart: 3,
      viewEnd: 7,
    });
    expect(result.periodNetFlowUsd).toBe(40);
    expect(result.minVal).toBe(130);
    expect(result.maxVal).toBe(170);
  });

  it('poolChart: handles 0, 1, 2 points, flat lines, NaN/Infinity and huge spikes without non-finite geometry', () => {
    const zero = drawPoolChart(createRecordingChartContext().ctx, baseOptions([]));
    expect(zero.periodNetFlowUsd).toBe(0);
    expect(zero.changePct).toBe(0);
    expect(zero.latest).toBeNull();
    expect(zero.hovered).toBeNull();

    const oneInput = makePoolSeries(1);
    const oneRec = createRecordingChartContext();
    const one = drawPoolChart(oneRec.ctx, baseOptions(oneInput));
    expect(one.latest).toBe(oneInput[0]);
    expect(one.periodNetFlowUsd).toBe(0);
    expect(one.changePct).toBe(0);
    expect(Number.isFinite(one.minVal)).toBe(true);
    expect(Number.isFinite(one.maxVal)).toBe(true);

    const twoInput = makePoolSeries(2);
    const two = drawPoolChart(createRecordingChartContext().ctx, {
      ...baseOptions(twoInput),
      viewStart: 0,
      viewEnd: 1,
    });
    expect(two.periodNetFlowUsd).toBe(10);
    expect(two.changePct).toBeCloseTo(10, 9);
    expect(two.latest).toBe(twoInput[1]);

    const flat = Array.from({ length: 4 }, (_, i) => ({
      ...makePoolSeries(1)[0]!,
      timestampSec: 1_800_000_000 + i * 3_600,
      tvlUsd: 1_000,
      netFlowUsd: 0,
    }));
    const flatRec = createRecordingChartContext();
    const flatResult = drawPoolChart(flatRec.ctx, baseOptions(flat));
    expect(flatResult.changePct).toBe(0);
    expect(flatResult.minVal).toBe(1_000);
    expect(flatResult.maxVal).toBe(1_000);
    expect(flatResult.periodNetFlowUsd).toBe(0);
    const flatText = flatRec.calls.fillTexts.join(' ');
    expect(flatText).not.toMatch(/NaN|Infinity/);
    for (const stroke of flatRec.calls.strokes) {
      for (const entry of stroke.path) {
        for (const value of Object.values(entry)) {
          if (typeof value === 'number') expect(Number.isFinite(value)).toBe(true);
        }
      }
    }

    const dirty = [
      {
        timestampSec: Number.NaN,
        tvlUsd: Number.NaN,
        netFlowUsd: Number.POSITIVE_INFINITY,
        volumeUsd: Number.NaN,
        supplyAprPct: Number.NaN,
        borrowAprPct: Number.NEGATIVE_INFINITY,
        priceUsd: Number.NaN,
        utilizationPct: Number.NaN,
      },
      {
        timestampSec: Number.POSITIVE_INFINITY,
        tvlUsd: Number.POSITIVE_INFINITY,
        netFlowUsd: Number.NaN,
        volumeUsd: Number.POSITIVE_INFINITY,
        supplyAprPct: Number.POSITIVE_INFINITY,
        borrowAprPct: Number.NaN,
        priceUsd: Number.POSITIVE_INFINITY,
        utilizationPct: Number.NaN,
      },
      ...makePoolSeries(3),
    ];
    const dirtyRec = createRecordingChartContext();
    const dirtyResult = drawPoolChart(dirtyRec.ctx, baseOptions(dirty));
    expect(Number.isFinite(dirtyResult.periodNetFlowUsd)).toBe(true);
    expect(Number.isFinite(dirtyResult.changePct)).toBe(true);
    expect(Number.isFinite(dirtyResult.minVal)).toBe(true);
    expect(Number.isFinite(dirtyResult.maxVal)).toBe(true);
    expect(dirtyRec.calls.fillTexts.join(' ')).not.toMatch(/NaN|Infinity/);
    for (const stroke of dirtyRec.calls.strokes) {
      for (const entry of stroke.path) {
        for (const value of Object.values(entry)) {
          if (typeof value === 'number') expect(Number.isFinite(value)).toBe(true);
        }
      }
    }

    const spike = makePoolSeries(5).map((point, i) => ({
      ...point,
      tvlUsd: i === 2 ? 1e12 : 1_000 + i,
      netFlowUsd: i === 2 ? 1e12 - 1_000 : 1,
    }));
    const spikeRec = createRecordingChartContext();
    const spikeResult = drawPoolChart(spikeRec.ctx, baseOptions(spike));
    expect(Number.isFinite(spikeResult.periodNetFlowUsd)).toBe(true);
    expect(Number.isFinite(spikeResult.changePct)).toBe(true);
    expect(spikeResult.maxVal).toBe(1e12);
    expect(spikeRec.calls.fillTexts.join(' ')).not.toMatch(/NaN|Infinity/);
    for (const stroke of spikeRec.calls.strokes) {
      for (const entry of stroke.path) {
        for (const value of Object.values(entry)) {
          if (typeof value === 'number') expect(Number.isFinite(value)).toBe(true);
        }
      }
    }
  });
});

// ---------------------------------------------------------------------------
// swapView
// ---------------------------------------------------------------------------

describe('ChartsAndSwapFixes: swapView', () => {
  afterEach(() => {
    resetSwapHistoryCache();
    jest.restoreAllMocks();
  });

  it('swapView: Demo mode never calls fetchPriceHistory', async () => {
    const dom = installSwapChartDom();
    try {
      const state = createSwapViewState();
      const fetchMock = jest.fn();
      const ctx = makeSwapCtx(state, 'demo', fetchMock);
      redrawSwapChart(ctx);
      await flushAsync();
      expect(fetchMock).not.toHaveBeenCalled();
      expect(dom.elements.get('swapChartOverlay')!.hidden).toBe(false);
      expect(dom.elements.get('swapChartOverlayTitle')!.textContent).toBe('Demo mode');
      expect(dom.elements.get('swapChartOverlaySub')!.textContent).toContain('Synthetic model');
    } finally {
      dom.restore();
    }
  });

  it('swapView: in-flight history responses are discarded across reset and mode switches', async () => {
    const dom = installSwapChartDom();
    try {
      let mode: 'mainnet' | 'testnet' | 'demo' = 'mainnet';
      const state = createSwapViewState();
      let resolveFirst!: (value: LivePriceHistoryResult | null) => void;
      const firstPending = new Promise<LivePriceHistoryResult | null>((resolve) => {
        resolveFirst = resolve;
      });
      let resolveSecond!: (value: LivePriceHistoryResult | null) => void;
      const secondPending = new Promise<LivePriceHistoryResult | null>((resolve) => {
        resolveSecond = resolve;
      });
      const fetchMock = jest
        .fn()
        .mockReturnValueOnce(firstPending)
        .mockReturnValueOnce(secondPending);
      const ctx = makeSwapCtx(state, mode, fetchMock);
      (ctx as any).mode = () => mode;

      // Phase A: resetSwapHistoryCache invalidates the in-flight generation.
      redrawSwapChart(ctx);
      expect(fetchMock).toHaveBeenCalledTimes(1);
      resetSwapHistoryCache();
      resolveFirst(makeLiveHistory('7d', [[1_800_000_000, 5], [1_800_003_600, 5.1]]));
      await flushAsync();
      redrawSwapChart(ctx);
      expect(fetchMock).toHaveBeenCalledTimes(2);
      expect(dom.elements.get('swapChartOverlayTitle')!.textContent).toContain('Loading history');
      resolveSecond(makeLiveHistory('7d', [[1_800_000_000, 6], [1_800_003_600, 6.1]]));
      await flushAsync();
      expect(dom.elements.get('swapChartOverlay')!.hidden).toBe(true);
      // Cached valid result keeps the TTL window intact.
      redrawSwapChart(ctx);
      expect(fetchMock).toHaveBeenCalledTimes(2);

      // Phase B: a mode switch discards a response even without a cache reset.
      resetSwapHistoryCache();
      let resolveThird!: (value: LivePriceHistoryResult | null) => void;
      const thirdPending = new Promise<LivePriceHistoryResult | null>((resolve) => {
        resolveThird = resolve;
      });
      const fourthPending = new Promise<LivePriceHistoryResult | null>(() => undefined);
      fetchMock.mockReturnValueOnce(thirdPending).mockReturnValueOnce(fourthPending);
      mode = 'mainnet';
      redrawSwapChart(ctx);
      expect(fetchMock).toHaveBeenCalledTimes(3);
      mode = 'testnet';
      resolveThird(makeLiveHistory('7d', [[1_800_000_000, 7], [1_800_003_600, 7.1]]));
      await flushAsync();
      mode = 'mainnet';
      redrawSwapChart(ctx);
      expect(fetchMock).toHaveBeenCalledTimes(4);
    } finally {
      dom.restore();
    }
  });

  it('swapView: failed history fetch with no cache shows unavailable and retries after short cooldown', async () => {
    const dom = installSwapChartDom();
    const nowSpy = jest.spyOn(Date, 'now');
    let nowMs = 1_800_000_000_000;
    nowSpy.mockImplementation(() => nowMs);
    try {
      resetSwapHistoryCache();
      const state = createSwapViewState();
      const fetchMock = jest.fn().mockRejectedValueOnce(new Error('upstream down'));
      const ctx = makeSwapCtx(state, 'mainnet', fetchMock);
      redrawSwapChart(ctx);
      await flushAsync();
      expect(fetchMock).toHaveBeenCalledTimes(1);
      expect(dom.elements.get('swapChartOverlay')!.hidden).toBe(false);
      expect(dom.elements.get('swapChartOverlayTitle')!.textContent).toBe(
        'Price history unavailable'
      );
      expect(dom.elements.get('swapChartOverlayTitle')!.textContent).not.toBe(
        'No price history'
      );

      // Within the short retry cooldown no new request is fired.
      redrawSwapChart(ctx);
      expect(fetchMock).toHaveBeenCalledTimes(1);
      expect(dom.elements.get('swapChartOverlayTitle')!.textContent).toBe(
        'Price history unavailable'
      );

      // After the 10s cooldown (well before a 60s success TTL) it retries.
      nowMs += 10_000;
      const valid = makeLiveHistory('7d', [
        [1_800_000_000, 5],
        [1_800_003_600, 5.1],
      ]);
      fetchMock.mockResolvedValueOnce(valid);
      redrawSwapChart(ctx);
      expect(fetchMock).toHaveBeenCalledTimes(2);
      await flushAsync();
      expect(dom.elements.get('swapChartOverlay')!.hidden).toBe(true);

      // Refresh failure preserves the prior valid cache.
      nowMs += 61_000;
      fetchMock.mockRejectedValueOnce(new Error('refresh down'));
      redrawSwapChart(ctx);
      expect(fetchMock).toHaveBeenCalledTimes(3);
      await flushAsync();
      expect(dom.elements.get('swapChartOverlay')!.hidden).toBe(true);
      redrawSwapChart(ctx);
      expect(fetchMock).toHaveBeenCalledTimes(3);
      expect(dom.elements.get('swapChartOverlay')!.hidden).toBe(true);

      // A resolved empty history is still distinguished from a fetch failure.
      const state2 = createSwapViewState();
      state2.offerToken = 'tsTON';
      state2.askToken = 'USDT';
      const fetchMock2 = jest.fn().mockResolvedValueOnce(null);
      const ctx2 = makeSwapCtx(state2, 'mainnet', fetchMock2);
      redrawSwapChart(ctx2);
      await flushAsync();
      expect(fetchMock2).toHaveBeenCalledTimes(1);
      expect(dom.elements.get('swapChartOverlayTitle')!.textContent).toBe('No price history');
    } finally {
      nowSpy.mockRestore();
      dom.restore();
    }
  });

  it('swapView: Testnet suppresses STON.fi simulate calls and keeps the Mainnet-only banner and disabled CTA', async () => {
    const dom = installFakeDom();
    const simulateSpy = jest
      .spyOn(stonfiClient, 'simulateStonFiSwap')
      .mockRejectedValue(new Error('Testnet must not call STON.fi simulate'));
    const originalFetch = globalThis.fetch;
    const fetchSpy = jest.fn(async () => {
      throw new Error('Testnet must not call fetch');
    });
    (globalThis as unknown as { fetch: typeof fetch }).fetch = fetchSpy as unknown as typeof fetch;
    try {
      const state = createSwapViewState();
      state.offerInput = '10';
      state.offerToken = 'GRAM';
      state.askToken = 'USDT';
      const fetchPriceHistory = jest.fn(async () => null);
      const ctx = makeSwapCtx(state, 'testnet', fetchPriceHistory);
      scheduleSwapSimulation(ctx, 0);
      maybeScheduleSwapQuote(ctx);
      await new Promise((resolve) => setTimeout(resolve, 20));
      expect(simulateSpy).not.toHaveBeenCalled();
      expect(fetchSpy).not.toHaveBeenCalled();
      expect(state.simulation).toBeNull();
      expect(state.simulationError).toBeNull();
      expect(state.simulationLoading).toBe(false);

      // Preset simulation state is suppressed from the Testnet DOM.
      state.simulation = {
        offerToken: 'GRAM',
        askToken: 'USDT',
        offerAmount: 10,
        askAmount: 50,
      } as never;
      const [page] = buildSwapPage(ctx);
      const cta = findById(page, 'swapPrimaryCta');
      expect(cta).not.toBeNull();
      expect(cta!.disabled).toBe(true);
      const notice = findById(page, 'swapTestnetNotice');
      expect(notice).not.toBeNull();
      expect(collectText(notice)).toContain('STON.fi swaps operate on Mainnet only');
      const details = findById(page, 'swapQuoteDetails');
      expect(details!.hidden).toBe(true);
      expect(findById(page, 'swapAskAmount')!.textContent).toBe('—');
      expect(findById(page, 'swapQuoteStatus')!.hidden).toBe(true);
    } finally {
      (globalThis as unknown as { fetch: typeof fetch }).fetch = originalFetch;
      dom.restore();
    }
  });
});

// ---------------------------------------------------------------------------
// Oracle freshness & chart source label
// ---------------------------------------------------------------------------

describe('ChartsAndSwapFixes: oracle freshness and chart labels', () => {
  it('apiClient: keeps strict 60s/120s thresholds on Mainnet and calm thresholds on Testnet', () => {
    const base = DEMO_MARKETS[0]!;
    expect(computeMarketMetrics({ ...base, oracleAgeSec: 60 }).freshness).toBe('fresh');
    expect(computeMarketMetrics({ ...base, oracleAgeSec: 61 }).freshness).toBe('aging');
    expect(computeMarketMetrics({ ...base, oracleAgeSec: 120 }).freshness).toBe('aging');
    expect(computeMarketMetrics({ ...base, oracleAgeSec: 121 }).freshness).toBe('stale');

    expect(
      computeMarketMetrics({ ...base, oracleAgeSec: 121 }, { mode: 'testnet' }).freshness
    ).toBe('fresh');
    expect(
      computeMarketMetrics({ ...base, oracleAgeSec: 125 }, { mode: 'testnet' }).freshness
    ).toBe('fresh');
    expect(
      computeMarketMetrics({ ...base, oracleAgeSec: 301 }, { mode: 'testnet' }).freshness
    ).toBe('aging');
    expect(
      computeMarketMetrics({ ...base, oracleAgeSec: 901 }, { mode: 'testnet' }).freshness
    ).toBe('stale');
    // networkId -3 or direct mode option both select Testnet behavior.
    expect(
      computeMarketMetrics({ ...base, oracleAgeSec: 125, networkId: -3 }).freshness
    ).toBe('fresh');
    expect(resolveOracleFreshness(125, 'testnet')).toBe('fresh');
    expect(resolveOracleFreshness(125, 'mainnet')).toBe('stale');

    // Trade market helpers propagate the active UI mode into metrics.
    const snapshot = makeLiveSnapshot(5, 5.4, 1, 1_800_000_000);
    const helperState = {
      marketsResp: { markets: [{ ...base, oracleAgeSec: 125 }] },
      livePrices: snapshot,
      mode: 'testnet' as const,
      selectedMarketId: 0,
      account: null,
      poolAddressInput: '',
      registry: null,
    };
    const helpers = createMarketDataHelpers(helperState);
    expect(helpers.currentMetrics({ ...base, oracleAgeSec: 125 }).freshness).toBe('fresh');
  });

  it('tradeView: separates on-chain oracle epoch price/age from live spot and calms Testnet label', () => {
    const dom = installFakeDom();
    try {
      const market = { ...DEMO_MARKETS[0]!, oracleAgeSec: 125 };
      const snapshot = makeLiveSnapshot(5.6, 5.7, 1, 1_800_000_000);
      const helpers = createMarketDataHelpers({
        marketsResp: { markets: [market] },
        livePrices: snapshot,
        mode: 'testnet',
        selectedMarketId: 0,
        account: null,
        poolAddressInput: '',
        registry: null,
      });
      const makeCtx = (mode: 'mainnet' | 'testnet', healthEpoch?: string): TradeViewContext =>
        ({
          state: {
            mode,
            lang: 'en',
            tradeBottomTab: 'liquidity',
            livePrices: snapshot,
            health: healthEpoch ? { epochId: healthEpoch } : null,
          },
          tr: (_ru: string, en: string) => en,
          t: (key: string) => key,
          currentMetrics: (m: any) => helpers.currentMetrics(m),
          resolveActivePositionRecord: () => null,
          resolveSelectedPoolAddress: () => null,
        }) as unknown as TradeViewContext;

      const testnetText = collectText(buildExchangeBottomCard(makeCtx('testnet', '1042'), market));
      expect(testnetText).toContain('Oracle epoch price');
      expect(testnetText).toContain('Live spot price (off-chain)');
      expect(testnetText).toContain('SYNCED');
      expect(testnetText).toContain('Epoch #1042');
      expect(testnetText).toContain('2m ago');
      expect(testnetText).toContain('$5.0000');
      expect(testnetText).toContain('$5.6000');
      expect(testnetText).not.toContain('STALE');
      expect(testnetText).not.toContain('Oracle price & freshness');

      const mainnetText = collectText(buildExchangeBottomCard(makeCtx('mainnet', '1042'), market));
      expect(mainnetText).toContain('Oracle epoch price');
      expect(mainnetText).toContain('STALE');
      expect(mainnetText).not.toContain('SYNCED');
    } finally {
      dom.restore();
    }
  });

  it('tradeView: labels a lagging provider tail honestly when bridging to live price', () => {
    const market = { ...DEMO_MARKETS[0]! };
    const fetchedAt = Math.floor(Date.UTC(2026, 11, 25, 12, 0, 0) / 1000);
    const providerEnd = Math.floor(Date.UTC(2026, 11, 20, 12, 0, 0) / 1000);
    const history: LivePriceHistoryResult = {
      timeframe: '1y',
      source: 'defillama',
      points: [{ timestampSec: providerEnd, price: 5.0 }],
    };
    const snapshot = makeLiveSnapshot(5.5, 6.0, 1, fetchedAt);
    const ctx = {
      state: {
        mode: 'mainnet',
        lang: 'en',
        chartMetric: 'price',
        chartTimeframe: '1y',
        livePrices: snapshot,
        livePriceHistory: { '0:1y': history },
      },
      tr: (_ru: string, en: string) => en,
      currentMetrics: (m: any) => computeMarketMetrics(m),
    } as unknown as TradeViewContext;

    expect(poolChartSourceText(ctx, market)).toBe('DeFiLlama (ends Dec 20) + live');
    const series = priceSeriesForChart(ctx, market, history);
    expect(series).toHaveLength(2);
    expect(series[0]!.timestampSec).toBe(providerEnd);
    expect(series[1]!.timestampSec).toBe(fetchedAt);
    expect(series[1]!.priceUsd).toBeCloseTo(5.5, 9);

    // A small <=12h tail lag stays unannotated.
    const closeFetchedAt = providerEnd + 3_600;
    const closeSnapshot = makeLiveSnapshot(5.5, 6.0, 1, closeFetchedAt);
    const closeCtx = {
      ...ctx,
      state: {
        ...(ctx.state as any),
        livePrices: closeSnapshot,
        livePriceHistory: { '0:1y': history },
      },
    } as unknown as TradeViewContext;
    expect(poolChartSourceText(closeCtx, market)).toBe('DeFiLlama');
  });

  it('app.css: pool chart canvas opts into vertical page scrolling with touch-action: pan-y', () => {
    const css = fs.readFileSync(
      path.resolve(__dirname, '../src/tma/src/app.css'),
      'utf8'
    );
    expect(css).toMatch(/\.pool-chart-canvas\s*\{[^}]*touch-action:\s*pan-y\s*;/);
  });
});

// ---------------------------------------------------------------------------
// onchainHistory
// ---------------------------------------------------------------------------

const ONCHAIN_MARKET = {
  colSymbol: 'GRAM',
  loanSymbol: 'USDT',
  colJettonMaster: `0:${'a'.repeat(64)}`,
  loanJettonMaster: `0:${'b'.repeat(64)}`,
};

function onchainOracleEvent(index: number, timestamp: number): Record<string, unknown> {
  return {
    event_id: `${index.toString(16).padStart(8, '0')}${'1'.repeat(56)}`,
    timestamp,
    actions: [
      {
        type: 'SmartContractExec',
        status: 'ok',
        SmartContractExec: { operation: '0xae300006' },
        base_transactions: [`${index.toString(16).padStart(8, '0')}${'f'.repeat(56)}`],
      },
    ],
  };
}

function onchainSupplyEvent(index: number, timestamp: number): Record<string, unknown> {
  return {
    event_id: `${index.toString(16).padStart(8, '0')}${'2'.repeat(56)}`,
    timestamp,
    actions: [
      {
        type: 'SmartContractExec',
        status: 'ok',
        SmartContractExec: { operation: '0xae200001' },
        base_transactions: [`${index.toString(16).padStart(8, '0')}${'e'.repeat(56)}`],
      },
      {
        type: 'JettonMint',
        status: 'ok',
        JettonMint: {
          amount: '200000000',
          jetton: {
            address: ONCHAIN_MARKET.loanJettonMaster,
            decimals: 9,
            symbol: 'UKN',
          },
        },
      },
    ],
  };
}

function httpJson(body: unknown, status = 200, headers: Record<string, string> = {}): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'content-type': 'application/json', ...headers },
  });
}

describe('ChartsAndSwapFixes: onchainHistory', () => {
  it('paginates across a realistic 50-event page using next_from/before_lt cursor', async () => {
    const page1 = Array.from({ length: 50 }, (_, i) =>
      onchainOracleEvent(i + 1, 1_800_000_000 - i * 60)
    );
    const page2 = [
      onchainOracleEvent(51, 1_799_997_000),
      onchainSupplyEvent(52, 1_799_996_940),
      onchainSupplyEvent(53, 1_799_996_880),
    ];
    const calls: string[] = [];
    const fetchImpl = (async (input: unknown) => {
      const url = new URL(String(input));
      calls.push(url.toString());
      const cursor = url.searchParams.get('before_lt') ?? '';
      expect(url.searchParams.get('limit')).toBe('50');
      if (!cursor) {
        return httpJson({ events: page1, next_from: 987654321 });
      }
      if (cursor === '987654321') {
        return httpJson({ events: page2, next_from: 0 });
      }
      return httpJson({ events: [], next_from: 0 });
    }) as unknown as typeof fetch;

    const result = await fetchTonApiMarketHistoryResult({
      network: 'testnet',
      poolAddress: `0:${'c'.repeat(64)}`,
      market: ONCHAIN_MARKET,
      limit: 12,
      fetchImpl,
    });
    expect(result).not.toBeNull();
    expect(result!.entries).toHaveLength(2);
    expect(result!.entries.map((e) => e.actionLabel)).toEqual(['Supply', 'Supply']);
    expect(result!.entries[0]!.amountText).toBe('0.2 USDT');
    expect(result!.rawEventCount).toBe(53);
    expect(result!.pagesFetched).toBe(2);
    expect(calls).toHaveLength(2);
    expect(calls[0]).toContain('testnet.tonapi.io');
    expect(calls[0]).toContain('limit=50');
    expect(calls[0]).not.toContain('before_lt=');
    expect(calls[1]).toContain('before_lt=987654321');
    expect(calls[1]).toContain('limit=50');
  });

  it('handles real HTTP 429 and 503 failures cleanly and preserves partial pages', async () => {
    const poolAddress = `0:${'d'.repeat(64)}`;

    // 429 on the first page -> null (no throw, no cached empty rows).
    let rateLimitedCalls = 0;
    const rateLimitedFetch = (async () => {
      rateLimitedCalls += 1;
      return httpJson({ error: 'rate_limited' }, 429, { 'retry-after': '30' });
    }) as unknown as typeof fetch;
    await expect(
      fetchTonApiMarketHistory({
        network: 'mainnet',
        poolAddress,
        market: ONCHAIN_MARKET,
        fetchImpl: rateLimitedFetch,
      })
    ).resolves.toBeNull();
    expect(rateLimitedCalls).toBe(1);

    // 503 on the first page -> null result (not an error throw).
    let unavailableCalls = 0;
    const unavailableFetch = (async () => {
      unavailableCalls += 1;
      return httpJson({ error: 'unavailable' }, 503);
    }) as unknown as typeof fetch;
    await expect(
      fetchTonApiMarketHistoryResult({
        network: 'mainnet',
        poolAddress,
        market: ONCHAIN_MARKET,
        fetchImpl: unavailableFetch,
      })
    ).resolves.toBeNull();
    expect(unavailableCalls).toBe(1);

    // A failure on a later page keeps already-decoded events (partial snapshot).
    const page1 = [
      ...Array.from({ length: 49 }, (_, i) => onchainOracleEvent(i + 1, 1_800_000_000 - i * 60)),
      onchainSupplyEvent(50, 1_799_997_000),
    ];
    const calls: string[] = [];
    const partialFetch = (async (input: unknown) => {
      const url = new URL(String(input));
      calls.push(url.toString());
      if (!url.searchParams.get('before_lt')) {
        return httpJson({ events: page1, next_from: 555 });
      }
      return httpJson({ error: 'rate_limited' }, 429, { 'retry-after': '15' });
    }) as unknown as typeof fetch;
    const partial = await fetchTonApiMarketHistoryResult({
      network: 'mainnet',
      poolAddress,
      market: ONCHAIN_MARKET,
      fetchImpl: partialFetch,
    });
    expect(partial).not.toBeNull();
    expect(partial!.entries).toHaveLength(1);
    expect(partial!.entries[0]!.actionLabel).toBe('Supply');
    expect(partial!.rawEventCount).toBe(50);
    expect(partial!.pagesFetched).toBe(1);
    expect(calls).toHaveLength(2);
    expect(calls[1]).toContain('before_lt=555');

    // Network-level rejection is also handled gracefully.
    const rejectingFetch = (async () => {
      throw new Error('socket hang up');
    }) as unknown as typeof fetch;
    await expect(
      fetchTonApiMarketHistory({
        network: 'mainnet',
        poolAddress,
        market: ONCHAIN_MARKET,
        fetchImpl: rejectingFetch,
      })
    ).resolves.toBeNull();
  });
});

// ---------------------------------------------------------------------------
// Wave 8: consumer UX, Retina sparklines and mobile touch chart scrubbing
// ---------------------------------------------------------------------------

describe('ChartsAndSwapFixes: Wave 8 regressions', () => {
  function makeTradeTouchCtx(): TradeViewContext {
    const market = DEMO_MARKETS[0]!;
    const state: any = {
      lang: 'en',
      mode: 'demo',
      route: 'trade',
      selectedMarketId: market.marketId,
      action: 'supply',
      amountInput: '',
      exitIsCol: true,
      claimIsCol: true,
      oneClickDepositCol: false,
      built: null,
      buildError: null,
      signError: null,
      busy: null,
      chartMetric: 'price',
      chartTimeframe: '7d',
      chartLineStyle: 'line',
      chartLogScale: false,
      chartShowVolume: true,
      chartShowGrid: true,
      chartShowLastLine: true,
      chartShowMa7: false,
      chartShowEma20: false,
      chartOpenPopover: null,
      chartViewStart: null,
      chartViewEnd: null,
      chartHoverNormX: null,
      livePrices: null,
      livePriceHistory: {},
      realPoolHistory: {},
      sessionFlowsUsd: {},
      walletBalances: null,
      account: null,
      terminalMoreOpen: false,
      pairDropdownOpen: false,
    };
    const ctx: any = {
      state,
      t: (key: string) => key,
      tr: (_ru: string, en: string) => en,
      currentMarket: () => market,
      currentMetrics: (m: MarketTelemetry) => computeMarketMetrics(m),
      resolveActivePositionRecord: () => null,
      resolveSelectedPoolAddress: () => null,
      walletAddressRaw: () => null,
      walletMode: null,
      walletSendTransaction: null,
      walletConnectedChain: () => null,
      currentNetworkId: () => -239,
      showToast: () => undefined,
      rerender: () => undefined,
      onOpenSettings: () => undefined,
      onChartModeSelect: () => undefined,
      onTimeframeSelect: () => undefined,
      onChartPopoverToggle: () => undefined,
      onChartLineStyleSelect: () => undefined,
      onChartOptionToggle: () => undefined,
      onChartResetView: () => undefined,
      onPairDropdownToggle: () => undefined,
      onOpenTrade: () => undefined,
      sortedMarkets: () => [market],
    };
    return ctx as TradeViewContext;
  }

  function touchEvent(
    type: string,
    clientX: number,
    clientY: number
  ): {
    type: string;
    pointerId: number;
    pointerType: string;
    clientX: number;
    clientY: number;
    button: number;
    cancelable: boolean;
    preventDefault: jest.Mock;
    stopPropagation: jest.Mock;
  } {
    return {
      type,
      pointerId: 7,
      pointerType: 'touch',
      clientX,
      clientY,
      button: 0,
      cancelable: true,
      preventDefault: jest.fn(),
      stopPropagation: jest.fn(),
    };
  }

  it('poolChart: drawMiniSparkline downsamples 168 7-day points while preserving start/end trend', () => {
    const ascending = createRecordingChartContext();
    const up = Array.from({ length: 168 }, (_, i) => 1 + i);
    expect(() => drawMiniSparkline(ascending.ctx, 76, 24, up)).not.toThrow();
    expect(ascending.calls.strokes).toHaveLength(1);
    const upPath = ascending.calls.strokes[0]!.path;
    expect(upPath.length).toBeGreaterThanOrEqual(40);
    expect(upPath.length).toBeLessThanOrEqual(48);
    expect(upPath.length).toBeLessThan(168);
    const upFirst = upPath[0]!;
    const upLast = upPath[upPath.length - 1]!;
    expect(Number.isFinite(Number(upFirst.y))).toBe(true);
    expect(Number.isFinite(Number(upLast.y))).toBe(true);
    // Rising series: first (minimum) sits below the last (maximum) on canvas.
    expect(Number(upLast.y)).toBeLessThan(Number(upFirst.y));

    const descending = createRecordingChartContext();
    const down = Array.from({ length: 168 }, (_, i) => 168 - i);
    expect(() => drawMiniSparkline(descending.ctx, 76, 24, down, false)).not.toThrow();
    const downPath = descending.calls.strokes[0]!.path;
    expect(downPath.length).toBeLessThanOrEqual(48);
    expect(Number(downPath[downPath.length - 1]!.y)).toBeGreaterThan(
      Number(downPath[0]!.y)
    );
  });

  it('marketsView: drawMarketSparklines scales backing store by DPR 3 and sets transform', () => {
    const recording = createRecordingChartContext();
    const transforms: number[][] = [];
    (recording.ctx as unknown as { setTransform: (...args: number[]) => void }).setTransform =
      (...args: number[]) => {
        transforms.push(args);
      };
    const canvas = new FakeCanvas();
    canvas.chartContext = recording;
    canvas.dataset.sparkMarket = '0';
    const rect = { x: 0, y: 0, left: 0, top: 0, right: 120, bottom: 32, width: 120, height: 32 };
    canvas.getBoundingClientRect = () => rect;
    const g = globalThis as any;
    const prevDoc = g.document;
    const prevWin = g.window;
    try {
      g.document = { querySelectorAll: () => [canvas] };
      g.window = { ...(prevWin && typeof prevWin === 'object' ? prevWin : {}), devicePixelRatio: 3 };
      const history = makeLiveHistory('7d', [
        [1_766_260_000, 5],
        [1_766_260_600, 5.2],
      ]);
      const ctx = {
        state: { mode: 'mainnet', livePriceHistory: { '0:7d': history } },
        sortedMarkets: () => [DEMO_MARKETS[0]!],
        ensureSparklineHistory: jest.fn(),
      } as unknown as MarketsViewContext;
      drawMarketSparklines(ctx);
      expect(canvas.width).toBe(360);
      expect(canvas.height).toBe(96);
      expect(transforms).toContainEqual([3, 0, 0, 3, 0, 0]);
      expect(canvas.dataset.sparkState).toBe('ready');
    } finally {
      if (prevDoc === undefined) delete g.document;
      else g.document = prevDoc;
      if (prevWin === undefined) delete g.window;
      else g.window = prevWin;
    }
  });

  it('swapView: receipt renders a Tonviewer link and no raw BOC payload', () => {
    const dom = installFakeDom();
    try {
      const state = createSwapViewState();
      state.receipt = {
        kind: 'ok',
        title: 'Swap sent',
        detail: '1 GRAM → 5 USDT',
        explorerUrl: 'https://tonviewer.com/EQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAM9c',
        explorerLabel: 'View on Tonviewer ↗',
        balanceUpdating: true,
        timeSec: 1_766_260_000,
      };
      const ctx = makeSwapCtx(state, 'mainnet', jest.fn(async () => null));
      const [page] = buildSwapPage(ctx);
      const receipt = findById(page, 'swapReceipt');
      expect(receipt).not.toBeNull();
      const receiptText = collectText(receipt);
      expect(receiptText).toContain('View on Tonviewer');
      expect(receiptText).not.toMatch(/BOC|boc/i);
      const findLink = (node: unknown): FakeNode | null => {
        if (!node || typeof node === 'string') return null;
        const n = node as FakeNode;
        if (n.tagName === 'A' && n.className.includes('swap-receipt-link')) return n;
        for (const child of n.children ?? []) {
          const found = findLink(child);
          if (found) return found;
        }
        return null;
      };
      const link = findLink(receipt);
      expect(link).not.toBeNull();
      expect(link!.href).toBe(state.receipt.explorerUrl);
      expect(link!.target).toBe('_blank');
      expect(link!.rel).toBe('noopener noreferrer');
    } finally {
      dom.restore();
    }
    const swapSrc = fs.readFileSync(
      path.resolve(__dirname, '../src/tma/src/app/swapView.ts'),
      'utf8'
    );
    expect(swapSrc).toContain('tonviewerAddressUrl');
    expect(swapSrc).not.toContain('hashLabel');
    expect(swapSrc).not.toContain("'BOC'");
  });

  it('tradeView: mobile touch drag scrubs #poolExchangeCanvas horizontally and preserves vertical scroll', () => {
    const dom = installFakeDom();
    try {
      const market = DEMO_MARKETS[0]!;
      const ctx = makeTradeTouchCtx();
      const card = buildExchangeChartCard(ctx, market);
      const canvas = findById(card, 'poolExchangeCanvas') as FakeCanvas | null;
      expect(canvas).not.toBeNull();
      dom.elements.set('poolExchangeCanvas', canvas!);
      const wrap = findById(card, 'poolChartWrap');
      if (wrap) dom.elements.set('poolChartWrap', wrap);
      redrawExchangeChart(ctx);

      // Horizontal drag when unzoomed updates chartHoverNormX.
      canvas!.dispatch('pointerdown', touchEvent('pointerdown', 100, 100));
      expect(ctx.state.chartHoverNormX).not.toBeNull();
      const initialHover = ctx.state.chartHoverNormX;
      const horizontal = touchEvent('pointermove', 180, 100);
      canvas!.dispatch('pointermove', horizontal);
      expect(horizontal.preventDefault).toHaveBeenCalled();
      expect(ctx.state.chartHoverNormX).not.toBeNull();
      expect(ctx.state.chartHoverNormX).not.toBe(initialHover);

      // pointerup clears the hover crosshair.
      canvas!.dispatch('pointerup', touchEvent('pointerup', 180, 100));
      expect(ctx.state.chartHoverNormX).toBeNull();

      // Vertical swipe is left to page scrolling and clears hover.
      canvas!.dispatch('pointerdown', touchEvent('pointerdown', 100, 100));
      expect(ctx.state.chartHoverNormX).not.toBeNull();
      const vertical = touchEvent('pointermove', 102, 150);
      canvas!.dispatch('pointermove', vertical);
      expect(vertical.preventDefault).not.toHaveBeenCalled();
      expect(ctx.state.chartHoverNormX).toBeNull();
    } finally {
      dom.restore();
    }
  });

  it('swapView: mobile touch drag scrubs #swapChartCanvas horizontally and preserves vertical scroll', () => {
    const dom = installSwapChartDom();
    try {
      const state = createSwapViewState();
      const ctx = makeSwapCtx(state, 'demo', jest.fn(async () => null));
      const [page] = buildSwapPage(ctx);
      const canvas = findById(page, 'swapChartCanvas') as FakeCanvas | null;
      expect(canvas).not.toBeNull();
      dom.elements.set('swapChartCanvas', canvas!);

      canvas!.dispatch('pointerdown', touchEvent('pointerdown', 100, 100));
      expect(state.chartHoverNormX).not.toBeNull();
      const initialHover = state.chartHoverNormX;
      const horizontal = touchEvent('pointermove', 180, 100);
      canvas!.dispatch('pointermove', horizontal);
      expect(horizontal.preventDefault).toHaveBeenCalled();
      expect(state.chartHoverNormX).not.toBeNull();
      expect(state.chartHoverNormX).not.toBe(initialHover);

      canvas!.dispatch('pointerup', touchEvent('pointerup', 180, 100));
      expect(state.chartHoverNormX).toBeNull();

      canvas!.dispatch('pointerdown', touchEvent('pointerdown', 100, 100));
      expect(state.chartHoverNormX).not.toBeNull();
      const vertical = touchEvent('pointermove', 102, 150);
      canvas!.dispatch('pointermove', vertical);
      expect(vertical.preventDefault).not.toHaveBeenCalled();
      expect(state.chartHoverNormX).toBeNull();
    } finally {
      dom.restore();
    }
  });
});
