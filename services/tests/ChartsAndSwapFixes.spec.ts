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
  fetchSwapPairPriceHistory,
  type LiveMarketPricesSnapshot,
  type LivePriceHistoryResult,
} from '../src/tma/src/livePrices';
import { buildLocalTestAccountRecord } from '../src/tma/src/app/localLedger';
import {
  buildMigrationStep1ExitTx,
  buildMigrationStep2DepositTx,
} from '../src/tma/src/migrationPanel';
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
  resolveSwapPairLiveRate,
  scheduleSwapSimulation,
  swapPairForTokens,
  type SwapViewContext,
} from '../src/tma/src/app/swapView';
import {
  buildExchangeBottomCard,
  buildExchangeChartCard,
  computeHfPresentation,
  createMarketDataHelpers,
  hfClassFromWad,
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
  source = 'indexer'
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
  documentListeners: Map<string, Array<(event: any) => void>>;
  createElement(tag: string): FakeNode;
  dispatchDocument(type: string, event: unknown): void;
  restore(): void;
}

function installFakeDom(ids: Record<string, FakeNode> = {}): FakeDom {
  const elements = new Map<string, FakeNode>(Object.entries(ids));
  const documentListeners = new Map<string, Array<(event: any) => void>>();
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
    addEventListener: (type: string, listener: (event: any) => void) => {
      const list = documentListeners.get(type) ?? [];
      list.push(listener);
      documentListeners.set(type, list);
    },
    removeEventListener: (type: string, listener: (event: any) => void) => {
      const list = documentListeners.get(type) ?? [];
      const index = list.indexOf(listener);
      if (index >= 0) list.splice(index, 1);
    },
  };
  (globalThis as any).document = document;
  (globalThis as any).HTMLElement = FakeNode;
  (globalThis as any).HTMLCanvasElement = FakeCanvas;
  (globalThis as any).HTMLButtonElement = FakeButton;
  (globalThis as any).HTMLInputElement = FakeNode;
  (globalThis as any).HTMLAnchorElement = FakeNode;
  return {
    elements,
    documentListeners,
    createElement,
    dispatchDocument(type: string, event: unknown) {
      for (const listener of [...(documentListeners.get(type) ?? [])]) listener(event);
    },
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
    'swapChartHoverReadout',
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
  const INDEXER_ORIGIN = 'https://indexer.tinta.test';

  function indexerBody(
    points: Array<{
      timestampSec: number | string;
      open?: number | string;
      high?: number | string;
      low?: number | string;
      price: number | string;
      volumeUsd?: number | string;
    }>
  ) {
    return { points };
  }

  afterEach(() => {
    clearLivePricesCache();
  });

  it('maps canonical markets 0..2 and swap pairs 0..4 to self-hosted indexer OHLCV URLs', async () => {
    for (let marketId = 0; marketId < 3; marketId += 1) {
      clearLivePricesCache();
      const calls: string[] = [];
      const fetchImpl = (async (input: unknown) => {
        calls.push(String(input));
        return jsonResponse(
          indexerBody([
            { timestampSec: 1_766_260_000, open: 0.7, high: 0.8, low: 0.6, price: 0.75, volumeUsd: 10 },
            { timestampSec: 1_766_260_060, open: 0.75, high: 0.85, low: 0.7, price: 0.8, volumeUsd: 12 },
          ])
        );
      }) as unknown as typeof fetch;
      const result = await fetchLivePairPriceHistory(marketId, '7d', {
        fetchImpl,
        indexerBaseUrl: `${INDEXER_ORIGIN}/`,
      });
      expect(result).not.toBeNull();
      expect(result!.source).toBe('indexer');
      expect(result!.points.map((p) => p.price)).toEqual([0.75, 0.8]);
      expect(calls).toHaveLength(1);
      expect(calls[0]).toBe(`${INDEXER_ORIGIN}/api/v1/ohlcv/${marketId}?tf=1h&limit=168`);
    }
    const swapPairs: Array<[string, number]> = [
      ['GRAM/USDT', 0],
      ['tsTON/USDT', 1],
      ['tsTON/GRAM', 2],
      ['STON/USDT', 3],
      ['STON/GRAM', 4],
    ];
    for (const [pairId, poolId] of swapPairs) {
      clearLivePricesCache();
      const calls: string[] = [];
      const fetchImpl = (async (input: unknown) => {
        calls.push(String(input));
        return jsonResponse(
          indexerBody([
            { timestampSec: 1_766_260_000, open: 0.7, high: 0.8, low: 0.6, price: 0.75, volumeUsd: 10 },
            { timestampSec: 1_766_260_060, open: 0.75, high: 0.85, low: 0.7, price: 0.8, volumeUsd: 12 },
          ])
        );
      }) as unknown as typeof fetch;
      const result = await fetchSwapPairPriceHistory(pairId, '7d', {
        fetchImpl,
        indexerBaseUrl: INDEXER_ORIGIN,
      });
      expect(result).not.toBeNull();
      expect(calls).toHaveLength(1);
      expect(calls[0]).toBe(`${INDEXER_ORIGIN}/api/v1/ohlcv/${poolId}?tf=1h&limit=168`);
    }
  });

  it('parses OHLCV points into ascending deduped candles with close as price', async () => {
    const fetchImpl = (async () =>
      jsonResponse(
        indexerBody([
          { timestampSec: 200, open: '5.2', high: '5.4', low: '5.1', price: '5.3', volumeUsd: '50' },
          { timestampSec: 100, open: 5.0, high: 5.2, low: 4.9, price: 5.1, volumeUsd: 10 },
          { timestampSec: 100, open: 5.01, high: 5.21, low: 4.91, price: 5.11, volumeUsd: 11 },
        ])
      )) as unknown as typeof fetch;
    const result = await fetchSwapPairPriceHistory('STON/USDT', '24h', {
      fetchImpl,
      indexerBaseUrl: INDEXER_ORIGIN,
    });
    expect(result).not.toBeNull();
    expect(result!.timeframe).toBe('24h');
    expect(result!.source).toBe('indexer');
    expect(result!.points).toEqual([
      { timestampSec: 100, price: 5.11, open: 5.01, high: 5.21, low: 4.91, volumeUsd: 11 },
      { timestampSec: 200, price: 5.3, open: 5.2, high: 5.4, low: 5.1, volumeUsd: 50 },
    ]);
  });

  it('caches 7d history for 5 minutes, dedupes in-flight fetches and fails cleanly once on HTTP errors', async () => {
    const nowSpy = jest.spyOn(Date, 'now').mockReturnValue(1_700_000_000_000);
    try {
      const calls: string[] = [];
      const fetchImpl = (async (input: unknown) => {
        calls.push(String(input));
        return jsonResponse(
          indexerBody([
            { timestampSec: 1_766_260_000, open: 1.18, high: 1.2, low: 1.17, price: 1.19, volumeUsd: 10 },
            { timestampSec: 1_766_263_600, open: 1.19, high: 1.21, low: 1.18, price: 1.2, volumeUsd: 11 },
          ])
        );
      }) as unknown as typeof fetch;
      const first = await fetchLivePairPriceHistory(2, '7d', {
        fetchImpl,
        forceRefresh: true,
        indexerBaseUrl: INDEXER_ORIGIN,
      });
      const second = await fetchLivePairPriceHistory(2, '7d', {
        fetchImpl,
        indexerBaseUrl: INDEXER_ORIGIN,
      });
      expect(second).toBe(first);
      expect(calls).toHaveLength(1);
      nowSpy.mockReturnValue(1_700_000_000_000 + 5 * 60_000 - 1);
      expect(
        await fetchLivePairPriceHistory(2, '7d', { fetchImpl, indexerBaseUrl: INDEXER_ORIGIN })
      ).toBe(first);
      expect(calls).toHaveLength(1);
      nowSpy.mockReturnValue(1_700_000_000_000 + 5 * 60_000);
      const refreshed = await fetchLivePairPriceHistory(2, '7d', {
        fetchImpl,
        indexerBaseUrl: INDEXER_ORIGIN,
      });
      expect(refreshed).not.toBe(first);
      expect(calls).toHaveLength(2);
    } finally {
      nowSpy.mockRestore();
    }

    clearLivePricesCache();
    const dedupeCalls: string[] = [];
    let release!: (value: unknown) => void;
    const gate = new Promise<unknown>((resolve) => {
      release = resolve;
    });
    const slowFetch = (async (input: unknown) => {
      dedupeCalls.push(String(input));
      return gate;
    }) as unknown as typeof fetch;
    const [left, right] = [
      fetchSwapPairPriceHistory('STON/GRAM', '30d', {
        fetchImpl: slowFetch,
        indexerBaseUrl: INDEXER_ORIGIN,
      }),
      fetchSwapPairPriceHistory('STON/GRAM', '30d', {
        fetchImpl: slowFetch,
        indexerBaseUrl: INDEXER_ORIGIN,
      }),
    ];
    expect(dedupeCalls).toHaveLength(1);
    release(
      jsonResponse(
        indexerBody([
          { timestampSec: 1_766_260_000, open: 0.39, high: 0.41, low: 0.38, price: 0.4, volumeUsd: 10 },
          { timestampSec: 1_766_263_600, open: 0.4, high: 0.42, low: 0.39, price: 0.41, volumeUsd: 12 },
        ])
      )
    );
    const [a, b] = await Promise.all([left, right]);
    expect(a).not.toBeNull();
    expect(b).toBe(a);
    expect(dedupeCalls).toHaveLength(1);

    clearLivePricesCache();
    let attempts = 0;
    const errorFetch = (async () => {
      attempts += 1;
      return jsonResponse({}, { ok: false, status: 429 });
    }) as unknown as typeof fetch;
    await expect(
      fetchLivePairPriceHistory(0, '1h', {
        fetchImpl: errorFetch,
        forceRefresh: true,
        indexerBaseUrl: INDEXER_ORIGIN,
      })
    ).resolves.toBeNull();
    expect(attempts).toBe(1);

    clearLivePricesCache();
    let throwAttempts = 0;
    const throwFetch = (async () => {
      throwAttempts += 1;
      return jsonResponse({}, { ok: false, status: 500 });
    }) as unknown as typeof fetch;
    await expect(
      fetchSwapPairPriceHistory('STON/USDT', '24h', {
        fetchImpl: throwFetch,
        throwOnError: true,
        indexerBaseUrl: INDEXER_ORIGIN,
      })
    ).rejects.toThrow(/HTTP 500/);
    expect(throwAttempts).toBe(1);
  });

  it('keeps swap cache keys isolated from market keys even when pool ids overlap', async () => {
    const calls: string[] = [];
    let counter = 0;
    const fetchImpl = (async (input: unknown) => {
      calls.push(String(input));
      counter += 1;
      return jsonResponse(
        indexerBody([
          {
            timestampSec: 1_766_260_000,
            open: counter,
            high: counter + 0.2,
            low: counter - 0.2,
            price: counter + 0.1,
            volumeUsd: 10,
          },
          {
            timestampSec: 1_766_263_600,
            open: counter,
            high: counter + 0.3,
            low: counter - 0.1,
            price: counter + 0.2,
            volumeUsd: 12,
          },
        ])
      );
    }) as unknown as typeof fetch;

    const market = await fetchLivePairPriceHistory(0, '7d', {
      fetchImpl,
      forceRefresh: true,
      indexerBaseUrl: INDEXER_ORIGIN,
    });
    const swap = await fetchSwapPairPriceHistory('GRAM/USDT', '7d', {
      fetchImpl,
      forceRefresh: true,
      indexerBaseUrl: INDEXER_ORIGIN,
    });
    expect(market).not.toBeNull();
    expect(swap).not.toBeNull();
    expect(swap).not.toBe(market);
    expect(calls).toHaveLength(2);

    expect(
      await fetchSwapPairPriceHistory('GRAM/USDT', '7d', {
        fetchImpl,
        indexerBaseUrl: INDEXER_ORIGIN,
      })
    ).toBe(swap);
    expect(
      await fetchLivePairPriceHistory(0, '7d', {
        fetchImpl,
        indexerBaseUrl: INDEXER_ORIGIN,
      })
    ).toBe(market);
    expect(calls).toHaveLength(2);
  });

  it('returns null without fetching for unsupported market ids (-1, 3, 4, 5, 99)', async () => {
    const calls: string[] = [];
    const fetchImpl = (async (input: unknown) => {
      calls.push(String(input));
      return jsonResponse(indexerBody([{ timestampSec: 1_766_260_000, price: 1.5 }]));
    }) as unknown as typeof fetch;
    for (const marketId of [-1, 3, 4, 5, 99]) {
      await expect(
        fetchLivePairPriceHistory(marketId, '1h', {
          fetchImpl,
          forceRefresh: true,
          indexerBaseUrl: INDEXER_ORIGIN,
        })
      ).resolves.toBeNull();
    }
    expect(calls).toHaveLength(0);
  });

  it('derives tsTON/STON OHLC cross-rate from pool 2 / pool 4 (exact bucket math, volume 0)', async () => {
    const calls: string[] = [];
    const pool2 = indexerBody([
      { timestampSec: 1_766_260_000, open: 2.0, high: 2.5, low: 1.2, price: 2.1, volumeUsd: 100 },
      { timestampSec: 1_766_263_600, open: 2.1, high: 2.3, low: 2.0, price: 2.2, volumeUsd: 120 },
    ]);
    const pool4 = indexerBody([
      { timestampSec: 1_766_260_000, open: 0.4, high: 0.45, low: 0.38, price: 0.42, volumeUsd: 50 },
      { timestampSec: 1_766_263_600, open: 0.42, high: 0.44, low: 0.4, price: 0.44, volumeUsd: 60 },
    ]);
    const fetchImpl = (async (input: unknown) => {
      const url = String(input);
      calls.push(url);
      if (url.includes('/ohlcv/2?')) return jsonResponse(pool2);
      if (url.includes('/ohlcv/4?')) return jsonResponse(pool4);
      throw new Error(`unexpected URL ${url}`);
    }) as unknown as typeof fetch;

    const result = await fetchSwapPairPriceHistory('tsTON/STON', '7d', {
      fetchImpl,
      indexerBaseUrl: INDEXER_ORIGIN,
    });
    expect(calls.sort()).toEqual([
      `${INDEXER_ORIGIN}/api/v1/ohlcv/2?tf=1h&limit=168`,
      `${INDEXER_ORIGIN}/api/v1/ohlcv/4?tf=1h&limit=168`,
    ]);
    expect(result).not.toBeNull();
    expect(result!.source).toBe('indexer');
    expect(result!.timeframe).toBe('7d');
    expect(result!.points).toHaveLength(2);
    const [first, second] = result!.points;
    expect(first.timestampSec).toBe(1_766_260_000);
    expect(first.open).toBeCloseTo(2.0 / 0.4, 12);
    expect(first.price).toBeCloseTo(2.1 / 0.42, 12);
    expect(first.high).toBeCloseTo(Math.max(2.0 / 0.4, 2.1 / 0.42, 2.5 / 0.45), 12);
    expect(first.low).toBeCloseTo(Math.min(2.0 / 0.4, 2.1 / 0.42, 1.2 / 0.38), 12);
    expect(first.volumeUsd).toBe(0);
    expect(second.timestampSec).toBe(1_766_263_600);
    expect(second.open).toBeCloseTo(2.1 / 0.42, 12);
    expect(second.price).toBeCloseTo(2.2 / 0.44, 12);
    expect(second.high).toBeCloseTo(Math.max(2.1 / 0.42, 2.2 / 0.44, 2.3 / 0.44), 12);
    expect(second.low).toBeCloseTo(Math.min(2.1 / 0.42, 2.2 / 0.44, 2.0 / 0.4), 12);
    expect(second.volumeUsd).toBe(0);
  });

  it('falls back to tsTON/USDT / STON/USDT when primary tsTON/STON legs yield fewer than 2 points', async () => {
    const calls: string[] = [];
    const bodies: Record<number, unknown> = {
      2: indexerBody([{ timestampSec: 100, open: 2, high: 2.2, low: 1.9, price: 2 }]),
      4: indexerBody([{ timestampSec: 200, open: 0.4, high: 0.42, low: 0.39, price: 0.4 }]),
      1: indexerBody([
        { timestampSec: 100, open: 1.5, high: 1.6, low: 1.4, price: 1.55 },
        { timestampSec: 200, open: 1.55, high: 1.62, low: 1.5, price: 1.6 },
      ]),
      3: indexerBody([
        { timestampSec: 100, open: 0.5, high: 0.52, low: 0.48, price: 0.51 },
        { timestampSec: 200, open: 0.51, high: 0.53, low: 0.49, price: 0.5 },
      ]),
    };
    const fetchImpl = (async (input: unknown) => {
      const url = String(input);
      calls.push(url);
      for (const poolId of [1, 2, 3, 4]) {
        if (url.includes(`/api/v1/ohlcv/${poolId}?`)) return jsonResponse(bodies[poolId]);
      }
      throw new Error(`unexpected URL ${url}`);
    }) as unknown as typeof fetch;

    const result = await fetchSwapPairPriceHistory('tsTON/STON', '7d', {
      fetchImpl,
      indexerBaseUrl: INDEXER_ORIGIN,
    });
    expect(calls).toHaveLength(4);
    expect(calls).toEqual(
      expect.arrayContaining([
        `${INDEXER_ORIGIN}/api/v1/ohlcv/2?tf=1h&limit=168`,
        `${INDEXER_ORIGIN}/api/v1/ohlcv/4?tf=1h&limit=168`,
        `${INDEXER_ORIGIN}/api/v1/ohlcv/1?tf=1h&limit=168`,
        `${INDEXER_ORIGIN}/api/v1/ohlcv/3?tf=1h&limit=168`,
      ])
    );
    expect(result).not.toBeNull();
    expect(result!.points).toHaveLength(2);
    expect(result!.points[0].price).toBeCloseTo(1.55 / 0.51, 12);
    expect(result!.points[1].price).toBeCloseTo(1.6 / 0.5, 12);
    expect(result!.points.every((point) => point.volumeUsd === 0)).toBe(true);
  });

  it('carries forward last-known closes for sparse single-leg tsTON/STON buckets starting at the later leg start', async () => {
    const pool2 = indexerBody([
      { timestampSec: 100, open: 2.0, high: 2.2, low: 1.8, price: 2.0 },
      { timestampSec: 300, open: 2.1, high: 2.3, low: 2.0, price: 2.2 },
      { timestampSec: 400, open: 2.2, high: 2.4, low: 2.1, price: 2.3 },
    ]);
    const pool4 = indexerBody([
      { timestampSec: 200, open: 0.4, high: 0.45, low: 0.35, price: 0.4 },
      { timestampSec: 300, open: 0.4, high: 0.44, low: 0.38, price: 0.44 },
    ]);
    const fetchImpl = (async (input: unknown) => {
      const url = String(input);
      if (url.includes('/ohlcv/2?')) return jsonResponse(pool2);
      if (url.includes('/ohlcv/4?')) return jsonResponse(pool4);
      throw new Error(`unexpected URL ${url}`);
    }) as unknown as typeof fetch;
    const result = await fetchSwapPairPriceHistory('tsTON/STON', '7d', {
      fetchImpl,
      indexerBaseUrl: INDEXER_ORIGIN,
    });
    expect(result).not.toBeNull();
    expect(result!.points.map((p) => p.timestampSec)).toEqual([200, 300, 400]);
    const carriedB = result!.points[0];
    // Leg A carried forward its 2.0 close (flat candle) while leg B was exact at 200.
    expect(carriedB.open).toBeCloseTo(2.0 / 0.4, 12);
    expect(carriedB.price).toBeCloseTo(2.0 / 0.4, 12);
    expect(carriedB.high).toBeCloseTo(5, 12);
    expect(carriedB.low).toBeCloseTo(5, 12);
    const bothExact = result!.points[1];
    expect(bothExact.open).toBeCloseTo(2.1 / 0.4, 12);
    expect(bothExact.price).toBeCloseTo(2.2 / 0.44, 12);
    expect(bothExact.high).toBeCloseTo(Math.max(2.1 / 0.4, 2.2 / 0.44, 2.3 / 0.44), 12);
    expect(bothExact.low).toBeCloseTo(Math.min(2.1 / 0.4, 2.2 / 0.44, 2.0 / 0.38), 12);
    const carriedA = result!.points[2];
    // Leg B carried forward its 0.44 close while leg A was exact at 400.
    expect(carriedA.open).toBeCloseTo(2.2 / 0.44, 12);
    expect(carriedA.price).toBeCloseTo(2.3 / 0.44, 12);
    expect(carriedA.high).toBeCloseTo(Math.max(2.2 / 0.44, 2.3 / 0.44, 2.4 / 0.44), 12);
    expect(carriedA.low).toBeCloseTo(Math.min(2.2 / 0.44, 2.3 / 0.44, 2.1 / 0.44), 12);
    expect(result!.points.every((p) => p.volumeUsd === 0)).toBe(true);
  });

  it('returns null when tsTON/STON cross-rate points are fewer than 2 and caches/dedupes for 5 minutes', async () => {
    const calls: string[] = [];
    const fetchImpl = (async (input: unknown) => {
      const url = String(input);
      calls.push(url);
      if (url.includes('/ohlcv/2?') || url.includes('/ohlcv/1?')) {
        return jsonResponse(
          indexerBody([{ timestampSec: 100, open: 2, high: 2.2, low: 1.9, price: 2 }])
        );
      }
      if (url.includes('/ohlcv/4?') || url.includes('/ohlcv/3?')) {
        return jsonResponse(
          indexerBody([{ timestampSec: 100, open: 0.4, high: 0.42, low: 0.39, price: 0.4 }])
        );
      }
      throw new Error(`unexpected URL ${url}`);
    }) as unknown as typeof fetch;
    await expect(
      fetchSwapPairPriceHistory('tsTON/STON', '7d', {
        fetchImpl,
        indexerBaseUrl: INDEXER_ORIGIN,
      })
    ).resolves.toBeNull();
    expect(calls).toHaveLength(4);

    clearLivePricesCache();
    const nowSpy = jest.spyOn(Date, 'now').mockReturnValue(1_700_000_000_000);
    try {
      const cacheCalls: string[] = [];
      const cacheFetch = (async (input: unknown) => {
        const url = String(input);
        cacheCalls.push(url);
        if (url.includes('/ohlcv/2?')) {
          return jsonResponse(
            indexerBody([
              { timestampSec: 100, open: 2, high: 2.2, low: 1.9, price: 2 },
              { timestampSec: 200, open: 2, high: 2.1, low: 1.9, price: 2.05 },
            ])
          );
        }
        if (url.includes('/ohlcv/4?')) {
          return jsonResponse(
            indexerBody([
              { timestampSec: 100, open: 0.4, high: 0.42, low: 0.39, price: 0.4 },
              { timestampSec: 200, open: 0.4, high: 0.41, low: 0.39, price: 0.41 },
            ])
          );
        }
        throw new Error(`unexpected URL ${url}`);
      }) as unknown as typeof fetch;
      const first = await fetchSwapPairPriceHistory('tsTON/STON', '7d', {
        fetchImpl: cacheFetch,
        indexerBaseUrl: INDEXER_ORIGIN,
      });
      const second = await fetchSwapPairPriceHistory('tsTON/STON', '7d', {
        fetchImpl: cacheFetch,
        indexerBaseUrl: INDEXER_ORIGIN,
      });
      expect(first).not.toBeNull();
      expect(second).toBe(first);
      expect(cacheCalls).toHaveLength(2);
      nowSpy.mockReturnValue(1_700_000_000_000 + 5 * 60_000 - 1);
      expect(
        await fetchSwapPairPriceHistory('tsTON/STON', '7d', {
          fetchImpl: cacheFetch,
          indexerBaseUrl: INDEXER_ORIGIN,
        })
      ).toBe(first);
      expect(cacheCalls).toHaveLength(2);
      nowSpy.mockReturnValue(1_700_000_000_000 + 5 * 60_000);
      const refreshed = await fetchSwapPairPriceHistory('tsTON/STON', '7d', {
        fetchImpl: cacheFetch,
        indexerBaseUrl: INDEXER_ORIGIN,
      });
      expect(refreshed).not.toBe(first);
      expect(cacheCalls).toHaveLength(4);
    } finally {
      nowSpy.mockRestore();
    }

    clearLivePricesCache();
    const dedupeCalls: string[] = [];
    let release!: (value: unknown) => void;
    const gate = new Promise<unknown>((resolve) => {
      release = resolve;
    });
    const slowFetch = (async (input: unknown) => {
      dedupeCalls.push(String(input));
      return gate;
    }) as unknown as typeof fetch;
    const left = fetchSwapPairPriceHistory('tsTON/STON', '30d', {
      fetchImpl: slowFetch,
      indexerBaseUrl: INDEXER_ORIGIN,
    });
    const right = fetchSwapPairPriceHistory('tsTON/STON', '30d', {
      fetchImpl: slowFetch,
      indexerBaseUrl: INDEXER_ORIGIN,
    });
    expect(dedupeCalls).toHaveLength(2);
    release(
      jsonResponse(
        indexerBody([
          { timestampSec: 100, open: 2, high: 2.2, low: 1.9, price: 2 },
          { timestampSec: 200, open: 2, high: 2.1, low: 1.9, price: 2.05 },
        ])
      )
    );
    const [a, b] = await Promise.all([left, right]);
    expect(a).not.toBeNull();
    expect(b).toBe(a);
    expect(dedupeCalls).toHaveLength(2);

    clearLivePricesCache();
    const errorFetch = (async () => jsonResponse({}, { ok: false, status: 500 })) as unknown as typeof fetch;
    await expect(
      fetchSwapPairPriceHistory('tsTON/STON', '7d', {
        fetchImpl: errorFetch,
        throwOnError: true,
        indexerBaseUrl: INDEXER_ORIGIN,
      })
    ).rejects.toThrow(/HTTP 500/);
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

  it('swapView: STON pairs request swap pair IDs with throwOnError, tsTON/STON renders cross-rate chart with STON.fi · Cross source', async () => {
    const dom = installSwapChartDom();
    try {
      const cases: Array<['STON' | 'tsTON', 'USDT' | 'GRAM' | 'STON', string, string]> = [
        ['STON', 'USDT', 'STON/USDT', 'STON.fi · Live'],
        ['STON', 'GRAM', 'STON/GRAM', 'STON.fi · Live'],
        ['tsTON', 'STON', 'tsTON/STON', 'STON.fi · Cross'],
      ];
      for (const [offer, ask, expectedPairId, expectedSource] of cases) {
        resetSwapHistoryCache();
        const state = createSwapViewState();
        state.offerToken = offer;
        state.askToken = ask;
        const result = makeLiveHistory('7d', [
          [1_800_000_000, 5],
          [1_800_003_600, 5.1],
        ]);
        const fetchMock = jest.fn(async () => result);
        const ctx = makeSwapCtx(state, 'mainnet', fetchMock);
        redrawSwapChart(ctx);
        await flushAsync();
        expect(fetchMock).toHaveBeenCalledWith(expectedPairId, '7d', {
          throwOnError: true,
        });
        expect(dom.elements.get('swapChartSource')!.textContent).toBe(expectedSource);
        expect(dom.elements.get('swapChartOverlay')!.hidden).toBe(true);
      }
    } finally {
      dom.restore();
    }
  });

  it('swapView: hover replaces the live rate in place and keeps only a compact non-wrapping timestamp', async () => {
    const dom = installSwapChartDom();
    try {
      resetSwapHistoryCache();
      const state = createSwapViewState();
      state.chartTimeframe = '7d';
      const fetchMock = jest.fn(async () =>
        makeLiveHistory('7d', [
          [1_800_000_000, 0.4003],
          [1_800_003_600, 0.408],
        ])
      );
      const ctx = makeSwapCtx(state, 'mainnet', fetchMock);
      const snapshot = makeLiveSnapshot(0.4003, 2, 1, 1_800_000_000);
      (ctx as unknown as { livePrices: () => LiveMarketPricesSnapshot }).livePrices = () =>
        snapshot;

      redrawSwapChart(ctx);
      await flushAsync();
      const rateEl = dom.elements.get('swapChartLiveRate')!;
      const hoverEl = dom.elements.get('swapChartHoverReadout')!;
      expect(rateEl.textContent).toBe('$0.4003');
      expect(hoverEl.hidden).toBe(true);

      // Hovering the last point swaps the primary rate in place; the secondary
      // slot holds only the compact timestamp, never a second full rate.
      state.chartHoverNormX = 1;
      redrawSwapChart(ctx);
      expect(rateEl.textContent).toBe('$0.4080');
      expect(hoverEl.hidden).toBe(false);
      expect(hoverEl.textContent).toMatch(/\d{2}:\d{2}/);
      expect(hoverEl.textContent).not.toContain('$');
      const readoutText = `${dom.elements.get('swapChartPairLabel')!.textContent} ${rateEl.textContent} ${hoverEl.textContent} ${dom.elements.get('swapChartSource')!.textContent}`;
      expect(readoutText.split('$0.4080').length - 1).toBe(1);
      expect(readoutText).not.toContain('$0.4003');
      expect(dom.elements.get('swapChartSource')!.textContent).toContain('STON.fi');

      // Leaving the chart restores the live rate and hides the timestamp slot.
      state.chartHoverNormX = null;
      redrawSwapChart(ctx);
      expect(rateEl.textContent).toBe('$0.4003');
      expect(hoverEl.hidden).toBe(true);
      expect(hoverEl.textContent).toBe('');
    } finally {
      resetSwapHistoryCache();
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
      source: 'indexer',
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

    expect(poolChartSourceText(ctx, market)).toBe('STON.fi (to Dec 20) · Live');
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
    expect(poolChartSourceText(closeCtx, market)).toBe('STON.fi · Live');
  });

  it('tradeView: keeps daily-bucketed charts clean when today\'s 1d candle is at 00:00 UTC', () => {
    const market = { ...DEMO_MARKETS[0]! };
    const fetchedAt = Math.floor(Date.UTC(2026, 11, 25, 12, 0, 0) / 1000);
    const todayDayBucket = Math.floor(Date.UTC(2026, 11, 25, 0, 0, 0) / 1000);
    const snapshot = makeLiveSnapshot(5.5, 6.0, 1, fetchedAt);
    for (const tf of ['1y', '90d'] as const) {
      const history: LivePriceHistoryResult = {
        timeframe: tf,
        source: 'indexer',
        points: [
          { timestampSec: todayDayBucket - 86_400, price: 5.1 },
          { timestampSec: todayDayBucket, price: 5.2 },
        ],
      };
      const ctx = {
        state: {
          mode: 'mainnet',
          lang: 'en',
          chartMetric: 'price',
          chartTimeframe: tf,
          livePrices: snapshot,
          livePriceHistory: { [`0:${tf}`]: history },
        },
        tr: (_ru: string, en: string) => en,
        currentMetrics: (m: any) => computeMarketMetrics(m),
      } as unknown as TradeViewContext;
      const label = poolChartSourceText(ctx, market);
      expect(label).toBe('STON.fi · Live');
      expect(label.toLowerCase()).not.toContain('+ live');
      expect(label.match(/live/gi) ?? []).toHaveLength(1);
    }

    // Intraday timeframes keep the stricter 12h threshold.
    const intradayOld = Math.floor(Date.UTC(2026, 11, 24, 12, 0, 0) / 1000);
    const intradayHistory: LivePriceHistoryResult = {
      timeframe: '24h',
      source: 'indexer',
      points: [{ timestampSec: intradayOld, price: 5.2 }],
    };
    const intradayCtx = {
      state: {
        mode: 'mainnet',
        lang: 'en',
        chartMetric: 'price',
        chartTimeframe: '24h',
        livePrices: snapshot,
        livePriceHistory: { '0:24h': intradayHistory },
      },
      tr: (_ru: string, en: string) => en,
      currentMetrics: (m: any) => computeMarketMetrics(m),
    } as unknown as TradeViewContext;
    // 24h tail lag is stale on intraday charts and must not duplicate "live".
    const intradayLabel = poolChartSourceText(intradayCtx, market);
    expect(intradayLabel).toBe('STON.fi (to Dec 24) · Live');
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
  it('swapView: pair dropdown lists 6 pairs, closes on selection/outside/Escape and cleans document listeners on re-render', async () => {
    const dom = installFakeDom();
    try {
      resetSwapHistoryCache();
      const state = createSwapViewState();
      let rerenders = 0;
      const fetchMock = jest.fn(async () =>
        makeLiveHistory('7d', [
          [1_800_000_000, 5],
          [1_800_003_600, 5.1],
        ])
      );
      const ctx = makeSwapCtx(state, 'mainnet', fetchMock);
      (ctx as any).rerender = () => {
        rerenders += 1;
      };
      const [page] = buildSwapPage(ctx);
      const trigger = findById(page, 'swapPairDropdownBtn')!;
      const menu = findById(page, 'swapPairDropdownMenu')!;
      expect(trigger).not.toBeNull();
      expect(menu).not.toBeNull();
      expect(trigger.getAttribute('aria-haspopup')).toBe('listbox');
      expect(trigger.getAttribute('aria-expanded')).toBe('false');
      expect(menu.getAttribute('role')).toBe('listbox');
      expect(menu.hidden).toBe(true);
      expect(collectText(trigger)).toContain('GRAM/USDT');
      expect(trigger.children.some((child) => (child as FakeNode).tagName === 'SVG')).toBe(true);
      expect(menu.children).toHaveLength(6);
      for (const optionNode of menu.children) {
        const option = optionNode as FakeNode;
        expect(option.getAttribute('role')).toBe('option');
        expect(option.id.startsWith('swap-pair-')).toBe(true);
        expect(option.getAttribute('aria-selected')).toBe(
          option.id === 'swap-pair-gram-usdt' ? 'true' : 'false'
        );
      }
      const optionIds = (menu.children as FakeNode[]).map((child) => child.id);
      expect(optionIds).toEqual([
        'swap-pair-gram-usdt',
        'swap-pair-tston-usdt',
        'swap-pair-tston-gram',
        'swap-pair-ston-usdt',
        'swap-pair-ston-gram',
        'swap-pair-tston-ston',
      ]);
      expect(collectText(menu)).toContain('tsTON/STON');

      trigger.dispatch('click', { stopPropagation: jest.fn() });
      expect(trigger.getAttribute('aria-expanded')).toBe('true');
      expect(menu.hidden).toBe(false);
      expect(dom.documentListeners.get('click') ?? []).toHaveLength(1);
      expect(dom.documentListeners.get('keydown') ?? []).toHaveLength(1);

      // Outside click closes and removes both document listeners.
      dom.dispatchDocument('click', { target: null });
      expect(menu.hidden).toBe(true);
      expect(trigger.getAttribute('aria-expanded')).toBe('false');
      expect(dom.documentListeners.get('click') ?? []).toHaveLength(0);
      expect(dom.documentListeners.get('keydown') ?? []).toHaveLength(0);

      // Escape closes and removes both document listeners.
      trigger.dispatch('click', { stopPropagation: jest.fn() });
      expect(dom.documentListeners.get('keydown') ?? []).toHaveLength(1);
      const preventDefault = jest.fn();
      dom.dispatchDocument('keydown', { key: 'Escape', preventDefault });
      expect(preventDefault).toHaveBeenCalled();
      expect(menu.hidden).toBe(true);
      expect(trigger.getAttribute('aria-expanded')).toBe('false');
      expect(dom.documentListeners.get('click') ?? []).toHaveLength(0);
      expect(dom.documentListeners.get('keydown') ?? []).toHaveLength(0);

      // Re-render disposes listeners owned by the previous dropdown instance.
      trigger.dispatch('click', { stopPropagation: jest.fn() });
      expect(dom.documentListeners.get('click') ?? []).toHaveLength(1);
      const [page2] = buildSwapPage(ctx);
      expect(dom.documentListeners.get('click') ?? []).toHaveLength(0);
      expect(dom.documentListeners.get('keydown') ?? []).toHaveLength(0);

      // Select tsTON/STON: closes menu, switches tokens, and renders the cross-rate chart.
      const trigger2 = findById(page2, 'swapPairDropdownBtn')!;
      const menu2 = findById(page2, 'swapPairDropdownMenu')!;
      trigger2.dispatch('click', { stopPropagation: jest.fn() });
      expect(menu2.hidden).toBe(false);
      findById(menu2, 'swap-pair-tston-ston')!.dispatch('click', {
        stopPropagation: jest.fn(),
      });
      expect(state.offerToken).toBe('tsTON');
      expect(state.askToken).toBe('STON');
      expect(rerenders).toBe(1);
      expect(menu2.hidden).toBe(true);
      expect(trigger2.getAttribute('aria-expanded')).toBe('false');
      expect(dom.documentListeners.get('click') ?? []).toHaveLength(0);
      expect(dom.documentListeners.get('keydown') ?? []).toHaveLength(0);

      const [page3] = buildSwapPage(ctx);
      const trigger3 = findById(page3, 'swapPairDropdownBtn')!;
      const menu3 = findById(page3, 'swapPairDropdownMenu')!;
      expect(collectText(trigger3)).toContain('tsTON/STON');
      expect(findById(menu3, 'swap-pair-tston-ston')!.getAttribute('aria-selected')).toBe('true');
      expect(findById(page3, 'swapChartPairLabel')!.textContent).toBe('tsTON/STON');
      expect(findById(page3, 'swapChartSource')!.textContent).toBe('STON.fi · Cross');

      const registerIds = (node: unknown): void => {
        if (!node || typeof node === 'string' || typeof node !== 'object') return;
        const fake = node as FakeNode;
        if (fake.id) dom.elements.set(fake.id, fake);
        for (const child of fake.children ?? []) registerIds(child);
      };
      registerIds(page3);
      redrawSwapChart(ctx);
      await flushAsync();
      expect(fetchMock).toHaveBeenLastCalledWith('tsTON/STON', '7d', { throwOnError: true });
      expect(dom.elements.get('swapChartOverlay')!.hidden).toBe(true);
      expect(dom.elements.get('swapChartSource')!.textContent).toBe('STON.fi · Cross');
    } finally {
      dom.restore();
    }
  });

  it('swapView: pair dropdown supports full listbox keyboard navigation and detaches listeners on every close', () => {
    const dom = installFakeDom();
    try {
      resetSwapHistoryCache();
      const state = createSwapViewState();
      const fetchMock = jest.fn(async () =>
        makeLiveHistory('7d', [
          [1_800_000_000, 5],
          [1_800_003_600, 5.1],
        ])
      );
      const ctx = makeSwapCtx(state, 'mainnet', fetchMock);
      const [page] = buildSwapPage(ctx);
      const trigger = findById(page, 'swapPairDropdownBtn')!;
      const menu = findById(page, 'swapPairDropdownMenu')!;
      const options = menu.children as FakeNode[];
      expect(options).toHaveLength(6);
      const triggerFocus = jest.fn();
      (trigger as any).focus = triggerFocus;
      const optionFocus = options.map((option) => {
        const focus = jest.fn();
        (option as any).focus = focus;
        return focus;
      });

      // Trigger ArrowDown opens the listbox and focuses the first option.
      const openDown = {
        key: 'ArrowDown',
        preventDefault: jest.fn(),
        stopPropagation: jest.fn(),
      };
      trigger.dispatch('keydown', openDown);
      expect(openDown.preventDefault).toHaveBeenCalled();
      expect(openDown.stopPropagation).toHaveBeenCalled();
      expect(menu.hidden).toBe(false);
      expect(trigger.getAttribute('aria-expanded')).toBe('true');
      expect(optionFocus[0]).toHaveBeenCalledTimes(1);
      expect(dom.documentListeners.get('click') ?? []).toHaveLength(1);
      expect(dom.documentListeners.get('keydown') ?? []).toHaveLength(1);

      // ArrowDown/ArrowUp cycle focus across options with wrap-around.
      const down = { key: 'ArrowDown', preventDefault: jest.fn() };
      dom.dispatchDocument('keydown', down);
      expect(down.preventDefault).toHaveBeenCalled();
      expect(optionFocus[1]).toHaveBeenCalledTimes(1);
      const up = { key: 'ArrowUp', preventDefault: jest.fn() };
      dom.dispatchDocument('keydown', up);
      expect(up.preventDefault).toHaveBeenCalled();
      expect(optionFocus[0]).toHaveBeenCalledTimes(2);
      const wrapUp = { key: 'ArrowUp', preventDefault: jest.fn() };
      dom.dispatchDocument('keydown', wrapUp);
      expect(wrapUp.preventDefault).toHaveBeenCalled();
      expect(optionFocus[5]).toHaveBeenCalledTimes(1);

      // Home/End jump to the edges and ArrowDown wraps forward.
      const end = { key: 'End', preventDefault: jest.fn() };
      dom.dispatchDocument('keydown', end);
      expect(end.preventDefault).toHaveBeenCalled();
      expect(optionFocus[5]).toHaveBeenCalledTimes(2);
      const home = { key: 'Home', preventDefault: jest.fn() };
      dom.dispatchDocument('keydown', home);
      expect(home.preventDefault).toHaveBeenCalled();
      expect(optionFocus[0]).toHaveBeenCalledTimes(3);
      dom.dispatchDocument('keydown', { key: 'End', preventDefault: jest.fn() });
      expect(optionFocus[5]).toHaveBeenCalledTimes(3);
      const wrapDown = { key: 'ArrowDown', preventDefault: jest.fn() };
      dom.dispatchDocument('keydown', wrapDown);
      expect(wrapDown.preventDefault).toHaveBeenCalled();
      expect(optionFocus[0]).toHaveBeenCalledTimes(4);

      // Escape closes, refocuses the trigger, and detaches both listeners.
      const escape = { key: 'Escape', preventDefault: jest.fn() };
      dom.dispatchDocument('keydown', escape);
      expect(escape.preventDefault).toHaveBeenCalled();
      expect(menu.hidden).toBe(true);
      expect(trigger.getAttribute('aria-expanded')).toBe('false');
      expect(triggerFocus).toHaveBeenCalledTimes(1);
      expect(dom.documentListeners.get('click') ?? []).toHaveLength(0);
      expect(dom.documentListeners.get('keydown') ?? []).toHaveLength(0);

      // Trigger ArrowUp opens the listbox and focuses the last option.
      const openUp = {
        key: 'ArrowUp',
        preventDefault: jest.fn(),
        stopPropagation: jest.fn(),
      };
      trigger.dispatch('keydown', openUp);
      expect(openUp.preventDefault).toHaveBeenCalled();
      expect(openUp.stopPropagation).toHaveBeenCalled();
      expect(menu.hidden).toBe(false);
      expect(optionFocus[5]).toHaveBeenCalledTimes(4);

      // Tab closes without blocking default focus movement and detaches.
      const tab = { key: 'Tab', preventDefault: jest.fn() };
      dom.dispatchDocument('keydown', tab);
      expect(tab.preventDefault).not.toHaveBeenCalled();
      expect(menu.hidden).toBe(true);
      expect(trigger.getAttribute('aria-expanded')).toBe('false');
      expect(dom.documentListeners.get('click') ?? []).toHaveLength(0);
      expect(dom.documentListeners.get('keydown') ?? []).toHaveLength(0);

      // Click opens and focuses the selected option.
      trigger.dispatch('click', { stopPropagation: jest.fn() });
      expect(menu.hidden).toBe(false);
      expect(optionFocus[0]).toHaveBeenCalledTimes(5);

      // Outside click closes and detaches both document listeners.
      dom.dispatchDocument('click', { target: null });
      expect(menu.hidden).toBe(true);
      expect(dom.documentListeners.get('click') ?? []).toHaveLength(0);
      expect(dom.documentListeners.get('keydown') ?? []).toHaveLength(0);

      // Re-render disposal detaches listeners owned by the open dropdown.
      trigger.dispatch('click', { stopPropagation: jest.fn() });
      expect(dom.documentListeners.get('click') ?? []).toHaveLength(1);
      expect(dom.documentListeners.get('keydown') ?? []).toHaveLength(1);
      buildSwapPage(ctx);
      expect(dom.documentListeners.get('click') ?? []).toHaveLength(0);
      expect(dom.documentListeners.get('keydown') ?? []).toHaveLength(0);
    } finally {
      dom.restore();
    }
  });
});

describe('Wave 9 STON swap pairs', () => {
  it('swapView: resolves STON/USDT, STON/GRAM and tsTON/STON pairs and never falls back to GRAM/USDT', () => {
    expect(swapPairForTokens('STON', 'USDT')).toMatchObject({
      id: 'STON/USDT',
      base: 'STON',
      quote: 'USDT',
      chartSupported: true,
    });
    expect(swapPairForTokens('USDT', 'STON').id).toBe('STON/USDT');
    expect(swapPairForTokens('STON', 'GRAM')).toMatchObject({
      id: 'STON/GRAM',
      base: 'STON',
      quote: 'GRAM',
      chartSupported: true,
    });
    expect(swapPairForTokens('GRAM', 'STON').id).toBe('STON/GRAM');
    expect(swapPairForTokens('tsTON', 'STON')).toMatchObject({
      id: 'tsTON/STON',
      base: 'tsTON',
      quote: 'STON',
      chartSupported: true,
    });
    expect(swapPairForTokens('STON', 'tsTON').id).toBe('tsTON/STON');

    // Old behavior silently returned SWAP_PAIRS[0] (GRAM/USDT); unsupported
    // pairs must fail loudly instead.
    expect(() => swapPairForTokens('GRAM', 'GRAM')).toThrow(RangeError);
    expect(() => swapPairForTokens('USDT', 'USDT')).toThrow(/Unsupported swap pair: USDT\/USDT/);
    expect(() => swapPairForTokens('tsTON', 'tsTON')).toThrow(/Unsupported swap pair: tsTON\/tsTON/);

    const snapshot = makeLiveSnapshot(5, 5.4, 1, 1_800_000_000);
    snapshot.stonUsd = 0.3;
    expect(resolveSwapPairLiveRate(snapshot, 'STON/USDT')).toBeCloseTo(0.3, 9);
    expect(resolveSwapPairLiveRate(snapshot, 'STON/GRAM')).toBeCloseTo(0.3 / 5, 9);
    expect(resolveSwapPairLiveRate(snapshot, 'tsTON/STON')).toBeCloseTo(5.4 / 0.3, 9);

    const entry = (symbol: string, priceUsd: number) => ({
      symbol,
      priceUsd,
      diff24hPct: null,
      diff7dPct: null,
      diff30dPct: null,
      sources: ['stonfi'],
      updatedAtSec: 1_800_000_000,
    });
    const entryOnly: LiveMarketPricesSnapshot = {
      ...makeLiveSnapshot(5, 5.4, 1, 1_800_000_000),
      STON: entry('STON', 0.4) as any,
    };
    expect(resolveSwapPairLiveRate(entryOnly, 'STON/USDT')).toBeCloseTo(0.4, 9);
  });
});

describe('#65r hardening regressions', () => {
  afterEach(() => {
    clearLivePricesCache();
    resetSwapHistoryCache();
  });

  it('livePrices: throwOnError rejects on HTTP 500 and forceRefresh guards stale responses', async () => {
    const ohlcvBody = (
      rows: Array<{ timestampSec: number; open: number; high: number; low: number; price: number; volumeUsd: number }>
    ) => ({ points: rows });
    const serverErrFetch = (async () =>
      jsonResponse({}, { ok: false, status: 500 })) as unknown as typeof fetch;
    await expect(
      fetchSwapPairPriceHistory('STON/USDT', '7d', {
        fetchImpl: serverErrFetch,
        throwOnError: true,
      })
    ).rejects.toThrow(/HTTP 500/);

    clearLivePricesCache();
    let resolveSlow!: (value: unknown) => void;
    let resolveFast!: (value: unknown) => void;
    let callIdx = 0;
    const raceFetch = (async () => {
      callIdx += 1;
      if (callIdx === 1) {
        return new Promise((resolve) => {
          resolveSlow = resolve;
        });
      }
      return new Promise((resolve) => {
        resolveFast = resolve;
      });
    }) as unknown as typeof fetch;
    const p1 = fetchLivePairPriceHistory(0, '7d', { fetchImpl: raceFetch });
    const p2 = fetchLivePairPriceHistory(0, '7d', {
      fetchImpl: raceFetch,
      forceRefresh: true,
    });
    resolveFast(
      jsonResponse(
        ohlcvBody([
          { timestampSec: 1_766_260_000, open: 6.0, high: 6.1, low: 5.9, price: 6.05, volumeUsd: 10 },
          { timestampSec: 1_766_263_600, open: 6.05, high: 6.2, low: 6.0, price: 6.15, volumeUsd: 12 },
        ])
      )
    );
    const fresh = await p2;
    resolveSlow(
      jsonResponse(
        ohlcvBody([
          { timestampSec: 1_766_260_000, open: 4.0, high: 4.1, low: 3.9, price: 4.05, volumeUsd: 10 },
          { timestampSec: 1_766_263_600, open: 4.05, high: 4.2, low: 4.0, price: 4.15, volumeUsd: 12 },
        ])
      )
    );
    await p1;
    const cached = await fetchLivePairPriceHistory(0, '7d', {
      fetchImpl: raceFetch,
    });
    expect(cached).toBe(fresh);
    expect(cached!.points[1]!.price).toBeCloseTo(6.15, 9);
    expect(callIdx).toBe(2);
  });

  it('migrationPanel: rejects marketId >= 3 with clean unavailable error', () => {
    const registryMarket = {
      marketId: 3,
      activeVersion: 2,
      sunsetVersion: 1,
      sunsetPoolAddr: `0:${'1'.repeat(64)}`,
      activePoolAddr: `0:${'2'.repeat(64)}`,
      activeCodeHash: 'a'.repeat(64),
      migrationDeadline: 2_000_000_000,
    };
    const owner = `0:${'3'.repeat(64)}`;
    expect(() =>
      buildMigrationStep1ExitTx({
        registryMarket,
        asset: 'repay',
        opId: 1n,
        amount: 1_000_000n,
        owner,
        liveMode: true,
        kytAllowed: true,
      })
    ).toThrow(/Execution unavailable for this market yet/);
    expect(() =>
      buildMigrationStep2DepositTx({
        registryMarket,
        asset: 'sup',
        opId: 2n,
        amount: 1_000_000n,
        owner,
        liveMode: true,
        kytAllowed: true,
      })
    ).toThrow(/Execution unavailable for this market yet/);
  });

  it('localLedger: supports marketId >= 3 and normalizes GRAM/WTON/LST fallback prices', () => {
    const market3: MarketTelemetry = {
      ...DEMO_MARKETS[0]!,
      marketId: 3,
      name: 'STON / GRAM',
      colSymbol: 'STON',
      loanSymbol: 'GRAM',
      lltvPct: 62.5,
      oraclePriceUsd: 0,
      pairPrice: 0,
    };
    const record = buildLocalTestAccountRecord(
      `0:${'4'.repeat(64)}`,
      {
        wallet: { ton: 0, usdt: 0, tston: 0 },
        positions: {
          3: { colTokens: 100, supTokens: 0, debtTokens: 2, refundLoanTokens: 0, refundColTokens: 0 },
        },
        history: [],
      } as any,
      [...DEMO_MARKETS, market3],
      null
    );
    const pos3 = record.positions.find((p) => p.marketId === 3);
    expect(pos3).toBeDefined();
    expect(pos3!.marketName).toBe('STON / GRAM');
    // STON fallback $0.30 * 100 = $30; GRAM normalized to TON fallback $5.00 * 2 = $10;
    // HF = (30 * 0.625) / 10 = 1.875.
    expect(pos3!.healthFactor).toBeCloseTo(1.875, 4);
  });

  it('poolChart: draws OHLC liquidation line within wick range instead of edge tag', () => {
    const series: PoolChartPoint[] = [
      { timestampSec: 100, tvlUsd: 0, netFlowUsd: 0, volumeUsd: 10, supplyAprPct: 0, borrowAprPct: 0, priceUsd: 5.0, openUsd: 5.0, highUsd: 5.1, lowUsd: 4.9, utilizationPct: 0 },
      { timestampSec: 200, tvlUsd: 0, netFlowUsd: 0, volumeUsd: 12, supplyAprPct: 0, borrowAprPct: 0, priceUsd: 5.1, openUsd: 5.0, highUsd: 5.2, lowUsd: 4.2, utilizationPct: 0 },
    ];
    const rec = createRecordingChartContext();
    drawPoolChart(rec.ctx, {
      width: 360,
      height: 200,
      series,
      metric: 'price',
      timeframe: '1h',
      lang: 'en',
      lineStyle: 'candles',
      showVolume: false,
      showGrid: false,
      showLastLine: false,
      liquidationPrice: 4.4,
      liquidationLabel: 'Liq 4.40',
    });
    expect(rec.calls.fillTexts.some((t) => t.includes('↓'))).toBe(false);
    expect(rec.calls.fillTexts.some((t) => t.includes('Liq 4.40'))).toBe(true);
    // Horizontal liquidation line spans the plot width.
    expect(
      rec.calls.strokes.some((s) => {
        if (s.path.length !== 2) return false;
        const [a, b] = s.path;
        return (
          a!.type === 'move' &&
          b!.type === 'line' &&
          a!.y === b!.y &&
          Math.abs(Number(b!.x) - Number(a!.x)) > 100
        );
      })
    ).toBe(true);
  });

  it('tradeView & apiClient: unknown market HF target fails closed and pairPrice is 0 without loan USD price', () => {
    const market3: MarketTelemetry = {
      ...DEMO_MARKETS[0]!,
      marketId: 3,
      colSymbol: 'STON',
      loanSymbol: 'GRAM',
      oraclePriceUsd: 0.35,
      pairPrice: undefined,
    };
    const metrics = computeMarketMetrics(market3);
    expect(metrics.oraclePairPrice).toBe(0);

    expect(hfClassFromWad(1_020_000_000_000_000_000n, null)).toBe('');
    expect(hfClassFromWad(900_000_000_000_000_000n, null)).toBe('danger');

    const ctx = {
      state: { mode: 'mainnet', livePrices: null },
      tr: (_ru: string, en: string) => en,
    } as unknown as TradeViewContext;
    const hfPres = computeHfPresentation(ctx, market3, {
      pool: {} as any,
      position: {} as any,
      prices: {} as any,
      record: null,
      authoritativeHfWad: null,
      simulatorPreview: true,
    });
    expect(hfPres.hfTarget).toBeNull();
  });

  it('tradeView: style dropdown exposes candles, hollow and bars and OHLC live bridge carries OHLC', () => {
    const origDocument = (globalThis as { document?: unknown }).document;
    const makeEl = (tag: string): any => {
      const node: any = {
        tagName: tag.toUpperCase(),
        id: '',
        className: '',
        textContent: '',
        hidden: false,
        children: [],
        attributes: {},
        append(...items: any[]) {
          for (const item of items) node.children.push(item);
        },
        replaceChildren(...items: any[]) {
          node.children = [...items];
        },
        setAttribute(k: string, v: string) {
          node.attributes[k] = v;
        },
        addEventListener() {},
        classList: { add() {}, remove() {}, toggle() {} },
      };
      return node;
    };
    (globalThis as { document?: unknown }).document = {
      createElement: makeEl,
      createElementNS: (_ns: string, tag: string) => makeEl(tag),
      createTextNode: (t: string) => ({ textContent: t, children: [] }),
    };
    try {
      const ctx = {
        state: {
          mode: 'mainnet',
          lang: 'en',
          chartMetric: 'price',
          chartTimeframe: '7d',
          chartLineStyle: 'candles',
          chartOpenPopover: 'style',
          chartOptions: {
            logScale: false,
            showVolume: false,
            showGrid: true,
            showLastLine: true,
            showMa7: false,
            showEma20: false,
          },
          livePrices: makeLiveSnapshot(5.2, 5.6, 1, 1_800_000_000),
          livePriceHistory: {},
          selectedMarketId: 0,
        },
        tr: (_ru: string, en: string) => en,
        currentMetrics: (m: any) => computeMarketMetrics(m),
        onChartModeSelect: () => undefined,
        onTimeframeSelect: () => undefined,
        onChartPopoverToggle: () => undefined,
        onChartLineStyleSelect: () => undefined,
        onChartOptionToggle: () => undefined,
        onChartZoomReset: () => undefined,
      } as unknown as TradeViewContext;
      const card = buildExchangeChartCard(ctx, DEMO_MARKETS[0]!);
      const ids: string[] = [];
      const walk = (n: any) => {
        if (!n) return;
        if (n.id) ids.push(n.id);
        for (const c of n.children ?? []) walk(c);
      };
      walk(card);
      expect(ids).toEqual(
        expect.arrayContaining([
          'chart-style-opt-area',
          'chart-style-opt-line',
          'chart-style-opt-step',
          'chart-style-opt-candles',
          'chart-style-opt-hollow',
          'chart-style-opt-bars',
        ])
      );

      const history: LivePriceHistoryResult = {
        timeframe: '7d',
        source: 'indexer',
        points: [
          { timestampSec: 1_799_996_400, price: 5.0, open: 4.9, high: 5.1, low: 4.85, volumeUsd: 10 },
        ],
      };
      const bridged = priceSeriesForChart(ctx, DEMO_MARKETS[0]!, history);
      expect(bridged).toHaveLength(2);
      expect(bridged[1]).toMatchObject({
        timestampSec: 1_800_000_000,
        openUsd: 5.0,
        highUsd: 5.2,
        lowUsd: 5.0,
        priceUsd: 5.2,
      });
    } finally {
      (globalThis as { document?: unknown }).document = origDocument;
    }
  });
});

// ---------------------------------------------------------------------------
// Mobile UX/layout contracts: trade stacking, swap order, zero-shift readouts
// ---------------------------------------------------------------------------

describe('ChartsAndSwapFixes: mobile chart layout and swap readout', () => {
  const css = fs.readFileSync(path.resolve(__dirname, '../src/tma/src/app.css'), 'utf8');

  function braceBlock(source: string, marker: string): string {
    const start = source.indexOf(marker);
    if (start < 0) return '';
    const open = source.indexOf('{', start);
    if (open < 0) return '';
    let depth = 0;
    for (let i = open; i < source.length; i += 1) {
      if (source[i] === '{') depth += 1;
      else if (source[i] === '}') {
        depth -= 1;
        if (depth === 0) return source.slice(open + 1, i);
      }
    }
    return '';
  }

  it('app.css: braces balanced, every z-index stays at or below 300, and toast sits above modals', () => {
    let depth = 0;
    for (const ch of css) {
      if (ch === '{') depth += 1;
      else if (ch === '}') depth -= 1;
      expect(depth).toBeGreaterThanOrEqual(0);
    }
    expect(depth).toBe(0);
    const zIndexes = [...css.matchAll(/z-index:\s*(\d+)/g)].map((m) => Number(m[1]));
    expect(zIndexes.length).toBeGreaterThan(0);
    expect(Math.max(...zIndexes)).toBeLessThanOrEqual(300);
    expect(css).toMatch(/\.toast-pill\s*\{[^}]*z-index:\s*300;/s);
  });

  it('app.css: trade chart card stacks above the lower position card, and mobile timeframe menu is bounded', () => {
    expect(css).toMatch(
      /\.exchange-chart-card,\s*\.glass-card\.exchange-chart-card\s*\{[^}]*position:\s*relative;\s*z-index:\s*20;/s
    );
    expect(css).toMatch(
      /\.exchange-bottom-card,\s*\.glass-card\.exchange-bottom-card\s*\{[^}]*position:\s*relative;\s*z-index:\s*1;/s
    );
    const mobile = braceBlock(css, '@media (max-width: 720px)');
    expect(mobile).toContain('.chart-popover-menu');
    expect(mobile).toMatch(
      /\.chart-popover-menu[^{]*\{[^}]*max-height:\s*240px;/s
    );
    expect(mobile).toMatch(
      /\.chart-popover-menu[^{]*\{[^}]*overflow-y:\s*auto;/s
    );
    expect(mobile).toMatch(/left:\s*0;\s*right:\s*auto;/);
    expect(mobile).toMatch(/max-width:\s*calc\(100vw - 24px\)/);
    expect(mobile).toMatch(/\.exchange-chart-card[^{]*\{[^}]*padding:\s*14px 12px;/s);
    expect(mobile).toMatch(/\.pool-chart-canvas\s*\{[^}]*width:\s*100%/s);
  });

  it('app.css: mobile swap stacks form before chart and readout bars are fixed-height single-row', () => {
    const mobileSwap = braceBlock(css, '@media (max-width: 900px)');
    expect(mobileSwap).toMatch(/\.swap-grid\s+\.swap-ticket-card\s*\{\s*order:\s*1;/);
    expect(mobileSwap).toMatch(/\.swap-grid\s+\.swap-chart-card\s*\{\s*order:\s*2;/);
    // Desktop two-column swap grid stays chart left / form right.
    expect(css).toMatch(
      /\.exchange-grid\s*\{[^}]*grid-template-columns:\s*minmax\(0,\s*2fr\)\s*minmax\(320px,\s*1fr\)/s
    );
    // Single-row fixed-height readouts prevent any canvas jump while scrubbing.
    expect(css).toMatch(
      /\.chart-readout-bar\s*\{[^}]*flex-wrap:\s*nowrap;[^}]*height:\s*26px;[^}]*overflow:\s*hidden;/s
    );
    expect(css).toMatch(
      /\.swap-chart-readout\s*\{[^}]*flex-wrap:\s*nowrap;[^}]*height:\s*28px;[^}]*overflow:\s*hidden;/s
    );
    expect(css).toMatch(/\.swap-chart-hover-readout\s*\{[^}]*white-space:\s*nowrap;/s);
    expect(css).toMatch(/\.swap-chart-readout\s+\.chart-source-tag\s*\{[^}]*flex:\s*0 0 auto/s);
  });

  it('app.css: swap pair dropdown is stacked above chart/ticket, bounded, emerald-accented and mobile-safe', () => {
    expect(css).toMatch(
      /\.swap-chart-card\s*\{[^}]*position:\s*relative;\s*z-index:\s*20;/s
    );
    const menuBlock = braceBlock(css, '.swap-pair-menu');
    expect(menuBlock).toMatch(/max-height:\s*260px;/s);
    expect(menuBlock).toMatch(/overflow-y:\s*auto;/s);
    expect(menuBlock).toMatch(/max-width:\s*min\(260px,\s*calc\(100vw - 32px\)\)/s);
    expect(css).toMatch(
      /\.swap-pair-option\.active::before,\s*\.swap-pair-option\[aria-selected="true"\]::before\s*\{[^}]*background:\s*#6ee7b7;/s
    );
    expect(css).toMatch(/\.swap-pair-dropdown\s*\{[^}]*position:\s*relative;/s);
    const mobile = braceBlock(css, '@media (max-width: 720px)');
    expect(mobile).toContain('.swap-pair-menu');
    expect(mobile).toMatch(
      /\.swap-pair-menu\s*\{[^}]*left:\s*0;\s*right:\s*auto;/s
    );
    expect(mobile).toMatch(
      /\.swap-pair-menu\s*\{[^}]*min-width:\s*0;/s
    );
    expect(mobile).toMatch(
      /\.swap-pair-menu\s*\{[^}]*width:\s*min\(228px,\s*calc\(100vw - 24px\)\);/s
    );
    expect(mobile).toMatch(
      /\.swap-pair-menu\s*\{[^}]*max-width:\s*calc\(100vw - 24px\);/s
    );
    expect(mobile).toMatch(
      /\.swap-pair-menu\s*\{[^}]*max-height:\s*260px;\s*overflow-y:\s*auto;/s
    );
  });

  it('app.css: mobile swap pair menu stays inside the viewport at 360/375/390/414px when swap tools wrap', () => {
    const mobile = braceBlock(css, '@media (max-width: 720px)');
    const menuRule = mobile.match(/\.swap-pair-menu\s*\{([^}]*)\}/s)?.[1] ?? '';
    expect(menuRule).toMatch(/left:\s*0;\s*right:\s*auto;/);
    expect(menuRule).not.toMatch(/right:\s*0;/);
    const widthMatch = menuRule.match(
      /width:\s*min\((\d+)px,\s*calc\(100vw - (\d+)px\)\);/
    );
    const maxWidthMatch = menuRule.match(/max-width:\s*calc\(100vw - (\d+)px\);/);
    expect(widthMatch).not.toBeNull();
    expect(maxWidthMatch).not.toBeNull();
    const maxMenuWidth = Number(widthMatch![1]);
    const viewportGutter = Number(widthMatch![2]);
    expect(Number(maxWidthMatch![1])).toBe(viewportGutter);
    // Mobile chart card padding is 12px per side; a left-anchored menu whose
    // width is bounded by 100vw - 24px cannot overflow the viewport at any
    // of the audited narrow widths even after .swap-chart-tools wraps.
    expect(css).toMatch(
      /\.swap-chart-tools\s*\{[^}]*flex-wrap:\s*wrap;[^}]*min-width:\s*0;/s
    );
    expect(mobile).toMatch(
      /\.exchange-chart-card[^{]*\{[^}]*padding:\s*14px 12px;/s
    );
    for (const viewport of [360, 375, 390, 414]) {
      const menuWidth = Math.min(maxMenuWidth, viewport - viewportGutter);
      expect(menuWidth).toBeLessThanOrEqual(viewport - viewportGutter);
      // 12px card padding + left-anchored menu stays within the viewport.
      expect(12 + menuWidth).toBeLessThanOrEqual(viewport);
    }
  });

  it('tradeView: readout updates hover time in place without replacing the readout node', () => {
    const src = fs.readFileSync(
      path.resolve(__dirname, '../src/tma/src/app/tradeView.ts'),
      'utf8'
    );
    expect(src).toContain("const readout = el('div', 'chart-readout-bar')");
    expect(src).toContain("const hoverTime = el('span', 'mono', '')");
    expect(src).toMatch(/timeNode\.textContent\s*=/);
    expect(src).not.toMatch(/timeNode\.(?:style|className|hidden)/);
  });
});
