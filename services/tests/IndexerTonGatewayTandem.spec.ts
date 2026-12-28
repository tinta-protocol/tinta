import {
  clearLivePricesCache,
  fetchLivePairPriceHistory,
  fetchSwapPairPriceHistory,
  fetchWalletTokenBalances,
} from '../src/tma/src/livePrices';
import * as onchainHistory from '../src/tma/src/app/onchainHistory';
import {
  expectedTonNetworkId,
  fetchOnchainPqState,
  fetchTonApiMarketHistoryResult,
  onchainIndexerMarketActivityUrl,
  onchainIndexerPqStateUrl,
  onchainMarketEventsUrl,
  onchainPqStateUrl,
  parseIndexerMarketActivityResponse,
  parseIndexerOnchainPqStateResponse,
  parseOnchainPqStateResponse,
  type OnchainHistoryEntry,
  type OnchainMarketMeta,
} from '../src/tma/src/app/onchainHistory';
import {
  MAX_CONCURRENT_PQ_CHECKS,
  PqOnchainReconciliationError,
  precheckRestoredKeystoreAgainstOnchain,
  reconcileKeystoreAcrossOnchainPositions,
  reconcileKeystoreForOnchainPosition,
} from '../src/tma/src/app/pqOnchainGate';
import * as pqKeystoreModule from '../src/tma/src/pqKeystore';
import {
  makeAegisPqPublicMetadata,
  reconcileAegisPqPublicWithOnchain,
  type AegisPqKeystoreV1,
  type AegisPqKeystoreVault,
} from '../src/tma/src/pqKeystore';
import { actionApplyCustomUrl } from '../src/tma/src/app/settingsPanels';
import {
  clearOnchainMarketHistoryCache,
  ensureOnchainMarketHistory,
  getOnchainMarketHistoryState,
  type TradeViewContext,
} from '../src/tma/src/app/tradeView';
import { buildStonFiSwapTx, simulateStonFiSwap } from '../src/tma/src/stonfiClient';

const WALLET_ADDRESS = `0:${'a'.repeat(64)}`;
const POSITION_ADDRESS = `0:${'b'.repeat(64)}`;
const POOL_ADDRESS = `0:${'c'.repeat(64)}`;
const USDT_RAW =
  '0:b113a994b5024a16719f69139328eb759596c38a25f59028b146fecdc3621dfe';
const TSTON_RAW =
  '0:bdf3fa8098d129b54b4f73b5bac5d1e1fd91eb054169c3916dfc8ccd536d1000';
const STON_RAW =
  '0:3690254dc15b2297610cda60744a45f2b710aa4234b89adb630e99d79b01bd4f';

const MARKET: OnchainMarketMeta = {
  colSymbol: 'GRAM',
  loanSymbol: 'USDT',
  colJettonMaster: `0:${'1'.repeat(64)}`,
  loanJettonMaster: `0:${'2'.repeat(64)}`,
};

const ROOT_HEX = '9b'.repeat(32);

function jsonResponse(body: unknown, init: { ok?: boolean; status?: number } = {}): Response {
  const status = init.status ?? 200;
  return {
    ok: init.ok ?? (status >= 200 && status < 300),
    status,
    json: async () => body,
  } as unknown as Response;
}

function tonApiPqStateStack(rootHex = ROOT_HEX, height = 12, networkId = -239) {
  return {
    success: true,
    exit_code: 0,
    stack: [
      { type: 'num', num: BigInt(`0x${rootHex}`).toString() },
      { type: 'num', num: '0' },
      { type: 'num', num: String(height) },
      { type: 'num', num: String(networkId) },
    ],
  };
}

function tonApiPqStateStackWithSlots(
  slots: Array<{ nextLeaf: number; bitmap: string }>,
  rootHex = ROOT_HEX,
  height = 12,
  networkId = -239
) {
  return {
    success: true,
    exit_code: 0,
    stack: [
      { type: 'num', num: BigInt(`0x${rootHex}`).toString() },
      { type: 'num', num: '0' },
      { type: 'num', num: String(height) },
      { type: 'num', num: String(networkId) },
      { type: 'num', num: '0' },
      ...slots.flatMap((slot) => [
        { type: 'num', num: String(slot.nextLeaf) },
        { type: 'num', num: slot.bitmap },
      ]),
    ],
  };
}

function initializedIndexerPqState(overrides: Record<string, unknown> = {}) {
  return {
    network: 'mainnet',
    initialized: true,
    xmssRootHex: ROOT_HEX,
    xmssHeight: 12,
    networkId: -239,
    slots: zeroIndexerSlots(),
    ...overrides,
  };
}

function tonApiSupplyEvents() {
  return {
    events: [
      {
        event_id: `${'1'.repeat(64)}`,
        timestamp: 1700000100,
        actions: [
          {
            type: 'SmartContractExec',
            status: 'ok',
            SmartContractExec: { operation: '0xae200001' },
            base_transactions: [`${'e'.repeat(64)}`],
          },
          {
            type: 'JettonMint',
            status: 'ok',
            JettonMint: {
              amount: '5000000',
              jetton: { address: MARKET.loanJettonMaster, decimals: 6, symbol: 'USDT' },
            },
          },
        ],
      },
    ],
    next_from: 0,
  };
}

function sampleActivityEntry(index: number): OnchainHistoryEntry {
  const txHash = String(index).padStart(64, 'a');
  return {
    eventId: `ev-${index}`,
    timestampSec: 1700001000 - index,
    actionLabel: 'Supply',
    amountText: '12.5 USDT',
    success: true,
    pending: false,
    txHash,
    explorerUrl: `https://tonviewer.com/transaction/${txHash}`,
    direction: 'inflow',
    amountNum: 12.5,
    tokenSymbol: 'USDT',
    actorAddress: WALLET_ADDRESS,
    actorExplorerUrl: `https://tonviewer.com/address/${encodeURIComponent(WALLET_ADDRESS)}`,
  };
}

function createWalletTonApiFetch(
  calls: string[],
  indexerHandler: (url: string) => Promise<Response>
): typeof fetch {
  return (async (input: unknown) => {
    const url = String(input);
    calls.push(url);
    if (url.includes('/api/v1/wallet/')) {
      return indexerHandler(url);
    }
    if (url.endsWith('/jettons')) {
      return jsonResponse({
        balances: [
          { balance: '2500000', jetton: { address: USDT_RAW, decimals: 6 } },
          { balance: '4000000000', jetton: { address: TSTON_RAW, decimals: 9 } },
          { balance: '7000000000', jetton: { address: STON_RAW, decimals: 9 } },
        ],
      });
    }
    if (url.includes('tonapi.io/v2/accounts/')) {
      return jsonResponse({ balance: '9000000000' });
    }
    throw new Error(`unexpected URL: ${url}`);
  }) as unknown as typeof fetch;
}

function zeroIndexerSlots(): Array<{ slot: number; nextLeaf: number; bitmap: string }> {
  return [0, 1, 2, 3].map((slot) => ({
    slot,
    nextLeaf: 0,
    bitmap: '0x0000000000000000',
  }));
}

function uninitializedIndexerPqState(overrides: Record<string, unknown> = {}) {
  return {
    network: 'mainnet',
    initialized: false,
    xmssRootHex: '0'.repeat(64),
    xmssHeight: 0,
    networkId: -239,
    slots: zeroIndexerSlots(),
    ...overrides,
  };
}

function makeDummyKeystore(): AegisPqKeystoreV1 {
  const publicMeta = makeAegisPqPublicMetadata(ROOT_HEX, '11'.repeat(32), 12);
  return { public: publicMeta } as unknown as AegisPqKeystoreV1;
}

function validPositionAddress(index: number): string {
  return `0:${(index + 1).toString(16).padStart(64, '0')}`;
}

function ohlcvResponse(price: number): Response {
  return jsonResponse({
    points: [
      { timestampSec: 100, open: price, high: price + 0.5, low: Math.max(0.01, price - 0.5), price, volumeUsd: 10 },
      { timestampSec: 200, open: price, high: price + 0.5, low: Math.max(0.01, price - 0.5), price: price + 0.1, volumeUsd: 12 },
    ],
  });
}

async function observeControlledPqConcurrency<T>(
  expectedCalls: number,
  run: () => Promise<T>
): Promise<{ result: T; maxActive: number; timeouts: Array<number | undefined> }> {
  let active = 0;
  let maxActive = 0;
  let resolvedCount = 0;
  let resolvers: Array<() => void> = [];
  const timeouts: Array<number | undefined> = [];
  const spy = jest
    .spyOn(onchainHistory, 'fetchOnchainPqState')
    .mockImplementation(async (opts) => {
      timeouts.push(opts.timeoutMs);
      active += 1;
      maxActive = Math.max(maxActive, active);
      await new Promise<void>((resolve) => {
        resolvers.push(resolve);
      });
      active -= 1;
      return {
        initialized: false,
        xmssRootHex: '0'.repeat(64),
        xmssHeight: 0,
        networkId: -239,
      };
    });
  const promise = run();
  while (resolvedCount < expectedCalls) {
    if (resolvers.length === 0) {
      await new Promise<void>((resolve) => setTimeout(resolve, 0));
      continue;
    }
    const batch = resolvers;
    resolvers = [];
    for (const resolve of batch) {
      resolve();
      resolvedCount += 1;
    }
    await new Promise<void>((resolve) => setTimeout(resolve, 0));
  }
  const result = await promise;
  expect(spy).toHaveBeenCalledTimes(expectedCalls);
  expect(active).toBe(0);
  return { result, maxActive, timeouts };
}

describe('Indexer TON gateway tandem (Wave 3B)', () => {
  beforeEach(() => {
    clearLivePricesCache();
  });

  afterEach(() => {
    jest.restoreAllMocks();
    clearLivePricesCache();
  });

  describe('fetchWalletTokenBalances', () => {
    it('uses indexer first without calling tonapi.io and normalizes trailing slashes + optional params', async () => {
      const calls: string[] = [];
      const fetchImpl = (async (input: unknown) => {
        const url = String(input);
        calls.push(url);
        return jsonResponse({
          network: 'mainnet',
          ton: 3.5,
          usdt: 100.25,
          tston: 1.75,
          ston: 42,
          jettonsUnavailable: true,
          fetchedAtSec: 1700000500,
        });
      }) as unknown as typeof fetch;

      const balances = await fetchWalletTokenBalances(WALLET_ADDRESS, {
        network: 'mainnet',
        indexerBaseUrl: 'https://indexer.example///',
        usdtMaster: USDT_RAW,
        tstonMaster: TSTON_RAW,
        stonMaster: STON_RAW,
        fetchImpl,
        forceRefresh: true,
      });

      expect(balances).toEqual({
        address: WALLET_ADDRESS,
        ton: 3.5,
        usdt: 100.25,
        tston: 1.75,
        ston: 42,
        jettonsUnavailable: true,
        source: 'indexer',
        fetchedAtSec: 1700000500,
      });
      expect(calls).toHaveLength(1);
      expect(calls[0]).toBe(
        `https://indexer.example/api/v1/wallet/${encodeURIComponent(WALLET_ADDRESS)}/balances` +
          `?usdtMaster=${encodeURIComponent(USDT_RAW)}` +
          `&tstonMaster=${encodeURIComponent(TSTON_RAW)}` +
          `&stonMaster=${encodeURIComponent(STON_RAW)}` +
          `&fresh=1`
      );
      expect(calls.some((u) => u.includes('tonapi.io'))).toBe(false);
    });

    it('omits empty master query params and omits absent ston / false jettonsUnavailable', async () => {
      const calls: string[] = [];
      const fetchImpl = (async (input: unknown) => {
        calls.push(String(input));
        return jsonResponse({
          network: 'testnet',
          ton: 1,
          usdt: 2,
          tston: 3,
          ston: null,
          jettonsUnavailable: false,
          fetchedAtSec: 1700000600,
        });
      }) as unknown as typeof fetch;

      const balances = await fetchWalletTokenBalances(WALLET_ADDRESS, {
        network: 'testnet',
        indexerBaseUrl: 'https://indexer.example/',
        usdtMaster: '   ',
        tstonMaster: null,
        fetchImpl,
        forceRefresh: true,
      });

      expect(balances).toEqual({
        address: WALLET_ADDRESS,
        ton: 1,
        usdt: 2,
        tston: 3,
        source: 'indexer',
        fetchedAtSec: 1700000600,
      });
      expect(calls).toEqual([
        `https://indexer.example/api/v1/wallet/${encodeURIComponent(WALLET_ADDRESS)}/balances?fresh=1`,
      ]);
    });

    it('rejects network mismatch and silently falls back to tonapi.io', async () => {
      const calls: string[] = [];
      const fetchImpl = createWalletTonApiFetch(calls, async () =>
        jsonResponse({
          network: 'testnet',
          ton: 999,
          usdt: 999,
          tston: 999,
          fetchedAtSec: 1700000500,
        })
      );

      const balances = await fetchWalletTokenBalances(WALLET_ADDRESS, {
        network: 'mainnet',
        indexerBaseUrl: 'https://indexer.example',
        fetchImpl,
        forceRefresh: true,
      });

      expect(balances).toMatchObject({
        address: WALLET_ADDRESS,
        ton: 9,
        usdt: 2.5,
        tston: 4,
        ston: 7,
        source: 'tonapi',
      });
      expect(calls[0]).toContain('https://indexer.example/api/v1/wallet/');
      expect(calls.filter((u) => u.includes('tonapi.io'))).toHaveLength(2);
    });

    it.each([
      ['HTTP 502', async () => jsonResponse({ error: 'bad gateway' }, { status: 502 })],
      ['HTTP 503', async () => jsonResponse({ error: 'unavailable' }, { status: 503 })],
      ['HTTP 201 (non-200)', async () => jsonResponse({ network: 'mainnet', ton: 1, usdt: 1, tston: 1, fetchedAtSec: 1 }, { status: 201 })],
      ['network rejection', async () => { throw new Error('ECONNRESET'); }],
      ['malformed JSON', async () => ({ ok: true, status: 200, json: async () => { throw new SyntaxError('bad json'); } } as unknown as Response)],
      ['negative ton', async () => jsonResponse({ network: 'mainnet', ton: -1, usdt: 0, tston: 0, fetchedAtSec: 1 })],
      ['string balance', async () => jsonResponse({ network: 'mainnet', ton: '1', usdt: 0, tston: 0, fetchedAtSec: 1 })],
      ['invalid ston', async () => jsonResponse({ network: 'mainnet', ton: 1, usdt: 0, tston: 0, ston: -2, fetchedAtSec: 1 })],
      ['non-boolean jettonsUnavailable', async () => jsonResponse({ network: 'mainnet', ton: 1, usdt: 0, tston: 0, jettonsUnavailable: 'yes', fetchedAtSec: 1 })],
      ['zero fetchedAtSec', async () => jsonResponse({ network: 'mainnet', ton: 1, usdt: 0, tston: 0, fetchedAtSec: 0 })],
    ])('falls back silently to tonapi.io on indexer %s', async (_label, handler) => {
      const calls: string[] = [];
      const fetchImpl = createWalletTonApiFetch(calls, handler);

      const balances = await fetchWalletTokenBalances(WALLET_ADDRESS, {
        network: 'mainnet',
        indexerBaseUrl: 'https://indexer.example',
        fetchImpl,
        forceRefresh: true,
      });

      expect(balances?.source).toBe('tonapi');
      expect(balances?.ton).toBe(9);
      expect(calls[0]).toContain('https://indexer.example/api/v1/wallet/');
      expect(calls.filter((u) => u.includes('tonapi.io'))).toHaveLength(2);
    });

    it.each([undefined, null, '', '   '])(
      'skips indexer cleanly when indexerBaseUrl is %p',
      async (indexerBaseUrl) => {
        const calls: string[] = [];
        const fetchImpl = createWalletTonApiFetch(calls, async () => {
          throw new Error('indexer must not be called');
        });

        const balances = await fetchWalletTokenBalances(WALLET_ADDRESS, {
          network: 'mainnet',
          indexerBaseUrl,
          fetchImpl,
          forceRefresh: true,
        });

        expect(balances?.source).toBe('tonapi');
        expect(calls).toHaveLength(2);
        expect(calls.every((u) => u.startsWith('https://tonapi.io/v2/accounts/'))).toBe(true);
      }
    );

    it('keys cache by normalized indexerBaseUrl so different endpoints do not collide', async () => {
      const calls: string[] = [];
      const fetchImpl = (async (input: unknown) => {
        const url = String(input);
        calls.push(url);
        if (url.startsWith('https://idx-a.example/')) {
          return jsonResponse({
            network: 'mainnet',
            ton: 1,
            usdt: 0,
            tston: 0,
            fetchedAtSec: 1700000500,
          });
        }
        return jsonResponse({
          network: 'mainnet',
          ton: 2,
          usdt: 0,
          tston: 0,
          fetchedAtSec: 1700000501,
        });
      }) as unknown as typeof fetch;

      const first = await fetchWalletTokenBalances(WALLET_ADDRESS, {
        network: 'mainnet',
        indexerBaseUrl: 'https://idx-a.example/',
        fetchImpl,
      });
      const cached = await fetchWalletTokenBalances(WALLET_ADDRESS, {
        network: 'mainnet',
        indexerBaseUrl: 'https://idx-a.example',
        fetchImpl,
      });
      const second = await fetchWalletTokenBalances(WALLET_ADDRESS, {
        network: 'mainnet',
        indexerBaseUrl: 'https://idx-b.example',
        fetchImpl,
      });

      expect(first?.ton).toBe(1);
      expect(cached?.ton).toBe(1);
      expect(second?.ton).toBe(2);
      expect(calls).toHaveLength(2);
    });
  });

  describe('fetchOnchainPqState', () => {
    it('corroborates indexer initialized state with parallel TonAPI L1 and 4 validated slots', async () => {
      const calls: string[] = [];
      const fetchImpl = (async (input: unknown) => {
        const url = String(input);
        calls.push(url);
        if (url.includes('/api/v1/ton/pq-state/')) {
          return jsonResponse({
            network: 'mainnet',
            initialized: true,
            xmssRootHex: ROOT_HEX.toUpperCase(),
            xmssHeight: 12,
            networkId: -239,
            slots: [
              { slot: 3, nextLeaf: 0, bitmap: '0x0000000000000000' },
              { slot: 0, nextLeaf: 5, bitmap: '0x000000000000001F' },
              { slot: 2, nextLeaf: 1, bitmap: '0x0000000000000001' },
              { slot: 1, nextLeaf: 2, bitmap: '0x0000000000000003' },
            ],
          });
        }
        return jsonResponse(
          tonApiPqStateStackWithSlots([
            { nextLeaf: 5, bitmap: '0x000000000000001f' },
            { nextLeaf: 2, bitmap: '0x0000000000000003' },
            { nextLeaf: 1, bitmap: '0x0000000000000001' },
            { nextLeaf: 0, bitmap: '0x0000000000000000' },
          ])
        );
      }) as unknown as typeof fetch;

      const res = await fetchOnchainPqState({
        network: 'mainnet',
        positionAddress: POSITION_ADDRESS,
        indexerBaseUrl: 'https://indexer.example/',
        fetchImpl,
      });

      expect(res).toEqual({
        initialized: true,
        xmssRootHex: ROOT_HEX,
        xmssHeight: 12,
        networkId: -239,
        slots: [
          { slot: 0, nextLeaf: 5, bitmap: '0x000000000000001f' },
          { slot: 1, nextLeaf: 2, bitmap: '0x0000000000000003' },
          { slot: 2, nextLeaf: 1, bitmap: '0x0000000000000001' },
          { slot: 3, nextLeaf: 0, bitmap: '0x0000000000000000' },
        ],
      });
      expect(calls).toEqual([
        onchainIndexerPqStateUrl('https://indexer.example', POSITION_ADDRESS),
        onchainPqStateUrl('mainnet', POSITION_ADDRESS),
      ]);
    });

    it('rejects indexer response with null xmssRootHex/networkId and omitted slots, falling back to tonapi.io', async () => {
      const calls: string[] = [];
      const fetchImpl = (async (input: unknown) => {
        const url = String(input);
        calls.push(url);
        if (url.includes('/api/v1/ton/pq-state/')) {
          return jsonResponse({
            network: 'testnet',
            initialized: false,
            xmssRootHex: null,
            xmssHeight: 0,
            networkId: null,
          });
        }
        return jsonResponse(tonApiPqStateStack(ROOT_HEX, 12, -3));
      }) as unknown as typeof fetch;

      const res = await fetchOnchainPqState({
        network: 'testnet',
        positionAddress: POSITION_ADDRESS,
        indexerBaseUrl: 'https://indexer.example',
        fetchImpl,
      });

      expect(res).toEqual({
        initialized: true,
        xmssRootHex: ROOT_HEX,
        xmssHeight: 12,
        networkId: -3,
      });
      expect(calls).toEqual([
        onchainIndexerPqStateUrl('https://indexer.example', POSITION_ADDRESS),
        onchainPqStateUrl('testnet', POSITION_ADDRESS),
      ]);
    });

    it.each([
      ['network mismatch', async () => jsonResponse({ network: 'testnet', initialized: true, xmssRootHex: ROOT_HEX, xmssHeight: 12, networkId: -3 })],
      ['HTTP 502', async () => jsonResponse({}, { status: 502 })],
      ['HTTP 503', async () => jsonResponse({}, { status: 503 })],
      ['HTTP 201 (non-200)', async () => jsonResponse({ network: 'mainnet', initialized: true, xmssRootHex: ROOT_HEX, xmssHeight: 12, networkId: -239 }, { status: 201 })],
      ['network rejection', async () => { throw new Error('timeout'); }],
      ['malformed JSON', async () => ({ ok: true, status: 200, json: async () => { throw new Error('bad json'); } } as unknown as Response)],
      ['invalid root hex', async () => jsonResponse({ network: 'mainnet', initialized: true, xmssRootHex: 'abcd', xmssHeight: 12, networkId: -239 })],
      ['negative height', async () => jsonResponse({ network: 'mainnet', initialized: true, xmssRootHex: ROOT_HEX, xmssHeight: -1, networkId: -239 })],
      ['wrong networkId', async () => jsonResponse({
        network: 'mainnet',
        initialized: true,
        xmssRootHex: ROOT_HEX,
        xmssHeight: 12,
        networkId: -3,
        slots: [
          { slot: 0, nextLeaf: 0, bitmap: '0x0000000000000000' },
          { slot: 1, nextLeaf: 0, bitmap: '0x0000000000000000' },
          { slot: 2, nextLeaf: 0, bitmap: '0x0000000000000000' },
          { slot: 3, nextLeaf: 0, bitmap: '0x0000000000000000' },
        ],
      })],
      ['null networkId initialized true', async () => jsonResponse({
        network: 'mainnet',
        initialized: true,
        xmssRootHex: ROOT_HEX,
        xmssHeight: 12,
        networkId: null,
        slots: [
          { slot: 0, nextLeaf: 0, bitmap: '0x0000000000000000' },
          { slot: 1, nextLeaf: 0, bitmap: '0x0000000000000000' },
          { slot: 2, nextLeaf: 0, bitmap: '0x0000000000000000' },
          { slot: 3, nextLeaf: 0, bitmap: '0x0000000000000000' },
        ],
      })],
      ['slotless initialized false', async () => jsonResponse({
        network: 'mainnet',
        initialized: false,
        xmssRootHex: '0'.repeat(64),
        xmssHeight: 0,
        networkId: -239,
      })],
      ['incomplete slots', async () => jsonResponse({
        network: 'mainnet',
        initialized: true,
        xmssRootHex: ROOT_HEX,
        xmssHeight: 12,
        networkId: -239,
        slots: [{ slot: 0, nextLeaf: 0, bitmap: '0x0000000000000000' }],
      })],
      ['duplicate slot index', async () => jsonResponse({
        network: 'mainnet',
        initialized: true,
        xmssRootHex: ROOT_HEX,
        xmssHeight: 12,
        networkId: -239,
        slots: [
          { slot: 0, nextLeaf: 0, bitmap: '0x0000000000000000' },
          { slot: 0, nextLeaf: 0, bitmap: '0x0000000000000000' },
          { slot: 2, nextLeaf: 0, bitmap: '0x0000000000000000' },
          { slot: 3, nextLeaf: 0, bitmap: '0x0000000000000000' },
        ],
      })],
      ['invalid slot bitmap', async () => jsonResponse({
        network: 'mainnet',
        initialized: true,
        xmssRootHex: ROOT_HEX,
        xmssHeight: 12,
        networkId: -239,
        slots: [
          { slot: 0, nextLeaf: 0, bitmap: '0x1234' },
          { slot: 1, nextLeaf: 0, bitmap: '0x0000000000000000' },
          { slot: 2, nextLeaf: 0, bitmap: '0x0000000000000000' },
          { slot: 3, nextLeaf: 0, bitmap: '0x0000000000000000' },
        ],
      })],
    ])('falls back silently to tonapi.io on indexer %s', async (_label, indexerHandler) => {
      const calls: string[] = [];
      const signals: Array<AbortSignal | null | undefined> = [];
      const fetchImpl = (async (input: unknown, init?: RequestInit) => {
        const url = String(input);
        calls.push(url);
        signals.push(init?.signal);
        if (url.includes('/api/v1/ton/pq-state/')) {
          return indexerHandler();
        }
        return jsonResponse(tonApiPqStateStack());
      }) as unknown as typeof fetch;

      const res = await fetchOnchainPqState({
        network: 'mainnet',
        positionAddress: POSITION_ADDRESS,
        indexerBaseUrl: 'https://indexer.example',
        fetchImpl,
      });

      expect(res).toEqual({
        initialized: true,
        xmssRootHex: ROOT_HEX,
        xmssHeight: 12,
        networkId: -239,
      });
      expect(calls).toEqual([
        onchainIndexerPqStateUrl('https://indexer.example', POSITION_ADDRESS),
        onchainPqStateUrl('mainnet', POSITION_ADDRESS),
      ]);
      expect(signals[1]?.aborted ?? false).toBe(false);
    });

    it('skips indexer cleanly when indexerBaseUrl is missing/null', async () => {
      const calls: string[] = [];
      const fetchImpl = (async (input: unknown) => {
        calls.push(String(input));
        return jsonResponse(tonApiPqStateStack(ROOT_HEX, 8, -3));
      }) as unknown as typeof fetch;

      const res = await fetchOnchainPqState({
        network: 'testnet',
        positionAddress: POSITION_ADDRESS,
        indexerBaseUrl: null,
        fetchImpl,
      });

      expect(res?.networkId).toBe(-3);
      expect(calls).toEqual([onchainPqStateUrl('testnet', POSITION_ADDRESS)]);
    });

    it('issues indexer and TonAPI L1 corroboration concurrently within one shared deadline', async () => {
      const nowSpy = jest.spyOn(Date, 'now');
      let now = 1_000_000;
      nowSpy.mockImplementation(() => now);
      const calls: string[] = [];
      const fetchImpl = (async (input: unknown) => {
        const url = String(input);
        calls.push(url);
        if (url.includes('/api/v1/ton/pq-state/')) {
          // Even if the indexer burns the remaining wall-clock budget while
          // responding, TonAPI was already launched in parallel.
          now += 500;
          return jsonResponse({}, { status: 502 });
        }
        return jsonResponse(tonApiPqStateStack());
      }) as unknown as typeof fetch;

      try {
        const res = await fetchOnchainPqState({
          network: 'mainnet',
          positionAddress: POSITION_ADDRESS,
          indexerBaseUrl: 'https://indexer.example',
          timeoutMs: 500,
          fetchImpl,
        });
        expect(res).toEqual({
          initialized: true,
          xmssRootHex: ROOT_HEX,
          xmssHeight: 12,
          networkId: -239,
        });
        expect(calls).toEqual([
          onchainIndexerPqStateUrl('https://indexer.example', POSITION_ADDRESS),
          onchainPqStateUrl('mainnet', POSITION_ADDRESS),
        ]);
      } finally {
        nowSpy.mockRestore();
      }
    });

    it('starts indexer and TonAPI requests in parallel before either resolves', async () => {
      const started: string[] = [];
      const resolvers: Array<() => void> = [];
      const fetchImpl = (async (input: unknown) => {
        const url = String(input);
        started.push(url);
        await new Promise<void>((resolve) => {
          resolvers.push(resolve);
        });
        if (url.includes('/api/v1/ton/pq-state/')) {
          return jsonResponse(initializedIndexerPqState());
        }
        return jsonResponse(tonApiPqStateStackWithSlots(zeroIndexerSlots()));
      }) as unknown as typeof fetch;

      const pending = fetchOnchainPqState({
        network: 'mainnet',
        positionAddress: POSITION_ADDRESS,
        indexerBaseUrl: 'https://indexer.example',
        fetchImpl,
      });
      await new Promise<void>((resolve) => setTimeout(resolve, 0));
      expect(started).toEqual([
        onchainIndexerPqStateUrl('https://indexer.example', POSITION_ADDRESS),
        onchainPqStateUrl('mainnet', POSITION_ADDRESS),
      ]);
      expect(resolvers).toHaveLength(2);
      for (const resolve of resolvers) resolve();
      await expect(pending).resolves.not.toBeNull();
    });

    it('returns null without fetching when the shared deadline is already exhausted', async () => {
      const nowSpy = jest.spyOn(Date, 'now');
      nowSpy.mockReturnValueOnce(1_000_000).mockReturnValue(2_000_000);
      const fetchImpl = jest.fn();
      try {
        const res = await fetchOnchainPqState({
          network: 'mainnet',
          positionAddress: POSITION_ADDRESS,
          indexerBaseUrl: 'https://indexer.example',
          timeoutMs: 500,
          fetchImpl: fetchImpl as unknown as typeof fetch,
        });
        expect(res).toBeNull();
        expect(fetchImpl).not.toHaveBeenCalled();
      } finally {
        nowSpy.mockRestore();
      }
    });

    it('still falls back to tonapi.io when the shared budget has time remaining', async () => {
      const nowSpy = jest.spyOn(Date, 'now');
      let now = 2_000_000;
      nowSpy.mockImplementation(() => now);
      const calls: string[] = [];
      const fetchImpl = (async (input: unknown) => {
        const url = String(input);
        calls.push(url);
        if (url.includes('/api/v1/ton/pq-state/')) {
          // Consume part of the budget, leaving room for the fallback.
          now += 100;
          return jsonResponse({}, { status: 502 });
        }
        return jsonResponse(tonApiPqStateStack());
      }) as unknown as typeof fetch;

      try {
        const res = await fetchOnchainPqState({
          network: 'mainnet',
          positionAddress: POSITION_ADDRESS,
          indexerBaseUrl: 'https://indexer.example',
          timeoutMs: 500,
          fetchImpl,
        });
        expect(res).toEqual({
          initialized: true,
          xmssRootHex: ROOT_HEX,
          xmssHeight: 12,
          networkId: -239,
        });
        expect(calls).toEqual([
          onchainIndexerPqStateUrl('https://indexer.example', POSITION_ADDRESS),
          onchainPqStateUrl('mainnet', POSITION_ADDRESS),
        ]);
      } finally {
        nowSpy.mockRestore();
      }
    });

    describe('R2-NEW-1: mandatory parallel L1 corroboration', () => {
      function makeFetch(indexerBody: unknown, tonApiBody: unknown, calls: string[]) {
        return (async (input: unknown) => {
          const url = String(input);
          calls.push(url);
          if (url.includes('/api/v1/ton/pq-state/')) {
            return jsonResponse(indexerBody);
          }
          return jsonResponse(tonApiBody);
        }) as unknown as typeof fetch;
      }

      it('fails closed when a rogue indexer inflates nextLeaf (5 -> 1024)', async () => {
        const calls: string[] = [];
        const fetchImpl = makeFetch(
          initializedIndexerPqState({
            slots: [
              { slot: 0, nextLeaf: 1024, bitmap: '0x000000000000001f' },
              { slot: 1, nextLeaf: 0, bitmap: '0x0000000000000000' },
              { slot: 2, nextLeaf: 0, bitmap: '0x0000000000000000' },
              { slot: 3, nextLeaf: 0, bitmap: '0x0000000000000000' },
            ],
          }),
          tonApiPqStateStackWithSlots([
            { nextLeaf: 5, bitmap: '0x000000000000001f' },
            { nextLeaf: 0, bitmap: '0x0000000000000000' },
            { nextLeaf: 0, bitmap: '0x0000000000000000' },
            { nextLeaf: 0, bitmap: '0x0000000000000000' },
          ]),
          calls
        );

        const res = await fetchOnchainPqState({
          network: 'mainnet',
          positionAddress: POSITION_ADDRESS,
          indexerBaseUrl: 'https://indexer.example',
          fetchImpl,
        });
        expect(res).toBeNull();
        expect(calls).toEqual([
          onchainIndexerPqStateUrl('https://indexer.example', POSITION_ADDRESS),
          onchainPqStateUrl('mainnet', POSITION_ADDRESS),
        ]);
      });

      it('fails closed when a rogue indexer claims an extra consumed bitmap bit', async () => {
        const l1SlotsWith5 = [
          { nextLeaf: 5, bitmap: '0x000000000000001f' },
          { nextLeaf: 0, bitmap: '0x0000000000000000' },
          { nextLeaf: 0, bitmap: '0x0000000000000000' },
          { nextLeaf: 0, bitmap: '0x0000000000000000' },
        ];
        // delta === 0, extra bit 5 set in indexer bitmap.
        const sameLeafCalls: string[] = [];
        const sameLeaf = await fetchOnchainPqState({
          network: 'mainnet',
          positionAddress: POSITION_ADDRESS,
          indexerBaseUrl: 'https://indexer.example',
          fetchImpl: makeFetch(
            initializedIndexerPqState({
              slots: [
                { slot: 0, nextLeaf: 5, bitmap: '0x000000000000003f' },
                { slot: 1, nextLeaf: 0, bitmap: '0x0000000000000000' },
                { slot: 2, nextLeaf: 0, bitmap: '0x0000000000000000' },
                { slot: 3, nextLeaf: 0, bitmap: '0x0000000000000000' },
              ],
            }),
            tonApiPqStateStackWithSlots(l1SlotsWith5),
            sameLeafCalls
          ),
        });
        expect(sameLeaf).toBeNull();

        // delta === 1, shifted indexer bitmap still has an extra bit.
        const lagCalls: string[] = [];
        const laggedExtraBit = await fetchOnchainPqState({
          network: 'mainnet',
          positionAddress: POSITION_ADDRESS,
          indexerBaseUrl: 'https://indexer.example',
          fetchImpl: makeFetch(
            initializedIndexerPqState({
              slots: [
                { slot: 0, nextLeaf: 4, bitmap: '0x000000000000003f' },
                { slot: 1, nextLeaf: 0, bitmap: '0x0000000000000000' },
                { slot: 2, nextLeaf: 0, bitmap: '0x0000000000000000' },
                { slot: 3, nextLeaf: 0, bitmap: '0x0000000000000000' },
              ],
            }),
            tonApiPqStateStackWithSlots(l1SlotsWith5),
            lagCalls
          ),
        });
        expect(laggedExtraBit).toBeNull();
      });

      it('fails closed on indexer root/height mismatch and TonAPI networkId mismatch', async () => {
        const zeroSlots = zeroIndexerSlots();
        const rootMismatchCalls: string[] = [];
        const rootMismatch = await fetchOnchainPqState({
          network: 'mainnet',
          positionAddress: POSITION_ADDRESS,
          indexerBaseUrl: 'https://indexer.example',
          fetchImpl: makeFetch(
            initializedIndexerPqState({ xmssRootHex: 'aa'.repeat(32) }),
            tonApiPqStateStackWithSlots(zeroSlots),
            rootMismatchCalls
          ),
        });
        expect(rootMismatch).toBeNull();

        const heightMismatchCalls: string[] = [];
        const heightMismatch = await fetchOnchainPqState({
          network: 'mainnet',
          positionAddress: POSITION_ADDRESS,
          indexerBaseUrl: 'https://indexer.example',
          fetchImpl: makeFetch(
            initializedIndexerPqState({ xmssHeight: 13 }),
            tonApiPqStateStackWithSlots(zeroSlots),
            heightMismatchCalls
          ),
        });
        expect(heightMismatch).toBeNull();

        const networkMismatchCalls: string[] = [];
        const networkMismatch = await fetchOnchainPqState({
          network: 'mainnet',
          positionAddress: POSITION_ADDRESS,
          indexerBaseUrl: 'https://indexer.example',
          fetchImpl: makeFetch(
            initializedIndexerPqState(),
            tonApiPqStateStackWithSlots(zeroSlots, ROOT_HEX, 12, -3),
            networkMismatchCalls
          ),
        });
        expect(networkMismatch).toBeNull();
      });

      it('fails closed when indexer reports initialized:true and TonAPI is unavailable', async () => {
        const calls: string[] = [];
        const fetchImpl = (async (input: unknown) => {
          const url = String(input);
          calls.push(url);
          if (url.includes('/api/v1/ton/pq-state/')) {
            return jsonResponse(initializedIndexerPqState({ slots: zeroIndexerSlots() }));
          }
          return jsonResponse({}, { status: 503 });
        }) as unknown as typeof fetch;

        const res = await fetchOnchainPqState({
          network: 'mainnet',
          positionAddress: POSITION_ADDRESS,
          indexerBaseUrl: 'https://indexer.example',
          fetchImpl,
        });
        expect(res).toBeNull();
        expect(calls).toEqual([
          onchainIndexerPqStateUrl('https://indexer.example', POSITION_ADDRESS),
          onchainPqStateUrl('mainnet', POSITION_ADDRESS),
        ]);
      });

      it('returns fresher corroborated L1 state when the indexer lags by one leaf', async () => {
        const calls: string[] = [];
        const res = await fetchOnchainPqState({
          network: 'mainnet',
          positionAddress: POSITION_ADDRESS,
          indexerBaseUrl: 'https://indexer.example',
          fetchImpl: makeFetch(
            initializedIndexerPqState({
              slots: [
                { slot: 0, nextLeaf: 4, bitmap: '0x0000000000000007' },
                { slot: 1, nextLeaf: 0, bitmap: '0x0000000000000000' },
                { slot: 2, nextLeaf: 0, bitmap: '0x0000000000000000' },
                { slot: 3, nextLeaf: 0, bitmap: '0x0000000000000000' },
              ],
            }),
            tonApiPqStateStackWithSlots([
              { nextLeaf: 5, bitmap: '0x000000000000000f' },
              { nextLeaf: 0, bitmap: '0x0000000000000000' },
              { nextLeaf: 0, bitmap: '0x0000000000000000' },
              { nextLeaf: 0, bitmap: '0x0000000000000000' },
            ]),
            calls
          ),
        });
        expect(res).toEqual({
          initialized: true,
          xmssRootHex: ROOT_HEX,
          xmssHeight: 12,
          networkId: -239,
          slots: [
            { slot: 0, nextLeaf: 5, bitmap: '0x000000000000000f' },
            { slot: 1, nextLeaf: 0, bitmap: '0x0000000000000000' },
            { slot: 2, nextLeaf: 0, bitmap: '0x0000000000000000' },
            { slot: 3, nextLeaf: 0, bitmap: '0x0000000000000000' },
          ],
        });
        expect(calls).toHaveLength(2);
      });
    });
  });

  describe('fetchTonApiMarketHistoryResult', () => {
    it('uses indexer first, slices to target limit, and makes zero tonapi.io calls', async () => {
      const calls: string[] = [];
      const fetchImpl = (async (input: unknown) => {
        calls.push(String(input));
        return jsonResponse({
          network: 'mainnet',
          entries: [
            sampleActivityEntry(1),
            sampleActivityEntry(2),
            sampleActivityEntry(3),
          ],
          rawEventCount: 15,
          pagesFetched: 2,
        });
      }) as unknown as typeof fetch;

      const res = await fetchTonApiMarketHistoryResult({
        network: 'mainnet',
        poolAddress: POOL_ADDRESS,
        market: MARKET,
        marketId: 0,
        limit: 2,
        indexerBaseUrl: 'https://indexer.example///',
        fetchImpl,
      });

      expect(res).toEqual({
        entries: [sampleActivityEntry(1), sampleActivityEntry(2)],
        rawEventCount: 15,
        pagesFetched: 2,
      });
      expect(calls).toEqual([
        onchainIndexerMarketActivityUrl('https://indexer.example', 0, 2),
      ]);
      expect(calls.some((u) => u.includes('tonapi.io'))).toBe(false);
    });

    it('R4-NEW-12: falls back to TonAPI when capped indexer activity has raw events but zero decoded entries', async () => {
      const calls: string[] = [];
      const fetchImpl = (async (input: unknown) => {
        const url = String(input);
        calls.push(url);
        if (url.includes('/api/v1/markets/')) {
          return jsonResponse({
            network: 'mainnet',
            entries: [],
            rawEventCount: 50,
            pagesFetched: 1,
          });
        }
        return jsonResponse(tonApiSupplyEvents());
      }) as unknown as typeof fetch;

      const res = await fetchTonApiMarketHistoryResult({
        network: 'mainnet',
        poolAddress: POOL_ADDRESS,
        market: MARKET,
        marketId: 0,
        limit: 12,
        indexerBaseUrl: 'https://indexer.example',
        fetchImpl,
      });

      expect(res).not.toBeNull();
      expect(res!.entries).toHaveLength(1);
      expect(res!.entries[0]!.actionLabel).toBe('Supply');
      expect(calls).toEqual([
        onchainIndexerMarketActivityUrl('https://indexer.example', 0, 12),
        onchainMarketEventsUrl('mainnet', POOL_ADDRESS, 50),
      ]);
    });

    it('R4-NEW-12: does not call TonAPI when indexer activity is valid with zero entries and zero raw events', async () => {
      const calls: string[] = [];
      const fetchImpl = (async (input: unknown) => {
        calls.push(String(input));
        return jsonResponse({
          network: 'mainnet',
          entries: [],
          rawEventCount: 0,
          pagesFetched: 2,
        });
      }) as unknown as typeof fetch;

      const res = await fetchTonApiMarketHistoryResult({
        network: 'mainnet',
        poolAddress: POOL_ADDRESS,
        market: MARKET,
        marketId: 0,
        limit: 12,
        indexerBaseUrl: 'https://indexer.example',
        fetchImpl,
      });

      expect(res).toEqual({ entries: [], rawEventCount: 0, pagesFetched: 2 });
      expect(calls).toEqual([
        onchainIndexerMarketActivityUrl('https://indexer.example', 0, 12),
      ]);
    });

    it.each([
      ['network mismatch', async () => jsonResponse({ network: 'testnet', entries: [sampleActivityEntry(1)], rawEventCount: 1, pagesFetched: 1 })],
      ['HTTP 502', async () => jsonResponse({}, { status: 502 })],
      ['HTTP 503', async () => jsonResponse({}, { status: 503 })],
      ['HTTP 201 (non-200)', async () => jsonResponse({ network: 'mainnet', entries: [], rawEventCount: 0, pagesFetched: 1 }, { status: 201 })],
      ['network rejection', async () => { throw new Error('boom'); }],
      ['malformed JSON', async () => ({ ok: true, status: 200, json: async () => { throw new Error('bad json'); } } as unknown as Response)],
      ['invalid direction', async () => jsonResponse({
        network: 'mainnet',
        entries: [{ ...sampleActivityEntry(1), direction: 'sideways' }],
        rawEventCount: 1,
        pagesFetched: 1,
      })],
      ['unsafe explorerUrl', async () => jsonResponse({
        network: 'mainnet',
        entries: [{ ...sampleActivityEntry(1), explorerUrl: 'javascript:alert(1)' }],
        rawEventCount: 1,
        pagesFetched: 1,
      })],
      ['unsafe actorExplorerUrl', async () => jsonResponse({
        network: 'mainnet',
        entries: [{ ...sampleActivityEntry(1), actorExplorerUrl: 'http://insecure.example' }],
        rawEventCount: 1,
        pagesFetched: 1,
      })],
      ['empty eventId', async () => jsonResponse({
        network: 'mainnet',
        entries: [{ ...sampleActivityEntry(1), eventId: '' }],
        rawEventCount: 1,
        pagesFetched: 1,
      })],
      ['non-finite amountNum', async () => jsonResponse({
        network: 'mainnet',
        entries: [{ ...sampleActivityEntry(1), amountNum: Number.NaN }],
        rawEventCount: 1,
        pagesFetched: 1,
      })],
      ['negative pagesFetched', async () => jsonResponse({
        network: 'mainnet',
        entries: [],
        rawEventCount: 0,
        pagesFetched: -1,
      })],
    ])('falls back silently to tonapi.io on indexer %s', async (_label, indexerHandler) => {
      const calls: string[] = [];
      const fetchImpl = (async (input: unknown) => {
        const url = String(input);
        calls.push(url);
        if (url.includes('/api/v1/markets/')) {
          return indexerHandler();
        }
        return jsonResponse(tonApiSupplyEvents());
      }) as unknown as typeof fetch;

      const res = await fetchTonApiMarketHistoryResult({
        network: 'mainnet',
        poolAddress: POOL_ADDRESS,
        market: MARKET,
        marketId: 1,
        limit: 12,
        indexerBaseUrl: 'https://indexer.example',
        fetchImpl,
      });

      expect(res).not.toBeNull();
      expect(res!.entries).toHaveLength(1);
      expect(res!.entries[0]!.actionLabel).toBe('Supply');
      expect(calls).toEqual([
        onchainIndexerMarketActivityUrl('https://indexer.example', 1, 12),
        onchainMarketEventsUrl('mainnet', POOL_ADDRESS, 50),
      ]);
    });

    it.each([
      { label: 'null indexerBaseUrl', indexerBaseUrl: null, marketId: 0 },
      { label: 'missing indexerBaseUrl', indexerBaseUrl: undefined, marketId: 0 },
      { label: 'missing marketId', indexerBaseUrl: 'https://indexer.example', marketId: undefined },
      { label: 'negative marketId', indexerBaseUrl: 'https://indexer.example', marketId: -1 },
      { label: 'non-integer marketId', indexerBaseUrl: 'https://indexer.example', marketId: 1.5 },
    ])('skips indexer cleanly for $label', async ({ indexerBaseUrl, marketId }) => {
      const calls: string[] = [];
      const fetchImpl = (async (input: unknown) => {
        calls.push(String(input));
        return jsonResponse(tonApiSupplyEvents());
      }) as unknown as typeof fetch;

      const res = await fetchTonApiMarketHistoryResult({
        network: 'mainnet',
        poolAddress: POOL_ADDRESS,
        market: MARKET,
        limit: 12,
        indexerBaseUrl,
        marketId,
        fetchImpl,
      });

      expect(res?.entries).toHaveLength(1);
      expect(calls).toEqual([onchainMarketEventsUrl('mainnet', POOL_ADDRESS, 50)]);
    });
  });

  describe('pqOnchainGate indexerBaseUrl forwarding', () => {
    it('forwards indexerBaseUrl in all three gate functions', async () => {
      const spy = jest.spyOn(onchainHistory, 'fetchOnchainPqState').mockResolvedValue(null);
      const dummyKeystore = {
        public: { root_hex: ROOT_HEX, height: 12, slots: [] },
      } as unknown as AegisPqKeystoreV1;
      const dummyVault = {} as AegisPqKeystoreVault;
      const indexerBaseUrl = 'https://indexer.example/';

      await expect(
        reconcileKeystoreForOnchainPosition({
          vault: dummyVault,
          expectedKeystore: dummyKeystore,
          passphrase: 'pass',
          mode: 'mainnet',
          positionAddress: POSITION_ADDRESS,
          indexerBaseUrl,
          timeoutMs: 4000,
        })
      ).rejects.toBeInstanceOf(PqOnchainReconciliationError);

      await expect(
        reconcileKeystoreAcrossOnchainPositions({
          vault: dummyVault,
          expectedKeystore: dummyKeystore,
          passphrase: 'pass',
          mode: 'testnet',
          positions: [{ positionAddress: POSITION_ADDRESS }],
          indexerBaseUrl,
          requireComplete: true,
        })
      ).rejects.toBeInstanceOf(PqOnchainReconciliationError);

      await expect(
        precheckRestoredKeystoreAgainstOnchain({
          keystore: dummyKeystore,
          mode: 'mainnet',
          positions: [{ positionAddress: POSITION_ADDRESS }],
          indexerBaseUrl,
        })
      ).rejects.toBeInstanceOf(PqOnchainReconciliationError);

      expect(spy).toHaveBeenCalledTimes(3);
      expect(spy).toHaveBeenNthCalledWith(
        1,
        expect.objectContaining({
          network: 'mainnet',
          positionAddress: POSITION_ADDRESS,
          indexerBaseUrl,
          timeoutMs: 4000,
        })
      );
      expect(spy).toHaveBeenNthCalledWith(
        2,
        expect.objectContaining({
          network: 'testnet',
          positionAddress: POSITION_ADDRESS,
          indexerBaseUrl,
          timeoutMs: expect.any(Number),
        })
      );
      expect(spy).toHaveBeenNthCalledWith(
        3,
        expect.objectContaining({
          network: 'mainnet',
          positionAddress: POSITION_ADDRESS,
          indexerBaseUrl,
          timeoutMs: expect.any(Number),
        })
      );
    });
  });

  describe('R4-NEW-2: signed getPqState stack number parsing', () => {
    const signedStack = (networkIdRaw: unknown) => ({
      success: true,
      exit_code: 0,
      stack: [
        { type: 'num', num: BigInt(`0x${ROOT_HEX}`).toString() },
        { type: 'num', num: '0' },
        { type: 'num', num: '12' },
        { type: 'num', num: networkIdRaw },
      ],
    });

    it('parses signed hex (-0xef / -0x3) and signed decimal stack numbers', () => {
      expect(parseOnchainPqStateResponse(signedStack('-0xef'), 'mainnet')).toMatchObject({
        initialized: true,
        networkId: -239,
      });
      expect(parseOnchainPqStateResponse(signedStack('-0x3'), 'testnet')).toMatchObject({
        initialized: true,
        networkId: -3,
      });
      expect(parseOnchainPqStateResponse(signedStack('+0xef'))?.networkId).toBe(239);
      expect(parseOnchainPqStateResponse(signedStack('-239'), 'mainnet')?.networkId).toBe(-239);
      expect(parseOnchainPqStateResponse(signedStack(-239), 'mainnet')?.networkId).toBe(-239);
    });

    it('rejects malformed signed stack numbers without throwing', () => {
      for (const bad of [
        '--0x1',
        '-',
        '- 0x1',
        '+-1',
        '+',
        '0x',
        '-0x',
        '1.5',
        Number.NaN,
        1.5,
      ]) {
        expect(() => parseOnchainPqStateResponse(signedStack(bad))).not.toThrow();
        expect(parseOnchainPqStateResponse(signedStack(bad))?.networkId).toBeNull();
        expect(parseOnchainPqStateResponse(signedStack(bad), 'mainnet')).toBeNull();
      }
    });
  });

  describe('Wave 6C F-01/ARCH-4: PQ pre-sign fail-closed + networkId enforcement', () => {
    it('requires complete zeroed slots, zero root and expected/zero networkId for uninitialized indexer state', () => {
      expect(parseIndexerOnchainPqStateResponse(uninitializedIndexerPqState(), 'mainnet')).toEqual({
        initialized: false,
        xmssRootHex: '0'.repeat(64),
        xmssHeight: 0,
        networkId: -239,
        slots: zeroIndexerSlots(),
      });
      expect(
        parseIndexerOnchainPqStateResponse(uninitializedIndexerPqState({ networkId: 0 }), 'mainnet')
      ).toMatchObject({ initialized: false, networkId: 0 });
      expect(
        parseIndexerOnchainPqStateResponse(
          uninitializedIndexerPqState({ slots: undefined }),
          'mainnet'
        )
      ).toBeNull();
      expect(
        parseIndexerOnchainPqStateResponse(
          uninitializedIndexerPqState({ xmssRootHex: null }),
          'mainnet'
        )
      ).toBeNull();
      expect(
        parseIndexerOnchainPqStateResponse(
          uninitializedIndexerPqState({ networkId: null }),
          'mainnet'
        )
      ).toBeNull();
      expect(
        parseIndexerOnchainPqStateResponse(
          uninitializedIndexerPqState({ networkId: -3 }),
          'mainnet'
        )
      ).toBeNull();
      expect(
        parseIndexerOnchainPqStateResponse(
          uninitializedIndexerPqState({
            slots: zeroIndexerSlots().map((slot, index) =>
              index === 0 ? { ...slot, nextLeaf: 1 } : slot
            ),
          }),
          'mainnet'
        )
      ).toBeNull();
      expect(
        parseIndexerOnchainPqStateResponse(
          uninitializedIndexerPqState({ network: 'testnet' }),
          'mainnet'
        )
      ).toBeNull();
    });

    it('requires complete slots and expected networkId for initialized indexer state', () => {
      const valid = {
        network: 'mainnet',
        initialized: true,
        xmssRootHex: ROOT_HEX,
        xmssHeight: 12,
        networkId: -239,
        slots: zeroIndexerSlots(),
      };
      expect(parseIndexerOnchainPqStateResponse(valid, 'mainnet')).toEqual({
        initialized: true,
        xmssRootHex: ROOT_HEX,
        xmssHeight: 12,
        networkId: -239,
        slots: zeroIndexerSlots(),
      });
      expect(parseIndexerOnchainPqStateResponse({ ...valid, slots: undefined }, 'mainnet')).toBeNull();
      expect(parseIndexerOnchainPqStateResponse({ ...valid, networkId: -3 }, 'mainnet')).toBeNull();
      expect(parseIndexerOnchainPqStateResponse({ ...valid, networkId: null }, 'mainnet')).toBeNull();
      expect(
        parseIndexerOnchainPqStateResponse({ ...valid, xmssRootHex: '0'.repeat(64) }, 'mainnet')
      ).toBeNull();
    });

    it('parseOnchainPqStateResponse enforces expected networkId when supplied and stays backward-compatible without it', () => {
      expect(parseOnchainPqStateResponse(tonApiPqStateStack(ROOT_HEX, 12, -239), 'mainnet')).not.toBeNull();
      expect(parseOnchainPqStateResponse(tonApiPqStateStack(ROOT_HEX, 12, -3), 'mainnet')).toBeNull();
      expect(parseOnchainPqStateResponse(tonApiPqStateStack(ROOT_HEX, 12, -3), 'testnet')).not.toBeNull();
      expect(parseOnchainPqStateResponse(tonApiPqStateStack(ROOT_HEX, 12, -3))?.networkId).toBe(-3);
    });

    it('fails closed when indexer initialized:false conflicts with TonAPI initialized state', async () => {
      const calls: string[] = [];
      const fetchImpl = (async (input: unknown) => {
        const url = String(input);
        calls.push(url);
        if (url.includes('/api/v1/ton/pq-state/')) {
          return jsonResponse(uninitializedIndexerPqState());
        }
        return jsonResponse(tonApiPqStateStack(ROOT_HEX, 12, -239));
      }) as unknown as typeof fetch;

      const res = await fetchOnchainPqState({
        network: 'mainnet',
        positionAddress: POSITION_ADDRESS,
        indexerBaseUrl: 'https://indexer.example',
        fetchImpl,
      });

      expect(res).toBeNull();
      expect(calls).toEqual([
        onchainIndexerPqStateUrl('https://indexer.example', POSITION_ADDRESS),
        onchainPqStateUrl('mainnet', POSITION_ADDRESS),
      ]);
      expect(new URL(calls[0]!).searchParams.get('fresh')).toBe('1');
    });

    it('fails closed when corroborating TonAPI is unavailable for indexer initialized:false', async () => {
      const calls: string[] = [];
      const fetchImpl = (async (input: unknown) => {
        const url = String(input);
        calls.push(url);
        if (url.includes('/api/v1/ton/pq-state/')) {
          return jsonResponse(uninitializedIndexerPqState());
        }
        return jsonResponse({}, { status: 503 });
      }) as unknown as typeof fetch;

      const res = await fetchOnchainPqState({
        network: 'mainnet',
        positionAddress: POSITION_ADDRESS,
        indexerBaseUrl: 'https://indexer.example',
        fetchImpl,
      });

      expect(res).toBeNull();
      expect(calls).toEqual([
        onchainIndexerPqStateUrl('https://indexer.example', POSITION_ADDRESS),
        onchainPqStateUrl('mainnet', POSITION_ADDRESS),
      ]);
    });

    it('accepts uninitialized state only when TonAPI also reports uninitialized', async () => {
      const calls: string[] = [];
      const fetchImpl = (async (input: unknown) => {
        const url = String(input);
        calls.push(url);
        if (url.includes('/api/v1/ton/pq-state/')) {
          return jsonResponse(uninitializedIndexerPqState());
        }
        return jsonResponse(tonApiPqStateStack('0'.repeat(64), 0, 0));
      }) as unknown as typeof fetch;

      const res = await fetchOnchainPqState({
        network: 'mainnet',
        positionAddress: POSITION_ADDRESS,
        indexerBaseUrl: 'https://indexer.example',
        fetchImpl,
      });

      expect(res).toEqual({
        initialized: false,
        xmssRootHex: '0'.repeat(64),
        xmssHeight: 0,
        networkId: 0,
      });
      expect(calls).toHaveLength(2);
    });

    it('reconcileAegisPqPublicWithOnchain enforces expectedNetworkId and rejects missing/mismatched networkId', () => {
      const keystore = makeDummyKeystore();
      const onchain = {
        initialized: true,
        xmssRootHex: ROOT_HEX,
        xmssHeight: 12,
        networkId: -239,
        slots: zeroIndexerSlots(),
      };
      const reconciled = reconcileAegisPqPublicWithOnchain(keystore.public, onchain, -239);
      expect(reconciled.root_hex).toBe(ROOT_HEX);
      expect(() =>
        reconcileAegisPqPublicWithOnchain(keystore.public, { ...onchain, networkId: -3 }, -239)
      ).toThrow(PqOnchainReconciliationError);
      expect(() =>
        reconcileAegisPqPublicWithOnchain(keystore.public, { ...onchain, networkId: null }, -239)
      ).toThrow(PqOnchainReconciliationError);
      expect(() =>
        reconcileAegisPqPublicWithOnchain(keystore.public, { ...onchain, networkId: undefined }, -239)
      ).toThrow(PqOnchainReconciliationError);
    });

    it('precheckRestoredKeystoreAgainstOnchain rejects initialized state from another network', async () => {
      const keystore = makeDummyKeystore();
      const spy = jest.spyOn(onchainHistory, 'fetchOnchainPqState').mockResolvedValue({
        initialized: true,
        xmssRootHex: ROOT_HEX,
        xmssHeight: 12,
        networkId: -3,
        slots: zeroIndexerSlots(),
      });
      await expect(
        precheckRestoredKeystoreAgainstOnchain({
          keystore,
          mode: 'mainnet',
          network: 'mainnet',
          positions: [{ positionAddress: POSITION_ADDRESS }],
        })
      ).rejects.toBeInstanceOf(PqOnchainReconciliationError);
      expect(spy).toHaveBeenCalledWith(
        expect.objectContaining({ network: 'mainnet', positionAddress: POSITION_ADDRESS })
      );
    });

    it('passes expectedNetworkId into the locked vault reconciliation in pre-sign and multi-position gates', async () => {
      const fetchSpy = jest.spyOn(onchainHistory, 'fetchOnchainPqState').mockResolvedValue({
        initialized: true,
        xmssRootHex: ROOT_HEX,
        xmssHeight: 12,
        networkId: -3,
        slots: zeroIndexerSlots(),
      });
      const reconcileSpy = jest
        .spyOn(pqKeystoreModule, 'reconcileAegisPqKeystoreWithOnchainStateFromVault')
        .mockImplementation(async (params) => ({
          keystore: params.expectedKeystore as AegisPqKeystoreV1,
          updated: false,
        }));
      const keystore = makeDummyKeystore();
      const vault = {} as AegisPqKeystoreVault;

      await reconcileKeystoreForOnchainPosition({
        vault,
        expectedKeystore: keystore,
        passphrase: 'pass',
        mode: 'testnet',
        network: 'testnet',
        positionAddress: POSITION_ADDRESS,
      });
      expect(reconcileSpy).toHaveBeenLastCalledWith(
        expect.objectContaining({ expectedNetworkId: -3 })
      );

      await reconcileKeystoreAcrossOnchainPositions({
        vault,
        expectedKeystore: keystore,
        passphrase: 'pass',
        mode: 'mainnet',
        network: 'mainnet',
        positions: [{ positionAddress: POSITION_ADDRESS }],
      });
      expect(reconcileSpy).toHaveBeenLastCalledWith(
        expect.objectContaining({ expectedNetworkId: -239 })
      );
      expect(fetchSpy).toHaveBeenCalledTimes(2);
    });
  });

  describe('Wave 6C F-11: recovery precheck verificationPending', () => {
    it('reports verificationPending when there are no usable deployed positions or in demo mode', async () => {
      const spy = jest.spyOn(onchainHistory, 'fetchOnchainPqState');
      const keystore = makeDummyKeystore();
      await expect(
        precheckRestoredKeystoreAgainstOnchain({
          keystore,
          mode: 'mainnet',
          positions: [],
        })
      ).resolves.toEqual({
        trailsOnchain: false,
        checked: 0,
        matchingPositions: 0,
        verificationPending: true,
      });
      await expect(
        precheckRestoredKeystoreAgainstOnchain({
          keystore,
          mode: 'mainnet',
          positions: [
            { positionAddress: '' },
            { positionAddress: `0:${'a'.repeat(64)}` },
            { positionAddress: POSITION_ADDRESS, isSunset: true },
          ],
        })
      ).resolves.toEqual({
        trailsOnchain: false,
        checked: 0,
        matchingPositions: 0,
        verificationPending: true,
      });
      await expect(
        precheckRestoredKeystoreAgainstOnchain({
          keystore,
          mode: 'demo',
          positions: [{ positionAddress: POSITION_ADDRESS }],
        })
      ).resolves.toEqual({
        trailsOnchain: false,
        checked: 0,
        matchingPositions: 0,
        verificationPending: true,
      });
      expect(spy).not.toHaveBeenCalled();
    });

    it('reports verificationPending false after checking positions with bounded concurrency', async () => {
      const keystore = makeDummyKeystore();
      const positions = Array.from({ length: 6 }, (_, index) => ({
        positionAddress: validPositionAddress(index),
      }));
      const { result, maxActive, timeouts } = await observeControlledPqConcurrency(
        positions.length,
        () =>
          precheckRestoredKeystoreAgainstOnchain({
            keystore,
            mode: 'mainnet',
            network: 'mainnet',
            positions,
            timeoutMs: 2000,
          })
      );
      expect(result.checked).toBe(positions.length);
      expect(result.matchingPositions).toBe(0);
      expect(result.trailsOnchain).toBe(false);
      expect(result.verificationPending).toBe(false);
      expect(maxActive).toBe(MAX_CONCURRENT_PQ_CHECKS);
      for (const timeoutMs of timeouts) {
        expect(typeof timeoutMs).toBe('number');
        expect(timeoutMs as number).toBeGreaterThan(0);
        expect(timeoutMs as number).toBeLessThanOrEqual(2000);
      }
    });
  });

  describe('Wave 6C ARCH-9: shared absolute deadline + bounded concurrency', () => {
    it('bounds reconcileKeystoreAcrossOnchainPositions getPqState checks to MAX_CONCURRENT_PQ_CHECKS', async () => {
      const keystore = makeDummyKeystore();
      const positions = Array.from(
        { length: MAX_CONCURRENT_PQ_CHECKS + 5 },
        (_, index) => ({ positionAddress: validPositionAddress(index) })
      );
      const { result, maxActive, timeouts } = await observeControlledPqConcurrency(
        positions.length,
        () =>
          reconcileKeystoreAcrossOnchainPositions({
            vault: {} as AegisPqKeystoreVault,
            expectedKeystore: keystore,
            passphrase: 'pass',
            mode: 'mainnet',
            positions,
            timeoutMs: 2000,
          })
      );
      expect(result.checked).toBe(positions.length);
      expect(maxActive).toBe(MAX_CONCURRENT_PQ_CHECKS);
      for (const timeoutMs of timeouts) {
        expect(typeof timeoutMs).toBe('number');
        expect(timeoutMs as number).toBeGreaterThan(0);
        expect(timeoutMs as number).toBeLessThanOrEqual(2000);
      }
    });

    it('enforces one absolute deadline across all position checks (no per-position reset)', async () => {
      const nowSpy = jest.spyOn(Date, 'now');
      let now = 5_000_000;
      nowSpy.mockImplementation(() => now);
      const spy = jest
        .spyOn(onchainHistory, 'fetchOnchainPqState')
        .mockImplementation(async () => {
          now += 500;
          return {
            initialized: false,
            xmssRootHex: '0'.repeat(64),
            xmssHeight: 0,
            networkId: -239,
          };
        });
      try {
        const result = await reconcileKeystoreAcrossOnchainPositions({
          vault: {} as AegisPqKeystoreVault,
          expectedKeystore: makeDummyKeystore(),
          passphrase: 'pass',
          mode: 'mainnet',
          positions: Array.from({ length: 6 }, (_, index) => ({
            positionAddress: validPositionAddress(index),
          })),
          timeoutMs: 1000,
        });
        expect(spy.mock.calls.length).toBeGreaterThan(0);
        expect(spy.mock.calls.length).toBeLessThan(6);
        expect(spy.mock.calls.length).toBeLessThanOrEqual(MAX_CONCURRENT_PQ_CHECKS);
        expect(result.checked).toBe(spy.mock.calls.length);
      } finally {
        nowSpy.mockRestore();
      }
    });

    it('shares a single deadline between indexer activity and tonapi.io fallback', async () => {
      const nowSpy = jest.spyOn(Date, 'now');
      let now = 3_000_000;
      nowSpy.mockImplementation(() => now);
      const calls: string[] = [];
      const fetchImpl = (async (input: unknown) => {
        const url = String(input);
        calls.push(url);
        if (url.includes('/api/v1/markets/')) {
          now += 500;
          return jsonResponse({}, { status: 502 });
        }
        return jsonResponse(tonApiSupplyEvents());
      }) as unknown as typeof fetch;
      try {
        const res = await fetchTonApiMarketHistoryResult({
          network: 'mainnet',
          poolAddress: POOL_ADDRESS,
          market: MARKET,
          marketId: 0,
          limit: 12,
          indexerBaseUrl: 'https://indexer.example',
          timeoutMs: 500,
          fetchImpl,
        });
        expect(res).toBeNull();
        expect(calls).toEqual([onchainIndexerMarketActivityUrl('https://indexer.example', 0, 12)]);
      } finally {
        nowSpy.mockRestore();
      }
    });

    it('still falls back to tonapi.io for market history when budget remains', async () => {
      const nowSpy = jest.spyOn(Date, 'now');
      let now = 4_000_000;
      nowSpy.mockImplementation(() => now);
      const calls: string[] = [];
      const fetchImpl = (async (input: unknown) => {
        const url = String(input);
        calls.push(url);
        if (url.includes('/api/v1/markets/')) {
          now += 100;
          return jsonResponse({}, { status: 502 });
        }
        return jsonResponse(tonApiSupplyEvents());
      }) as unknown as typeof fetch;
      try {
        const res = await fetchTonApiMarketHistoryResult({
          network: 'mainnet',
          poolAddress: POOL_ADDRESS,
          market: MARKET,
          marketId: 0,
          limit: 12,
          indexerBaseUrl: 'https://indexer.example',
          timeoutMs: 500,
          fetchImpl,
        });
        expect(res?.entries).toHaveLength(1);
        expect(calls).toEqual([
          onchainIndexerMarketActivityUrl('https://indexer.example', 0, 12),
          onchainMarketEventsUrl('mainnet', POOL_ADDRESS, 50),
        ]);
      } finally {
        nowSpy.mockRestore();
      }
    });
  });

  describe('Wave 6C F-09: deterministic Tonviewer URLs', () => {
    it('rebuilds canonical tonviewer URLs instead of trusting https indexer URLs', () => {
      const entry = sampleActivityEntry(1);
      const result = parseIndexerMarketActivityResponse(
        {
          network: 'mainnet',
          entries: [
            {
              ...entry,
              txHash: entry.txHash.toUpperCase(),
              explorerUrl: 'https://evil.example/phish',
              actorExplorerUrl: 'https://evil.example/address',
            },
          ],
          rawEventCount: 1,
          pagesFetched: 1,
        },
        'mainnet',
        12
      );
      expect(result).not.toBeNull();
      expect(result!.entries).toHaveLength(1);
      const parsed = result!.entries[0]!;
      expect(parsed.txHash).toBe(entry.txHash.toLowerCase());
      expect(parsed.explorerUrl).toBe(`https://tonviewer.com/transaction/${entry.txHash}`);
      expect(parsed.actorExplorerUrl).toBe(
        `https://tonviewer.com/address/${encodeURIComponent(WALLET_ADDRESS)}`
      );
    });

    it('uses the testnet tonviewer host and rejects malformed tx hashes', () => {
      const entry = sampleActivityEntry(2);
      const ok = parseIndexerMarketActivityResponse(
        {
          network: 'testnet',
          entries: [
            {
              ...entry,
              explorerUrl: 'https://evil.example/phish',
              actorExplorerUrl: 'https://evil.example/address',
            },
          ],
          rawEventCount: 1,
          pagesFetched: 1,
        },
        'testnet',
        12
      );
      expect(ok).not.toBeNull();
      expect(ok!.entries[0]!.explorerUrl).toBe(
        `https://testnet.tonviewer.com/transaction/${entry.txHash}`
      );
      expect(ok!.entries[0]!.actorExplorerUrl).toBe(
        `https://testnet.tonviewer.com/address/${encodeURIComponent(WALLET_ADDRESS)}`
      );
      for (const txHash of ['z'.repeat(64), 'abcd', `${'a'.repeat(63)}g`]) {
        expect(
          parseIndexerMarketActivityResponse(
            {
              network: 'mainnet',
              entries: [{ ...entry, txHash }],
              rawEventCount: 1,
              pagesFetched: 1,
            },
            'mainnet',
            12
          )
        ).toBeNull();
      }
    });
  });

  describe('Wave 6C ARCH-10/F-10: origin-scoped history cache + invalidation', () => {
    it('scopes lending-market history cache and in-flight dedupe by normalized indexerBaseUrl', async () => {
      const calls: string[] = [];
      const fetchImpl = (async (input: unknown) => {
        const url = String(input);
        calls.push(url);
        return url.startsWith('https://idx-a.example/') ? ohlcvResponse(1) : ohlcvResponse(5);
      }) as unknown as typeof fetch;

      const a1 = await fetchLivePairPriceHistory(2, '7d', {
        fetchImpl,
        indexerBaseUrl: 'https://idx-a.example/',
      });
      const a2 = await fetchLivePairPriceHistory(2, '7d', {
        fetchImpl,
        indexerBaseUrl: 'https://idx-a.example',
      });
      expect(a1).not.toBeNull();
      expect(a2).toBe(a1);
      expect(calls).toHaveLength(1);
      expect(calls[0]).toBe('https://idx-a.example/api/v1/ohlcv/2?tf=1h&limit=168');

      const b = await fetchLivePairPriceHistory(2, '7d', {
        fetchImpl,
        indexerBaseUrl: 'https://idx-b.example',
      });
      expect(b).not.toBeNull();
      expect(b).not.toBe(a1);
      expect(b!.points[0]!.price).not.toBe(a1!.points[0]!.price);
      expect(calls).toHaveLength(2);
      expect(calls[1]).toBe('https://idx-b.example/api/v1/ohlcv/2?tf=1h&limit=168');

      clearLivePricesCache();
      const inflightCalls: string[] = [];
      const gates: Array<() => void> = [];
      const slowFetch = (async (input: unknown) => {
        const url = String(input);
        inflightCalls.push(url);
        await new Promise<void>((resolve) => gates.push(resolve));
        return url.startsWith('https://idx-a.example/') ? ohlcvResponse(1) : ohlcvResponse(5);
      }) as unknown as typeof fetch;
      const pendingA = fetchLivePairPriceHistory(2, '7d', {
        fetchImpl: slowFetch,
        indexerBaseUrl: 'https://idx-a.example',
      });
      const pendingB = fetchLivePairPriceHistory(2, '7d', {
        fetchImpl: slowFetch,
        indexerBaseUrl: 'https://idx-b.example',
      });
      await new Promise<void>((resolve) => setTimeout(resolve, 0));
      expect(inflightCalls).toHaveLength(2);
      for (const release of gates) release();
      const [left, right] = await Promise.all([pendingA, pendingB]);
      expect(left).not.toBeNull();
      expect(right).not.toBeNull();
      expect(left).not.toBe(right);
    });

    it('scopes swap and cross-pair history caches by normalized indexerBaseUrl', async () => {
      const calls: string[] = [];
      const fetchImpl = (async (input: unknown) => {
        const url = String(input);
        calls.push(url);
        if (url.startsWith('https://idx-a.example/')) {
          return url.includes('/ohlcv/2?') ? ohlcvResponse(4) : ohlcvResponse(2);
        }
        return url.includes('/ohlcv/2?') ? ohlcvResponse(10) : ohlcvResponse(2);
      }) as unknown as typeof fetch;

      const rA1 = await fetchSwapPairPriceHistory('STON/USDT', '24h', {
        fetchImpl,
        indexerBaseUrl: 'https://idx-a.example/',
      });
      const rA2 = await fetchSwapPairPriceHistory('STON/USDT', '24h', {
        fetchImpl,
        indexerBaseUrl: 'https://idx-a.example',
      });
      expect(rA1).not.toBeNull();
      expect(rA2).toBe(rA1);
      expect(calls).toHaveLength(1);
      const rB = await fetchSwapPairPriceHistory('STON/USDT', '24h', {
        fetchImpl,
        indexerBaseUrl: 'https://idx-b.example',
      });
      expect(rB).not.toBeNull();
      expect(rB).not.toBe(rA1);
      expect(calls).toHaveLength(2);

      const beforeCross = calls.length;
      const cA1 = await fetchSwapPairPriceHistory('tsTON/STON', '7d', {
        fetchImpl,
        indexerBaseUrl: 'https://idx-a.example/',
      });
      expect(cA1).not.toBeNull();
      expect(cA1!.points[0]!.price).toBeCloseTo(2);
      const afterCrossA = calls.length;
      expect(afterCrossA - beforeCross).toBe(2);
      const cA2 = await fetchSwapPairPriceHistory('tsTON/STON', '7d', {
        fetchImpl,
        indexerBaseUrl: 'https://idx-a.example',
      });
      expect(cA2).toBe(cA1);
      expect(calls.length).toBe(afterCrossA);
      const cB = await fetchSwapPairPriceHistory('tsTON/STON', '7d', {
        fetchImpl,
        indexerBaseUrl: 'https://idx-b.example',
      });
      expect(cB).not.toBeNull();
      expect(cB).not.toBe(cA1);
      expect(cB!.points[0]!.price).toBeCloseTo(5);
      expect(calls.length).toBe(afterCrossA + 2);
    });

    it('clears live-price/history caches when a custom indexer URL is applied', async () => {
      const calls: string[] = [];
      const fetchImpl = (async (input: unknown) => {
        const url = String(input);
        calls.push(url);
        return ohlcvResponse(url.startsWith('https://idx-a.example/') ? 1 : 2);
      }) as unknown as typeof fetch;
      const first = await fetchLivePairPriceHistory(2, '7d', {
        fetchImpl,
        indexerBaseUrl: 'https://idx-a.example',
      });
      expect(first).not.toBeNull();
      expect(calls).toHaveLength(1);
      const cached = await fetchLivePairPriceHistory(2, '7d', {
        fetchImpl,
        indexerBaseUrl: 'https://idx-a.example',
      });
      expect(cached).toBe(first);
      expect(calls).toHaveLength(1);

      const state: Record<string, unknown> = {
        built: null,
        buildError: null,
        signError: null,
        lastTxSent: false,
        localTestApplied: false,
        devModeUnlocked: true,
        swap: null,
        mode: 'mainnet',
        livePrices: null,
        inlinePqPrompt: false,
        account: null,
        accountError: null,
        accountNotice: null,
        kytScreening: null,
        kytWidgetResult: null,
        kytError: null,
        customUrl: '   ',
      };
      const ctx = {
        state,
        tr: (_ru: string, en: string) => en,
        rerender: () => undefined,
        devModeAvailable: () => true,
      } as unknown as Parameters<typeof actionApplyCustomUrl>[0];
      actionApplyCustomUrl(ctx);

      const after = await fetchLivePairPriceHistory(2, '7d', {
        fetchImpl,
        indexerBaseUrl: 'https://idx-a.example',
      });
      expect(after).not.toBeNull();
      expect(after).not.toBe(first);
      expect(calls).toHaveLength(2);
    });

    it('appends fresh=1 to wallet balance requests only when forceRefresh is true', async () => {
      const calls: string[] = [];
      const fetchImpl = (async (input: unknown) => {
        calls.push(String(input));
        return jsonResponse({
          network: 'mainnet',
          ton: 1,
          usdt: 2,
          tston: 3,
          fetchedAtSec: 1700000500,
        });
      }) as unknown as typeof fetch;

      clearLivePricesCache();
      const cached = await fetchWalletTokenBalances(WALLET_ADDRESS, {
        network: 'mainnet',
        indexerBaseUrl: 'https://indexer.example/',
        fetchImpl,
      });
      expect(cached?.source).toBe('indexer');
      expect(calls).toHaveLength(1);
      expect(new URL(calls[0]!).searchParams.has('fresh')).toBe(false);

      const refreshed = await fetchWalletTokenBalances(WALLET_ADDRESS, {
        network: 'mainnet',
        indexerBaseUrl: 'https://indexer.example',
        fetchImpl,
        forceRefresh: true,
      });
      expect(refreshed?.source).toBe('indexer');
      expect(calls).toHaveLength(2);
      expect(new URL(calls[1]!).searchParams.get('fresh')).toBe('1');
    });
  });

  describe('R1-NEW-7 + R4-NEW-11: onchain history cache origin scoping and invalidation', () => {
    const market = {
      marketId: 0,
      colSymbol: 'GRAM',
      loanSymbol: 'USDT',
      colJettonMaster: MARKET.colJettonMaster,
      loanJettonMaster: MARKET.loanJettonMaster,
    } as never;

    function makeHistoryCtx(poolAddress: string, baseUrl: string): TradeViewContext {
      return {
        state: {
          mode: 'mainnet',
          route: 'trade',
          tradeBottomTab: 'history',
          selectedMarketId: 0,
          client: { baseUrl },
        },
        resolveSelectedPoolAddress: () => poolAddress,
        rerender: () => undefined,
        tr: (_ru: string, en: string) => en,
      } as unknown as TradeViewContext;
    }

    const flush = async (): Promise<void> => {
      await new Promise<void>((resolve) => setTimeout(resolve, 0));
      await new Promise<void>((resolve) => setTimeout(resolve, 0));
    };

    it('scopes the cache by normalized indexer origin and clears on demand', async () => {
      const pool = `0:${'f'.repeat(64)}`;
      const calls: string[] = [];
      const originalFetch = globalThis.fetch;
      globalThis.fetch = (async (input: unknown) => {
        const url = String(input);
        calls.push(url);
        const index = url.startsWith('https://idx-a.example/') ? 1 : 2;
        return jsonResponse({
          network: 'mainnet',
          entries: [sampleActivityEntry(index)],
          rawEventCount: 1,
          pagesFetched: 1,
        });
      }) as unknown as typeof fetch;
      try {
        clearOnchainMarketHistoryCache();
        const ctx = makeHistoryCtx(pool, 'https://idx-a.example///');
        ensureOnchainMarketHistory(ctx, market);
        await flush();
        let state = getOnchainMarketHistoryState(ctx, market);
        expect(state.status).toBe('ready');
        if (state.status === 'ready') expect(state.entries[0]!.eventId).toBe('ev-1');
        expect(calls).toHaveLength(1);

        // Trailing slash variant normalizes to the same cache key.
        (ctx.state as { client: { baseUrl: string } }).client = {
          baseUrl: 'https://idx-a.example',
        };
        ensureOnchainMarketHistory(ctx, market);
        await flush();
        expect(calls).toHaveLength(1);

        // Different origin is a distinct key and refetches.
        (ctx.state as { client: { baseUrl: string } }).client = {
          baseUrl: 'https://idx-b.example',
        };
        ensureOnchainMarketHistory(ctx, market);
        await flush();
        state = getOnchainMarketHistoryState(ctx, market);
        expect(state.status).toBe('ready');
        if (state.status === 'ready') expect(state.entries[0]!.eventId).toBe('ev-2');
        expect(calls).toHaveLength(2);

        clearOnchainMarketHistoryCache();
        expect(getOnchainMarketHistoryState(ctx, market)).toEqual({
          status: 'loading',
          entries: [],
        });
        ensureOnchainMarketHistory(ctx, market);
        await flush();
        expect(calls).toHaveLength(3);
      } finally {
        globalThis.fetch = originalFetch;
        clearOnchainMarketHistoryCache();
      }
    });

    it('does not commit a stale in-flight result after cache invalidation', async () => {
      const pool = `0:${'e'.repeat(64)}`;
      const calls: string[] = [];
      let releaseFirst: (() => void) | null = null;
      const originalFetch = globalThis.fetch;
      globalThis.fetch = (async (input: unknown) => {
        const url = String(input);
        calls.push(url);
        if (calls.length === 1) {
          await new Promise<void>((resolve) => {
            releaseFirst = resolve;
          });
          return jsonResponse({
            network: 'mainnet',
            entries: [sampleActivityEntry(1)],
            rawEventCount: 1,
            pagesFetched: 1,
          });
        }
        return jsonResponse({
          network: 'mainnet',
          entries: [sampleActivityEntry(2)],
          rawEventCount: 1,
          pagesFetched: 1,
        });
      }) as unknown as typeof fetch;
      try {
        clearOnchainMarketHistoryCache();
        const ctx = makeHistoryCtx(pool, 'https://idx-a.example');
        ensureOnchainMarketHistory(ctx, market);
        await flush();
        expect(releaseFirst).not.toBeNull();

        clearOnchainMarketHistoryCache();
        releaseFirst!();
        await flush();
        expect(getOnchainMarketHistoryState(ctx, market)).toEqual({
          status: 'loading',
          entries: [],
        });

        // The cleared in-flight marker must not block a new fetch.
        ensureOnchainMarketHistory(ctx, market);
        await flush();
        const state = getOnchainMarketHistoryState(ctx, market);
        expect(state.status).toBe('ready');
        if (state.status === 'ready') expect(state.entries[0]!.eventId).toBe('ev-2');
        expect(calls).toHaveLength(2);
      } finally {
        globalThis.fetch = originalFetch;
        clearOnchainMarketHistoryCache();
      }
    });
  });

  describe('R1-NEW-7 + R4-NEW-11: custom URL resets wallet balances and price history', () => {
    it('clears walletBalances and livePriceHistory unconditionally when staying on mainnet/testnet', () => {
      for (const mode of ['mainnet', 'testnet'] as const) {
        const state: Record<string, unknown> = {
          built: null,
          buildError: null,
          signError: null,
          lastTxSent: false,
          localTestApplied: false,
          devModeUnlocked: true,
          swap: null,
          mode,
          livePrices: null,
          livePriceHistory: { '0:24h': { points: [] } },
          walletBalances: {
            address: WALLET_ADDRESS,
            ton: 1,
            usdt: 2,
            tston: 3,
            source: 'indexer',
            fetchedAtSec: 1700000000,
          },
          inlinePqPrompt: false,
          account: null,
          accountError: null,
          accountNotice: null,
          kytScreening: null,
          kytWidgetResult: null,
          kytError: null,
          customUrl: '   ',
        };
        const ctx = {
          state,
          tr: (_ru: string, en: string) => en,
          rerender: () => undefined,
          devModeAvailable: () => true,
        } as unknown as Parameters<typeof actionApplyCustomUrl>[0];
        actionApplyCustomUrl(ctx);
        expect(state.mode).toBe(mode);
        expect(state.walletBalances).toBeNull();
        expect(state.livePriceHistory).toEqual({});
      }
    });
  });

  describe('Wave 6C ARCH-14: STON.fi live swap mainnet guard', () => {
    it('rejects testnet in simulateStonFiSwap and buildStonFiSwapTx before any network call', async () => {
      const fetchImpl = jest.fn(async () => {
        throw new Error('must not fetch');
      }) as unknown as typeof fetch;
      await expect(
        simulateStonFiSwap({
          offerToken: 'GRAM',
          askToken: 'USDT',
          offerAmount: 10,
          network: 'testnet',
          fetchImpl,
        })
      ).rejects.toThrow('STON.fi live swap API is only available on mainnet');
      expect(fetchImpl).not.toHaveBeenCalled();
      await expect(
        buildStonFiSwapTx({
          simulation: {} as never,
          userWalletAddress: WALLET_ADDRESS,
          network: 'testnet',
        })
      ).rejects.toThrow('STON.fi live swap API is only available on mainnet');
    });
  });
});
