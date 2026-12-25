import { Address } from '@ton/core';
import {
  fetchTonApiMarketHistory,
  fetchTonApiMarketHistoryResult,
  onchainMarketEventsUrl,
  parseTonApiHistoryEvents,
} from '../src/tma/src/app/onchainHistory';
import {
  ensureOnchainMarketHistory,
  formatCapAmount,
  formatOnchainEventTime,
  formatPerTxCaps,
  getOnchainMarketHistoryState,
  type TradeViewContext,
} from '../src/tma/src/app/tradeView';

function jsonResponse(body: unknown, init: { ok?: boolean; status?: number } = {}): Response {
  return {
    ok: init.ok ?? true,
    status: init.status ?? 200,
    json: async () => body,
  } as unknown as Response;
}

const MARKET = {
  colSymbol: 'GRAM',
  loanSymbol: 'USDT',
  colJettonMaster: `0:${'a'.repeat(64)}`,
  loanJettonMaster: `0:${'b'.repeat(64)}`,
};

function oracleEvent(index: number, timestamp: number): Record<string, unknown> {
  return {
    event_id: `${String(index).padStart(8, '0')}${'1'.repeat(56)}`,
    timestamp,
    actions: [
      {
        type: 'SmartContractExec',
        status: 'ok',
        SmartContractExec: { operation: '0xae300006' },
        base_transactions: [`${String(index).padStart(8, '0')}${'f'.repeat(56)}`],
      },
    ],
  };
}

function supplyEvent(index: number, timestamp: number): Record<string, unknown> {
  return {
    event_id: `${String(index).padStart(8, '0')}${'2'.repeat(56)}`,
    timestamp,
    actions: [
      {
        type: 'SmartContractExec',
        status: 'ok',
        SmartContractExec: { operation: '0xae200001' },
        base_transactions: [`${String(index).padStart(8, '0')}${'e'.repeat(56)}`],
      },
      {
        type: 'JettonMint',
        status: 'ok',
        JettonMint: {
          amount: '200000000',
          jetton: { address: MARKET.loanJettonMaster, decimals: 9, symbol: 'UKN' },
        },
      },
    ],
  };
}

describe('Onchain history fetch pagination and validation', () => {
  it('paginates past >12 oracle events via next_from/before_lt to find a user action', async () => {
    const calls: string[] = [];
    const pages: Record<string, { events: unknown[]; next_from: number }> = {
      '': {
        events: Array.from({ length: 12 }, (_, i) => oracleEvent(i + 1, 1000 - i)),
        next_from: 777,
      },
      '777': {
        events: [supplyEvent(99, 900)],
        next_from: 0,
      },
    };
    const fetchImpl = (async (input: unknown) => {
      const url = String(input);
      calls.push(url);
      const cursor = new URL(url).searchParams.get('before_lt') ?? '';
      return jsonResponse(pages[cursor] ?? { events: [] });
    }) as unknown as typeof fetch;

    const result = await fetchTonApiMarketHistoryResult({
      network: 'testnet',
      poolAddress: `0:${'c'.repeat(64)}`,
      market: MARKET,
      limit: 12,
      fetchImpl,
    });
    expect(result).not.toBeNull();
    expect(result!.entries).toHaveLength(1);
    expect(result!.entries[0]!.actionLabel).toBe('Supply');
    expect(result!.entries[0]!.amountText).toBe('0.2 USDT');
    expect(result!.rawEventCount).toBe(13);
    expect(result!.pagesFetched).toBe(2);
    expect(calls).toHaveLength(2);
    expect(calls[0]).toContain('testnet.tonapi.io');
    expect(calls[0]).not.toContain('before_lt=');
    expect(calls[1]).toContain('before_lt=777');
    expect(new URL(calls[1]!).searchParams.get('limit')).toBe('50');
  });

  it('returns empty entries while preserving rawEventCount when only system events exist', async () => {
    const pages: Record<string, { events: unknown[]; next_from: number }> = {
      '': {
        events: Array.from({ length: 12 }, (_, i) => oracleEvent(i + 1, 1000 - i)),
        next_from: 555,
      },
      '555': { events: [oracleEvent(50, 800), oracleEvent(51, 700)], next_from: 0 },
    };
    const fetchImpl = (async (input: unknown) => {
      const cursor = new URL(String(input)).searchParams.get('before_lt') ?? '';
      return jsonResponse(pages[cursor] ?? { events: [] });
    }) as unknown as typeof fetch;

    const result = await fetchTonApiMarketHistoryResult({
      network: 'mainnet',
      poolAddress: `0:${'d'.repeat(64)}`,
      market: MARKET,
      fetchImpl,
    });
    expect(result).not.toBeNull();
    expect(result!.entries).toEqual([]);
    expect(result!.rawEventCount).toBe(14);
    expect(result!.pagesFetched).toBe(2);
  });

  it('rejects HTTP 200 payloads without an events array while accepting valid empty events', async () => {
    const poolAddress = `0:${'e'.repeat(64)}`;
    const fetchWith = (body: unknown) =>
      (async () => jsonResponse(body)) as unknown as typeof fetch;

    await expect(
      fetchTonApiMarketHistory({ network: 'mainnet', poolAddress, market: MARKET, fetchImpl: fetchWith({}) })
    ).resolves.toBeNull();
    await expect(
      fetchTonApiMarketHistory({
        network: 'mainnet',
        poolAddress,
        market: MARKET,
        fetchImpl: fetchWith({ error: 'internal error' }),
      })
    ).resolves.toBeNull();
    await expect(
      fetchTonApiMarketHistory({
        network: 'mainnet',
        poolAddress,
        market: MARKET,
        fetchImpl: fetchWith({ events: 'nope' }),
      })
    ).resolves.toBeNull();
    await expect(
      fetchTonApiMarketHistory({
        network: 'mainnet',
        poolAddress,
        market: MARKET,
        fetchImpl: fetchWith({ events: [] }),
      })
    ).resolves.toEqual([]);
    await expect(
      fetchTonApiMarketHistory({
        network: 'mainnet',
        poolAddress,
        market: MARKET,
        fetchImpl: (async () => jsonResponse({ events: [] }, { ok: false, status: 503 })) as unknown as typeof fetch,
      })
    ).resolves.toBeNull();

    const calls: string[] = [];
    const capture = (async (input: unknown) => {
      calls.push(String(input));
      return jsonResponse({ events: [] });
    }) as unknown as typeof fetch;
    await fetchTonApiMarketHistory({ network: 'mainnet', poolAddress, market: MARKET, fetchImpl: capture });
    await fetchTonApiMarketHistory({ network: 'testnet', poolAddress, market: MARKET, fetchImpl: capture });
    expect(calls[0]).toMatch(/^https:\/\/tonapi\.io\/v2\/accounts\//);
    expect(calls[1]).toMatch(/^https:\/\/testnet\.tonapi\.io\/v2\/accounts\//);
    expect(onchainMarketEventsUrl('mainnet', '0:abc', 12, 98765)).toBe(
      'https://tonapi.io/v2/accounts/0%3Aabc/events?limit=12&before_lt=98765'
    );
  });
});

describe('Onchain history decoding', () => {
  it('formats sub-0.0001 raw amounts without collapsing them to 0', () => {
    const raw = {
      events: [
        {
          event_id: 'a'.repeat(64),
          timestamp: 200,
          actions: [
            {
              type: 'SmartContractExec',
              status: 'ok',
              SmartContractExec: { operation: '0xae200001' },
              base_transactions: ['1'.repeat(64)],
            },
            {
              type: 'JettonMint',
              status: 'ok',
              JettonMint: {
                amount: '100000',
                jetton: { address: MARKET.loanJettonMaster, decimals: 9, symbol: 'UKN' },
              },
            },
          ],
        },
        {
          event_id: 'b'.repeat(64),
          timestamp: 100,
          actions: [
            {
              type: 'SmartContractExec',
              status: 'ok',
              SmartContractExec: { operation: '0xae200001' },
              base_transactions: ['2'.repeat(64)],
            },
            {
              type: 'JettonMint',
              status: 'ok',
              JettonMint: {
                amount: '50000',
                jetton: { address: MARKET.loanJettonMaster, decimals: 9, symbol: 'UKN' },
              },
            },
          ],
        },
      ],
    };
    const entries = parseTonApiHistoryEvents(raw, MARKET, 'testnet');
    expect(entries.map((e) => e.amountText)).toEqual(['0.0001 USDT', '<0.0001 USDT']);
  });

  it('collects and dedupes multiple jetton amounts (e.g. emergency exit of two assets)', () => {
    const raw = {
      events: [
        {
          event_id: 'c'.repeat(64),
          timestamp: 500,
          actions: [
            {
              type: 'SmartContractExec',
              status: 'ok',
              SmartContractExec: { operation: '0xae200060' },
              base_transactions: ['3'.repeat(64)],
            },
            {
              type: 'JettonTransfer',
              status: 'ok',
              JettonTransfer: {
                amount: '500000000',
                jetton: { address: MARKET.colJettonMaster, decimals: 9, symbol: 'UKN' },
              },
            },
            {
              type: 'JettonTransfer',
              status: 'ok',
              JettonTransfer: {
                amount: '20000000',
                jetton: { address: MARKET.loanJettonMaster, decimals: 6, symbol: 'UKN' },
              },
            },
            {
              type: 'JettonTransfer',
              status: 'ok',
              JettonTransfer: {
                amount: '500000000',
                jetton: { address: MARKET.colJettonMaster, decimals: 9, symbol: 'UKN' },
              },
            },
          ],
        },
      ],
    };
    const entries = parseTonApiHistoryEvents(raw, MARKET, 'testnet');
    expect(entries).toHaveLength(1);
    expect(entries[0]!.actionLabel).toBe('Emergency exit');
    expect(entries[0]!.amountText).toBe('0.5 GRAM + 20 USDT');
  });

  it('canonicalizes friendly and raw jetton master addresses for symbol mapping', () => {
    const rawCol = MARKET.colJettonMaster;
    const friendlyCol = Address.parse(rawCol).toString({
      bounceable: false,
      urlSafe: true,
      testOnly: false,
    });
    const market = { ...MARKET, colJettonMaster: friendlyCol };
    const raw = {
      events: [
        {
          event_id: 'd'.repeat(64),
          timestamp: 100,
          actions: [
            {
              type: 'SmartContractExec',
              status: 'ok',
              SmartContractExec: { operation: '0xae200002' },
              base_transactions: ['4'.repeat(64)],
            },
            {
              type: 'JettonMint',
              status: 'ok',
              JettonMint: {
                amount: '200000000',
                jetton: { address: rawCol, decimals: 9, symbol: 'Unknown token' },
              },
            },
          ],
        },
      ],
    };
    const entries = parseTonApiHistoryEvents(raw, market, 'testnet');
    expect(entries[0]!.amountText).toBe('0.2 GRAM');
  });

  it('flags in_progress, timestamp 0 and pending actions as pending instead of successful', () => {
    const makeEvent = (
      id: string,
      timestamp: number,
      extra: Record<string, unknown> = {},
      status = 'ok'
    ) => ({
      event_id: id.repeat(64),
      timestamp,
      ...extra,
      actions: [
        {
          type: 'SmartContractExec',
          status,
          SmartContractExec: { operation: '0xae200001' },
          base_transactions: [id.repeat(64)],
        },
      ],
    });
    const raw = {
      events: [
        makeEvent('1', 300),
        makeEvent('2', 200, {}, 'pending'),
        makeEvent('3', 100, { in_progress: true }),
        makeEvent('4', 0),
        makeEvent('5', 400, {}, 'failed'),
      ],
    };
    const entries = parseTonApiHistoryEvents(raw, MARKET, 'testnet');
    const byId = new Map(entries.map((entry) => [entry.eventId[0], entry]));
    expect(byId.get('1')).toMatchObject({ success: true, pending: false });
    expect(byId.get('2')).toMatchObject({ success: false, pending: true });
    expect(byId.get('3')).toMatchObject({ success: false, pending: true });
    expect(byId.get('4')).toMatchObject({ success: false, pending: true });
    expect(byId.get('5')).toMatchObject({ success: false, pending: false });
  });
});

describe('Pool liquidity caps display', () => {
  const tr = (_ru: string, en: string): string => en;

  it('formats nonzero raw base-unit caps with decimals and asset symbols', () => {
    const opts = {
      colDecimals: 9,
      loanDecimals: 6,
      colSymbol: 'TON',
      loanSymbol: 'USDT',
    };
    expect(formatPerTxCaps('5000000000', '100000000000', opts, tr)).toEqual([
      'Borrow: up to 5,000 USDT',
      'Withdraw: up to 100 GRAM (collateral) / 100,000 USDT (supply)',
    ]);
    expect(formatCapAmount('5000000000', 6, 'USDT')).toBe('5,000 USDT');
    expect(formatCapAmount('100000000000', 9, 'TON')).toBe('100 GRAM');
    expect(
      formatPerTxCaps('0', '100000000000', opts, tr)
    ).toEqual([
      'Borrow: no limit',
      'Withdraw: up to 100 GRAM (collateral) / 100,000 USDT (supply)',
    ]);
  });

  it('keeps zero/absent caps as No per-tx cap', () => {
    const opts = { colDecimals: 9, loanDecimals: 6, colSymbol: 'TON', loanSymbol: 'USDT' };
    expect(formatPerTxCaps('0', '0', opts, tr)).toEqual(['No per-tx cap']);
    expect(formatPerTxCaps('0', undefined, opts, tr)).toEqual(['No per-tx cap']);
    expect(formatPerTxCaps(undefined, undefined, opts, tr)).toEqual([]);
  });
});

describe('Onchain history mode and UI state', () => {
  it('uses the selected network strictly without cross-network fallback', async () => {
    const originalFetch = globalThis.fetch;
    const calls: string[] = [];
    (globalThis as unknown as { fetch: typeof fetch }).fetch = (async (input: unknown) => {
      calls.push(String(input));
      return jsonResponse({ error: 'upstream unavailable' });
    }) as unknown as typeof fetch;
    const pool = `0:${'9'.repeat(64)}`;
    const ctx = {
      state: {
        mode: 'testnet',
        route: 'trade',
        tradeBottomTab: 'history',
        selectedMarketId: 0,
      },
      resolveSelectedPoolAddress: () => pool,
      rerender: () => {},
      tr: (_ru: string, en: string) => en,
    } as unknown as TradeViewContext;
    const market = {
      marketId: 0,
      colSymbol: 'GRAM',
      loanSymbol: 'USDT',
      colJettonMaster: MARKET.colJettonMaster,
      loanJettonMaster: MARKET.loanJettonMaster,
    } as never;
    try {
      ensureOnchainMarketHistory(ctx, market, true);
      await new Promise((resolve) => setTimeout(resolve, 0));
      expect(calls).toHaveLength(1);
      expect(calls[0]).toContain('testnet.tonapi.io');
      expect(getOnchainMarketHistoryState(ctx, market)).toEqual({ status: 'error', entries: [] });
    } finally {
      globalThis.fetch = originalFetch;
    }
  });

  it('caches valid empty events as ready for the selected network with raw count', async () => {
    const originalFetch = globalThis.fetch;
    const calls: string[] = [];
    const onlyOracle = { events: [oracleEvent(1, 1000)], next_from: 0 };
    (globalThis as unknown as { fetch: typeof fetch }).fetch = (async (input: unknown) => {
      calls.push(String(input));
      return jsonResponse(onlyOracle);
    }) as unknown as typeof fetch;
    const pool = `0:${'8'.repeat(64)}`;
    const ctx = {
      state: {
        mode: 'mainnet',
        route: 'trade',
        tradeBottomTab: 'history',
        selectedMarketId: 0,
      },
      resolveSelectedPoolAddress: () => pool,
      rerender: () => {},
      tr: (_ru: string, en: string) => en,
    } as unknown as TradeViewContext;
    const market = {
      marketId: 0,
      colSymbol: 'GRAM',
      loanSymbol: 'USDT',
      colJettonMaster: MARKET.colJettonMaster,
      loanJettonMaster: MARKET.loanJettonMaster,
    } as never;
    try {
      ensureOnchainMarketHistory(ctx, market, true);
      await new Promise((resolve) => setTimeout(resolve, 0));
      expect(calls).toHaveLength(1);
      expect(calls[0]).toContain('https://tonapi.io/');
      expect(getOnchainMarketHistoryState(ctx, market)).toEqual({
        status: 'ready',
        entries: [],
        network: 'mainnet',
        rawEventCount: 1,
      });
    } finally {
      globalThis.fetch = originalFetch;
    }
  });

  it('formats on-chain history timestamps without duplicating HH:MM', () => {
    const nowSec = Math.floor(Date.now() / 1000);
    expect(formatOnchainEventTime(nowSec)).toMatch(/^\d{2}:\d{2}$/);
    const oldSec = Math.floor(new Date(2025, 0, 15, 9, 5, 0).getTime() / 1000);
    expect(formatOnchainEventTime(oldSec)).toBe('Jan 15 09:05');
    expect(formatOnchainEventTime(0)).toBe('—');
  });
});
