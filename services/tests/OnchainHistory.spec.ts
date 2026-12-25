import { Address } from '@ton/core';
import {
  classifyOnchainActionDirection,
  fetchTonApiMarketHistory,
  fetchTonApiMarketHistoryResult,
  onchainMarketEventsUrl,
  parseRawTokenNumber,
  parseTonApiHistoryEvents,
  tonviewerAddressUrl,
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

  it('caps on-chain tape history to the latest 30 events', async () => {
    const originalFetch = globalThis.fetch;
    const calls: string[] = [];
    const manyEvents = {
      events: Array.from({ length: 40 }, (_, i) => supplyEvent(i + 1, 2000 - i)),
      next_from: 0,
    };
    (globalThis as unknown as { fetch: typeof fetch }).fetch = (async (input: unknown) => {
      calls.push(String(input));
      return jsonResponse(manyEvents);
    }) as unknown as typeof fetch;
    const pool = `0:${'7'.repeat(64)}`;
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
      const state = getOnchainMarketHistoryState(ctx, market);
      expect(state.status).toBe('ready');
      if (state.status === 'ready') {
        expect(state.entries).toHaveLength(30);
        expect(state.rawEventCount).toBe(40);
      }
    } finally {
      globalThis.fetch = originalFetch;
    }
  });
});

describe('Onchain lending tape enrichment', () => {
  const pool = `0:${'7'.repeat(64)}`;
  const user = `0:${'4'.repeat(64)}`;
  const other = `0:${'5'.repeat(64)}`;

  function tapeEvent(
    id: string,
    timestamp: number,
    opcode: string,
    options: { executor?: string; actions?: unknown[] } = {}
  ): Record<string, unknown> {
    const exec: Record<string, unknown> = { operation: opcode };
    if (options.executor) exec.executor = { address: options.executor };
    return {
      event_id: id.repeat(64),
      timestamp,
      actions: [
        {
          type: 'SmartContractExec',
          status: 'ok',
          SmartContractExec: exec,
          base_transactions: [id.repeat(64)],
        },
        ...(options.actions ?? []),
      ],
    };
  }

  it('classifies every lending action direction', () => {
    for (const label of ['Supply', 'Deposit collateral', 'Repay']) {
      expect(classifyOnchainActionDirection(label)).toBe('inflow');
    }
    for (const label of [
      'Withdraw supply',
      'Withdraw collateral',
      'Borrow',
      'Borrow request',
      'Emergency exit',
    ]) {
      expect(classifyOnchainActionDirection(label)).toBe('outflow');
    }
    expect(classifyOnchainActionDirection('Liquidation')).toBe('liquidation');
    for (const label of [
      'Position init',
      'Retry release',
      'Recover lock',
      'Claim refund',
      '',
      'Something else',
    ]) {
      expect(classifyOnchainActionDirection(label)).toBe('neutral');
    }
  });

  it('builds tonviewer address URLs per network', () => {
    const addr = `0:${'ab'.repeat(32)}`;
    expect(tonviewerAddressUrl('mainnet', addr)).toBe(
      `https://tonviewer.com/address/${encodeURIComponent(addr)}`
    );
    expect(tonviewerAddressUrl('testnet', addr)).toBe(
      `https://testnet.tonviewer.com/address/${encodeURIComponent(addr)}`
    );
    expect(tonviewerAddressUrl('mainnet', '')).toBe('');
    expect(tonviewerAddressUrl('testnet', '   ')).toBe('');
  });

  it('populates direction on parsed entries', () => {
    const raw = {
      events: [
        tapeEvent('1', 300, '0xae200001', { executor: user }),
        tapeEvent('2', 200, '0xae200040', { executor: user }),
        tapeEvent('3', 100, '0xae200002', { executor: user }),
      ],
    };
    const entries = parseTonApiHistoryEvents(raw, MARKET, 'mainnet', pool);
    expect(entries.map((entry) => entry.actionLabel)).toEqual([
      'Supply',
      'Liquidation',
      'Deposit collateral',
    ]);
    expect(entries.map((entry) => entry.direction)).toEqual(['inflow', 'liquidation', 'inflow']);
  });

  it('extracts actorAddress and actorExplorerUrl from actions while ignoring the pool address', () => {
    const raw = {
      events: [
        // SmartContractExec.executor.address wins over other action parties.
        tapeEvent('1', 600, '0xae200001', {
          executor: user,
          actions: [
            {
              type: 'JettonTransfer',
              status: 'ok',
              JettonTransfer: {
                amount: '100000000',
                sender: { address: other },
                jetton: { address: MARKET.loanJettonMaster, decimals: 9, symbol: 'UKN' },
              },
            },
          ],
        }),
        // Pool executor is ignored; fall back to JettonTransfer.sender.address.
        tapeEvent('2', 500, '0xae200001', {
          executor: pool,
          actions: [
            {
              type: 'JettonTransfer',
              status: 'ok',
              JettonTransfer: {
                amount: '100000000',
                sender: { address: user },
                jetton: { address: MARKET.loanJettonMaster, decimals: 9, symbol: 'UKN' },
              },
            },
          ],
        }),
        // JettonMint.recipient.address when no executor or sender exists.
        tapeEvent('3', 400, '0xae200002', {
          actions: [
            {
              type: 'JettonMint',
              status: 'ok',
              JettonMint: {
                amount: '200000000',
                recipient: { address: other },
                jetton: { address: MARKET.colJettonMaster, decimals: 9, symbol: 'UKN' },
              },
            },
          ],
        }),
        // Pool sender is skipped, then JettonMint.recipient.address is used.
        tapeEvent('4', 300, '0xae200002', {
          actions: [
            {
              type: 'JettonTransfer',
              status: 'ok',
              JettonTransfer: { amount: '1', sender: { address: pool }, jetton: { decimals: 9 } },
            },
            {
              type: 'JettonMint',
              status: 'ok',
              JettonMint: { amount: '2', recipient: { address: user }, jetton: { decimals: 9 } },
            },
          ],
        }),
        // TonTransfer.sender.address fallback.
        tapeEvent('5', 200, '0xae200060', {
          actions: [
            {
              type: 'TonTransfer',
              status: 'ok',
              TonTransfer: { amount: '100000000', sender: { address: other } },
            },
          ],
        }),
        // Only the pool itself appears: no actor chip.
        tapeEvent('6', 100, '0xae200001', { executor: pool }),
      ],
    };
    const entries = parseTonApiHistoryEvents(raw, MARKET, 'testnet', pool);
    const byId = new Map(entries.map((entry) => [entry.eventId[0], entry]));
    expect(byId.get('1')).toMatchObject({
      actorAddress: user,
      actorExplorerUrl: `https://testnet.tonviewer.com/address/${encodeURIComponent(user)}`,
    });
    expect(byId.get('2')).toMatchObject({
      actorAddress: user,
      actorExplorerUrl: `https://testnet.tonviewer.com/address/${encodeURIComponent(user)}`,
    });
    expect(byId.get('3')).toMatchObject({
      actorAddress: other,
      actorExplorerUrl: `https://testnet.tonviewer.com/address/${encodeURIComponent(other)}`,
    });
    expect(byId.get('4')!.actorAddress).toBe(user);
    expect(byId.get('5')).toMatchObject({
      actorAddress: other,
      actorExplorerUrl: `https://testnet.tonviewer.com/address/${encodeURIComponent(other)}`,
    });
    expect(byId.get('6')).toMatchObject({ actorAddress: '', actorExplorerUrl: '' });

    const mainnetEntries = parseTonApiHistoryEvents(raw, MARKET, 'mainnet', pool);
    expect(mainnetEntries.find((entry) => entry.eventId[0] === '1')!.actorExplorerUrl).toBe(
      `https://tonviewer.com/address/${encodeURIComponent(user)}`
    );
  });

  it('excludes a friendly-form pool address and forwards poolAddress during fetch', async () => {
    const friendlyPool = Address.parse(pool).toString({
      bounceable: false,
      urlSafe: true,
      testOnly: false,
    });
    const raw = {
      events: [
        tapeEvent('9', 900, '0xae200001', {
          executor: pool,
          actions: [
            {
              type: 'JettonMint',
              status: 'ok',
              JettonMint: {
                amount: '100000000',
                recipient: { address: user },
                jetton: { address: MARKET.loanJettonMaster, decimals: 9, symbol: 'UKN' },
              },
            },
          ],
        }),
      ],
    };
    const parsedDirect = parseTonApiHistoryEvents(raw, MARKET, 'mainnet', friendlyPool);
    expect(parsedDirect[0]!.actorAddress).toBe(user);

    const fetchImpl = (async () => jsonResponse(raw)) as unknown as typeof fetch;
    const result = await fetchTonApiMarketHistoryResult({
      network: 'testnet',
      poolAddress: pool,
      market: MARKET,
      fetchImpl,
    });
    expect(result).not.toBeNull();
    expect(result!.entries[0]!.actorAddress).toBe(user);
    expect(result!.entries[0]!.actorExplorerUrl).toBe(
      `https://testnet.tonviewer.com/address/${encodeURIComponent(user)}`
    );
  });

  it('parses amountNum and normalized tokenSymbol for GRAM, USDT, tsTON and malformed values', () => {
    const unknownMaster = `0:${'9'.repeat(64)}`;
    const raw = {
      events: [
        // GRAM resolved via col master (unknown on-chain symbol).
        tapeEvent('a', 700, '0xae200002', {
          actions: [
            {
              type: 'JettonMint',
              status: 'ok',
              JettonMint: {
                amount: '100000000',
                jetton: { address: MARKET.colJettonMaster, decimals: 9, symbol: 'Unknown token' },
              },
            },
          ],
        }),
        // USDT resolved via loan master with 6 decimals.
        tapeEvent('b', 600, '0xae200001', {
          actions: [
            {
              type: 'JettonTransfer',
              status: 'ok',
              JettonTransfer: {
                amount: '12400000',
                jetton: { address: MARKET.loanJettonMaster, decimals: 6, symbol: 'UKN' },
              },
            },
          ],
        }),
        // tsTON symbol preserved (mixed case).
        tapeEvent('c', 500, '0xae200001', {
          actions: [
            {
              type: 'JettonMint',
              status: 'ok',
              JettonMint: {
                amount: '2500000000',
                jetton: { address: unknownMaster, decimals: 9, symbol: 'tsTON' },
              },
            },
          ],
        }),
        tapeEvent('d', 400, '0xae200001', {
          actions: [
            {
              type: 'JettonMint',
              status: 'ok',
              JettonMint: {
                amount: '1500000000',
                jetton: { address: unknownMaster, decimals: 9, symbol: 'TON' },
              },
            },
          ],
        }),
        // Zero amount: amountNum null, amountText empty.
        tapeEvent('e', 300, '0xae200001', {
          actions: [
            {
              type: 'JettonMint',
              status: 'ok',
              JettonMint: {
                amount: '0',
                jetton: { address: MARKET.loanJettonMaster, decimals: 6, symbol: 'UKN' },
              },
            },
          ],
        }),
        // Unknown token symbol: symbol stays empty while amount parses.
        tapeEvent('f', 200, '0xae200001', {
          actions: [
            {
              type: 'JettonMint',
              status: 'ok',
              JettonMint: {
                amount: '2000000000',
                jetton: { address: unknownMaster, decimals: 9, symbol: 'Unknown token' },
              },
            },
          ],
        }),
        // Malformed amount: amountNum null, amountText empty.
        tapeEvent('1', 100, '0xae200001', {
          actions: [
            {
              type: 'JettonMint',
              status: 'ok',
              JettonMint: {
                amount: 'not-a-number',
                jetton: { address: MARKET.loanJettonMaster, decimals: 6, symbol: 'UKN' },
              },
            },
          ],
        }),
      ],
    };
    const entries = parseTonApiHistoryEvents(raw, MARKET, 'mainnet', pool);
    const byId = new Map(entries.map((entry) => [entry.eventId[0], entry]));
    expect(byId.get('a')).toMatchObject({
      amountText: '0.1 GRAM',
      amountNum: 0.1,
      tokenSymbol: 'GRAM',
    });
    expect(byId.get('b')).toMatchObject({
      amountText: '12.4 USDT',
      amountNum: 12.4,
      tokenSymbol: 'USDT',
    });
    expect(byId.get('c')).toMatchObject({
      amountText: '2.5 tsTON',
      amountNum: 2.5,
      tokenSymbol: 'tsTON',
    });
    expect(byId.get('d')).toMatchObject({ amountNum: 1.5, tokenSymbol: 'GRAM' });
    expect(byId.get('e')).toMatchObject({ amountText: '', amountNum: null });
    expect(byId.get('f')).toMatchObject({ amountNum: 2, tokenSymbol: '' });
    expect(byId.get('1')).toMatchObject({ amountText: '', amountNum: null });

    expect(parseRawTokenNumber('12400000', 6)).toBe(12.4);
    expect(parseRawTokenNumber('1000000000000000000', 18)).toBe(1);
    expect(parseRawTokenNumber('500000000', '9')).toBe(0.5);
    expect(parseRawTokenNumber('0', 9)).toBeNull();
    expect(parseRawTokenNumber('-5', 9)).toBeNull();
    expect(parseRawTokenNumber('abc', 9)).toBeNull();
    expect(parseRawTokenNumber(null, 9)).toBeNull();
  });
});
