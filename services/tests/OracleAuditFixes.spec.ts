import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import { FEED_IDS, WAD } from '../src/config/markets';
import { aggregateFeed, muldiv, PriceQuote } from '../src/oracle-relayer/aggregator';
import {
  createBinanceAdapter,
  createCoinbaseAdapter,
  createKrakenAdapter,
  createOkxAdapter,
  createProductPriceAdapter,
  DEFAULT_COINBASE_BASE_URL,
  DEFAULT_COINBASE_USDT_PRODUCT_ID,
  DEFAULT_PYTH_PRICE_IDS,
  FetchLike,
  isInvertedUsdtSymbol,
  isUsdcQuotedInstId,
  isUsdtQuotedInstId,
  isUsdtQuotedSymbol,
  parseRfc3339UtcSec,
  PriceSourceAdapter,
} from '../src/oracle-relayer/priceSources';
import {
  collapseCorrelatedUsdcCrosses,
  createOracleFeedAdapters,
  loadOracleDaemonConfig,
  normalizeUsdtQuotedQuotes,
  OracleDaemon,
} from '../src/runtime/oracleDaemon';

const TON_ASSET = 'EQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAM9c';
const USDT_ASSET = 'EQCxE6mUtQJKFnGfaROTKOt1lZbDiiX1kCixRv7Nw2Id_sDs';
const TSTON_ASSET = 'EQC98_qAmNEptUtPc7W6xdHh_ZHrBUFpw5Ft_IzNU20QAJav';

interface JsonFetchCall {
  url: string;
  init?: { method?: string; headers?: Record<string, string> };
}

function jsonFetch(
  body: unknown,
  opts: { status?: number; rawText?: string } = {}
): { fetchFn: (url: string, init?: JsonFetchCall['init']) => Promise<{
  ok: boolean;
  status: number;
  text(): Promise<string>;
}>; calls: JsonFetchCall[] } {
  const calls: JsonFetchCall[] = [];
  const text = opts.rawText ?? JSON.stringify(body);
  const status = opts.status ?? 200;
  return {
    calls,
    fetchFn: async (url: string, init?: JsonFetchCall['init']) => {
      calls.push({ url, init });
      return {
        ok: status >= 200 && status < 300,
        status,
        text: async () => text,
      };
    },
  };
}

function noopLogger() {
  const warns: string[] = [];
  return {
    warns,
    logger: {
      info: () => undefined,
      warn: (msg: string) => {
        warns.push(msg);
      },
      error: () => undefined,
    },
  };
}

function makeTmpDir(prefix: string): string {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

function absDiff(a: bigint, b: bigint): bigint {
  return a >= b ? a - b : b - a;
}

interface ProductionDepegScenario {
  nowTs: number;
  usdtUsd: string;
  usdcUsdt: string;
  pythUsdtPrice: string;
  pythTonPrice: string;
  tonUsdt: string;
  tstonTon: string;
  tonPoolUsdtReserve: string;
  tstonPoolUsdtReserve: string;
  okxUsdtUsd: string;
  offlineSource?: 'kraken' | null;
}

const SCENARIO_USDT_0_2PCT: ProductionDepegScenario = {
  nowTs: 1_700_000_010,
  usdtUsd: '0.998',
  usdcUsdt: '1.002004',
  pythUsdtPrice: '99800000',
  pythTonPrice: '500000000',
  tonUsdt: '5.010020',
  tstonTon: '1.08',
  tonPoolUsdtReserve: '5010020000',
  tstonPoolUsdtReserve: '5410820000',
  okxUsdtUsd: '0.998',
};

const SCENARIO_USDT_10PCT: ProductionDepegScenario = {
  nowTs: 1_700_000_010,
  usdtUsd: '0.900',
  usdcUsdt: '1.111111',
  pythUsdtPrice: '90000000',
  pythTonPrice: '500000000',
  tonUsdt: '5.5556',
  tstonTon: '1.08',
  tonPoolUsdtReserve: '5555555556',
  tstonPoolUsdtReserve: '6000000000',
  okxUsdtUsd: '0.900',
};

const SCENARIO_USDC_10PCT: ProductionDepegScenario = {
  nowTs: 1_700_000_010,
  usdtUsd: '1.000',
  usdcUsdt: '0.870',
  pythUsdtPrice: '100000000',
  pythTonPrice: '500000000',
  tonUsdt: '5.00',
  tstonTon: '1.08',
  tonPoolUsdtReserve: '5000000000',
  tstonPoolUsdtReserve: '5400000000',
  okxUsdtUsd: '1.149425',
};

/**
 * Offline mock for the production oracle adapter graph (Pyth, Binance, OKX,
 * STON.fi, Tonstakers, Kraken). Routes by request URL and returns fresh data
 * using the scenario's observation timestamp.
 */
function productionOracleFetch(
  scenario: ProductionDepegScenario
): { fetchFn: FetchLike; calls: string[] } {
  const calls: string[] = [];
  const { nowTs } = scenario;
  const fetchFn: FetchLike = async (url, _init) => {
    calls.push(url);
    if (
      scenario.offlineSource === 'kraken' &&
      url.includes('https://api.kraken.com/0/public/Ticker?pair=USDTUSD')
    ) {
      throw new Error('kraken offline');
    }
    let body: unknown;
    if (url.startsWith('https://hermes.pyth.network/v2/updates/price/latest')) {
      const isTon = url.includes(DEFAULT_PYTH_PRICE_IDS.TON_USD);
      const id = isTon
        ? DEFAULT_PYTH_PRICE_IDS.TON_USD
        : DEFAULT_PYTH_PRICE_IDS.USDT_USD;
      body = {
        parsed: [
          {
            id: id.slice(2),
            price: {
              price: isTon ? scenario.pythTonPrice : scenario.pythUsdtPrice,
              conf: '100000',
              expo: -8,
              publish_time: nowTs - 1,
            },
          },
        ],
      };
    } else if (url.includes('https://api.binance.com/api/v3/ticker/24hr?')) {
      const isTon = url.includes('symbol=GRAMUSDT');
      body = {
        symbol: isTon ? 'GRAMUSDT' : 'USDCUSDT',
        lastPrice: isTon ? scenario.tonUsdt : scenario.usdcUsdt,
        closeTime: (nowTs - 2) * 1000,
      };
    } else if (url.includes('https://www.okx.com/api/v5/market/ticker?')) {
      const isTon = url.includes('instId=GRAM-USDT');
      body = {
        code: '0',
        data: [
          {
            instId: isTon ? 'GRAM-USDT' : 'USDT-USDC',
            last: isTon ? scenario.tonUsdt : scenario.okxUsdtUsd,
            ts: String((nowTs - 3) * 1000),
          },
        ],
      };
    } else if (url.includes('https://api.kraken.com/0/public/Ticker?pair=USDTUSD')) {
      body = {
        error: [],
        result: { USDTZUSD: { c: [scenario.usdtUsd, scenario.usdtUsd] } },
      };
    } else if (
      url.includes('https://api.exchange.coinbase.com/products/USDT-USD/ticker')
    ) {
      body = {
        price: scenario.usdtUsd,
        time: new Date((nowTs - 2) * 1000).toISOString(),
      };
    } else if (url.includes('https://api.tonstakers.com/cache/v1/blockchain/staking')) {
      body = {
        status: 0,
        data: {
          staking_data: { tsTONPrice: scenario.tstonTon },
          fetched_at: { staking_data: nowTs - 4 },
        },
      };
    } else if (url.includes('https://api.ston.fi/v1/pools/by_market/')) {
      const isTston = url.includes('EQC98');
      body = {
        pool_list: [
          {
            address: isTston ? 'tston-pool' : 'ton-pool',
            is_locked: false,
            deprecated: false,
            token0_address: USDT_ASSET,
            token1_address: isTston ? TSTON_ASSET : TON_ASSET,
            reserve0: isTston
              ? scenario.tstonPoolUsdtReserve
              : scenario.tonPoolUsdtReserve,
            reserve1: '1000000000000',
            timestamp: nowTs - 5,
          },
        ],
      };
    } else {
      throw new Error(`unexpected fetch URL: ${url}`);
    }
    return {
      ok: true,
      status: 200,
      text: async () => JSON.stringify(body),
    };
  };
  return { fetchFn, calls };
}

describe('Oracle audit fixes F-08/F-09/F-10 (TS daemon parity)', () => {
  // -------------------------------------------------------------------------
  // F-08: Binance USDCUSDT inversion
  // -------------------------------------------------------------------------
  describe('F-08 Binance USDCUSDT inversion', () => {
    const nowTs = 1_700_000_010;

    it('classifies inverted and USDT-quoted symbols', () => {
      expect(isInvertedUsdtSymbol('USDCUSDT')).toBe(true);
      expect(isInvertedUsdtSymbol('  usdcusdt ')).toBe(true);
      expect(isInvertedUsdtSymbol('FDUSDUSDT')).toBe(true);
      expect(isInvertedUsdtSymbol('TUSDUSDT')).toBe(true);
      expect(isInvertedUsdtSymbol('DAIUSDT')).toBe(true);
      expect(isInvertedUsdtSymbol('USDPUSDT')).toBe(true);
      expect(isInvertedUsdtSymbol('TONUSDT')).toBe(false);
      expect(isInvertedUsdtSymbol('BTCUSDT')).toBe(false);
      expect(isInvertedUsdtSymbol('XXXUSDT')).toBe(false);
      expect(isInvertedUsdtSymbol('USDT')).toBe(false);
      expect(isInvertedUsdtSymbol('USDTUSDC')).toBe(false);
      expect(isInvertedUsdtSymbol('USDTUSD')).toBe(false);
      expect(isInvertedUsdtSymbol('TONUSD')).toBe(false);
      expect(isUsdtQuotedSymbol('GRAMUSDT')).toBe(true);
      expect(isUsdtQuotedSymbol('USDCUSDT')).toBe(true);
      expect(isUsdtQuotedSymbol('TONUSD')).toBe(false);
      expect(isUsdtQuotedInstId('GRAM-USDT')).toBe(true);
      expect(isUsdtQuotedInstId('USDT-USDC')).toBe(false);
    });

    it('inverts USDC/USDT prices and rejects a zero inverted result', async () => {
      const mock = jsonFetch({
        symbol: 'USDCUSDT',
        lastPrice: '2.0',
        closeTime: nowTs * 1000,
      });
      const adapter = createBinanceAdapter({
        sourceId: 'binance-usdt-usd',
        symbol: 'USDCUSDT',
        invert: true,
        fetchFn: mock.fetchFn,
        nowTs,
      });
      expect(adapter.quoteCurrency).toBe('USD');
      const quote = await adapter.fetchQuote();
      expect(quote.sourceId).toBe('binance-usdt-usd');
      expect(quote.priceWad).toBe(WAD / 2n);
      expect(mock.calls[0].url).toBe(
        'https://api.binance.com/api/v3/ticker/24hr?symbol=USDCUSDT'
      );

      const tiny = jsonFetch({
        symbol: 'USDCUSDT',
        lastPrice: '2000000000000000000',
        closeTime: nowTs * 1000,
      });
      const tinyAdapter = createBinanceAdapter({
        symbol: 'USDCUSDT',
        invert: true,
        fetchFn: tiny.fetchFn,
        nowTs,
      });
      await expect(tinyAdapter.fetchQuote()).rejects.toThrow(/inverted price is zero/);

      const raw = jsonFetch({
        symbol: 'USDCUSDT',
        lastPrice: '2.0',
        closeTime: nowTs * 1000,
      });
      const plain = createBinanceAdapter({
        symbol: 'USDCUSDT',
        fetchFn: raw.fetchFn,
        nowTs,
      });
      expect(plain.quoteCurrency).toBe('USD');
      expect((await plain.fetchQuote()).priceWad).toBe(2n * WAD);
    });

    it('accepts quoteCurrency on Binance/OKX options', () => {
      const binance = createBinanceAdapter({
        symbol: 'GRAMUSDT',
        quoteCurrency: 'USDT',
      });
      expect(binance.quoteCurrency).toBe('USDT');
      const okxDefault = createOkxAdapter({ instId: 'GRAM-USDT' });
      expect(okxDefault.quoteCurrency).toBe('USD');
      const okxUsdt = createOkxAdapter({ instId: 'GRAM-USDT', quoteCurrency: 'USDT' });
      expect(okxUsdt.quoteCurrency).toBe('USDT');
      const okxUsdc = createOkxAdapter({ instId: 'USDT-USDC', quoteCurrency: 'USDC' });
      expect(okxUsdc.quoteCurrency).toBe('USDC');
      expect(isUsdcQuotedInstId('USDT-USDC')).toBe(true);
      expect(isUsdcQuotedInstId('GRAM-USDT')).toBe(false);
    });

    it('inverts 0.2% and 10% USDT depegs and publishes epochs without stalling', async () => {
      const cases: Array<{ scenario: ProductionDepegScenario; expectedUsdtWad: bigint }> = [
        { scenario: SCENARIO_USDT_0_2PCT, expectedUsdtWad: 998_000_000_000_000_000n },
        { scenario: SCENARIO_USDT_10PCT, expectedUsdtWad: 900_000_000_000_000_000n },
      ];
      for (const { scenario, expectedUsdtWad } of cases) {
        // 1.002004 USDC/USDT -> ~0.998 USDT/USD; 1.111111 -> ~0.900.
        const direct = jsonFetch({
          symbol: 'USDCUSDT',
          lastPrice: scenario.usdcUsdt,
          closeTime: scenario.nowTs * 1000,
        });
        const adapter = createBinanceAdapter({
          sourceId: 'binance-usdt-usd',
          symbol: 'USDCUSDT',
          invert: true,
          fetchFn: direct.fetchFn,
          nowTs: scenario.nowTs,
        });
        const quote = await adapter.fetchQuote();
        expect(absDiff(quote.priceWad, expectedUsdtWad) <= 1_000_000_000_000_000n).toBe(
          true
        );

        const dir = makeTmpDir('aegis-oracle-f08-');
        try {
          const cfg = {
            ...loadOracleDaemonConfig({}),
            checkpointPath: path.join(dir, 'oracle.json'),
          };
          const mock = productionOracleFetch(scenario);
          const daemon = new OracleDaemon(cfg, {
            fetchFn: mock.fetchFn,
            nowFn: () => scenario.nowTs,
            logger: noopLogger().logger,
          });
          const cp = await daemon.runCycle(scenario.nowTs);
          expect(cp.cycleCount).toBe(1n);
          expect(cp.lastEpochId).toBe(1n);
          expect(cp.feeds.map((f) => f.feedId)).toEqual([0, 1, 2]);
          const usdt = cp.feeds.find((f) => f.feedId === FEED_IDS.USDT)!;
          expect(usdt.usedSources).toBe(5);
          expect(usdt.rejectedSources).toEqual([]);
          expect(absDiff(usdt.medianPriceWad, expectedUsdtWad) <= 1_000_000_000_000_000n).toBe(
            true
          );
          // A second cycle and persisted checkpoint confirm the relayer did not
          // stall on the inverted Binance source.
          const cp2 = await daemon.runCycle(scenario.nowTs + 20);
          expect(cp2.cycleCount).toBe(2n);
          expect(cp2.lastEpochId).toBe(2n);
          expect(fs.existsSync(cfg.checkpointPath)).toBe(true);
        } finally {
          fs.rmSync(dir, { recursive: true, force: true });
        }
      }
    });
  });

  // -------------------------------------------------------------------------
  // F-09: USDT -> USD normalization + quoteCurrency propagation
  // -------------------------------------------------------------------------
  describe('F-09 USDT quote currency propagation and normalization', () => {
    it('propagates USDT in createProductPriceAdapter when either leg is USDT', () => {
      const nowTs = 1_700_000_010;
      const leg = (
        sourceId: string,
        priceWad: bigint,
        quoteCurrency?: 'USD' | 'USDT' | 'USDC'
      ): PriceSourceAdapter => ({
        sourceId,
        quoteCurrency,
        async fetchQuote() {
          return { sourceId, priceWad, sigmaWad: 0n, sampleTs: nowTs };
        },
      });
      const usd = leg('usd', WAD, 'USD');
      const usdt = leg('usdt', WAD, 'USDT');
      const usdc = leg('usdc', WAD, 'USDC');
      expect(
        createProductPriceAdapter({ sourceId: 'p-uu', first: usd, second: usd }).quoteCurrency
      ).toBe('USD');
      expect(
        createProductPriceAdapter({ sourceId: 'p-tu', first: usdt, second: usd }).quoteCurrency
      ).toBe('USDT');
      expect(
        createProductPriceAdapter({ sourceId: 'p-ut', first: usd, second: usdt }).quoteCurrency
      ).toBe('USDT');
      expect(
        createProductPriceAdapter({ sourceId: 'p-uc', first: usdc, second: usd }).quoteCurrency
      ).toBe('USDC');
      expect(
        createProductPriceAdapter({ sourceId: 'p-tuc', first: usdt, second: usdc }).quoteCurrency
      ).toBe('USDT');
    });

    it('marks production adapters USDT-quoted where appropriate and includes 4th/5th sources', () => {
      const cfg = loadOracleDaemonConfig({});
      expect(cfg.krakenBaseUrl).toBe('https://api.kraken.com');
      expect(cfg.krakenUsdtPair).toBe('USDTUSD');
      expect(cfg.coinbaseBaseUrl).toBe(DEFAULT_COINBASE_BASE_URL);
      expect(cfg.coinbaseUsdtProductId).toBe(DEFAULT_COINBASE_USDT_PRODUCT_ID);
      const adapters = createOracleFeedAdapters(cfg);
      const ids = (feedId: number) =>
        adapters.get(feedId)!.map((a) => a.sourceId).sort();
      expect(adapters.get(FEED_IDS.TON)!.length).toBe(4);
      expect(adapters.get(FEED_IDS.USDT)!.length).toBe(5);
      expect(adapters.get(FEED_IDS.TSTON)!.length).toBe(4);
      expect(ids(FEED_IDS.USDT)).toEqual([
        'binance-usdt-usd',
        'coinbase-usdt-usd',
        'kraken-usdt-usd',
        'okx-usdt-usd',
        'pyth-usdt-usd',
      ]);
      expect(ids(FEED_IDS.TSTON)).toContain('tonstakers-x-okx-ton');
      expect(ids(FEED_IDS.TON)).toContain('stonfi-ton-usd');

      const currency = (feedId: number, sourceId: string) =>
        adapters.get(feedId)!.find((a) => a.sourceId === sourceId)!.quoteCurrency;
      expect(currency(FEED_IDS.TON, 'pyth-ton-usd')).toBe('USD');
      expect(currency(FEED_IDS.TON, 'binance-ton-usd')).toBe('USDT');
      expect(currency(FEED_IDS.TON, 'okx-ton-usd')).toBe('USDT');
      expect(currency(FEED_IDS.TON, 'stonfi-ton-usd')).toBe('USDT');
      expect(currency(FEED_IDS.USDT, 'pyth-usdt-usd')).toBe('USD');
      expect(currency(FEED_IDS.USDT, 'kraken-usdt-usd')).toBe('USD');
      expect(currency(FEED_IDS.USDT, 'coinbase-usdt-usd')).toBe('USD');
      expect(currency(FEED_IDS.USDT, 'binance-usdt-usd')).toBe('USDC');
      expect(currency(FEED_IDS.USDT, 'okx-usdt-usd')).toBe('USDC');
      expect(currency(FEED_IDS.TSTON, 'tonstakers-x-pyth-ton')).toBe('USD');
      expect(currency(FEED_IDS.TSTON, 'tonstakers-x-binance-ton')).toBe('USDT');
      expect(currency(FEED_IDS.TSTON, 'tonstakers-x-okx-ton')).toBe('USDT');
      expect(currency(FEED_IDS.TSTON, 'stonfi-tston-usd')).toBe('USDT');

      const withDedust = loadOracleDaemonConfig({
        DEDUST_TON_USDT_POOL: TON_ASSET,
        DEDUST_TSTON_TON_POOL: USDT_ASSET,
      });
      const dedust = createOracleFeedAdapters(withDedust);
      expect(dedust.get(FEED_IDS.TON)!.length).toBe(5);
      expect(dedust.get(FEED_IDS.USDT)!.length).toBe(5);
      expect(dedust.get(FEED_IDS.TSTON)!.length).toBe(5);
      expect(
        dedust.get(FEED_IDS.TON)!.find((a) => a.sourceId === 'dedust-ton-usd')!.quoteCurrency
      ).toBe('USDT');
      expect(
        dedust
          .get(FEED_IDS.TSTON)!
          .find((a) => a.sourceId === 'dedust-tston-x-pyth-ton')!.quoteCurrency
      ).toBe('USD');
    });

    it('supports KRAKEN_* env config defaults, overrides and HTTPS validation', () => {
      const cfg = loadOracleDaemonConfig({
        KRAKEN_BASE_URL: 'https://kraken.example.com',
        KRAKEN_USDT_PAIR: 'USDTUSD',
      });
      expect(cfg.krakenBaseUrl).toBe('https://kraken.example.com');
      expect(cfg.krakenUsdtPair).toBe('USDTUSD');
      expect(() =>
        loadOracleDaemonConfig({ KRAKEN_BASE_URL: 'http://evil.example.com' })
      ).toThrow(/HTTPS/);
    });

    it('normalizes USDT-quoted TON and tsTON quotes with the USDT/USD aggregate', async () => {
      const dir = makeTmpDir('aegis-oracle-f09-');
      try {
        const nowTs = 1_700_000_100;
        const usdtTs = nowTs - 10;
        const quoteTs = nowTs - 5;
        const cfg = { ...loadOracleDaemonConfig({}), checkpointPath: path.join(dir, 'oracle.json') };
        const mk = (
          sourceId: string,
          priceWad: bigint,
          ts: number,
          quoteCurrency?: 'USD' | 'USDT'
        ): PriceSourceAdapter => ({
          sourceId,
          quoteCurrency,
          async fetchQuote() {
            return { sourceId, priceWad, sigmaWad: 0n, sampleTs: ts };
          },
        });
        const usdtPrice = 900_000_000_000_000_000n; // USDT/USD depegged to 0.90
        const adaptersByFeed = new Map<number, PriceSourceAdapter[]>([
          [
            FEED_IDS.USDT,
            [
              mk('u-a', usdtPrice, usdtTs, 'USD'),
              mk('u-b', usdtPrice, usdtTs, 'USD'),
              mk('u-c', usdtPrice, usdtTs, 'USD'),
            ],
          ],
          [
            FEED_IDS.TON,
            [
              mk('ton-usd', 9n * WAD, quoteTs, 'USD'),
              mk('ton-usdt-a', 10n * WAD, quoteTs, 'USDT'),
              mk('ton-usdt-b', 10n * WAD, quoteTs, 'USDT'),
            ],
          ],
          [
            FEED_IDS.TSTON,
            [
              mk('tston-usd', 27n * WAD, quoteTs, 'USD'),
              mk('tston-usdt-a', 30n * WAD, quoteTs, 'USDT'),
              mk('tston-usdt-b', 30n * WAD, quoteTs, 'USDT'),
            ],
          ],
        ]);
        const { logger } = noopLogger();
        const daemon = new OracleDaemon(cfg, {
          adaptersByFeed,
          nowFn: () => nowTs,
          logger,
        });
        const cp = await daemon.runCycle(nowTs);
        expect(cp.feeds.map((f) => f.feedId)).toEqual([0, 1, 2]);
        const byId = (id: number) => cp.feeds.find((f) => f.feedId === id)!;
        expect(byId(FEED_IDS.USDT).medianPriceWad).toBe(usdtPrice);
        expect(byId(FEED_IDS.TON).medianPriceWad).toBe(9n * WAD);
        expect(byId(FEED_IDS.TON).sampleTs).toBe(usdtTs);
        expect(byId(FEED_IDS.TSTON).medianPriceWad).toBe(27n * WAD);
        expect(byId(FEED_IDS.TSTON).sampleTs).toBe(usdtTs);
      } finally {
        fs.rmSync(dir, { recursive: true, force: true });
      }
    });

    it('does not rescale synthetic adapters that omit quoteCurrency', async () => {
      const dir = makeTmpDir('aegis-oracle-f09-default-');
      try {
        const nowTs = 1_700_000_100;
        const cfg = { ...loadOracleDaemonConfig({}), checkpointPath: path.join(dir, 'oracle.json') };
        const mk = (sourceId: string, priceWad: bigint): PriceSourceAdapter => ({
          sourceId,
          async fetchQuote() {
            return { sourceId, priceWad, sigmaWad: 0n, sampleTs: nowTs - 1 };
          },
        });
        const adaptersByFeed = new Map<number, PriceSourceAdapter[]>([
          [
            FEED_IDS.USDT,
            [mk('u-a', 9n * WAD / 10n), mk('u-b', 9n * WAD / 10n), mk('u-c', 9n * WAD / 10n)],
          ],
          [FEED_IDS.TON, [mk('t-a', 5n * WAD), mk('t-b', 5n * WAD), mk('t-c', 5n * WAD)]],
          [FEED_IDS.TSTON, [mk('s-a', 6n * WAD), mk('s-b', 6n * WAD), mk('s-c', 6n * WAD)]],
        ]);
        const { logger } = noopLogger();
        const daemon = new OracleDaemon(cfg, { adaptersByFeed, nowFn: () => nowTs, logger });
        const cp = await daemon.runCycle(nowTs);
        const byId = (id: number) => cp.feeds.find((f) => f.feedId === id)!;
        expect(byId(FEED_IDS.TON).medianPriceWad).toBe(5n * WAD);
        expect(byId(FEED_IDS.TSTON).medianPriceWad).toBe(6n * WAD);
      } finally {
        fs.rmSync(dir, { recursive: true, force: true });
      }
    });

    it('normalizes $5.00 TON and $5.40 tsTON when USDT depegs to $0.90 across production adapters', async () => {
      const dir = makeTmpDir('aegis-oracle-f09-prod-');
      try {
        const scenario = SCENARIO_USDT_10PCT;
        const cfg = {
          ...loadOracleDaemonConfig({}),
          checkpointPath: path.join(dir, 'oracle.json'),
        };
        const mock = productionOracleFetch(scenario);
        const daemon = new OracleDaemon(cfg, {
          fetchFn: mock.fetchFn,
          nowFn: () => scenario.nowTs,
          logger: noopLogger().logger,
        });
        const cp = await daemon.runCycle(scenario.nowTs);
        const byId = (id: number) => cp.feeds.find((f) => f.feedId === id)!;

        const usdt = byId(FEED_IDS.USDT);
        expect(usdt.usedSources).toBe(5);
        expect(absDiff(usdt.medianPriceWad, 900_000_000_000_000_000n) <= 1_000_000_000_000_000n).toBe(
          true
        );

        // TON is $5.00 USD = 5.5556 USDT; normalized aggregate must be ~$5.00,
        // NOT the raw ~$5.55 USDT figure.
        const ton = byId(FEED_IDS.TON);
        expect(ton.usedSources).toBe(4);
        expect(ton.rejectedSources).toEqual([]);
        expect(absDiff(ton.medianPriceWad, 5n * WAD) <= 100_000_000_000_000n).toBe(true);
        expect(ton.medianPriceWad < 5_100_000_000_000_000_000n).toBe(true);

        // tsTON at 1.08 TON = $5.40 USD = $6.00 USDT; normalized must be
        // ~$5.40, NOT the raw ~$6.00 USDT figure.
        const tston = byId(FEED_IDS.TSTON);
        expect(tston.usedSources).toBe(4);
        expect(tston.rejectedSources).toEqual([]);
        expect(
          absDiff(tston.medianPriceWad, 5_400_000_000_000_000_000n) <=
            100_000_000_000_000n
        ).toBe(true);
        expect(tston.medianPriceWad < 5_500_000_000_000_000_000n).toBe(true);
      } finally {
        fs.rmSync(dir, { recursive: true, force: true });
      }
    });
  });

  // -------------------------------------------------------------------------
  // F-10: Kraken adapter + 3 fresh / 2 inlier split
  // -------------------------------------------------------------------------
  describe('F-10 Kraken adapter and minInlierSources split', () => {
    const nowTs = 1_700_000_010;

    it('fetches Kraken USDT/USD with exact and canonical single result keys', async () => {
      const exact = jsonFetch({
        error: [],
        result: { USDTUSD: { c: ['1.0002', '1.0001'] } },
      });
      const adapter = createKrakenAdapter({
        sourceId: 'kraken-usdt-usd',
        pair: 'usdtusd',
        fetchFn: exact.fetchFn,
        nowTs,
      });
      expect(adapter.quoteCurrency).toBe('USD');
      const q = await adapter.fetchQuote();
      expect(q.priceWad).toBe(1_000_200_000_000_000_000n);
      expect(q.sampleTs).toBe(nowTs);
      expect(exact.calls[0].url).toBe(
        'https://api.kraken.com/0/public/Ticker?pair=USDTUSD'
      );

      const canonical = jsonFetch({
        error: [],
        result: { USDTZUSD: { c: ['0.9998', '0.9999'] } },
      });
      const canonicalQuote = await createKrakenAdapter({
        fetchFn: canonical.fetchFn,
        nowTs,
      }).fetchQuote();
      expect(canonicalQuote.priceWad).toBe(999_800_000_000_000_000n);
      expect(canonicalQuote.sourceId).toBe('kraken');
    });

    it('prefers an exact result key when multiple entries are present', async () => {
      const mock = jsonFetch({
        error: [],
        result: {
          OTHER: { c: ['2.0'] },
          USDTUSD: { c: ['1.0'] },
        },
      });
      const q = await createKrakenAdapter({
        pair: 'USDTUSD',
        fetchFn: mock.fetchFn,
        nowTs,
      }).fetchQuote();
      expect(q.priceWad).toBe(WAD);
    });

    it('rejects Kraken errors, malformed payloads, ambiguity and bad config', async () => {
      const cases: Array<{ body: unknown; rawText?: string }> = [
        { body: { error: ['EGeneral:Invalid arguments'], result: {} } },
        { body: { result: {} } },
        { body: { error: 'oops', result: {} } },
        { body: { error: [], result: {} } },
        { body: { error: [], result: { A: { c: ['1'] }, B: { c: ['1'] } } } },
        { body: { error: [], result: { USDTUSD: { c: [] } } } },
        { body: { error: [], result: { USDTUSD: { c: ['-1'] } } } },
        { body: { error: [], result: { USDTUSD: {} } } },
        { body: null, rawText: '{bad' },
      ];
      for (const c of cases) {
        const mock = jsonFetch(c.body, { rawText: c.rawText });
        const adapter = createKrakenAdapter({ fetchFn: mock.fetchFn, nowTs });
        await expect(adapter.fetchQuote()).rejects.toThrow();
      }
      expect(() => createKrakenAdapter({ pair: 'usdt/usd' })).toThrow(/Invalid Kraken pair/);
      expect(() => createKrakenAdapter({ pair: 'AB' })).toThrow(/Invalid Kraken pair/);
      expect(() =>
        createKrakenAdapter({ baseUrl: 'http://api.kraken.com' })
      ).toThrow(/HTTPS/);
      expect(() =>
        createKrakenAdapter({ baseUrl: 'https://api.kraken.com?x=1' })
      ).toThrow(/query string or fragment/);
    });

    it('enforces minInlierSources bounds and 2-inlier pair divergence check', () => {
      const q = (sourceId: string, priceWad: bigint): PriceQuote => ({
        sourceId,
        priceWad,
        sigmaWad: 0n,
        sampleTs: nowTs - 1,
      });
      const agreeing = [
        q('a', 2n * WAD),
        q('b', 2n * WAD + 1_000_000_000_000_000n),
        q('evil', 100n * WAD),
      ];
      // Default minInlierSources = minSources = 3 -> 2 survivors fail quorum.
      expect(() =>
        aggregateFeed(0, agreeing, {
          nowTs,
          minSources: 3,
          sigmaFloorWad: 1_000_000_000_000_000n,
        })
      ).toThrow(/insufficient inlier quotes after outlier filtering \(2 < 3\)/);
      // W1A F-01: explicit below-min override is rejected at validation.
      expect(() =>
        aggregateFeed(0, agreeing, {
          nowTs,
          minSources: 3,
          minInlierSources: 2,
          sigmaFloorWad: 1_000_000_000_000_000n,
        })
      ).toThrow(/minInlierSources/);
      // Explicit 2-source mode still allows 3 fresh with 1 rejected outlier and
      // 2 agreeing inliers through the strict pair-divergence gate.
      const agg = aggregateFeed(0, agreeing, {
        nowTs,
        minSources: 2,
        minInlierSources: 2,
        sigmaFloorWad: 1_000_000_000_000_000n,
      });
      expect(agg.usedSources).toBe(2);
      expect(agg.rejectedSources).toEqual(['evil']);

      // Tiny sigma floor: two survivors pass the MAD gate but their pair
      // spread exceeds the strict 2-source pair threshold -> both rejected.
      const divergent = [
        q('a', 5n * WAD),
        q('b', 5n * WAD + 1_000_000_000_000_000n),
        q('evil', 100n * WAD),
      ];
      expect(() =>
        aggregateFeed(0, divergent, {
          nowTs,
          minSources: 2,
          minInlierSources: 2,
          sigmaFloorWad: 10_000_000_000_000n,
        })
      ).toThrow(/insufficient inlier quotes after outlier filtering \(0 < 2\)/);

      expect(() =>
        aggregateFeed(0, agreeing, { nowTs, minSources: 3, minInlierSources: 0 })
      ).toThrow(/minInlierSources/);
      expect(() =>
        aggregateFeed(0, agreeing, { nowTs, minSources: 3, minInlierSources: 33 })
      ).toThrow(/minInlierSources/);
      expect(() =>
        aggregateFeed(0, agreeing, { nowTs, minSources: 3, minInlierSources: 1.5 })
      ).toThrow(/minInlierSources/);
    });

    it('runs OracleDaemon rejecting 2-of-3 collusion and accepting explicit 2-source / 4-source quorum', async () => {
      const dir = makeTmpDir('aegis-oracle-f10-');
      try {
        const usdtTs = nowTs - 1;
        const cfg = { ...loadOracleDaemonConfig({}), checkpointPath: path.join(dir, 'oracle.json') };
        const mk = (sourceId: string, priceWad: bigint): PriceSourceAdapter => ({
          sourceId,
          async fetchQuote() {
            return { sourceId, priceWad, sigmaWad: 0n, sampleTs: usdtTs };
          },
        });
        const adversarial = new Map<number, PriceSourceAdapter[]>([
          [
            FEED_IDS.USDT,
            [mk('u-a', WAD), mk('u-b', WAD), mk('u-evil', 50n * WAD)],
          ],
          [
            FEED_IDS.TON,
            [mk('t-a', 2n * WAD), mk('t-b', 2n * WAD), mk('t-evil', 100n * WAD)],
          ],
          [
            FEED_IDS.TSTON,
            [mk('s-a', 3n * WAD), mk('s-b', 3n * WAD), mk('s-evil', 150n * WAD)],
          ],
        ]);
        const { logger } = noopLogger();
        // Default minSources=3 with 3 fresh / 2 inliers must fail closed.
        const strictDaemon = new OracleDaemon(cfg, {
          adaptersByFeed: adversarial,
          nowFn: () => nowTs,
          logger,
        });
        await expect(strictDaemon.runCycle(nowTs)).rejects.toThrow(
          /insufficient inlier quotes after outlier filtering \(2 < 3\)/
        );

        // Explicit 2-source daemon config allows the strict pair gate.
        const twoSourceCfg = {
          ...loadOracleDaemonConfig({ MIN_SOURCES: '2' }),
          checkpointPath: path.join(dir, 'oracle-2.json'),
        };
        const twoSourceDaemon = new OracleDaemon(twoSourceCfg, {
          adaptersByFeed: adversarial,
          nowFn: () => nowTs,
          logger,
        });
        const cp2 = await twoSourceDaemon.runCycle(nowTs);
        for (const feed of cp2.feeds) {
          expect(feed.usedSources).toBe(2);
          expect(feed.rejectedSources).toEqual([
            feed.feedId === FEED_IDS.USDT
              ? 'u-evil'
              : feed.feedId === FEED_IDS.TON
                ? 't-evil'
                : 's-evil',
          ]);
        }

        // Four fresh quotes with one outlier leave 3 inliers >= minSources=3.
        const fourFresh = new Map<number, PriceSourceAdapter[]>([
          [
            FEED_IDS.USDT,
            [mk('u-a', WAD), mk('u-b', WAD), mk('u-c', WAD), mk('u-evil', 50n * WAD)],
          ],
          [
            FEED_IDS.TON,
            [mk('t-a', 2n * WAD), mk('t-b', 2n * WAD), mk('t-c', 2n * WAD), mk('t-evil', 100n * WAD)],
          ],
          [
            FEED_IDS.TSTON,
            [mk('s-a', 3n * WAD), mk('s-b', 3n * WAD), mk('s-c', 3n * WAD), mk('s-evil', 150n * WAD)],
          ],
        ]);
        const fourDaemon = new OracleDaemon(
          { ...cfg, checkpointPath: path.join(dir, 'oracle-4.json') },
          { adaptersByFeed: fourFresh, nowFn: () => nowTs, logger }
        );
        const cp4 = await fourDaemon.runCycle(nowTs);
        for (const feed of cp4.feeds) {
          expect(feed.usedSources).toBe(3);
          expect(feed.rejectedSources).toHaveLength(1);
        }
      } finally {
        fs.rmSync(dir, { recursive: true, force: true });
      }
    });
  });

  // -------------------------------------------------------------------------
  // R2-M1: pair-divergence gates reject unbounded reported sigma
  // -------------------------------------------------------------------------
  describe('R2-M1 pair divergence caps unbounded reported sigma', () => {
    const nowTs = 1_700_000_010;
    const q = (sourceId: string, priceWad: bigint, sigmaWad: bigint): PriceQuote => ({
      sourceId,
      priceWad,
      sigmaWad,
      sampleTs: nowTs - 1,
    });

    it('rejects an adversarial 2-source pair even when sigma >= price', () => {
      expect(() =>
        aggregateFeed(FEED_IDS.TON, [q('pyth', 7n * WAD, 3n * WAD), q('binance', 5n * WAD, 0n)], {
          nowTs,
          minSources: 2,
        })
      ).toThrow(/2-source price divergence|insufficient inlier/);
    });

    it('rejects an adversarial surviving 2-inlier pair after MAD filters a third source', () => {
      const quotes = [
        q('pyth', 7n * WAD, 3n * WAD),
        q('binance', 5n * WAD, 0n),
        q('okx', 100n * WAD, 0n),
      ];
      expect(() =>
        aggregateFeed(FEED_IDS.TON, quotes, {
          nowTs,
          minSources: 2,
          minInlierSources: 2,
        })
      ).toThrow(/insufficient inlier quotes after outlier filtering \(0 < 2\)/);
      // Even minSources=1/minInlierSources=1 must not accept the rejected pair.
      expect(() =>
        aggregateFeed(FEED_IDS.TON, quotes, {
          nowTs,
          minSources: 1,
          minInlierSources: 1,
        })
      ).toThrow(/insufficient inlier quotes after outlier filtering \(0 < 1\)/);
    });
  });

  // -------------------------------------------------------------------------
  // R2-M3: Coinbase true-USD anchor + correlated USDC-cross collapse
  // -------------------------------------------------------------------------
  describe('R2-M3 Coinbase true-USD anchor and correlated USDC-cross collapse', () => {
    const nowTs = 1_700_000_010;

    it('parses Coinbase ticker price/time strictly and validates config', async () => {
      const mock = jsonFetch({
        price: '1.0002',
        time: '2023-11-14T22:13:28Z',
      });
      const adapter = createCoinbaseAdapter({
        sourceId: 'coinbase-usdt-usd',
        fetchFn: mock.fetchFn,
        nowTs,
      });
      expect(adapter.quoteCurrency).toBe('USD');
      const quote = await adapter.fetchQuote();
      expect(quote.priceWad).toBe(1_000_200_000_000_000_000n);
      expect(quote.sampleTs).toBe(1_700_000_008);
      expect(quote.sigmaWad).toBe(0n);
      expect(mock.calls[0].url).toBe(
        'https://api.exchange.coinbase.com/products/USDT-USD/ticker'
      );
      // Missing time falls back to observation clock.
      const missing = jsonFetch({ price: '1.0' });
      expect(
        (await createCoinbaseAdapter({ fetchFn: missing.fetchFn, nowTs }).fetchQuote()).sampleTs
      ).toBe(nowTs);
      // Malformed present time / malformed or zero price rejected.
      for (const body of [
        { price: '1.0', time: 'bad' },
        { price: '0', time: '2023-11-14T22:13:28Z' },
        { time: '2023-11-14T22:13:28Z' },
      ]) {
        const bad = jsonFetch(body);
        await expect(
          createCoinbaseAdapter({ fetchFn: bad.fetchFn, nowTs }).fetchQuote()
        ).rejects.toThrow();
      }
      // Strict RFC3339 UTC parser.
      expect(parseRfc3339UtcSec('2023-11-14T22:13:30.123Z', 't')).toBe(1_700_000_010);
      expect(parseRfc3339UtcSec('2024-02-29T00:00:00Z', 't')).toBe(1_709_164_800);
      for (const bad of [
        '2023-02-29T00:00:00Z',
        '2023-11-14T22:13:30',
        '2023-11-14T22:13:30+00:00',
        'bad',
      ]) {
        expect(() => parseRfc3339UtcSec(bad, 't')).toThrow();
      }
      // Product id / base URL validation.
      expect(() => createCoinbaseAdapter({ productId: 'USDTUSD' })).toThrow(/productId/);
      expect(() => createCoinbaseAdapter({ productId: 'USDT-USD-EXTRA' })).toThrow(/productId/);
      expect(() =>
        createCoinbaseAdapter({ baseUrl: 'http://api.exchange.coinbase.com' })
      ).toThrow(/HTTPS/);
      expect(() =>
        createCoinbaseAdapter({ baseUrl: 'https://api.exchange.coinbase.com?x=1' })
      ).toThrow(/query string or fragment/);
      // Env config defaults, overrides and validation.
      const cfg = loadOracleDaemonConfig({
        COINBASE_BASE_URL: 'https://coinbase.example.com',
        COINBASE_USDT_PRODUCT_ID: 'usdt-usd',
      });
      expect(cfg.coinbaseBaseUrl).toBe('https://coinbase.example.com');
      expect(cfg.coinbaseUsdtProductId).toBe('USDT-USD');
      expect(() =>
        loadOracleDaemonConfig({ COINBASE_BASE_URL: 'http://evil.example.com' })
      ).toThrow(/HTTPS/);
      expect(() =>
        loadOracleDaemonConfig({ COINBASE_USDT_PRODUCT_ID: 'BAD PRODUCT' })
      ).toThrow(/COINBASE_USDT_PRODUCT_ID/);
    });

    it('keeps USDT/USD $1.00 and TON/tsTON at $5.00/$5.40 during a USDC depeg (5/5 online; 1 true-USD offline fails closed)', async () => {
      {
        const dir = makeTmpDir('aegis-oracle-usdc-depeg-');
        try {
          const scenario: ProductionDepegScenario = {
            ...SCENARIO_USDC_10PCT,
            offlineSource: null,
          };
          const cfg = {
            ...loadOracleDaemonConfig({}),
            checkpointPath: path.join(dir, 'oracle.json'),
          };
          const mock = productionOracleFetch(scenario);
          const daemon = new OracleDaemon(cfg, {
            fetchFn: mock.fetchFn,
            nowFn: () => scenario.nowTs,
            logger: noopLogger().logger,
          });
          const cp = await daemon.runCycle(scenario.nowTs);
          const byId = (id: number) => cp.feeds.find((f) => f.feedId === id)!;
          const usdt = byId(FEED_IDS.USDT);
          expect(usdt.medianPriceWad).toBe(WAD);
          expect(usdt.rejectedSources).toContain('usdc-cross-composite');
          expect(usdt.usedSources).toBe(3);

          // TON = $5.00, tsTON = $5.40 with zero USDC-cross skew / false depeg.
          const ton = byId(FEED_IDS.TON);
          expect(absDiff(ton.medianPriceWad, 5n * WAD) <= 100_000_000_000_000n).toBe(
            true
          );
          const tston = byId(FEED_IDS.TSTON);
          expect(
            absDiff(tston.medianPriceWad, 5_400_000_000_000_000_000n) <=
              100_000_000_000_000n
          ).toBe(true);
        } finally {
          fs.rmSync(dir, { recursive: true, force: true });
        }
      }

      // With Kraken offline only 2 true-USD anchors remain against the
      // collapsed USDC composite; the 3-inlier quorum must fail closed
      // instead of silently accepting 2-of-3 collusion.
      {
        const dir = makeTmpDir('aegis-oracle-usdc-depeg-');
        try {
          const scenario: ProductionDepegScenario = {
            ...SCENARIO_USDC_10PCT,
            offlineSource: 'kraken',
          };
          const cfg = {
            ...loadOracleDaemonConfig({}),
            checkpointPath: path.join(dir, 'oracle.json'),
          };
          const mock = productionOracleFetch(scenario);
          const daemon = new OracleDaemon(cfg, {
            fetchFn: mock.fetchFn,
            nowFn: () => scenario.nowTs,
            logger: noopLogger().logger,
          });
          await expect(daemon.runCycle(scenario.nowTs)).rejects.toThrow(
            /insufficient inlier quotes after outlier filtering \(2 < 3\)/
          );
        } finally {
          fs.rmSync(dir, { recursive: true, force: true });
        }
      }
    });

    it('does not collapse USDC crosses when true-USD anchors disagree and MAD rejects Byzantine 1.50', () => {
      const mk = (
        sourceId: string,
        priceWad: bigint,
        quoteCurrency: 'USD' | 'USDC'
      ): { adapter: PriceSourceAdapter; quote: PriceQuote } => ({
        adapter: {
          sourceId,
          quoteCurrency,
          async fetchQuote() {
            return { sourceId, priceWad, sigmaWad: 0n, sampleTs: nowTs - 1 };
          },
        },
        quote: { sourceId, priceWad, sigmaWad: 0n, sampleTs: nowTs - 1 },
      });
      const entries = [
        mk('pyth', WAD, 'USD'),
        mk('kraken', 1_500_000_000_000_000_000n, 'USD'),
        mk('binance', WAD, 'USDC'),
        mk('okx', WAD, 'USDC'),
      ];
      const collapsed = collapseCorrelatedUsdcCrosses(
        entries.map((e) => e.quote),
        entries.map((e) => e.adapter),
        1_000_000_000_000_000n,
        3n
      );
      expect(collapsed).toHaveLength(4);
      expect(collapsed.some((q) => q.sourceId === 'usdc-cross-composite')).toBe(false);
      const agg = aggregateFeed(FEED_IDS.USDT, collapsed, { nowTs });
      expect(agg.medianPriceWad).toBe(WAD);
      expect(agg.usedSources).toBe(3);
      expect(agg.rejectedSources).toEqual(['kraken']);
    });

    it('fails closed when only 1 true-USD anchor is online and 2 USDC crosses diverge during a USDC depeg', () => {
      const nowTs = 1_700_000_010;
      const ts = nowTs - 1;
      const mk = (sourceId: string, priceWad: bigint, quoteCurrency: 'USD' | 'USDC') => ({
        adapter: {
          sourceId,
          quoteCurrency,
          async fetchQuote() {
            return { sourceId, priceWad, sigmaWad: 0n, sampleTs: ts };
          },
        } as PriceSourceAdapter,
        quote: { sourceId, priceWad, sigmaWad: 0n, sampleTs: ts },
      });
      // 2 of 3 true-USD anchors offline; lone Pyth at $1.00 vs Binance/OKX at 1.149.
      const entries = [
        mk('pyth', WAD, 'USD'),
        mk('binance', 1_149_000_000_000_000_000n, 'USDC'),
        mk('okx', 1_149_000_000_000_000_000n, 'USDC'),
      ];
      const collapsed = collapseCorrelatedUsdcCrosses(
        entries.map((e) => e.quote),
        entries.map((e) => e.adapter),
        1_000_000_000_000_000n,
        3n
      );
      expect(collapsed).toHaveLength(2);
      expect(collapsed.some((q) => q.sourceId === 'usdc-cross-composite')).toBe(true);
      expect(() =>
        aggregateFeed(FEED_IDS.USDT, collapsed, { nowTs, minSources: 3 })
      ).toThrow(/insufficient fresh quotes/i);

      // Even at minSources=2, the strict pair-divergence gate rejects [1.00, 1.149].
      expect(() =>
        aggregateFeed(FEED_IDS.USDT, collapsed, { nowTs, minSources: 2, minInlierSources: 2 })
      ).toThrow(/divergence/i);

      // Real USDT depeg to $0.90 where lone true-USD anchor agrees with both USDC crosses stays live.
      const agreed = [
        mk('pyth', 900_000_000_000_000_000n, 'USD'),
        mk('binance', 900_000_000_000_000_000n, 'USDC'),
        mk('okx', 900_000_000_000_000_000n, 'USDC'),
      ];
      const notCollapsed = collapseCorrelatedUsdcCrosses(
        agreed.map((e) => e.quote),
        agreed.map((e) => e.adapter),
        1_000_000_000_000_000n,
        3n
      );
      expect(notCollapsed).toHaveLength(3);
      const agg = aggregateFeed(FEED_IDS.USDT, notCollapsed, {
        nowTs,
        minSources: 3,
      });
      expect(agg.medianPriceWad).toBe(900_000_000_000_000_000n);
      expect(agg.usedSources).toBe(3);
    });
  });

  // -------------------------------------------------------------------------
  // R2-L6: USDT normalization propagates reference sigma uncertainty
  // -------------------------------------------------------------------------
  describe('R2-L6 USDT normalization propagates reference sigma', () => {
    it('adds the reference sigma contribution to normalized quote sigma', () => {
      const nowTs = 1_700_000_010;
      const ts = nowTs - 1;
      const usdtAgg = aggregateFeed(
        FEED_IDS.USDT,
        [
          {
            sourceId: 'u-a',
            priceWad: 900_000_000_000_000_000n,
            sigmaWad: 1_000_000_000_000_000n,
            sampleTs: ts,
          },
          {
            sourceId: 'u-b',
            priceWad: 900_000_000_000_000_000n,
            sigmaWad: 1_000_000_000_000_000n,
            sampleTs: ts,
          },
          {
            sourceId: 'u-c',
            priceWad: 900_000_000_000_000_000n,
            sigmaWad: 1_000_000_000_000_000n,
            sampleTs: ts,
          },
        ],
        { nowTs }
      );
      expect(usdtAgg.sigma0Wad).toBeGreaterThan(0n);
      const adapters: PriceSourceAdapter[] = [
        {
          sourceId: 'ton-usdt',
          quoteCurrency: 'USDT',
          async fetchQuote() {
            return {
              sourceId: 'ton-usdt',
              priceWad: 10n * WAD,
              sigmaWad: 0n,
              sampleTs: ts,
            };
          },
        },
      ];
      const normalized = normalizeUsdtQuotedQuotes(
        FEED_IDS.TON,
        adapters,
        [{ sourceId: 'ton-usdt', priceWad: 10n * WAD, sigmaWad: 0n, sampleTs: ts }],
        usdtAgg,
        noopLogger().logger
      );
      expect(normalized).toHaveLength(1);
      expect(normalized[0].priceWad).toBe(9n * WAD);
      const expectedSigma = muldiv(10n * WAD, usdtAgg.sigma0Wad, WAD);
      expect(expectedSigma).toBeGreaterThan(0n);
      expect(normalized[0].sigmaWad).toBe(expectedSigma);
    });
  });
});
