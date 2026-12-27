import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import { TonClient } from '@ton/ton';
import {
  ALL_MARKETS,
  FEED_IDS,
  MARKET_TON_USDT,
  MARKET_TSTON_TON,
  MARKET_TSTON_USDT,
} from '../src/config/markets';
import { aggregateFeed } from '../src/oracle-relayer/aggregator';
import {
  createDeDustSpotAdapter,
  createStonFiSpotAdapter,
  PriceSourceAdapter,
} from '../src/oracle-relayer/priceSources';
import {
  createDefaultIndexerState,
  createEmptyMarketTelemetry,
  IndexerState,
} from '../src/indexer/server';
import {
  assertIndexerStateShape,
  createRpcTelemetryFetcher,
  IndexerDaemonConfig,
  runIndexerDaemon,
} from '../src/runtime/indexerDaemon';
import {
  OracleDaemon,
  OracleDaemonConfig,
} from '../src/runtime/oracleDaemon';
import { AegisTonRpc } from '../src/ton/tonRpc';

const TON_ASSET = 'EQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAM9c';
const USDT_ASSET = 'EQCxE6mUtQJKFnGfaROTKOt1lZbDiiX1kCixRv7Nw2Id_sDs';

function poolAddr(byte: number): string {
  return `0:${byte.toString(16).padStart(2, '0').repeat(32)}`;
}

function makeTmpDir(prefix: string): string {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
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

function jsonResponse(body: unknown, status = 200): Response {
  const text = JSON.stringify(body);
  return {
    ok: status >= 200 && status < 300,
    status,
    headers: new Headers({ 'content-type': 'application/json' }),
    text: async () => text,
    json: async () => body,
    body: null,
  } as unknown as Response;
}

describe('Wave 9 backend hardening (#65r + #66r)', () => {
  afterEach(() => {
    jest.restoreAllMocks();
  });

  // -------------------------------------------------------------------------
  // #65r M-1: TS indexer optional market pool RPC isolation
  // -------------------------------------------------------------------------
  describe('M-1: TS indexer optional market pool RPC isolation', () => {
    const baseCfg = (poolAddresses: Array<string | null>): IndexerDaemonConfig => ({
      host: '127.0.0.1',
      port: 0,
      corsOrigin: 'http://127.0.0.1:0',
      checkpointPath: path.join(os.tmpdir(), 'unused-indexer.json'),
      pollIntervalMs: 60_000,
      maxConsecutiveErrors: 3,
      healthcheckPath: null,
      rpcEndpoint: 'https://toncenter.example.com/api/v2/jsonRPC',
      rpcApiKey: null,
      poolAddresses,
      epochMaxAgeSec: 120,
      minGasReserveNano: 100_000_000n,
    });

    const mockPoolState = (sTotal: bigint) => ({
      marketId: 0,
      cTotal: 1_000n,
      cShares: 1_000n,
      bTotal: 200n,
      bShares: 200n,
      sTotal,
      sShares: sTotal,
      rReserve: 10n,
      badDebtSocialized: 0n,
      haltedInsolvent: false,
      paused: false,
      accountedLExtra: 0n,
      accountedCExtra: 0n,
    });

    const mockOracleState = (nowTs: number) => ({
      epochId: 1n,
      epochTs: nowTs,
      epochPriceRoot: Buffer.alloc(32, 0xaa),
    });

    const mockEscrow = () => ({ quarantine: 0, pending: 0 });
    const mockCb = () => ({
      outflowEwma: 0n,
      tvlRefEma: 1_000_000n,
      cbGammaWad: 150_000_000_000_000_000n,
    });

    it('isolates optional market >= 3 pool RPC failure while keeping canonical 0..2', async () => {
      const nowTs = 1_700_000_000;
      const p0 = poolAddr(0x11);
      const p1 = poolAddr(0x22);
      const p2 = poolAddr(0x33);
      const p3 = poolAddr(0x44);

      jest.spyOn(TonClient.prototype, 'getBalance').mockResolvedValue(500_000_000n);
      jest.spyOn(AegisTonRpc.prototype, 'getPoolState').mockImplementation(async function (this: AegisTonRpc) {
        const raw = (this as unknown as { poolAddress: string | { toRawString: () => string } }).poolAddress;
        const addr = typeof raw === 'string' ? raw : raw.toRawString();
        if (addr === p3) throw new Error('optional pool 3 RPC timeout');
        return mockPoolState(1_000n);
      });
      jest.spyOn(AegisTonRpc.prototype, 'getOracleState').mockResolvedValue(mockOracleState(nowTs) as never);
      jest.spyOn(AegisTonRpc.prototype, 'getEscrowCounts').mockResolvedValue(mockEscrow() as never);
      jest.spyOn(AegisTonRpc.prototype, 'getCircuitBreakerState').mockResolvedValue(mockCb() as never);

      const { logger, warns } = noopLogger();
      const fetcher = createRpcTelemetryFetcher(baseCfg([p0, p1, p2, p3]), logger);
      const res = await fetcher(nowTs);

      expect(res.updates.map((u) => u.marketId).sort()).toEqual([0, 1, 2]);
      expect(res.gas.map((g) => g.account).sort()).toEqual(['pool-0', 'pool-1', 'pool-2']);
      expect(warns.some((w) => w.includes('optional market 3') && w.includes('timeout'))).toBe(true);
    });

    it('propagates canonical market 0..2 pool RPC failure (fail-closed)', async () => {
      const nowTs = 1_700_000_000;
      const p0 = poolAddr(0x11);
      const p1 = poolAddr(0x22);
      const p2 = poolAddr(0x33);

      jest.spyOn(TonClient.prototype, 'getBalance').mockResolvedValue(500_000_000n);
      jest.spyOn(AegisTonRpc.prototype, 'getPoolState').mockImplementation(async function (this: AegisTonRpc) {
        const raw = (this as unknown as { poolAddress: string | { toRawString: () => string } }).poolAddress;
        const addr = typeof raw === 'string' ? raw : raw.toRawString();
        if (addr === p1) throw new Error('canonical pool 1 unavailable');
        return mockPoolState(1_000n);
      });
      jest.spyOn(AegisTonRpc.prototype, 'getOracleState').mockResolvedValue(mockOracleState(nowTs) as never);
      jest.spyOn(AegisTonRpc.prototype, 'getEscrowCounts').mockResolvedValue(mockEscrow() as never);
      jest.spyOn(AegisTonRpc.prototype, 'getCircuitBreakerState').mockResolvedValue(mockCb() as never);

      const { logger } = noopLogger();
      const fetcher = createRpcTelemetryFetcher(baseCfg([p0, p1, p2]), logger);
      await expect(fetcher(nowTs)).rejects.toThrow('canonical pool 1 unavailable');
    });
  });

  // -------------------------------------------------------------------------
  // #65r M-2: TS indexer checkpoint validation
  // -------------------------------------------------------------------------
  describe('M-2: TS indexer checkpoint marketId validation', () => {
    const validState = (marketIds: number[]): IndexerState => {
      const base = createDefaultIndexerState(1_700_000_000);
      return {
        ...base,
        markets: marketIds.map((id) => createEmptyMarketTelemetry(id)),
      };
    };

    it('accepts valid canonical and ascending optional markets in 0..31', () => {
      expect(() => assertIndexerStateShape(validState([0, 1, 2]))).not.toThrow();
      expect(() => assertIndexerStateShape(validState([0, 1, 2, 3, 31]))).not.toThrow();
    });

    it('rejects non-integer, out-of-range, duplicate, unsorted, or missing canonical marketIds', () => {
      expect(() => assertIndexerStateShape(validState([0, 1.5, 2]))).toThrow(/marketId/i);
      expect(() => assertIndexerStateShape(validState([-1, 0, 1, 2]))).toThrow(/marketId/i);
      expect(() => assertIndexerStateShape(validState([0, 1, 2, 32]))).toThrow(/marketId/i);
      expect(() => assertIndexerStateShape(validState([0, 0, 1, 2]))).toThrow(/duplicate/i);
      expect(() => assertIndexerStateShape(validState([0, 2, 1]))).toThrow(/ascending/i);
      expect(() => assertIndexerStateShape(validState([0, 1, 3]))).toThrow(/canonical/i);
      expect(() => assertIndexerStateShape(validState([0, 1]))).toThrow(/schema/i);
      const tooMany = Array.from({ length: 33 }, (_, i) => i);
      expect(() => assertIndexerStateShape(validState(tooMany))).toThrow(/schema/i);
    });

    it('re-validates checkpoint shape after extra-market injection', async () => {
      const tmpDir = makeTmpDir('aegis-idx-m2-');
      try {
        const checkpointPath = path.join(tmpDir, 'indexer.json');
        // Pre-seed a valid canonical checkpoint.
        fs.writeFileSync(
          checkpointPath,
          JSON.stringify(createDefaultIndexerState(1_700_000_000))
        );
        const poolAddresses: Array<string | null> = Array.from({ length: 33 }, () => null);
        poolAddresses[32] = poolAddr(0x55);
        const cfg: IndexerDaemonConfig = {
          host: '127.0.0.1',
          port: 0,
          corsOrigin: 'http://127.0.0.1:0',
          checkpointPath,
          pollIntervalMs: 60_000,
          maxConsecutiveErrors: 3,
          healthcheckPath: null,
          rpcEndpoint: null,
          rpcApiKey: null,
          poolAddresses,
          epochMaxAgeSec: 120,
          minGasReserveNano: 100_000_000n,
        };
        const { logger } = noopLogger();
        await expect(
          runIndexerDaemon(cfg, { logger, dispatcher: null })
        ).rejects.toThrow(/marketId|schema/i);
      } finally {
        fs.rmSync(tmpDir, { recursive: true, force: true });
      }
    });
  });

  // -------------------------------------------------------------------------
  // #65r M-4: STON.fi zero-reserve & token-order pre-filter
  // -------------------------------------------------------------------------
  describe('M-4: STON.fi zero-reserve & token-order pre-filter', () => {
    it('skips zero-reserve high-TVL and mismatched-order pools in favor of valid lower-TVL pool', async () => {
      const fetchFn = jest.fn(async () =>
        jsonResponse({
          pool_list: [
            {
              address: 'zero-res-huge-tvl',
              token0_address: TON_ASSET,
              token1_address: USDT_ASSET,
              reserve0: '0',
              reserve1: '5000000000',
              lp_total_supply_usd: '99999999.0',
            },
            {
              address: 'wrong-pair-huge-tvl',
              token0_address: TON_ASSET,
              token1_address: poolAddr(0x99),
              reserve0: '1000000000000',
              reserve1: '5000000000',
              lp_total_supply_usd: '88888888.0',
            },
            {
              address: 'valid-smaller-pool',
              token0_address: TON_ASSET,
              token1_address: USDT_ASSET,
              reserve0: '1000000000000',
              reserve1: '2500000000',
              lp_total_supply_usd: '1000.0',
            },
          ],
        })
      );

      const adapter = createStonFiSpotAdapter({
        baseAsset: TON_ASSET,
        quoteAsset: USDT_ASSET,
        baseDecimals: 9,
        quoteDecimals: 6,
        fetchFn,
        nowFn: () => 1_700_000_010,
      });

      const q = await adapter.fetchQuote();
      expect(q.priceWad).toBe(2_500_000_000_000_000_000n);
    });

    it('throws explicit no matching pool error when all unpinned candidates are invalid', async () => {
      const fetchFn = jest.fn(async () =>
        jsonResponse({
          pool_list: [
            {
              address: 'zero-res',
              token0_address: TON_ASSET,
              token1_address: USDT_ASSET,
              reserve0: '1000',
              reserve1: '0',
              lp_total_supply_usd: '10000.0',
            },
            {
              address: 'wrong-pair',
              token0_address: TON_ASSET,
              token1_address: poolAddr(0x77),
              reserve0: '1000',
              reserve1: '2000',
              lp_total_supply_usd: '10000.0',
            },
          ],
        })
      );

      const adapter = createStonFiSpotAdapter({
        baseAsset: TON_ASSET,
        quoteAsset: USDT_ASSET,
        baseDecimals: 9,
        quoteDecimals: 6,
        fetchFn,
        nowFn: () => 1_700_000_010,
      });

      await expect(adapter.fetchQuote()).rejects.toThrow(/zero\/negative reserves/);
    });

    it('still validates pinned pool token order directly', async () => {
      const fetchFn = jest.fn(async () =>
        jsonResponse({
          pool_list: [
            {
              address: 'pinned-bad',
              token0_address: TON_ASSET,
              token1_address: poolAddr(0x77),
              reserve0: '1000000000000',
              reserve1: '2500000000',
            },
          ],
        })
      );
      const adapter = createStonFiSpotAdapter({
        baseAsset: TON_ASSET,
        quoteAsset: USDT_ASSET,
        baseDecimals: 9,
        quoteDecimals: 6,
        poolAddress: 'pinned-bad',
        fetchFn,
        nowFn: () => 1_700_000_010,
      });
      await expect(adapter.fetchQuote()).rejects.toThrow(/token order/i);
    });
  });

  // -------------------------------------------------------------------------
  // #65r M-5: DeDust deepest-pool & malformed-first pre-filter
  // -------------------------------------------------------------------------
  describe('M-5: DeDust deepest-pool & malformed-first pre-filter', () => {
    it('skips malformed/zero-reserve pools first and picks deepest valid pool by BigInt product', async () => {
      const fetchFn = jest.fn(async () =>
        jsonResponse([
          {
            address: 'malformed-first',
            assets: [{ type: 'native' }, { type: 'jetton', address: USDT_ASSET }],
            reserves: ['not-a-number', '1000'],
          },
          {
            address: 'zero-reserve',
            assets: [{ type: 'native' }, { type: 'jetton', address: USDT_ASSET }],
            reserves: ['0', '999999999999'],
          },
          {
            address: 'overflow-u128',
            assets: [{ type: 'native' }, { type: 'jetton', address: USDT_ASSET }],
            reserves: [(1n << 128n).toString(), '1000'],
          },
          {
            address: 'shallow-valid',
            assets: [{ type: 'native' }, { type: 'jetton', address: USDT_ASSET }],
            reserves: ['1000000000000', '1000000000'], // $1.00
          },
          {
            address: 'deep-valid',
            assets: [{ type: 'native' }, { type: 'jetton', address: USDT_ASSET }],
            reserves: ['5000000000000', '15000000000'], // $3.00, 75x deeper product
          },
        ])
      );

      const adapter = createDeDustSpotAdapter({
        baseAsset: { type: 'native' },
        quoteAsset: { type: 'jetton', address: USDT_ASSET },
        baseDecimals: 9,
        quoteDecimals: 6,
        fetchFn,
        nowFn: () => 1_700_000_010,
      });

      const q = await adapter.fetchQuote();
      expect(q.priceWad).toBe(3_000_000_000_000_000_000n);
    });

    it('still validates a pinned pool directly when reserves are malformed', async () => {
      const fetchFn = jest.fn(async () =>
        jsonResponse([
          {
            address: 'pinned-malformed',
            assets: [{ type: 'native' }, { type: 'jetton', address: USDT_ASSET }],
            reserves: ['bad', '1000'],
          },
        ])
      );

      const adapter = createDeDustSpotAdapter({
        baseAsset: { type: 'native' },
        quoteAsset: { type: 'jetton', address: USDT_ASSET },
        baseDecimals: 9,
        quoteDecimals: 6,
        poolAddress: 'pinned-malformed',
        fetchFn,
        nowFn: () => 1_700_000_010,
      });

      await expect(adapter.fetchQuote()).rejects.toThrow(/reserve/i);
    });
  });

  // -------------------------------------------------------------------------
  // #65r M-6: TS concurrent bounded optional extra feeds
  // -------------------------------------------------------------------------
  describe('M-6: TS concurrent bounded optional extra feeds', () => {
    it('does not stall canonical [0,1,2] epoch signing on a hanging optional feed', async () => {
      const tmpDir = makeTmpDir('aegis-ora-m6-');
      try {
        const nowTs = 1_700_000_000;
        const fixedAdapter = (sourceId: string, priceWad: bigint): PriceSourceAdapter => ({
          sourceId,
          async fetchQuote() {
            return {
              sourceId,
              priceWad,
              sigmaWad: 1_000_000_000_000_000n,
              sampleTs: nowTs,
            };
          },
        });
        const hangingAdapter: PriceSourceAdapter = {
          sourceId: 'hang-src',
          async fetchQuote() {
            return new Promise(() => {
              // Never resolves (simulates hung upstream) — must not stall epoch.
            });
          },
        };

        const adaptersByFeed = new Map<number, PriceSourceAdapter[]>([
          [FEED_IDS.TON, [fixedAdapter('a', 2_500_000_000_000_000_000n), fixedAdapter('b', 2_500_000_000_000_000_000n)]],
          [FEED_IDS.USDT, [fixedAdapter('a', 1_000_000_000_000_000_000n), fixedAdapter('b', 1_000_000_000_000_000_000n)]],
          [FEED_IDS.TSTON, [fixedAdapter('a', 2_600_000_000_000_000_000n), fixedAdapter('b', 2_600_000_000_000_000_000n)]],
          [3, [hangingAdapter]],
          [4, [fixedAdapter('opt-a', 500_000_000_000_000_000n), fixedAdapter('opt-b', 500_000_000_000_000_000n)]],
        ]);

        const cfg: OracleDaemonConfig = {
          checkpointPath: path.join(tmpDir, 'oracle.json'),
          pollIntervalMs: 60_000,
          maxConsecutiveErrors: 3,
          healthcheckPath: null,
          maxSourceAgeSec: 60,
          futureSkewSec: 5,
          sourceTimeoutMs: 500,
          minSources: 2,
          extraFeedIds: [3, 4],
          optionalFeedDeadlineMs: 120,
          startEpochId: 1n,
          pythBaseUrl: 'https://hermes.pyth.network',
          pythApiKey: null,
          pythTonPriceId: '0'.repeat(64),
          pythUsdtPriceId: '1'.repeat(64),
          binanceBaseUrl: 'https://api.binance.com',
          binanceTonSymbol: 'TONUSDT',
          binanceUsdtSymbol: 'USDCUSDT',
          okxBaseUrl: 'https://www.okx.com',
          okxTonInstId: 'TON-USDT',
          okxUsdtInstId: 'USDT-USD',
          krakenBaseUrl: 'https://api.kraken.com',
          krakenUsdtPair: 'USDTUSD',
          coinbaseBaseUrl: 'https://api.exchange.coinbase.com',
          coinbaseUsdtProductId: 'USDT-USD',
          stonfiBaseUrl: 'https://api.ston.fi',
          stonfiTonAsset: TON_ASSET,
          stonfiUsdtAsset: USDT_ASSET,
          stonfiTstonAsset: poolAddr(0x55),
          dedustBaseUrl: 'https://api.dedust.io',
          dedustTonUsdtPool: null,
          dedustTstonTonPool: null,
          tonstakersBaseUrl: 'https://tonstakers.com',
        };

        const { logger, warns } = noopLogger();
        const daemon = new OracleDaemon(cfg, {
          adaptersByFeed,
          nowFn: () => nowTs,
          logger,
        });

        const startMs = Date.now();
        const cp = await daemon.runCycle(nowTs);
        const elapsedMs = Date.now() - startMs;

        expect(elapsedMs).toBeLessThan(1_000);
        expect(cp.lastEpochId).toBe(1n);
        const feedIds = cp.feeds.map((f) => f.feedId).sort((a, b) => a - b);
        expect(feedIds).toEqual([0, 1, 2, 4]);
        expect(warns.some((w) => w.includes('deadline'))).toBe(true);
      } finally {
        fs.rmSync(tmpDir, { recursive: true, force: true });
      }
    });
  });

  // -------------------------------------------------------------------------
  // #66r I-1: R-6 calibrated gammaOracleWad sync
  // -------------------------------------------------------------------------
  describe('I-1: gammaOracleWad synced with MarketConfigs.ts', () => {
    it('uses 250_000_000_000_000n across all three canonical markets', () => {
      expect(MARKET_TON_USDT.gammaOracleWad).toBe(250_000_000_000_000n);
      expect(MARKET_TSTON_USDT.gammaOracleWad).toBe(250_000_000_000_000n);
      expect(MARKET_TSTON_TON.gammaOracleWad).toBe(250_000_000_000_000n);
      expect(ALL_MARKETS.every((m) => m.gammaOracleWad === 250_000_000_000_000n)).toBe(true);
    });

    it('uses 250_000_000_000_000n as aggregateFeed default gammaOracleWad', () => {
      const nowTs = 1_700_000_100;
      const sampleTs = nowTs - 10;
      const quotes = [
        { sourceId: 's1', priceWad: 1_000_000_000_000_000_000n, sigmaWad: 10_000_000_000_000_000n, sampleTs },
        { sourceId: 's2', priceWad: 1_000_000_000_000_000_000n, sigmaWad: 10_000_000_000_000_000n, sampleTs },
        { sourceId: 's3', priceWad: 1_000_000_000_000_000_000n, sigmaWad: 10_000_000_000_000_000n, sampleTs },
      ];
      const withDefault = aggregateFeed(0, quotes, { nowTs });
      const withExplicit = aggregateFeed(0, quotes, {
        nowTs,
        gammaOracleWad: 250_000_000_000_000n,
      });
      expect(withDefault.pColLowWad).toBe(withExplicit.pColLowWad);
      expect(withDefault.pDebtHighWad).toBe(withExplicit.pDebtHighWad);
    });
  });
});
