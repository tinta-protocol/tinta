/**
 * Aegis oracle relayer daemon — fetches multi-source live price feeds,
 * aggregates via Median + MAD (aggregator.ts), builds the 3-feed epoch Merkle
 * bundle + inline-pool-capable payload hash (epochBuilder.ts / tonRpc.ts), and
 * atomically checkpoints the latest epoch state.
 *
 * Run: node dist/runtime/oracleDaemon.js
 */
import { FEED_IDS } from '../config/markets';
import { AggregatedFeed, aggregateFeed } from '../oracle-relayer/aggregator';
import { buildEpochBundle } from '../oracle-relayer/epochBuilder';
import {
  collectQuotes,
  createBinanceAdapter,
  createDeDustSpotAdapter,
  createOkxAdapter,
  createProductPriceAdapter,
  createPythHermesAdapter,
  createStonFiSpotAdapter,
  createTonstakersAdapter,
  DEFAULT_PYTH_PRICE_IDS,
  FetchLike,
  PriceSourceAdapter,
} from '../oracle-relayer/priceSources';
import { assertOracleEpochTimestampBounds } from '../ton/tonRpc';
import { CheckpointStore } from './checkpoint';
import {
  consoleLogger,
  DaemonHandle,
  DaemonLogger,
  SignalSource,
  startDaemon,
  validateAlertEnv,
} from './daemon';
import {
  EnvMap,
  isValidTonAddressFormat,
  optionalEnv,
  parseIntegerEnv,
  parseNonNegativeBigIntEnv,
  parseUrlEnv,
} from './env';

// Canonical TON mainnet asset masters used as defaults for DEX spot pairs.
export const DEFAULT_TON_ASSET = 'EQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAM9c';
export const DEFAULT_USDT_ASSET = 'EQCxE6mUtQJKFnGfaROTKOt1lZbDiiX1kCixRv7Nw2Id_sDs';
export const DEFAULT_TSTON_ASSET = 'EQC98_qAmNEptUtPc7W6xdHh_ZHrBUFpw5Ft_IzNU20QAJav';

export interface OracleDaemonConfig {
  checkpointPath: string;
  pollIntervalMs: number;
  maxConsecutiveErrors: number;
  healthcheckPath: string | null;
  maxSourceAgeSec: number;
  futureSkewSec: number;
  sourceTimeoutMs: number;
  minSources: number;
  startEpochId: bigint;
  pythBaseUrl: string;
  pythApiKey: string | null;
  pythTonPriceId: string;
  pythUsdtPriceId: string;
  binanceBaseUrl: string;
  binanceTonSymbol: string;
  binanceUsdtSymbol: string;
  okxBaseUrl: string;
  okxTonInstId: string;
  okxUsdtInstId: string;
  stonfiBaseUrl: string;
  stonfiTonAsset: string;
  stonfiUsdtAsset: string;
  stonfiTstonAsset: string;
  dedustBaseUrl: string;
  dedustTonUsdtPool: string | null;
  dedustTstonTonPool: string | null;
  tonstakersBaseUrl: string;
}

function validatePathEnv(value: string, name: string): string {
  if (!value || value.length > 512 || /[\u0000\r\n]/.test(value)) {
    throw new Error(`Invalid path for ${name}`);
  }
  return value;
}

function validatePriceId(raw: string, name: string): string {
  if (!/^(0x)?[0-9a-fA-F]{64}$/.test(raw)) {
    throw new Error(`Environment variable ${name} must be a 32-byte hex Pyth price id`);
  }
  return raw;
}

function validateTonAddressEnv(raw: string, name: string): string {
  const v = raw.trim();
  if (!isValidTonAddressFormat(v)) {
    throw new Error(`Environment variable ${name} must be a valid TON address`);
  }
  return v;
}

export function loadOracleDaemonConfig(env: EnvMap = process.env): OracleDaemonConfig {
  const checkpointPath = validatePathEnv(
    optionalEnv(env, 'CHECKPOINT_PATH', './data/oracle-state.json'),
    'CHECKPOINT_PATH'
  );
  const healthRaw = optionalEnv(env, 'HEALTHCHECK_PATH', '');
  const healthcheckPath = healthRaw ? validatePathEnv(healthRaw, 'HEALTHCHECK_PATH') : null;
  const pollIntervalMs = parseIntegerEnv(env, 'POLL_INTERVAL_MS', 30_000, {
    min: 100,
    max: 3_600_000,
  });
  const maxConsecutiveErrors = parseIntegerEnv(env, 'MAX_CONSECUTIVE_ERRORS', 10, {
    min: 1,
    max: 1_000,
  });
  const maxSourceAgeSec = parseIntegerEnv(env, 'MAX_SOURCE_AGE_SEC', 60, {
    min: 1,
    max: 3_600,
  });
  const futureSkewSec = parseIntegerEnv(env, 'SOURCE_FUTURE_SKEW_SEC', 5, {
    min: 0,
    max: 60,
  });
  const sourceTimeoutMs = parseIntegerEnv(env, 'SOURCE_TIMEOUT_MS', 5_000, {
    min: 100,
    max: 120_000,
  });
  // H-8: require >= 3 independent sources in relayer deployment config.
  const minSources = parseIntegerEnv(env, 'MIN_SOURCES', 3, { min: 3, max: 32 });
  const startEpochId = parseNonNegativeBigIntEnv(env, 'ORACLE_START_EPOCH_ID', 1n);
  if (startEpochId < 1n) {
    throw new Error('ORACLE_START_EPOCH_ID must be >= 1');
  }
  const pythApiKey = env.PYTH_HERMES_API_KEY?.trim() || null;
  if (pythApiKey && pythApiKey.length > 512) {
    throw new Error('PYTH_HERMES_API_KEY is too long');
  }

  const pythTonPriceId = validatePriceId(
    optionalEnv(env, 'PYTH_TON_PRICE_ID', DEFAULT_PYTH_PRICE_IDS.TON_USD),
    'PYTH_TON_PRICE_ID'
  );
  const pythUsdtPriceId = validatePriceId(
    optionalEnv(env, 'PYTH_USDT_PRICE_ID', DEFAULT_PYTH_PRICE_IDS.USDT_USD),
    'PYTH_USDT_PRICE_ID'
  );

  const stonfiTonAsset = validateTonAddressEnv(
    optionalEnv(env, 'STONFI_TON_ASSET', DEFAULT_TON_ASSET),
    'STONFI_TON_ASSET'
  );
  const stonfiUsdtAsset = validateTonAddressEnv(
    optionalEnv(env, 'STONFI_USDT_ASSET', DEFAULT_USDT_ASSET),
    'STONFI_USDT_ASSET'
  );
  const stonfiTstonAsset = validateTonAddressEnv(
    optionalEnv(env, 'STONFI_TSTON_ASSET', DEFAULT_TSTON_ASSET),
    'STONFI_TSTON_ASSET'
  );
  const dedustTonUsdtPoolRaw = env.DEDUST_TON_USDT_POOL?.trim();
  const dedustTstonTonPoolRaw = env.DEDUST_TSTON_TON_POOL?.trim();

  validateAlertEnv(env);

  return {
    checkpointPath,
    pollIntervalMs,
    maxConsecutiveErrors,
    healthcheckPath,
    maxSourceAgeSec,
    futureSkewSec,
    sourceTimeoutMs,
    minSources,
    startEpochId,
    pythBaseUrl: parseUrlEnv(env, 'PYTH_HERMES_URL', 'https://hermes.pyth.network'),
    pythApiKey,
    pythTonPriceId,
    pythUsdtPriceId,
    binanceBaseUrl: parseUrlEnv(env, 'BINANCE_BASE_URL', 'https://api.binance.com'),
    binanceTonSymbol: optionalEnv(env, 'BINANCE_TON_SYMBOL', 'TONUSDT'),
    binanceUsdtSymbol: optionalEnv(env, 'BINANCE_USDT_SYMBOL', 'USDCUSDT'),
    okxBaseUrl: parseUrlEnv(env, 'OKX_BASE_URL', 'https://www.okx.com'),
    okxTonInstId: optionalEnv(env, 'OKX_TON_INST_ID', 'TON-USDT'),
    okxUsdtInstId: optionalEnv(env, 'OKX_USDT_INST_ID', 'USDT-USDC'),
    stonfiBaseUrl: parseUrlEnv(env, 'STONFI_BASE_URL', 'https://api.ston.fi'),
    stonfiTonAsset,
    stonfiUsdtAsset,
    stonfiTstonAsset,
    dedustBaseUrl: parseUrlEnv(env, 'DEDUST_BASE_URL', 'https://api.dedust.io'),
    dedustTonUsdtPool: dedustTonUsdtPoolRaw
      ? validateTonAddressEnv(dedustTonUsdtPoolRaw, 'DEDUST_TON_USDT_POOL')
      : null,
    dedustTstonTonPool: dedustTstonTonPoolRaw
      ? validateTonAddressEnv(dedustTstonTonPoolRaw, 'DEDUST_TSTON_TON_POOL')
      : null,
    tonstakersBaseUrl: parseUrlEnv(
      env,
      'TONSTAKERS_BASE_URL',
      'https://api.tonstakers.com'
    ),
  };
}

/**
 * Builds the production 3-feed adapter map:
 *   feed 0 TON/USD:   Pyth, Binance, OKX, STON.fi (+ optional DeDust)
 *   feed 1 USDT/USD:  Pyth, Binance USDC/USDT, OKX USDT/USDC
 *   feed 2 tsTON/USD: Tonstakers × TON/USD sources, STON.fi tsTON/USDT
 */
export function createOracleFeedAdapters(
  config: OracleDaemonConfig,
  opts: { fetchFn?: FetchLike; nowFn?: () => number } = {}
): Map<number, PriceSourceAdapter[]> {
  const common = {
    fetchFn: opts.fetchFn,
    nowFn: opts.nowFn,
    timeoutMs: config.sourceTimeoutMs,
    maxAgeSec: config.maxSourceAgeSec,
    futureSkewSec: config.futureSkewSec,
  };

  const pythTon = createPythHermesAdapter({
    ...common,
    sourceId: 'pyth-ton-usd',
    priceId: config.pythTonPriceId,
    baseUrl: config.pythBaseUrl,
    apiKey: config.pythApiKey ?? undefined,
  });
  const binanceTon = createBinanceAdapter({
    ...common,
    sourceId: 'binance-ton-usd',
    symbol: config.binanceTonSymbol,
    baseUrl: config.binanceBaseUrl,
  });
  const okxTon = createOkxAdapter({
    ...common,
    sourceId: 'okx-ton-usd',
    instId: config.okxTonInstId,
    baseUrl: config.okxBaseUrl,
  });
  const stonfiTon = createStonFiSpotAdapter({
    ...common,
    sourceId: 'stonfi-ton-usd',
    baseAsset: config.stonfiTonAsset,
    quoteAsset: config.stonfiUsdtAsset,
    baseDecimals: 9,
    quoteDecimals: 6,
    baseUrl: config.stonfiBaseUrl,
  });

  const tonAdapters: PriceSourceAdapter[] = [pythTon, binanceTon, okxTon, stonfiTon];
  if (config.dedustTonUsdtPool) {
    tonAdapters.push(
      createDeDustSpotAdapter({
        ...common,
        sourceId: 'dedust-ton-usd',
        baseAsset: { type: 'native' },
        quoteAsset: { type: 'jetton', address: config.stonfiUsdtAsset },
        baseDecimals: 9,
        quoteDecimals: 6,
        poolAddress: config.dedustTonUsdtPool,
        baseUrl: config.dedustBaseUrl,
      })
    );
  }

  const usdtAdapters: PriceSourceAdapter[] = [
    createPythHermesAdapter({
      ...common,
      sourceId: 'pyth-usdt-usd',
      priceId: config.pythUsdtPriceId,
      baseUrl: config.pythBaseUrl,
      apiKey: config.pythApiKey ?? undefined,
    }),
    createBinanceAdapter({
      ...common,
      sourceId: 'binance-usdt-usd',
      symbol: config.binanceUsdtSymbol,
      baseUrl: config.binanceBaseUrl,
    }),
    createOkxAdapter({
      ...common,
      sourceId: 'okx-usdt-usd',
      instId: config.okxUsdtInstId,
      baseUrl: config.okxBaseUrl,
    }),
  ];

  const tonstakers = createTonstakersAdapter({
    ...common,
    sourceId: 'tonstakers-tston-ton',
    baseUrl: config.tonstakersBaseUrl,
  });
  const tstonAdapters: PriceSourceAdapter[] = [
    createProductPriceAdapter({
      sourceId: 'tonstakers-x-pyth-ton',
      first: tonstakers,
      second: pythTon,
      nowFn: opts.nowFn,
      maxAgeSec: config.maxSourceAgeSec,
      futureSkewSec: config.futureSkewSec,
    }),
    createProductPriceAdapter({
      sourceId: 'tonstakers-x-binance-ton',
      first: tonstakers,
      second: binanceTon,
      nowFn: opts.nowFn,
      maxAgeSec: config.maxSourceAgeSec,
      futureSkewSec: config.futureSkewSec,
    }),
    createStonFiSpotAdapter({
      ...common,
      sourceId: 'stonfi-tston-usd',
      baseAsset: config.stonfiTstonAsset,
      quoteAsset: config.stonfiUsdtAsset,
      baseDecimals: 9,
      quoteDecimals: 6,
      baseUrl: config.stonfiBaseUrl,
    }),
  ];
  if (config.dedustTstonTonPool) {
    const dedustTstonTon = createDeDustSpotAdapter({
      ...common,
      sourceId: 'dedust-tston-ton',
      baseAsset: { type: 'jetton', address: config.stonfiTstonAsset },
      quoteAsset: { type: 'native' },
      baseDecimals: 9,
      quoteDecimals: 9,
      poolAddress: config.dedustTstonTonPool,
      baseUrl: config.dedustBaseUrl,
    });
    tstonAdapters.push(
      createProductPriceAdapter({
        sourceId: 'dedust-tston-x-pyth-ton',
        first: dedustTstonTon,
        second: pythTon,
        nowFn: opts.nowFn,
        maxAgeSec: config.maxSourceAgeSec,
        futureSkewSec: config.futureSkewSec,
      })
    );
  }

  return new Map<number, PriceSourceAdapter[]>([
    [FEED_IDS.TON, tonAdapters],
    [FEED_IDS.USDT, usdtAdapters],
    [FEED_IDS.TSTON, tstonAdapters],
  ]);
}

// ============================================================
// Checkpoint model
// ============================================================

export interface OracleFeedSummary {
  feedId: number;
  symbol: string;
  medianPriceWad: bigint;
  sigma0Wad: bigint;
  sampleTs: number;
  usedSources: number;
  rejectedSources: string[];
}

export interface OracleCheckpointV1 {
  version: 1;
  cycleCount: bigint;
  lastEpochId: bigint;
  lastEpochTs: number;
  lastRootHex: string;
  lastPayloadHashHex: string;
  lastUpdatedTs: number;
  feeds: OracleFeedSummary[];
}

export function createInitialOracleCheckpoint(): OracleCheckpointV1 {
  return {
    version: 1,
    cycleCount: 0n,
    lastEpochId: 0n,
    lastEpochTs: 0,
    lastRootHex: '',
    lastPayloadHashHex: '',
    lastUpdatedTs: 0,
    feeds: [],
  };
}

function assertOracleCheckpointShape(v: unknown): asserts v is OracleCheckpointV1 {
  if (!v || typeof v !== 'object' || Array.isArray(v)) {
    throw new Error('Invalid oracle checkpoint: not an object');
  }
  const c = v as Record<string, unknown>;
  if (
    c.version !== 1 ||
    typeof c.cycleCount !== 'bigint' ||
    typeof c.lastEpochId !== 'bigint' ||
    typeof c.lastEpochTs !== 'number' ||
    !Number.isFinite(c.lastEpochTs) ||
    typeof c.lastRootHex !== 'string' ||
    typeof c.lastPayloadHashHex !== 'string' ||
    typeof c.lastUpdatedTs !== 'number' ||
    !Array.isArray(c.feeds)
  ) {
    throw new Error('Invalid oracle checkpoint schema');
  }
}

export interface OracleDaemonDeps {
  adaptersByFeed?: Map<number, PriceSourceAdapter[]>;
  store?: CheckpointStore<OracleCheckpointV1>;
  nowFn?: () => number;
  fetchFn?: FetchLike;
  logger?: DaemonLogger;
  env?: EnvMap;
  signalSource?: SignalSource;
}

export class OracleDaemon {
  private readonly adapters: Map<number, PriceSourceAdapter[]>;
  private readonly store: CheckpointStore<OracleCheckpointV1>;
  private readonly nowFn: () => number;
  private readonly logger: DaemonLogger;
  private state: OracleCheckpointV1 | null = null;

  constructor(
    private readonly config: OracleDaemonConfig,
    deps: OracleDaemonDeps = {}
  ) {
    this.adapters =
      deps.adaptersByFeed ??
      createOracleFeedAdapters(config, {
        fetchFn: deps.fetchFn,
        nowFn: deps.nowFn,
      });
    this.store = deps.store ?? new CheckpointStore<OracleCheckpointV1>(config.checkpointPath);
    this.nowFn = deps.nowFn ?? (() => Math.floor(Date.now() / 1000));
    this.logger = deps.logger ?? consoleLogger;
  }

  private async ensureState(): Promise<OracleCheckpointV1> {
    if (this.state) return this.state;
    const loaded = await this.store.load();
    if (loaded === null) {
      this.state = createInitialOracleCheckpoint();
    } else {
      assertOracleCheckpointShape(loaded);
      this.state = loaded;
    }
    return this.state;
  }

  getState(): OracleCheckpointV1 | null {
    return this.state;
  }

  async runCycle(nowTs?: number): Promise<OracleCheckpointV1> {
    const now = Math.floor(nowTs ?? this.nowFn());
    if (!Number.isFinite(now) || now < 0) {
      throw new Error('OracleDaemon: invalid observation timestamp');
    }
    const prev = await this.ensureState();
    assertOracleEpochTimestampBounds({
      epochTs: now,
      nowTs: now,
      prevEpochTs: prev.lastEpochTs,
      maxFutureSkewSec: this.config.futureSkewSec,
    });

    const aggregated: AggregatedFeed[] = [];
    for (const feedId of [FEED_IDS.TON, FEED_IDS.USDT, FEED_IDS.TSTON]) {
      const adapters = this.adapters.get(feedId) ?? [];
      if (adapters.length === 0) {
        throw new Error(`OracleDaemon: no adapters configured for feed ${feedId}`);
      }
      const { quotes, failures } = await collectQuotes(adapters);
      for (const f of failures) {
        this.logger.warn(
          `[aegis-oracle] feed ${feedId} source ${f.sourceId} rejected: ${f.error}`
        );
      }
      const agg = aggregateFeed(feedId, quotes, {
        nowTs: now,
        maxAgeSec: this.config.maxSourceAgeSec,
        futureSkewSec: this.config.futureSkewSec,
        minSources: this.config.minSources,
      });
      aggregated.push(agg);
    }

    const nextEpochId =
      prev.lastEpochId + 1n >= this.config.startEpochId
        ? prev.lastEpochId + 1n
        : this.config.startEpochId;
    const bundle = buildEpochBundle(nextEpochId, now, aggregated);

    const next: OracleCheckpointV1 = {
      version: 1,
      cycleCount: prev.cycleCount + 1n,
      lastEpochId: nextEpochId,
      lastEpochTs: now,
      lastRootHex: bundle.rootHex,
      lastPayloadHashHex: bundle.epochPayloadHashHex,
      lastUpdatedTs: now,
      feeds: aggregated.map((f) => ({
        feedId: f.feedId,
        symbol: f.symbol,
        medianPriceWad: f.medianPriceWad,
        sigma0Wad: f.sigma0Wad,
        sampleTs: f.sampleTs,
        usedSources: f.usedSources,
        rejectedSources: [...f.rejectedSources],
      })),
    };
    await this.store.save(next);
    this.state = next;
    return next;
  }
}

export async function runOracleDaemon(
  config: OracleDaemonConfig,
  deps: OracleDaemonDeps = {}
): Promise<DaemonHandle> {
  const logger = deps.logger ?? consoleLogger;
  const nowFn = deps.nowFn ?? (() => Math.floor(Date.now() / 1000));
  const daemon = new OracleDaemon(config, { ...deps, logger, nowFn });
  return startDaemon({
    name: 'aegis-oracle',
    pollIntervalMs: config.pollIntervalMs,
    maxConsecutiveErrors: config.maxConsecutiveErrors,
    healthcheckPath: config.healthcheckPath ?? undefined,
    signalSource: deps.signalSource,
    logger,
    tick: async () => {
      const cp = await daemon.runCycle();
      logger.info(
        `[aegis-oracle] epoch=${cp.lastEpochId.toString()} ts=${cp.lastEpochTs} root=0x${cp.lastRootHex.slice(0, 12)}…`
      );
    },
  });
}

export async function main(env: EnvMap = process.env): Promise<void> {
  const config = loadOracleDaemonConfig(env);
  const handle = await runOracleDaemon(config, { env });
  await handle.done;
}

if (require.main === module) {
  main().catch((err) => {
    const msg = err instanceof Error ? err.message : String(err);
    console.error(`[aegis-oracle] fatal: ${msg}`);
    process.exitCode = 1;
  });
}
