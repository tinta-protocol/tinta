/**
 * Aegis indexer daemon — HTTP API + optional TON RPC telemetry refresh,
 * atomic checkpoint persistence and alert dispatch.
 *
 * Run: node dist/runtime/indexerDaemon.js
 */
import { Address } from '@ton/core';
import { TonClient } from '@ton/ton';
import {
  ALL_MARKETS,
  WAD,
} from '../config/markets';
import {
  AlertDispatcher,
  AlertFetchFn,
  deriveOperationalAlerts,
  GasAlertSnapshot,
  OperationalSnapshot,
} from '../alerts/notifier';
import {
  createDefaultIndexerState,
  createEmptyMarketTelemetry,
  createIndexerServer,
  IndexerState,
  MarketTelemetry,
} from '../indexer/server';
import { AegisTonRpc, createTonClientTransport } from '../ton/tonRpc';
import { CheckpointStore } from './checkpoint';
import {
  consoleLogger,
  createAlertDispatcherFromEnv,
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
  parseHostEnv,
  parseIntegerEnv,
  parsePortEnv,
  parseTonToNanoEnv,
  parseUrlEnv,
} from './env';

export interface IndexerDaemonConfig {
  host: string;
  port: number;
  corsOrigin: string;
  checkpointPath: string;
  pollIntervalMs: number;
  maxConsecutiveErrors: number;
  healthcheckPath: string | null;
  rpcEndpoint: string | null;
  rpcApiKey: string | null;
  /** Dense marketId-indexed pool addresses (0..31); entries may be null for gaps. */
  poolAddresses: Array<string | null> | null;
  epochMaxAgeSec: number;
  minGasReserveNano: bigint;
}

function validatePathEnv(value: string, name: string): string {
  if (!value || value.length > 512 || /[\u0000\r\n]/.test(value)) {
    throw new Error(`Invalid path for ${name}`);
  }
  return value;
}

function parsePoolAddress(raw: string, name: string): string {
  const v = raw.trim();
  if (!isValidTonAddressFormat(v)) {
    throw new Error(`Invalid TON address in ${name}`);
  }
  return v;
}

export function loadIndexerDaemonConfig(env: EnvMap = process.env): IndexerDaemonConfig {
  const host = parseHostEnv(env, '127.0.0.1');
  const port = parsePortEnv(env, 8080);
  const corsOrigin = parseUrlEnv(env, 'CORS_ORIGIN', 'https://aegis-api.example.com', {
    allowHttp: true,
  });
  const checkpointPath = validatePathEnv(
    optionalEnv(env, 'CHECKPOINT_PATH', './data/indexer-state.json'),
    'CHECKPOINT_PATH'
  );
  const healthcheckPathRaw = optionalEnv(env, 'HEALTHCHECK_PATH', '');
  const healthcheckPath = healthcheckPathRaw
    ? validatePathEnv(healthcheckPathRaw, 'HEALTHCHECK_PATH')
    : null;
  const pollIntervalMs = parseIntegerEnv(env, 'POLL_INTERVAL_MS', 15_000, {
    min: 100,
    max: 3_600_000,
  });
  const maxConsecutiveErrors = parseIntegerEnv(env, 'MAX_CONSECUTIVE_ERRORS', 10, {
    min: 1,
    max: 1_000,
  });
  const epochMaxAgeSec = parseIntegerEnv(env, 'EPOCH_MAX_AGE_SEC', 120, {
    min: 1,
    max: 86_400,
  });
  const minGasReserveNano = parseTonToNanoEnv(env, 'MIN_GAS_RESERVE_TON', '0.5');

  const rpcRaw = env.RPC_ENDPOINT?.trim();
  const rpcEndpoint = rpcRaw ? parseUrlEnv(env, 'RPC_ENDPOINT') : null;
  const MAX_MARKET_ID = 31;
  const addressNames = Array.from({ length: MAX_MARKET_ID + 1 }, (_, i) => `POOL_ADDRESS_MARKET_${i}`);
  const addressValues = addressNames.map((n) => env[n]?.trim() ?? '');
  const anyAddress = addressValues.some((v) => v.length > 0);
  const coreAddresses = [0, 1, 2].every((i) => addressValues[i].length > 0);
  if (anyAddress && !coreAddresses) {
    throw new Error(
      'POOL_ADDRESS_MARKET_0, POOL_ADDRESS_MARKET_1 and POOL_ADDRESS_MARKET_2 must all be set'
    );
  }
  if (rpcEndpoint && !anyAddress) {
    throw new Error('RPC_ENDPOINT requires POOL_ADDRESS_MARKET_0..2');
  }
  if (!rpcEndpoint && anyAddress) {
    throw new Error('POOL_ADDRESS_MARKET_0..2 require RPC_ENDPOINT');
  }
  let poolAddresses: Array<string | null> | null = null;
  if (anyAddress) {
    const dense: Array<string | null> = [];
    for (let i = 0; i <= MAX_MARKET_ID; i++) {
      const configured = i < addressValues.length ? addressValues[i] : '';
      dense.push(configured ? parsePoolAddress(configured, addressNames[i]) : null);
    }
    // Trim trailing nulls so the default 0..2 shape remains [a0, a1, a2].
    while (dense.length > 0 && dense[dense.length - 1] === null) dense.pop();
    poolAddresses = dense;
  }
  const rpcApiKey = env.RPC_API_KEY?.trim() || null;
  if (rpcApiKey && rpcApiKey.length > 512) throw new Error('RPC_API_KEY is too long');

  validateAlertEnv(env);

  return {
    host,
    port,
    corsOrigin,
    checkpointPath,
    pollIntervalMs,
    maxConsecutiveErrors,
    healthcheckPath,
    rpcEndpoint,
    rpcApiKey,
    poolAddresses,
    epochMaxAgeSec,
    minGasReserveNano,
  };
}

function ratioPct(num: bigint, den: bigint, decimals = 2): number {
  if (den <= 0n || num < 0n) return 0;
  const scale = 10n ** BigInt(decimals);
  const v = (num * 100n * scale) / den;
  const n = Number(v) / Number(scale);
  return Number.isFinite(n) ? n : 0;
}

export function indexerStateToOperationalSnapshot(
  state: IndexerState,
  nowTs: number,
  opts: { epochMaxAgeSec: number; gas?: GasAlertSnapshot[] }
): OperationalSnapshot {
  const markets = state.markets.map((m) => {
    const dynamicAge =
      state.epochTs > 0 && nowTs >= state.epochTs
        ? Math.max(m.oracleAgeSec, nowTs - state.epochTs)
        : m.oracleAgeSec;
    return {
      marketId: m.marketId,
      name: m.name,
      paused: m.paused,
      haltedInsolvent: m.haltedInsolvent,
      badDebtSocialized: BigInt(m.badDebtSocialized),
      cbTriggered: m.cbUtilizationPct >= 100,
      cbUtilizationPct: m.cbUtilizationPct,
      quarantinedCount: m.quarantinedCount,
      quarantineAmountLoan: BigInt(m.quarantineAmountLoan),
      oracleAgeSec: dynamicAge,
      maxOracleAgeSec: opts.epochMaxAgeSec,
    };
  });
  return { nowTs, markets, gas: opts.gas };
}

export interface TelemetryUpdate {
  marketId: number;
  patch: Partial<MarketTelemetry>;
  oracle?: { epochId: bigint; epochTs: number; epochPriceRoot: bigint };
  gasReserveNano: bigint;
}

export function createRpcTelemetryFetcher(
  config: IndexerDaemonConfig,
  logger: DaemonLogger = consoleLogger
): (nowTs: number) => Promise<{ updates: TelemetryUpdate[]; gas: GasAlertSnapshot[] }> {
  if (!config.rpcEndpoint || !config.poolAddresses) {
    throw new Error('RPC telemetry fetcher requires rpcEndpoint and poolAddresses');
  }
  const client = new TonClient({
    endpoint: config.rpcEndpoint,
    apiKey: config.rpcApiKey ?? undefined,
  });
  const transport = createTonClientTransport(client);
  const poolEntries: Array<{ marketId: number; poolAddress: string }> = [];
  config.poolAddresses.forEach((poolAddress, idx) => {
    if (poolAddress) poolEntries.push({ marketId: idx, poolAddress });
  });
  const rpcs = poolEntries.map(
    ({ poolAddress }) => new AegisTonRpc({ transport, poolAddress })
  );

  return async (nowTs: number) => {
    const updates: TelemetryUpdate[] = [];
    const gas: GasAlertSnapshot[] = [];
    const results = await Promise.allSettled(
      rpcs.map(async (rpc, idx) => {
        const { marketId, poolAddress } = poolEntries[idx];
        const [pool, oracle, escrow, cb, balance] = await Promise.all([
          rpc.getPoolState(),
          rpc.getOracleState(),
          rpc.getEscrowCounts(),
          rpc.getCircuitBreakerState(),
          client.getBalance(Address.parse(poolAddress)),
        ]);
        const threshold =
          cb.tvlRefEma > 0n ? (cb.tvlRefEma * cb.cbGammaWad) / WAD : 0n;
        const cbUtilizationPct =
          threshold > 0n ? ratioPct(cb.outflowEwma, threshold) : 0;
        const oracleAgeSec =
          oracle.epochTs > 0 && nowTs >= oracle.epochTs
            ? nowTs - oracle.epochTs
            : oracle.epochTs === 0
              ? 86_400
              : 0;
        return {
          update: {
            marketId,
            patch: {
              sTotal: pool.sTotal.toString(),
              bTotal: pool.bTotal.toString(),
              rReserve: pool.rReserve.toString(),
              badDebtSocialized: pool.badDebtSocialized.toString(),
              haltedInsolvent: pool.haltedInsolvent,
              paused: pool.paused,
              utilizationPct: ratioPct(pool.bTotal, pool.sTotal),
              ewmaOutflowWad: cb.outflowEwma.toString(),
              tvlRefEmaWad: cb.tvlRefEma.toString(),
              cbGammaPct: ratioPct(cb.cbGammaWad, WAD),
              cbUtilizationPct,
              quarantinedCount: escrow.quarantine,
              oracleAgeSec,
            },
            oracle,
            gasReserveNano: balance,
          } satisfies TelemetryUpdate,
          gas: {
            account: `pool-${marketId}`,
            gasReserveNano: balance,
            minGasReserveNano: config.minGasReserveNano,
          } satisfies GasAlertSnapshot,
        };
      })
    );
    for (let idx = 0; idx < results.length; idx++) {
      const res = results[idx];
      const { marketId } = poolEntries[idx];
      if (res.status === 'fulfilled') {
        updates.push(res.value.update);
        gas.push(res.value.gas);
      } else if (marketId >= 3) {
        const msg = res.reason instanceof Error ? res.reason.message : String(res.reason);
        logger.warn(
          `[aegis-indexer] optional market ${marketId} pool telemetry read failed: ${msg} — skipping optional market`
        );
      } else {
        throw res.reason;
      }
    }
    return { updates, gas };
  };
}

export function assertIndexerStateShape(state: unknown): asserts state is IndexerState {
  if (!state || typeof state !== 'object') {
    throw new Error('Invalid indexer checkpoint: not an object');
  }
  const s = state as Record<string, unknown>;
  if (
    typeof s.startedAtMs !== 'number' ||
    !Number.isFinite(s.startedAtMs) ||
    typeof s.epochId !== 'string' ||
    typeof s.epochTs !== 'number' ||
    !Number.isFinite(s.epochTs) ||
    typeof s.epochRootHex !== 'string' ||
    !Array.isArray(s.markets) ||
    s.markets.length < ALL_MARKETS.length ||
    s.markets.length > 32 ||
    !s.accounts ||
    typeof s.accounts !== 'object' ||
    Array.isArray(s.accounts)
  ) {
    throw new Error('Invalid indexer checkpoint schema');
  }
  const seen = new Set<number>();
  let prevId = -1;
  for (const m of s.markets as unknown[]) {
    if (!m || typeof m !== 'object' || Array.isArray(m)) {
      throw new Error('Invalid indexer checkpoint market');
    }
    const marketId = (m as Record<string, unknown>).marketId;
    if (typeof marketId !== 'number' || !Number.isInteger(marketId) || marketId < 0 || marketId > 31) {
      throw new Error(`Invalid indexer checkpoint marketId: ${String(marketId)}`);
    }
    if (seen.has(marketId)) {
      throw new Error(`Duplicate indexer checkpoint marketId: ${marketId}`);
    }
    if (marketId <= prevId) {
      throw new Error(`Indexer checkpoint markets must be strictly ascending (got ${marketId} after ${prevId})`);
    }
    seen.add(marketId);
    prevId = marketId;
  }
  for (const canonical of ALL_MARKETS) {
    if (!seen.has(canonical.marketId)) {
      throw new Error(`Indexer checkpoint missing canonical marketId: ${canonical.marketId}`);
    }
  }
}

export interface IndexerDaemonDeps {
  env?: EnvMap;
  store?: CheckpointStore<IndexerState>;
  logger?: DaemonLogger;
  signalSource?: SignalSource;
  dispatcher?: AlertDispatcher | null;
  alertFetchFn?: AlertFetchFn;
  nowFn?: () => number;
  fetchTelemetry?: (
    nowTs: number
  ) => Promise<{ updates: TelemetryUpdate[]; gas: GasAlertSnapshot[] }>;
}

export async function runIndexerDaemon(
  config: IndexerDaemonConfig,
  deps: IndexerDaemonDeps = {}
): Promise<DaemonHandle> {
  const logger = deps.logger ?? consoleLogger;
  const nowFn = deps.nowFn ?? (() => Math.floor(Date.now() / 1000));
  const store = deps.store ?? new CheckpointStore<IndexerState>(config.checkpointPath);
  const configuredMarketIds: number[] = [];
  if (config.poolAddresses) {
    config.poolAddresses.forEach((addr, marketId) => {
      if (addr) configuredMarketIds.push(marketId);
    });
  }
  let state = await store.loadOrDefault(() =>
    createDefaultIndexerState(nowFn(), { extraMarketIds: configuredMarketIds })
  );
  assertIndexerStateShape(state);
  let addedMarkets = false;
  for (const marketId of configuredMarketIds) {
    if (!state.markets.some((m) => m.marketId === marketId)) {
      state.markets.push(createEmptyMarketTelemetry(marketId));
      addedMarkets = true;
    }
  }
  if (addedMarkets) {
    state.markets.sort((a, b) => a.marketId - b.marketId);
    assertIndexerStateShape(state);
    await store.save(state);
  }

  const dispatcher =
    deps.dispatcher !== undefined
      ? deps.dispatcher
      : createAlertDispatcherFromEnv(deps.env ?? process.env, {
          fetchFn: deps.alertFetchFn,
          nowFn,
        });
  const fetcher =
    deps.fetchTelemetry ??
    (config.rpcEndpoint && config.poolAddresses
      ? createRpcTelemetryFetcher(config, logger)
      : null);

  const server = createIndexerServer(state, { corsOrigin: config.corsOrigin });
  await new Promise<void>((resolve, reject) => {
    const onError = (err: Error): void => {
      server.off('error', onError);
      reject(err);
    };
    server.once('error', onError);
    server.listen(config.port, config.host, () => {
      server.off('error', onError);
      logger.info(`[aegis-indexer] listening on ${config.host}:${config.port}`);
      resolve();
    });
  });

  let dirty = false;

  const handle = startDaemon({
    name: 'aegis-indexer',
    pollIntervalMs: config.pollIntervalMs,
    maxConsecutiveErrors: config.maxConsecutiveErrors,
    healthcheckPath: config.healthcheckPath ?? undefined,
    signalSource: deps.signalSource,
    logger,
    tick: async () => {
      const nowTs = Math.floor(nowFn());
      let gas: GasAlertSnapshot[] = [];
      if (fetcher) {
        const result = await fetcher(nowTs);
        gas = result.gas;
        let newestOracle: { epochId: bigint; epochTs: number; epochPriceRoot: bigint } | null = null;
        for (const u of result.updates) {
          const market = state.markets.find((m) => m.marketId === u.marketId);
          if (!market) continue;
          const prevQ = market.quarantinedCount;
          Object.assign(market, u.patch);
          if ((u.patch.quarantinedCount ?? prevQ) === 0) {
            market.quarantineAmountLoan = '0';
          }
          if (u.oracle && (!newestOracle || u.oracle.epochId > newestOracle.epochId)) {
            newestOracle = u.oracle;
          }
        }
        if (newestOracle) {
          state.epochId = newestOracle.epochId.toString();
          state.epochTs = newestOracle.epochTs;
          state.epochRootHex = newestOracle.epochPriceRoot
            .toString(16)
            .padStart(64, '0');
        }
        dirty = true;
      }
      const snapshot = indexerStateToOperationalSnapshot(state, nowTs, {
        epochMaxAgeSec: config.epochMaxAgeSec,
        gas,
      });
      const alerts = deriveOperationalAlerts(snapshot);
      if (dispatcher) {
        await dispatcher.dispatchMany(alerts, nowTs);
      }
      if (dirty) {
        await store.save(state);
        dirty = false;
      }
    },
    onShutdown: async () => {
      await new Promise<void>((resolve) => {
        server.close(() => resolve());
      });
      await store.save(state);
    },
  });

  return handle;
}

export async function main(env: EnvMap = process.env): Promise<void> {
  const config = loadIndexerDaemonConfig(env);
  const handle = await runIndexerDaemon(config, { env });
  await handle.done;
}

if (require.main === module) {
  main().catch((err) => {
    const msg = err instanceof Error ? err.message : String(err);
    console.error(`[aegis-indexer] fatal: ${msg}`);
    process.exitCode = 1;
  });
}
