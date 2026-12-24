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
  poolAddresses: [string, string, string] | null;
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
  const addressNames = [
    'POOL_ADDRESS_MARKET_0',
    'POOL_ADDRESS_MARKET_1',
    'POOL_ADDRESS_MARKET_2',
  ] as const;
  const addressValues = addressNames.map((n) => env[n]?.trim() ?? '');
  const anyAddress = addressValues.some((v) => v.length > 0);
  const allAddresses = addressValues.every((v) => v.length > 0);
  if (anyAddress && !allAddresses) {
    throw new Error(
      'POOL_ADDRESS_MARKET_0, POOL_ADDRESS_MARKET_1 and POOL_ADDRESS_MARKET_2 must all be set'
    );
  }
  if (rpcEndpoint && !allAddresses) {
    throw new Error('RPC_ENDPOINT requires POOL_ADDRESS_MARKET_0..2');
  }
  if (!rpcEndpoint && allAddresses) {
    throw new Error('POOL_ADDRESS_MARKET_0..2 require RPC_ENDPOINT');
  }
  const poolAddresses: [string, string, string] | null = allAddresses
    ? ([
        parsePoolAddress(addressValues[0], addressNames[0]),
        parsePoolAddress(addressValues[1], addressNames[1]),
        parsePoolAddress(addressValues[2], addressNames[2]),
      ] as [string, string, string])
    : null;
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

function createRpcTelemetryFetcher(
  config: IndexerDaemonConfig
): (nowTs: number) => Promise<{ updates: TelemetryUpdate[]; gas: GasAlertSnapshot[] }> {
  if (!config.rpcEndpoint || !config.poolAddresses) {
    throw new Error('RPC telemetry fetcher requires rpcEndpoint and poolAddresses');
  }
  const client = new TonClient({
    endpoint: config.rpcEndpoint,
    apiKey: config.rpcApiKey ?? undefined,
  });
  const transport = createTonClientTransport(client);
  const rpcs = config.poolAddresses.map(
    (poolAddress) => new AegisTonRpc({ transport, poolAddress })
  );

  return async (nowTs: number) => {
    const updates: TelemetryUpdate[] = [];
    const gas: GasAlertSnapshot[] = [];
    await Promise.all(
      rpcs.map(async (rpc, idx) => {
        const [pool, oracle, escrow, cb, balance] = await Promise.all([
          rpc.getPoolState(),
          rpc.getOracleState(),
          rpc.getEscrowCounts(),
          rpc.getCircuitBreakerState(),
          client.getBalance(Address.parse(config.poolAddresses![idx])),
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
        updates.push({
          marketId: idx,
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
        });
        gas.push({
          account: `pool-${idx}`,
          gasReserveNano: balance,
          minGasReserveNano: config.minGasReserveNano,
        });
      })
    );
    return { updates, gas };
  };
}

function assertIndexerStateShape(state: unknown): asserts state is IndexerState {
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
    s.markets.length !== ALL_MARKETS.length ||
    !s.accounts ||
    typeof s.accounts !== 'object' ||
    Array.isArray(s.accounts)
  ) {
    throw new Error('Invalid indexer checkpoint schema');
  }
  for (const m of s.markets as unknown[]) {
    if (!m || typeof m !== 'object') throw new Error('Invalid indexer checkpoint market');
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
  let state = await store.loadOrDefault(() =>
    createDefaultIndexerState(nowFn())
  );
  assertIndexerStateShape(state);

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
      ? createRpcTelemetryFetcher(config)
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
