/**
 * Aegis liquidator daemon — Tether-policy dry-run engine with injectable
 * opportunity provider / broadcaster, persisted policy state, operational
 * alerts and atomic checkpoints.
 *
 * Run: node dist/runtime/liquidatorDaemon.js
 */
import { AlertDispatcher, deriveOperationalAlerts, OperationalSnapshot } from '../alerts/notifier';
import {
  canonicalizeOwner,
  LiquidationCandidate,
  PolicyDecision,
  PolicyEngine,
  PolicyEngineSnapshot,
} from '../liquidator/policyEngine';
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
  parseBooleanEnv,
  parseIntegerEnv,
  parseTonToNanoEnv,
  parseUrlEnv,
  parseWadDecimalEnv,
} from './env';

export interface LiquidatorDaemonConfig {
  checkpointPath: string;
  pollIntervalMs: number;
  maxConsecutiveErrors: number;
  healthcheckPath: string | null;
  cooldownSec: number;
  minMarginUsdWad: bigint;
  maxGlobalTxPerMinute: number;
  inFlightTtlSec: number;
  /** Explicit opt-in for zombie bad-debt cleanup (default false). */
  allowZombieCleanup?: boolean;
  rpcEndpoint: string | null;
  rpcApiKey: string | null;
  poolAddress: string | null;
  maxOracleAgeSec: number;
  minGasReserveNano: bigint;
}

function validatePathEnv(value: string, name: string): string {
  if (!value || value.length > 512 || /[\u0000\r\n]/.test(value)) {
    throw new Error(`Invalid path for ${name}`);
  }
  return value;
}

function validateAddress(raw: string, name: string): string {
  const v = raw.trim();
  if (!isValidTonAddressFormat(v)) {
    throw new Error(
      `Environment variable ${name} must be a valid Basechain TON address`
    );
  }
  return v;
}

export function loadLiquidatorDaemonConfig(
  env: EnvMap = process.env
): LiquidatorDaemonConfig {
  const checkpointPath = validatePathEnv(
    optionalEnv(env, 'CHECKPOINT_PATH', './data/liquidator-state.json'),
    'CHECKPOINT_PATH'
  );
  const healthRaw = optionalEnv(env, 'HEALTHCHECK_PATH', '');
  const healthcheckPath = healthRaw ? validatePathEnv(healthRaw, 'HEALTHCHECK_PATH') : null;
  const pollIntervalMs = parseIntegerEnv(env, 'POLL_INTERVAL_MS', 15_000, {
    min: 100,
    max: 3_600_000,
  });
  const maxConsecutiveErrors = parseIntegerEnv(env, 'MAX_CONSECUTIVE_ERRORS', 10, {
    min: 1,
    max: 1_000,
  });
  const cooldownSec = parseIntegerEnv(env, 'POLICY_COOLDOWN_SEC', 30, {
    min: 0,
    max: 86_400,
  });
  const minMarginUsdWad = parseWadDecimalEnv(env, 'POLICY_MIN_MARGIN_USD', '1.0');
  const maxGlobalTxPerMinute = parseIntegerEnv(env, 'POLICY_MAX_GLOBAL_TX_PER_MINUTE', 20, {
    min: 1,
    max: 1_000,
  });
  const inFlightTtlSec = parseIntegerEnv(env, 'POLICY_IN_FLIGHT_TTL_SEC', 180, {
    min: 1,
    max: 86_400,
  });
  const allowZombieCleanup = parseBooleanEnv(
    env,
    'LIQUIDATOR_ALLOW_ZOMBIE_CLEANUP',
    false
  );
  const maxOracleAgeSec = parseIntegerEnv(env, 'MAX_ORACLE_AGE_SEC', 120, {
    min: 1,
    max: 86_400,
  });
  const minGasReserveNano = parseTonToNanoEnv(env, 'MIN_GAS_RESERVE_TON', '0.5');

  const rpcRaw = env.RPC_ENDPOINT?.trim();
  const poolRaw = env.POOL_ADDRESS?.trim();
  if (Boolean(rpcRaw) !== Boolean(poolRaw)) {
    throw new Error('RPC_ENDPOINT and POOL_ADDRESS must both be set (or both unset)');
  }
  const rpcEndpoint = rpcRaw ? parseUrlEnv(env, 'RPC_ENDPOINT') : null;
  const poolAddress = poolRaw ? validateAddress(poolRaw, 'POOL_ADDRESS') : null;
  const rpcApiKey = env.RPC_API_KEY?.trim() || null;
  if (rpcApiKey && rpcApiKey.length > 512) throw new Error('RPC_API_KEY is too long');

  validateAlertEnv(env);

  return {
    checkpointPath,
    pollIntervalMs,
    maxConsecutiveErrors,
    healthcheckPath,
    cooldownSec,
    minMarginUsdWad,
    maxGlobalTxPerMinute,
    inFlightTtlSec,
    allowZombieCleanup,
    rpcEndpoint,
    rpcApiKey,
    poolAddress,
    maxOracleAgeSec,
    minGasReserveNano,
  };
}

export interface LiquidationOpportunityProvider {
  listCandidates(nowTs: number): Promise<LiquidationCandidate[]> | LiquidationCandidate[];
  getOperationalSnapshot?(
    nowTs: number
  ): Promise<OperationalSnapshot | null> | OperationalSnapshot | null;
}

export type LiquidationBroadcaster = (
  candidate: LiquidationCandidate,
  decision: PolicyDecision
) => Promise<void>;

export interface LiquidatorCheckpointV1 {
  version: 1;
  cycleCount: bigint;
  processedCandidates: bigint;
  broadcasts: bigint;
  lastRunTs: number;
  lastBroadcastKeys: string[];
  policyState: PolicyEngineSnapshot;
}

export function createInitialLiquidatorCheckpoint(): LiquidatorCheckpointV1 {
  return {
    version: 1,
    cycleCount: 0n,
    processedCandidates: 0n,
    broadcasts: 0n,
    lastRunTs: 0,
    lastBroadcastKeys: [],
    policyState: {
      lastAttemptByKey: {},
      inFlightKeys: {},
      recentTxTimestamps: [],
    },
  };
}

function assertLiquidatorCheckpointShape(
  v: unknown
): asserts v is LiquidatorCheckpointV1 {
  if (!v || typeof v !== 'object' || Array.isArray(v)) {
    throw new Error('Invalid liquidator checkpoint: not an object');
  }
  const c = v as Record<string, unknown>;
  if (
    c.version !== 1 ||
    typeof c.cycleCount !== 'bigint' ||
    typeof c.processedCandidates !== 'bigint' ||
    typeof c.broadcasts !== 'bigint' ||
    typeof c.lastRunTs !== 'number' ||
    !Number.isFinite(c.lastRunTs) ||
    !Array.isArray(c.lastBroadcastKeys) ||
    !c.lastBroadcastKeys.every((k) => typeof k === 'string') ||
    !c.policyState ||
    typeof c.policyState !== 'object' ||
    Array.isArray(c.policyState)
  ) {
    throw new Error('Invalid liquidator checkpoint schema');
  }
}

export interface LiquidatorDaemonDeps {
  provider?: LiquidationOpportunityProvider;
  broadcaster?: LiquidationBroadcaster;
  store?: CheckpointStore<LiquidatorCheckpointV1>;
  engine?: PolicyEngine;
  dispatcher?: AlertDispatcher | null;
  nowFn?: () => number;
  logger?: DaemonLogger;
  env?: EnvMap;
  signalSource?: SignalSource;
}

const EMPTY_PROVIDER: LiquidationOpportunityProvider = {
  listCandidates: () => [],
  getOperationalSnapshot: () => null,
};

export class LiquidatorDaemon {
  private readonly provider: LiquidationOpportunityProvider;
  private readonly broadcaster: LiquidationBroadcaster;
  private readonly store: CheckpointStore<LiquidatorCheckpointV1>;
  private readonly engine: PolicyEngine;
  private readonly dispatcher: AlertDispatcher | null;
  private readonly nowFn: () => number;
  private readonly logger: DaemonLogger;
  private state: LiquidatorCheckpointV1 | null = null;

  constructor(
    private readonly config: LiquidatorDaemonConfig,
    deps: LiquidatorDaemonDeps = {}
  ) {
    this.provider = deps.provider ?? EMPTY_PROVIDER;
    this.broadcaster =
      deps.broadcaster ??
      (async () => {
        // Default dry-run mode: policy validation + checkpoint only.
      });
    this.store =
      deps.store ?? new CheckpointStore<LiquidatorCheckpointV1>(config.checkpointPath);
    this.engine =
      deps.engine ??
      new PolicyEngine({
        minMarginUsdWad: config.minMarginUsdWad,
        cooldownSec: config.cooldownSec,
        maxGlobalTxPerMinute: config.maxGlobalTxPerMinute,
        inFlightTtlSec: config.inFlightTtlSec,
        lastAttemptTtlSec: Math.max(3_600, config.cooldownSec),
        zombieCleanupEnabled: config.allowZombieCleanup === true,
      });
    this.dispatcher = deps.dispatcher ?? null;
    this.nowFn = deps.nowFn ?? (() => Math.floor(Date.now() / 1000));
    this.logger = deps.logger ?? consoleLogger;
  }

  private async ensureState(): Promise<LiquidatorCheckpointV1> {
    if (this.state) return this.state;
    const loaded = await this.store.load();
    if (loaded === null) {
      this.state = createInitialLiquidatorCheckpoint();
    } else {
      assertLiquidatorCheckpointShape(loaded);
      this.engine.restoreState(loaded.policyState);
      this.state = loaded;
    }
    return this.state;
  }

  getState(): LiquidatorCheckpointV1 | null {
    return this.state;
  }

  async runCycle(nowTs?: number): Promise<LiquidatorCheckpointV1> {
    const now = Math.floor(nowTs ?? this.nowFn());
    if (!Number.isFinite(now) || now < 0) {
      throw new Error('LiquidatorDaemon: invalid observation timestamp');
    }
    const prev = await this.ensureState();
    const candidates = await this.provider.listCandidates(now);
    if (!Array.isArray(candidates)) {
      throw new Error('LiquidationOpportunityProvider.listCandidates must return an array');
    }

    const broadcastKeys: string[] = [];
    let broadcastCount = 0n;
    for (const candidate of candidates) {
      // E2-D8: always evaluate/record against the daemon clock so a provider
      // cannot fast-forward nowTs past cooldown, rate-limit or in-flight TTL.
      const observedCandidate = { ...candidate, nowTs: now };
      const decision = this.engine.evaluate(observedCandidate, false);
      if (!decision.allow) continue;
      try {
        await this.broadcaster(observedCandidate, decision);
        const isZombieCleanup =
          observedCandidate.isZombie === true ||
          observedCandidate.isZombieLiquidation === true;
        this.engine.recordBroadcast(
          observedCandidate.marketId,
          observedCandidate.owner,
          now,
          isZombieCleanup
        );
        broadcastCount += 1n;
        broadcastKeys.push(
          `${observedCandidate.marketId}:${canonicalizeOwner(observedCandidate.owner)}`
        );
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err);
        this.logger.warn(`[aegis-liquidator] broadcast rejected: ${msg.slice(0, 200)}`);
      }
    }

    const opSnapshot = this.provider.getOperationalSnapshot
      ? await this.provider.getOperationalSnapshot(now)
      : null;
    if (opSnapshot && this.dispatcher) {
      const alerts = deriveOperationalAlerts(opSnapshot);
      await this.dispatcher.dispatchMany(alerts, now);
    }

    const next: LiquidatorCheckpointV1 = {
      version: 1,
      cycleCount: prev.cycleCount + 1n,
      processedCandidates: prev.processedCandidates + BigInt(candidates.length),
      broadcasts: prev.broadcasts + broadcastCount,
      lastRunTs: now,
      lastBroadcastKeys: [...prev.lastBroadcastKeys, ...broadcastKeys].slice(-100),
      policyState: this.engine.exportState(),
    };
    await this.store.save(next);
    this.state = next;
    return next;
  }
}

export function createDefaultLiquidatorProvider(): LiquidationOpportunityProvider {
  return {
    listCandidates: () => [],
    getOperationalSnapshot: () => null,
  };
}

export async function runLiquidatorDaemon(
  config: LiquidatorDaemonConfig,
  deps: LiquidatorDaemonDeps = {}
): Promise<DaemonHandle> {
  const logger = deps.logger ?? consoleLogger;
  const nowFn = deps.nowFn ?? (() => Math.floor(Date.now() / 1000));
  const dispatcher =
    deps.dispatcher !== undefined
      ? deps.dispatcher
      : createAlertDispatcherFromEnv(deps.env ?? process.env, { nowFn });
  const daemon = new LiquidatorDaemon(config, {
    ...deps,
    dispatcher,
    logger,
    nowFn,
  });
  return startDaemon({
    name: 'aegis-liquidator',
    pollIntervalMs: config.pollIntervalMs,
    maxConsecutiveErrors: config.maxConsecutiveErrors,
    healthcheckPath: config.healthcheckPath ?? undefined,
    signalSource: deps.signalSource,
    logger,
    tick: async () => {
      const cp = await daemon.runCycle();
      logger.info(
        `[aegis-liquidator] cycle=${cp.cycleCount.toString()} processed=${cp.processedCandidates.toString()} broadcasts=${cp.broadcasts.toString()}`
      );
    },
  });
}

export async function main(env: EnvMap = process.env): Promise<void> {
  const config = loadLiquidatorDaemonConfig(env);
  const handle = await runLiquidatorDaemon(config, { env });
  await handle.done;
}

if (require.main === module) {
  main().catch((err) => {
    const msg = err instanceof Error ? err.message : String(err);
    console.error(`[aegis-liquidator] fatal: ${msg}`);
    process.exitCode = 1;
  });
}
