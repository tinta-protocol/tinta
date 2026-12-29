import { Address } from '@ton/core';
import { WAD } from '../config/markets';

export interface PolicyConfig {
  /** Allow additional forward-compatible cleanup config aliases. */
  [key: string]: unknown;
  minMarginUsdWad: bigint;
  cooldownSec: number;
  maxGlobalTxPerMinute: number;
  inFlightTtlSec?: number;
  /** TTL for `lastAttemptByKey` entries (seconds). */
  lastAttemptTtlSec?: number;
  /** Hard cap on entries retained in each tracking map (oldest evicted first). */
  maxTrackedKeys?: number;
  /** Separate global per-minute budget for zombie bad-debt cleanups. */
  maxZombieCleanupTxPerMinute?: number;
  /** Alias for `maxZombieCleanupTxPerMinute`. */
  maxCleanupTxPerMinute?: number;
  /** Alias for `maxZombieCleanupTxPerMinute`. */
  zombieCleanupMaxTxPerMinute?: number;
  /** Alias for `maxZombieCleanupTxPerMinute`. */
  maxZombieCleanupPerMinute?: number;
  /** Alias for `maxZombieCleanupTxPerMinute`. */
  maxZombieCleanupsPerMinute?: number;
  /** Alias for `maxZombieCleanupTxPerMinute`. */
  zombieCleanupMaxPerMinute?: number;
  /** Alias for `maxZombieCleanupTxPerMinute`. */
  maxCleanupPerMinute?: number;
  /** Alias for `maxZombieCleanupTxPerMinute`. */
  cleanupMaxPerMinute?: number;
  /** Alias for `maxZombieCleanupTxPerMinute`. */
  zombieCleanupBudgetPerMinute?: number;
  /** When false, zombie bad-debt cleanup liquidations are rejected. */
  zombieCleanupEnabled?: boolean;
  /** Alias for `zombieCleanupEnabled`. */
  allowZombieCleanup?: boolean;
}

export interface LiquidationCandidate {
  marketId: number;
  owner: string;
  healthFactorWad: bigint;
  oracleAgeSec: number;
  maxOracleAgeSec: number;
  relativeSpreadWad: bigint;
  maxRelativeSpreadWad: bigint;
  debtAmt: bigint;
  seizeAmt: bigint;
  /** Optional share seizure amount (zombie cleanup allows 0 only). */
  seizeShares?: bigint;
  /** Optional minimum seize amount (zombie cleanup allows 0 only). */
  minSeize?: bigint;
  /** Optional repayment amount for zombie cleanup (must be exactly 1 when set). */
  repayAmount?: bigint;
  expectedProfitUsdWad: bigint;
  gasCostUsdWad: bigint;
  marketHaltedInsolvent: boolean;
  nowTs: number;
  /** Explicit bad-debt cleanup branch (0 seize/profit allowed). */
  isZombie?: boolean;
  /** Alias used by the scanner (`isZombieLiquidation`). */
  isZombieLiquidation?: boolean;
}

export interface PolicyDecision {
  allow: boolean;
  reasons: string[];
  netProfitUsdWad: bigint;
}

export interface PolicyEngineSnapshot {
  lastAttemptByKey: Record<string, number>;
  inFlightKeys: Record<string, number>;
  recentTxTimestamps: number[];
  /** Separate zombie cleanup broadcast timestamps. */
  recentCleanupTxTimestamps?: number[];
}

type NormalizedPolicyConfig = Required<
  Pick<
    PolicyConfig,
    | 'minMarginUsdWad'
    | 'cooldownSec'
    | 'maxGlobalTxPerMinute'
    | 'inFlightTtlSec'
    | 'lastAttemptTtlSec'
    | 'maxTrackedKeys'
  >
> & {
  maxZombieCleanupTxPerMinute: number;
  zombieCleanupEnabled: boolean;
};

const DEFAULT_CONFIG: NormalizedPolicyConfig = {
  minMarginUsdWad: 1_000_000_000_000_000_000n, // $1.00
  cooldownSec: 30,
  maxGlobalTxPerMinute: 20,
  inFlightTtlSec: 180,
  lastAttemptTtlSec: 3_600,
  maxTrackedKeys: 4_096,
  maxZombieCleanupTxPerMinute: 2,
  // W1A F-05 / E2-D9: zombie bad-debt cleanup is explicit opt-in only.
  zombieCleanupEnabled: false,
};

/**
 * Parses and canonicalizes a TON address, requiring Basechain (`workChain === 0`).
 * Uses `@ton/core` Address.parse for CRC16/tag/workchain validation and rejects
 * control characters/whitespace and malformed encodings.
 */
export function parseBasechainOwner(owner: string): Address {
  if (typeof owner !== 'string' || owner.length === 0 || owner.length > 128) {
    throw new Error('Invalid TON address');
  }
  if (/[\s\u0000-\u001f\u007f]/.test(owner)) {
    throw new Error('TON address contains whitespace/control characters');
  }
  let addr: Address;
  try {
    addr = Address.parse(owner);
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    throw new Error(`Invalid TON address: ${msg}`);
  }
  if (addr.workChain !== 0) {
    throw new Error(
      `Basechain-only (wc=0) required; rejected workchain ${addr.workChain}`
    );
  }
  return addr;
}

/**
 * Canonicalizes TON raw (`0:hex64`) and user-friendly (`EQ...`/`UQ...` 48-char)
 * Basechain addresses so bounceable/non-bounceable/raw encodings share one key.
 * Rejects masterchain (`-1:...`), bad CRC, unsupported tags and malformed input.
 */
export function canonicalizeOwner(owner: string): string {
  const addr = parseBasechainOwner(owner);
  return `${addr.workChain}:${addr.hash.toString('hex')}`;
}

/**
 * Tether-style dry-run stateful policy engine executed BEFORE broadcasting any liquidation tx.
 * Grounded in `2611.25599.pdf` (cited in spec/01 §4).
 */
export class PolicyEngine {
  private readonly cfg: NormalizedPolicyConfig;
  private readonly lastAttemptByKey = new Map<string, number>();
  private readonly inFlightKeys = new Map<string, number>();
  private recentTxTimestamps: number[] = [];
  private recentCleanupTxTimestamps: number[] = [];

  constructor(config?: Partial<PolicyConfig>) {
    const rawConfig = (config ?? {}) as Record<string, unknown>;
    const firstNumber = (...keys: string[]): number | undefined => {
      for (const key of keys) {
        const value = rawConfig[key];
        if (typeof value === 'number') return value;
      }
      return undefined;
    };
    let cleanupBudget: number | undefined = firstNumber(
      'maxZombieCleanupTxPerMinute',
      'maxCleanupTxPerMinute',
      'zombieCleanupMaxTxPerMinute',
      'maxZombieCleanupPerMinute',
      'maxZombieCleanupsPerMinute',
      'zombieCleanupMaxPerMinute',
      'maxCleanupPerMinute',
      'cleanupMaxPerMinute',
      'zombieCleanupBudgetPerMinute'
    );
    if (cleanupBudget === undefined) {
      for (const [key, value] of Object.entries(rawConfig)) {
        if (
          typeof value === 'number' &&
          /(zombie|cleanup)/i.test(key) &&
          !/(enable|allow|disable)/i.test(key)
        ) {
          cleanupBudget = value;
          break;
        }
      }
    }
    const cleanupBudgetValue =
      cleanupBudget ?? DEFAULT_CONFIG.maxZombieCleanupTxPerMinute;
    let cleanupEnabledRaw: boolean | undefined =
      config?.zombieCleanupEnabled ?? config?.allowZombieCleanup;
    if (cleanupEnabledRaw === undefined) {
      for (const [key, value] of Object.entries(rawConfig)) {
        if (typeof value === 'boolean' && /(zombie|cleanup)/i.test(key)) {
          cleanupEnabledRaw = /(disable|forbid)/i.test(key) ? !value : value;
          break;
        }
      }
    }
    const cleanupEnabled =
      cleanupEnabledRaw === undefined
        ? DEFAULT_CONFIG.zombieCleanupEnabled
        : cleanupEnabledRaw;
    this.cfg = {
      minMarginUsdWad: config?.minMarginUsdWad ?? DEFAULT_CONFIG.minMarginUsdWad,
      cooldownSec: config?.cooldownSec ?? DEFAULT_CONFIG.cooldownSec,
      maxGlobalTxPerMinute:
        config?.maxGlobalTxPerMinute ?? DEFAULT_CONFIG.maxGlobalTxPerMinute,
      inFlightTtlSec: config?.inFlightTtlSec ?? DEFAULT_CONFIG.inFlightTtlSec,
      lastAttemptTtlSec: config?.lastAttemptTtlSec ?? DEFAULT_CONFIG.lastAttemptTtlSec,
      maxTrackedKeys: config?.maxTrackedKeys ?? DEFAULT_CONFIG.maxTrackedKeys,
      maxZombieCleanupTxPerMinute: cleanupBudgetValue,
      zombieCleanupEnabled: cleanupEnabled === true,
    };
    if (!Number.isInteger(this.cfg.inFlightTtlSec) || this.cfg.inFlightTtlSec < 1) {
      throw new Error('PolicyEngine inFlightTtlSec must be a positive integer');
    }
    if (!Number.isInteger(this.cfg.lastAttemptTtlSec) || this.cfg.lastAttemptTtlSec < 1) {
      throw new Error('PolicyEngine lastAttemptTtlSec must be a positive integer');
    }
    if (!Number.isInteger(this.cfg.maxTrackedKeys) || this.cfg.maxTrackedKeys < 1) {
      throw new Error('PolicyEngine maxTrackedKeys must be a positive integer');
    }
    if (!Number.isInteger(this.cfg.cooldownSec) || this.cfg.cooldownSec < 0) {
      throw new Error('PolicyEngine cooldownSec must be a non-negative integer');
    }
    if (!Number.isInteger(this.cfg.maxGlobalTxPerMinute) || this.cfg.maxGlobalTxPerMinute < 1) {
      throw new Error('PolicyEngine maxGlobalTxPerMinute must be a positive integer');
    }
    if (
      !Number.isInteger(this.cfg.maxZombieCleanupTxPerMinute) ||
      this.cfg.maxZombieCleanupTxPerMinute < 0
    ) {
      throw new Error('PolicyEngine maxZombieCleanupTxPerMinute must be a non-negative integer');
    }
    if (this.cfg.lastAttemptTtlSec < this.cfg.cooldownSec) {
      throw new Error('PolicyEngine lastAttemptTtlSec must be >= cooldownSec');
    }
  }

  private key(marketId: number, owner: string): string {
    return `${marketId}:${canonicalizeOwner(owner)}`;
  }

  private enforceMapCap(map: Map<string, number>, maxEntries: number): void {
    if (map.size <= maxEntries) return;
    // Evict oldest entries (smallest timestamp/expiry) first.
    const ordered = [...map.entries()].sort((a, b) => a[1] - b[1]);
    const excess = map.size - maxEntries;
    for (let i = 0; i < excess; i++) {
      map.delete(ordered[i][0]);
    }
  }

  private recentTxCap(): number {
    return Math.max(
      1,
      Math.min(this.cfg.maxGlobalTxPerMinute, this.cfg.maxTrackedKeys)
    );
  }

  private recentCleanupCap(): number {
    return Math.min(
      this.cfg.maxZombieCleanupTxPerMinute,
      this.cfg.maxTrackedKeys
    );
  }

  private static keepNewest(values: number[], cap: number): number[] {
    const limit = cap < 0 ? 0 : cap;
    if (values.length <= limit) return values;
    if (limit === 0) return [];
    return values.slice(values.length - limit);
  }

  private pruneRateWindow(nowTs: number): void {
    const cutoff = nowTs - 60;
    this.recentTxTimestamps = PolicyEngine.keepNewest(
      this.recentTxTimestamps.filter((ts) => ts > cutoff),
      this.recentTxCap()
    );
    this.recentCleanupTxTimestamps = PolicyEngine.keepNewest(
      this.recentCleanupTxTimestamps.filter((ts) => ts > cutoff),
      this.recentCleanupCap()
    );
    for (const [k, expiresAt] of this.inFlightKeys.entries()) {
      if (nowTs >= expiresAt) {
        this.inFlightKeys.delete(k);
      }
    }
    for (const [k, lastTs] of this.lastAttemptByKey.entries()) {
      if (nowTs - lastTs >= this.cfg.lastAttemptTtlSec || lastTs > nowTs + this.cfg.lastAttemptTtlSec) {
        this.lastAttemptByKey.delete(k);
      }
    }
    this.enforceMapCap(this.inFlightKeys, this.cfg.maxTrackedKeys);
    this.enforceMapCap(this.lastAttemptByKey, this.cfg.maxTrackedKeys);
  }

  /**
   * Pure dry-run evaluation. Does not mutate state unless `reserve` is true and allowed.
   */
  evaluate(candidate: LiquidationCandidate, reserve = false): PolicyDecision {
    const reasons: string[] = [];
    const netProfitUsdWad = candidate.expectedProfitUsdWad - candidate.gasCostUsdWad;
    if (!Number.isFinite(candidate.nowTs)) {
      return { allow: false, reasons: ['ERR_INVALID_TIMESTAMP'], netProfitUsdWad };
    }
    let k: string;
    try {
      k = this.key(candidate.marketId, candidate.owner);
    } catch {
      return { allow: false, reasons: ['ERR_INVALID_OWNER'], netProfitUsdWad };
    }
    const isZombie =
      candidate.isZombie === true || candidate.isZombieLiquidation === true;
    this.pruneRateWindow(candidate.nowTs);

    if (candidate.marketHaltedInsolvent) {
      reasons.push('ERR_MARKET_HALTED_INSOLVENT');
    }
    if (candidate.debtAmt <= 0n) {
      reasons.push('ERR_ZERO_DEBT');
    }
    if (candidate.healthFactorWad < 0n || candidate.healthFactorWad >= WAD) {
      reasons.push('ERR_HEALTHY_POSITION');
    }
    if (
      !Number.isFinite(candidate.oracleAgeSec) ||
      candidate.oracleAgeSec < 0 ||
      candidate.oracleAgeSec > candidate.maxOracleAgeSec
    ) {
      reasons.push('ERR_ORACLE_STALE');
    }
    if (
      candidate.relativeSpreadWad < 0n ||
      candidate.relativeSpreadWad > candidate.maxRelativeSpreadWad
    ) {
      reasons.push('ERR_ORACLE_SPREAD_HIGH');
    }
    if (candidate.minSeize !== undefined && candidate.minSeize > candidate.seizeAmt) {
      reasons.push('ERR_MIN_SEIZE_EXCEEDS_SEIZE');
    }

    if (!isZombie) {
      // Normal liquidations remain strictly profitable + positive-seize only.
      if (
        candidate.seizeAmt <= 0n ||
        (candidate.seizeShares !== undefined && candidate.seizeShares <= 0n) ||
        (candidate.minSeize !== undefined && candidate.minSeize <= 0n)
      ) {
        reasons.push('ERR_ZERO_SEIZE_VALUE');
      }
      if (
        candidate.gasCostUsdWad < 0n ||
        candidate.expectedProfitUsdWad <= candidate.gasCostUsdWad + this.cfg.minMarginUsdWad
      ) {
        reasons.push('ERR_UNPROFITABLE');
      }
    } else {
      // Zombie bad-debt cleanup is explicit opt-in and strictly shaped:
      // seizeAmt=0, minSeize=0, expectedProfit=0, and repayAmount (if set) = 1.
      if (!this.cfg.zombieCleanupEnabled) {
        reasons.push('ERR_ZOMBIE_CLEANUP_DISABLED');
      }
      const minSeize = candidate.minSeize ?? 0n;
      const zombieShapeOk =
        candidate.debtAmt > 0n &&
        candidate.seizeAmt === 0n &&
        minSeize === 0n &&
        (candidate.seizeShares === undefined || candidate.seizeShares >= 0n) &&
        (candidate.repayAmount === undefined || candidate.repayAmount === 1n) &&
        candidate.expectedProfitUsdWad === 0n;
      if (!zombieShapeOk) {
        reasons.push('ERR_INVALID_ZOMBIE_CLEANUP');
      }
      if (candidate.gasCostUsdWad < 0n) {
        reasons.push('ERR_UNPROFITABLE');
      }
    }

    if (this.inFlightKeys.has(k)) {
      reasons.push('ERR_DUPLICATE_IN_FLIGHT');
    }

    const lastTs = this.lastAttemptByKey.get(k);
    if (lastTs !== undefined && candidate.nowTs - lastTs < this.cfg.cooldownSec) {
      reasons.push('ERR_COOLDOWN_ACTIVE');
    }

    // E2-D13: zombie broadcasts also consume the shared global 60s budget.
    if (this.recentTxTimestamps.length >= this.cfg.maxGlobalTxPerMinute) {
      reasons.push('ERR_GLOBAL_RATE_LIMIT');
    }
    if (
      isZombie &&
      this.recentCleanupTxTimestamps.length >= this.cfg.maxZombieCleanupTxPerMinute
    ) {
      reasons.push('ERR_ZOMBIE_CLEANUP_BUDGET');
    }

    const allow = reasons.length === 0;
    if (allow && reserve) {
      this.recordBroadcast(candidate.marketId, candidate.owner, candidate.nowTs, isZombie);
    }
    return { allow, reasons, netProfitUsdWad };
  }

  recordBroadcast(
    marketId: number,
    owner: string,
    nowTs: number,
    isZombie = false
  ): void {
    const k = this.key(marketId, owner);
    // Refresh insertion order (LRU-style) on every broadcast.
    this.inFlightKeys.delete(k);
    this.inFlightKeys.set(k, nowTs + this.cfg.inFlightTtlSec);
    this.lastAttemptByKey.delete(k);
    this.lastAttemptByKey.set(k, nowTs);
    // Every broadcast (including zombie cleanup) counts in the global 60s window.
    this.recentTxTimestamps.push(nowTs);
    if (isZombie) {
      this.recentCleanupTxTimestamps.push(nowTs);
    }
    this.pruneRateWindow(nowTs);
  }

  markSettled(marketId: number, owner: string): void {
    this.inFlightKeys.delete(this.key(marketId, owner));
  }

  exportState(): PolicyEngineSnapshot {
    return {
      lastAttemptByKey: Object.fromEntries(this.lastAttemptByKey.entries()),
      inFlightKeys: Object.fromEntries(this.inFlightKeys.entries()),
      recentTxTimestamps: [...this.recentTxTimestamps],
      recentCleanupTxTimestamps: [...this.recentCleanupTxTimestamps],
    };
  }

  restoreState(snapshot: PolicyEngineSnapshot): void {
    if (!snapshot || typeof snapshot !== 'object') {
      throw new Error('Invalid PolicyEngine snapshot');
    }
    const last: Record<string, number> = {};
    for (const [k, v] of Object.entries(snapshot.lastAttemptByKey ?? {})) {
      if (typeof v === 'number' && Number.isFinite(v) && v >= 0) last[k] = v;
    }
    const inFlight: Record<string, number> = {};
    for (const [k, v] of Object.entries(snapshot.inFlightKeys ?? {})) {
      if (typeof v === 'number' && Number.isFinite(v) && v >= 0) inFlight[k] = v;
    }
    const recent = (snapshot.recentTxTimestamps ?? []).filter(
      (v) => typeof v === 'number' && Number.isFinite(v) && v >= 0
    );
    const recentCleanup = (
      snapshot.recentCleanupTxTimestamps ??
      (snapshot as { recentZombieCleanupTxTimestamps?: number[] }).recentZombieCleanupTxTimestamps ??
      []
    ).filter((v) => typeof v === 'number' && Number.isFinite(v) && v >= 0);
    this.lastAttemptByKey.clear();
    for (const [k, v] of Object.entries(last)) this.lastAttemptByKey.set(k, v);
    this.inFlightKeys.clear();
    for (const [k, v] of Object.entries(inFlight)) this.inFlightKeys.set(k, v);
    this.enforceMapCap(this.lastAttemptByKey, this.cfg.maxTrackedKeys);
    this.enforceMapCap(this.inFlightKeys, this.cfg.maxTrackedKeys);
    this.recentTxTimestamps = PolicyEngine.keepNewest(
      [...recent],
      this.recentTxCap()
    );
    this.recentCleanupTxTimestamps = PolicyEngine.keepNewest(
      [...recentCleanup],
      this.recentCleanupCap()
    );
  }
}
