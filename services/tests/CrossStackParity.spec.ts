import { Address, beginCell, TupleItem } from '@ton/core';
import { FEED_IDS, MARKET_TON_USDT, RAY, WAD } from '../src/config/markets';
import {
  aggregateFeed, computeConservativeBand, muldiv, pade33M6Ray, PriceQuote,
} from '../src/oracle-relayer/aggregator';
import {
  buildEpochBundle, hashOracleEpochPayload, hashOracleLeaf, hashOracleNode,
  OracleMerkleTree, OraclePriceLeaf,
} from '../src/oracle-relayer/epochBuilder';
import { PriceSourceAdapter } from '../src/oracle-relayer/priceSources';
import { OracleDaemon, loadOracleDaemonConfig } from '../src/runtime/oracleDaemon';
import { LiquidatorDaemon, loadLiquidatorDaemonConfig } from '../src/runtime/liquidatorDaemon';
import { isValidTonAddressFormat } from '../src/runtime/env';
import {
  canonicalizeOwner, LiquidationCandidate, PolicyEngine,
} from '../src/liquidator/policyEngine';
import {
  computeDynamicLifWad, computeExactToTargetRepay, computeHealthFactorWad, scanPosition,
  toAssetsCeil, toAssetsFloor, toSharesCeil, toSharesFloor, valueInWad,
} from '../src/liquidator/scanner';
import {
  buildLiquidateForwardPayload, buildOracleUpdateEpoch, computeOracleEpochPayloadHash,
  decodePoolState, decodePositionState, decodePqState, packDualOracleProofCell,
  packOracleProofCell, packQuorumSigListCell, packWotsSignatureCell, WotsSignature,
} from '../src/ton/tonRpc';

const W = WAD;
const silentLogger = { info() {}, warn() {}, error() {} };
const memoryStore = (): any => ({ async load() { return null; }, async save() {} });

function fixedAdapter(sourceId: string, priceWad: bigint, sampleTs: number): PriceSourceAdapter {
  return {
    sourceId,
    async fetchQuote() {
      return { sourceId, priceWad, sigmaWad: 0n, sampleTs };
    },
  };
}
const intItem = (v: bigint | number): TupleItem => ({ type: 'int', value: BigInt(v) });
const boolItem = (v: boolean): TupleItem => intItem(v ? -1 : 0);
const addrItem = (addr: Address): TupleItem => ({
  type: 'slice', cell: beginCell().storeAddress(addr).endCell(),
});
function crc16Ccitt(bytes: Buffer): number {
  let crc = 0;
  for (let i = 0; i < bytes.length; i++) {
    crc ^= bytes[i] << 8;
    for (let b = 0; b < 8; b++) {
      crc = (crc & 0x8000) !== 0 ? ((crc << 1) ^ 0x1021) & 0xffff : (crc << 1) & 0xffff;
    }
  }
  return crc;
}
const rawOwner = (i: number): string => `0:${i.toString(16).padStart(64, '0')}`;

describe('Cross-stack Rust<->TypeScript golden parity', () => {
  it('1. F-01 rejects 2-of-3 collusion in aggregator and default OracleDaemon', async () => {
    const collusion: PriceQuote[] = [
      { sourceId: 'colluder-a', priceWad: 2n * W, sigmaWad: 0n, sampleTs: 100 },
      { sourceId: 'colluder-b', priceWad: 2n * W, sigmaWad: 0n, sampleTs: 100 },
      { sourceId: 'honest-outlier', priceWad: 2_100_000_000_000_000_000n, sigmaWad: 0n, sampleTs: 100 },
    ];
    expect(() => aggregateFeed(0, collusion, { nowTs: 100, minSources: 3 }))
      .toThrow(/insufficient inlier quotes after outlier filtering \(2 < 3\)/);
    expect(() => aggregateFeed(0, collusion, { nowTs: 100, minSources: 3, minInlierSources: 2 }))
      .toThrow(/minInlierSources/);

    // Valid 4/5-source quorums still tolerate one Byzantine outlier.
    const four: PriceQuote[] = [
      { sourceId: 'a', priceWad: 2n * W, sigmaWad: 0n, sampleTs: 100 },
      { sourceId: 'b', priceWad: 2n * W, sigmaWad: 0n, sampleTs: 100 },
      { sourceId: 'c', priceWad: 2n * W, sigmaWad: 0n, sampleTs: 100 },
      { sourceId: 'evil', priceWad: 10n * W, sigmaWad: 0n, sampleTs: 100 },
    ];
    const agg4 = aggregateFeed(0, four, { nowTs: 100, minSources: 3 });
    expect(agg4.usedSources).toBe(3);
    expect(agg4.rejectedSources).toEqual(['evil']);
    const five = [...four, { sourceId: 'd', priceWad: 2n * W, sigmaWad: 0n, sampleTs: 100 }];
    expect(aggregateFeed(0, five, { nowTs: 100, minSources: 3 }).usedSources).toBe(4);

    // Explicit 2-source strict pair mode remains usable for tight pairs.
    const pair = aggregateFeed(0, [
      { sourceId: 'a', priceWad: 2n * W, sigmaWad: 0n, sampleTs: 100 },
      { sourceId: 'b', priceWad: 2_001_000_000_000_000_000n, sigmaWad: 0n, sampleTs: 100 },
    ], { nowTs: 100, minSources: 2 });
    expect(pair.usedSources).toBe(2);

    // Default OracleDaemon config (MIN_SOURCES default 3) fails closed.
    const cfg = { ...loadOracleDaemonConfig({}), checkpointPath: '/unused' };
    expect(cfg.minSources).toBe(3);
    const adaptersByFeed = new Map<number, PriceSourceAdapter[]>([
      [FEED_IDS.USDT, [
        fixedAdapter('u-a', W, 99), fixedAdapter('u-b', W, 99),
        fixedAdapter('u-evil', 1_050_000_000_000_000_000n, 99),
      ]],
      [FEED_IDS.TON, [
        fixedAdapter('t-a', 2n * W, 99), fixedAdapter('t-b', 2n * W, 99),
        fixedAdapter('t-evil', 2_100_000_000_000_000_000n, 99),
      ]],
      [FEED_IDS.TSTON, [
        fixedAdapter('s-a', 5n * W, 99), fixedAdapter('s-b', 5n * W, 99),
        fixedAdapter('s-evil', 5_250_000_000_000_000_000n, 99),
      ]],
    ]);
    const daemon = new OracleDaemon(cfg, {
      adaptersByFeed, store: memoryStore(), nowFn: () => 100, logger: silentLogger,
    });
    await expect(daemon.runCycle(100))
      .rejects.toThrow(/insufficient inlier quotes after outlier filtering \(2 < 3\)/);
    expect(loadOracleDaemonConfig({ MIN_SOURCES: '2' }).minSources).toBe(2);
    expect(() => loadOracleDaemonConfig({ MIN_SOURCES: '1' })).toThrow(/MIN_SOURCES/);
    expect(() => loadOracleDaemonConfig({ MIN_SOURCES: '33' })).toThrow(/MIN_SOURCES/);
  });

  it('2. five-source median, outlier rejection, sampleTs and sigma floor', () => {
    const quotes: PriceQuote[] = [
      { sourceId: 'pyth', priceWad: 2_000_000_000_000_000_000n, sigmaWad: 5_000_000_000_000_000n, sampleTs: 100 },
      { sourceId: 'binance', priceWad: 2_001_000_000_000_000_000n, sigmaWad: 0n, sampleTs: 99 },
      { sourceId: 'okx', priceWad: 1_999_000_000_000_000_000n, sigmaWad: 0n, sampleTs: 98 },
      { sourceId: 'stonfi', priceWad: 2_002_000_000_000_000_000n, sigmaWad: 0n, sampleTs: 97 },
      { sourceId: 'evil', priceWad: 3_000_000_000_000_000_000n, sigmaWad: 0n, sampleTs: 100 },
    ];
    const agg = aggregateFeed(0, quotes, { nowTs: 100, minSources: 3 });
    expect(agg.usedSources).toBe(4);
    expect(agg.rejectedSources).toEqual(['evil']);
    expect(agg.sampleTs).toBe(97);
    expect(agg.medianPriceWad).toBe(2_000_500_000_000_000_000n);
    expect(agg.sigma0Wad).toBeGreaterThanOrEqual(2_000_500_000_000_000n);
    expect(agg.pColLowWad).toBeLessThan(agg.medianPriceWad);
    expect(agg.pDebtHighWad).toBeGreaterThan(agg.medianPriceWad);
    expect(agg.relativeSpreadWad).toBeGreaterThanOrEqual(1_000_000_000_000_000n);
  });

  it('3. pade33M6 and conservative band match exact Rust vectors', () => {
    expect(pade33M6Ray(0n)).toBe(RAY);
    expect(pade33M6Ray(RAY)).toBe(2_718_281_828_459_045_627_786_698_969n);
    expect(pade33M6Ray(RAY / 1000n)).toBe(1_001_000_500_166_708_341_668_055_660n);
    const clamped = 54_598_150_033_273_397_717_982_283_319n;
    expect(pade33M6Ray(4n * RAY)).toBe(clamped);
    expect(pade33M6Ray(5n * RAY)).toBe(clamped);

    const band = computeConservativeBand(2n * W, W / 100n, 10, W / 50n, 2n * W);
    expect(band.pColLowWad).toBe(1_975_571_944_836_796_604n);
    expect(band.pDebtHighWad).toBe(2_024_428_055_163_203_396n);
    expect(band.relativeSpreadWad).toBe(6_107_013_790_800_849n);
    for (const age of [0, -5]) {
      const b = computeConservativeBand(2n * W, W / 100n, age, W / 50n, 2n * W);
      expect(b.pColLowWad).toBe(1_980_000_000_000_000_000n);
      expect(b.pDebtHighWad).toBe(2_020_000_000_000_000_000n);
    }
  });

  it('4. directed rounding, HF, dynamic LIF and exact-to-target repayment', () => {
    expect(toSharesFloor(1n, 3n, 7n)).toBe(250_001n);
    expect(toSharesCeil(1n, 3n, 7n)).toBe(250_002n);
    expect(toAssetsFloor(1n, 3n, 7n)).toBe(0n);
    expect(toAssetsCeil(1n, 3n, 7n)).toBe(1n);
    expect(computeHealthFactorWad(150n * W, 100n * W, 800_000_000_000_000_000n))
      .toBe(1_200_000_000_000_000_000n);
    expect(computeDynamicLifWad(
      900_000_000_000_000_000n, 800_000_000_000_000_000n, 940_000_000_000_000_000n,
      1_030_000_000_000_000_000n, 1_100_000_000_000_000_000n, 20_000_000_000_000_000n
    )).toBe(1_100_000_000_000_000_000n);

    const exact = computeExactToTargetRepay(
      150n * W, 100n * W, 900_000_000_000_000_000n, 800_000_000_000_000_000n,
      1_050_000_000_000_000_000n, 940_000_000_000_000_000n, 1_030_000_000_000_000_000n,
      1_100_000_000_000_000_000n, 20_000_000_000_000_000n, 0n
    );
    expect(exact.targetRepayValueWad).toBe(88_235_294_117_647_058_824n);
    expect(exact.isFullClose).toBe(false);
    expect(exact.lifWad).toBe(1_100_000_000_000_000_000n);

    const fullClose = computeExactToTargetRepay(
      150n * W, 100n * W, 500_000_000_000_000_000n, 800_000_000_000_000_000n,
      1_050_000_000_000_000_000n, 940_000_000_000_000_000n, 1_030_000_000_000_000_000n,
      1_100_000_000_000_000_000n, 20_000_000_000_000_000n, 0n
    );
    expect(fullClose.isFullClose).toBe(true);
    expect(fullClose.targetRepayValueWad).toBe(100n * W);
    const dustClose = computeExactToTargetRepay(
      150n * W, 100n * W, 900_000_000_000_000_000n, 800_000_000_000_000_000n,
      1_050_000_000_000_000_000n, 940_000_000_000_000_000n, 1_030_000_000_000_000_000n,
      1_100_000_000_000_000_000n, 20_000_000_000_000_000n, 100n * W
    );
    expect(dustClose.isFullClose).toBe(true);
  });

  it('5. scanner C1 effective collateral, zombie shape, fee and E2-D15 full-close cap', () => {
    const nowTs = 1_766_260_000;
    const S = 1_000_000n;
    const colFeed = { feedId: 0, priceWad: 5n * W, sigma0Wad: 0n, sampleTs: nowTs - 5 };
    const loanFeed = { feedId: 1, priceWad: W, sigma0Wad: 0n, sampleTs: nowTs - 5 };
    const poolBase = (overrides: Record<string, unknown> = {}) => ({
      marketId: 0, cTotal: 200n * 10n ** 9n, cShares: 200n * 10n ** 9n * S,
      bTotal: 1000n * 10n ** 6n, bShares: 1000n * 10n ** 6n * S,
      sTotal: 0n, sShares: 0n, rReserve: 0n, badDebtSocialized: 0n,
      haltedInsolvent: false, paused: false, ...overrides,
    });

    // C1: actual 60 TON + 60 TON pending withdrawal => effective HF 1.54.
    const actualShares = 60n * 10n ** 9n * S;
    const pendingShares = 60n * 10n ** 9n * S;
    const debtShares = 300n * 10n ** 6n * S;
    const c1 = scanPosition(MARKET_TON_USDT, poolBase(), {
      marketId: 0, owner: 'UQWithPending', colShares: actualShares, supShares: 0n,
      debtShares, pendingWdCol: pendingShares, pendingWdSup: 0n,
    }, colFeed, loanFeed, nowTs);
    expect(c1.colFreeAmt).toBe(60n * 10n ** 9n);
    expect(c1.effectiveColAmt).toBe(120n * 10n ** 9n);
    expect(c1.debtAmt).toBe(300n * 10n ** 6n);
    expect(c1.healthFactorWad).toBe(1_540_000_000_000_000_000n);
    expect(c1.isLiquidatable).toBe(false);

    // Zombie 0-asset collateral branch.
    const zombieDebtShares = 250n * 10n ** 6n * S;
    const zombie = scanPosition(MARKET_TON_USDT, poolBase(), {
      marketId: 0, owner: 'UQZombie', colShares: 0n, supShares: 0n,
      debtShares: zombieDebtShares, pendingWdCol: 0n, pendingWdSup: 0n,
    }, colFeed, loanFeed, nowTs);
    expect(zombie.isZombie).toBe(true);
    expect(zombie.isZombieLiquidation).toBe(true);
    expect(zombie.isFullLiquidation).toBe(true);
    expect(zombie.seizeShares).toBe(0n);
    expect(zombie.seizeAmountColUnits).toBe(0n);
    expect(zombie.repayAmountLoanUnits).toBe(0n);
    expect(zombie.protocolFeeColUnits).toBe(0n);
    expect(zombie.expectedProfitUsdWad).toBe(0n);
    expect(zombie.badDebtShares).toBe(zombieDebtShares);

    // Dust shares with zero asset value still use the zombie branch.
    const dust = scanPosition(MARKET_TON_USDT, poolBase({ cTotal: 0n, cShares: 1_000_000_000n }), {
      marketId: 0, owner: 'UQDust', colShares: 5n, supShares: 0n,
      debtShares: zombieDebtShares, pendingWdCol: 0n, pendingWdSup: 0n,
    }, colFeed, loanFeed, nowTs);
    expect(dust.effectiveColAmt).toBe(0n);
    expect(dust.isZombie).toBe(true);
    expect(dust.seizeShares).toBe(5n);
    expect(dust.badDebtShares).toBe(zombieDebtShares);

    // Fee math + E2-D15: tiny collateral caps repayment below total debt, so
    // the initial full-close flag is cleared after cap adjustments.
    const smallCol = 10n * 10n ** 9n;
    const largeDebt = 300n * 10n ** 6n;
    const pool = poolBase({
      cTotal: smallCol, cShares: smallCol * S, bTotal: largeDebt, bShares: largeDebt * S,
    });
    const opp = scanPosition(MARKET_TON_USDT, pool, {
      marketId: 0, owner: 'UQCap', colShares: smallCol * S, supShares: 0n,
      debtShares: largeDebt * S, pendingWdCol: 0n, pendingWdSup: 0n,
    }, colFeed, loanFeed, nowTs);
    expect(opp.isLiquidatable).toBe(true);
    expect(opp.seizeShares).toBe(smallCol * S);
    expect(opp.seizeAmountColUnits).toBe(smallCol);
    expect(opp.repayAmountLoanUnits).toBeLessThan(opp.debtAmt);
    expect(opp.isFullLiquidation).toBe(false);

    const repayValueUsdWad = valueInWad(
      opp.repayAmountLoanUnits, opp.pLoanHighWad, MARKET_TON_USDT.loanDecimals
    );
    const repayValueInCol = muldiv(
      repayValueUsdWad, 10n ** BigInt(MARKET_TON_USDT.colDecimals), opp.pColLowWad
    );
    const bonus = opp.seizeAmountColUnits > repayValueInCol
      ? opp.seizeAmountColUnits - repayValueInCol : 0n;
    expect(opp.protocolFeeColUnits).toBe(muldiv(bonus, MARKET_TON_USDT.phiLiqWad, WAD));
    const seizedNetUsd = muldiv(
      opp.seizeAmountColUnits - opp.protocolFeeColUnits, opp.pColLowWad,
      10n ** BigInt(MARKET_TON_USDT.colDecimals)
    );
    expect(opp.expectedProfitUsdWad).toBe(
      seizedNetUsd > repayValueUsdWad ? seizedNetUsd - repayValueUsdWad : 0n
    );
  });

  it('6. PolicyEngine stateful guards and E2-D8/D9/D10/D11/D13/D22 fixes', async () => {
    const now = 1000;
    const candidate = (
      owner = rawOwner(1), nowTs = now, overrides: Partial<LiquidationCandidate> = {}
    ): LiquidationCandidate => ({
      marketId: 0, owner, healthFactorWad: 900_000_000_000_000_000n,
      oracleAgeSec: 10, maxOracleAgeSec: 120,
      relativeSpreadWad: 10_000_000_000_000_000n,
      maxRelativeSpreadWad: 50_000_000_000_000_000n,
      debtAmt: 1_000_000n, seizeAmt: 1_100_000n, expectedProfitUsdWad: 5n * W,
      gasCostUsdWad: W / 10n, marketHaltedInsolvent: false, nowTs, ...overrides,
    });
    const zombieCandidate = (
      owner: string, overrides: Partial<LiquidationCandidate> = {}
    ): LiquidationCandidate => candidate(owner, now, {
      isZombie: true, healthFactorWad: 500_000_000_000_000_000n, repayAmount: 1n,
      seizeAmt: 0n, seizeShares: 0n, minSeize: 0n, expectedProfitUsdWad: 0n,
      gasCostUsdWad: 0n, ...overrides,
    });

    // Normal allow / in-flight / cooldown / settle lifecycle.
    const engine = new PolicyEngine({
      minMarginUsdWad: W, cooldownSec: 30, maxGlobalTxPerMinute: 10,
      inFlightTtlSec: 180, lastAttemptTtlSec: 3600,
    });
    expect(engine.evaluate(candidate(), false).allow).toBe(true);
    expect(engine.evaluate(candidate(), true).allow).toBe(true);
    const dup = engine.evaluate(candidate(rawOwner(1), now + 1), false);
    expect(dup.allow).toBe(false);
    expect(dup.reasons).toContain('ERR_DUPLICATE_IN_FLIGHT');
    expect(dup.reasons).toContain('ERR_COOLDOWN_ACTIVE');
    engine.markSettled(0, rawOwner(1));
    const settled = engine.evaluate(candidate(rawOwner(1), now + 1), false);
    expect(settled.reasons).toContain('ERR_COOLDOWN_ACTIVE');
    expect(settled.reasons).not.toContain('ERR_DUPLICATE_IN_FLIGHT');
    expect(engine.evaluate(candidate(rawOwner(1), now + 30), false).allow).toBe(true);
    expect(engine.evaluate(candidate(rawOwner(9), now, { minSeize: 1_100_001n }), false).reasons)
      .toContain('ERR_MIN_SEIZE_EXCEEDS_SEIZE');
    expect(engine.evaluate(candidate(rawOwner(9), now, { seizeAmt: 0n }), false).reasons)
      .toContain('ERR_ZERO_SEIZE_VALUE');

    // E2-D11: masterchain owner rejected before prune/state mutation.
    const stateEngine = new PolicyEngine({
      minMarginUsdWad: W, cooldownSec: 30, maxGlobalTxPerMinute: 10,
      inFlightTtlSec: 180, lastAttemptTtlSec: 60,
    });
    stateEngine.recordBroadcast(0, rawOwner(2), now);
    const before = stateEngine.exportState();
    const invalidOwner = stateEngine.evaluate(
      candidate(`-1:${'11'.repeat(32)}`, 1_000_000), true
    );
    expect(invalidOwner.allow).toBe(false);
    expect(invalidOwner.reasons).toEqual(['ERR_INVALID_OWNER']);
    expect(stateEngine.exportState()).toEqual(before);
    expect(stateEngine.evaluate(candidate('not-an-address', now), false).reasons)
      .toEqual(['ERR_INVALID_OWNER']);

    // Friendly ⇄ raw Basechain addresses share one dedup key.
    const addr = new Address(0, Buffer.from('42'.repeat(32), 'hex'));
    const friendly = addr.toString({ bounceable: true, urlSafe: true });
    const raw = `0:${'42'.repeat(32)}`;
    expect(canonicalizeOwner(friendly)).toBe(raw);
    const dedupEngine = new PolicyEngine({
      minMarginUsdWad: W, cooldownSec: 30, maxGlobalTxPerMinute: 10,
      inFlightTtlSec: 180, lastAttemptTtlSec: 3600,
    });
    expect(dedupEngine.evaluate(candidate(friendly), true).allow).toBe(true);
    expect(dedupEngine.evaluate(candidate(raw, now + 1), false).reasons)
      .toContain('ERR_DUPLICATE_IN_FLIGHT');

    // E2-D9/D10: zombie cleanup disabled by default; strict shape when enabled.
    const defaultEngine = new PolicyEngine({
      minMarginUsdWad: W, cooldownSec: 30, maxGlobalTxPerMinute: 10,
    });
    expect(defaultEngine.evaluate(zombieCandidate(rawOwner(10)), false).reasons)
      .toContain('ERR_ZOMBIE_CLEANUP_DISABLED');
    const zombieEngine = new PolicyEngine({
      minMarginUsdWad: W, cooldownSec: 0, maxGlobalTxPerMinute: 10,
      maxZombieCleanupTxPerMinute: 5, zombieCleanupEnabled: true,
    });
    expect(zombieEngine.evaluate(zombieCandidate(rawOwner(11)), false).allow).toBe(true);
    for (const [idx, bad] of [
      [12, { repayAmount: 2n }],
      [13, { expectedProfitUsdWad: 1n }],
      [14, { seizeAmt: 1n }],
      [15, { minSeize: 1n }],
    ] as Array<[number, Partial<LiquidationCandidate>]>) {
      const d = zombieEngine.evaluate(zombieCandidate(rawOwner(idx), bad), false);
      expect(d.allow).toBe(false);
      expect(d.reasons).toContain('ERR_INVALID_ZOMBIE_CLEANUP');
    }

    // E2-D13: zombie broadcasts count in the global 60s window too.
    const budgetEngine = new PolicyEngine({
      minMarginUsdWad: W, cooldownSec: 0, maxGlobalTxPerMinute: 1,
      maxZombieCleanupTxPerMinute: 1, zombieCleanupEnabled: true,
    });
    expect(budgetEngine.evaluate(zombieCandidate(rawOwner(20)), true).allow).toBe(true);
    const secondZombie = budgetEngine.evaluate(zombieCandidate(rawOwner(21)), false);
    expect(secondZombie.reasons).toContain('ERR_ZOMBIE_CLEANUP_BUDGET');
    expect(secondZombie.reasons).toContain('ERR_GLOBAL_RATE_LIMIT');
    expect(budgetEngine.evaluate(candidate(rawOwner(22)), false).reasons)
      .toContain('ERR_GLOBAL_RATE_LIMIT');

    // lastAttemptTtlSec >= cooldownSec invariant.
    expect(() => new PolicyEngine({
      minMarginUsdWad: W, cooldownSec: 60, maxGlobalTxPerMinute: 10, lastAttemptTtlSec: 30,
    })).toThrow(/lastAttemptTtlSec/);
    expect(() => new PolicyEngine({
      minMarginUsdWad: W, cooldownSec: 60, maxGlobalTxPerMinute: 10, lastAttemptTtlSec: 60,
    })).not.toThrow();

    // E2-D22: recent timestamp arrays are truncated to configured caps.
    const capEngine = new PolicyEngine({
      minMarginUsdWad: W, cooldownSec: 0, maxGlobalTxPerMinute: 2,
      maxZombieCleanupTxPerMinute: 2, maxTrackedKeys: 10,
    });
    capEngine.restoreState({
      lastAttemptByKey: {}, inFlightKeys: {},
      recentTxTimestamps: [1, 2, 3, 4, 5, 6, 7],
      recentCleanupTxTimestamps: [10, 20, 30, 40, 50],
    });
    let snap = capEngine.exportState();
    expect(snap.recentTxTimestamps).toEqual([6, 7]);
    expect(snap.recentCleanupTxTimestamps).toEqual([40, 50]);
    for (let i = 0; i < 5; i++) {
      capEngine.recordBroadcast(0, rawOwner(30 + i), now + i, i % 2 === 0);
    }
    snap = capEngine.exportState();
    expect(snap.recentTxTimestamps.length).toBeLessThanOrEqual(2);
    expect(snap.recentCleanupTxTimestamps!.length).toBeLessThanOrEqual(2);

    // E2-D8: LiquidatorDaemon overrides provider-supplied future candidate.nowTs.
    expect(loadLiquidatorDaemonConfig({}).allowZombieCleanup).toBe(false);
    expect(loadLiquidatorDaemonConfig({ LIQUIDATOR_ALLOW_ZOMBIE_CLEANUP: 'true' }).allowZombieCleanup)
      .toBe(true);
    const lcfg = {
      ...loadLiquidatorDaemonConfig({}), checkpointPath: '/unused',
      cooldownSec: 30, maxGlobalTxPerMinute: 10, minMarginUsdWad: W,
    };
    const daemonEngine = new PolicyEngine({
      minMarginUsdWad: W, cooldownSec: 30, maxGlobalTxPerMinute: 10,
      inFlightTtlSec: 180, lastAttemptTtlSec: 3600,
    });
    const broadcastNowTs: number[] = [];
    let broadcasts = 0;
    const daemon = new LiquidatorDaemon(lcfg, {
      provider: { listCandidates: (n) => [candidate(rawOwner(40), 9_999_999_999 + n)] },
      broadcaster: async (c) => { broadcasts++; broadcastNowTs.push(c.nowTs); },
      store: memoryStore(), engine: daemonEngine, logger: silentLogger, dispatcher: null,
    });
    await daemon.runCycle(now);
    await daemon.runCycle(now + 10);
    expect(broadcasts).toBe(1);
    expect(broadcastNowTs).toEqual([now]);
    expect(daemonEngine.exportState().lastAttemptByKey[`0:${rawOwner(40)}`]).toBe(now);
  });

  it('7. Oracle Merkle tree leaves, node, root and epoch payload match Rust golden', () => {
    const leaves: OraclePriceLeaf[] = [
      { feedId: 0, priceWad: 5_250_000_000_000_000_000n, sigmaWad: 10_000_000_000_000_000n, sampleTs: 1_766_259_990 },
      { feedId: 1, priceWad: 1_000_000_000_000_000_000n, sigmaWad: 500_000_000_000_000n, sampleTs: 1_766_259_991 },
      { feedId: 2, priceWad: 5_565_000_000_000_000_000n, sigmaWad: 15_000_000_000_000_000n, sampleTs: 1_766_259_992 },
    ];
    expect(hashOracleLeaf(leaves[0]).toString('hex'))
      .toBe('db817651191578069e6dc73800617a6a764957d002a55fa50290d48053da2e8d');
    expect(hashOracleLeaf(leaves[1]).toString('hex'))
      .toBe('18f9c03b6079e261e82a1e89b2c0c6e79abb946baf0eda76a27fc3b79cd8fa11');
    expect(hashOracleNode(hashOracleLeaf(leaves[0]), hashOracleLeaf(leaves[1])).toString('hex'))
      .toBe('2ce3f0903f4a9a288e35f93b15c0d4c0b8275a185bc0e0ddc5b69f974076547b');
    const tree = new OracleMerkleTree(leaves);
    expect(tree.root.toString('hex'))
      .toBe('cacda6a4c9f1814237d46cfe01f544a54f1639e218807468a389c690c459fa51');
    expect(hashOracleEpochPayload(42n, 1_766_259_995, tree.root).toString('hex'))
      .toBe('6c32588ff0c9fd4af6cc7c364f39514b737d24c0aae5cbbcc07495be70851fd4');

    const feeds = leaves.map((l) => ({
      feedId: l.feedId, symbol: '', medianPriceWad: l.priceWad, sigmaMadWad: 0n,
      sigma0Wad: l.sigmaWad, sampleTs: l.sampleTs, usedSources: 3, rejectedSources: [],
      pColLowWad: l.priceWad, pDebtHighWad: l.priceWad, relativeSpreadWad: 0n,
    }));
    const bundle = buildEpochBundle(42n, 1_766_259_995, feeds);
    expect(bundle.rootHex).toBe('cacda6a4c9f1814237d46cfe01f544a54f1639e218807468a389c690c459fa51');
    expect(bundle.epochPayloadHashHex)
      .toBe('6c32588ff0c9fd4af6cc7c364f39514b737d24c0aae5cbbcc07495be70851fd4');
    for (const id of [0, 1, 2]) {
      const proof = bundle.proofsByFeed.get(id)!;
      expect(OracleMerkleTree.verifyProof(proof, bundle.root)).toBe(true);
      expect(OracleMerkleTree.verifyProof(
        { ...proof, priceWad: proof.priceWad + 1n }, bundle.root
      )).toBe(false);
    }
  });

  it('8. oracle update epoch body, quorum, WOTS and payload hashes match Rust golden', () => {
    const makeSig = (): WotsSignature => ({
      leafIdx: 5, validUntil: 1_766_260_000, counter: 49_191,
      chains: Array.from({ length: 136 }, () => Buffer.alloc(32, 0x11)),
      authPath: Array.from({ length: 4 }, () => Buffer.alloc(32, 0x22)),
    });
    const sig = makeSig();
    expect(packWotsSignatureCell(sig).hash().toString('hex'))
      .toBe('64dfb7ab854a64e1c2fecfcc01fa9e4ebd4e9384a1426ae77a11af80f094d767');
    const sigs = [{ signerId: 7, signature: sig }];
    expect(packQuorumSigListCell(sigs).hash().toString('hex'))
      .toBe('b6861afb758237f51dfdfd5bd5586ea9b5dda056717ad20766643345bf3762bd');

    const root = Buffer.alloc(32, 0x55);
    const noInline = buildOracleUpdateEpoch({
      opId: 1n, newEpoch: 42n, epochTs: 1_700_000_000, epochPriceRoot: root, sigs,
    });
    expect(noInline.body.hash().toString('hex'))
      .toBe('19e008982d452d40067dde6d035ee156e6f00b0dd166b0205211f32d86a0a3cb');
    expect(noInline.payloadHash.toString('hex'))
      .toBe('81f40860e3414f795e48679e88d7e2c5c47011cfe0b1a3ec7eab4272d4a70ca1');
    expect(computeOracleEpochPayloadHash(42n, 1_700_000_000, root).toString('hex'))
      .toBe('81f40860e3414f795e48679e88d7e2c5c47011cfe0b1a3ec7eab4272d4a70ca1');

    const inline = buildOracleUpdateEpoch({
      opId: 1n, newEpoch: 42n, epochTs: 1_700_000_000, epochPriceRoot: root, sigs,
      inlinePools: [
        new Address(0, Buffer.alloc(32, 0)),
        new Address(0, Buffer.alloc(32, 1)),
      ],
    });
    expect(inline.body.hash().toString('hex'))
      .toBe('1be5870e99115da8ad831b27800bc3c2323d80d53013bc083b38eb35579f4d23');
    expect(inline.inlinePoolCellHash?.toString('hex'))
      .toBe('7c769daf0ba9b8ead385d3cd518bb01ee65cd8b4bc9fe12c0d646b99de0cf846');
    expect(inline.payloadHash.toString('hex'))
      .toBe('8a3799c62aaff2245ea4819774a3617898b2c99bccea6e54210f317e5f04fa22');
  });

  it('9. oracle proof, dual proof and liquidate forward payload match Rust golden', () => {
    const proof = {
      feedId: 0, priceWad: 2_500_000_000_000_000_000n,
      sigmaWad: 10_000_000_000_000_000n, sampleTs: 1_700_000_000,
      steps: [
        { isRight: true, sibling: Buffer.alloc(32, 0xaa) },
        { isRight: false, sibling: Buffer.alloc(32, 0xbb) },
      ],
    };
    expect(packOracleProofCell(proof).hash().toString('hex'))
      .toBe('fb5a5dac638fe8ff1516d0b07a472a13d1a040a9a40839055c1ffeecb6667df1');
    const dual = packDualOracleProofCell(proof, proof);
    expect(dual.hash().toString('hex'))
      .toBe('0bf2f2ff0161159b3be77effa0434e0b95b51ac99b4017c6ad449821287ca37d');
    const liq = buildLiquidateForwardPayload({
      opId: 77n, targetOwner: new Address(0, Buffer.alloc(32, 0)),
      minSeize: 123n, oracleDualProof: dual,
    });
    expect(liq.hash().toString('hex'))
      .toBe('c51265396684d74da2f1962adfd2b49d9ed17342052093202b7008699420a881');
  });

  it('10. address canonicalization and getter stack decoder bounds match Rust', () => {
    const zeroRaw = `0:${'00'.repeat(32)}`;
    const friendlyZero = 'EQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAM9c';
    expect(isValidTonAddressFormat(friendlyZero)).toBe(true);
    expect(canonicalizeOwner(friendlyZero)).toBe(zeroRaw);
    expect(canonicalizeOwner(`0:${'AB'.repeat(32)}`)).toBe(`0:${'ab'.repeat(32)}`);

    const badCrc = 'EQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAM9d';
    const shortAddr = 'EQCxE6mUtQJKFnGfaROTKOt1lZbDiiX1kCixRv7Nw2Id_sD';
    const masterchain = `-1:${'00'.repeat(32)}`;
    const tagBuf = Buffer.alloc(36);
    tagBuf[0] = 0x71;
    tagBuf[1] = 0;
    tagBuf.writeUInt16BE(crc16Ccitt(tagBuf.subarray(0, 34)), 34);
    const badTag = tagBuf.toString('base64').replace(/\+/g, '-').replace(/\//g, '_');
    const masterFriendly = new Address(-1, Buffer.alloc(32, 0))
      .toString({ bounceable: true, urlSafe: true });
    for (const bad of [
      masterchain, masterFriendly, badCrc, shortAddr, badTag,
      `${zeroRaw} `, `${zeroRaw}\n`, `0:${'00'.repeat(32)}\t`, 'not-an-address',
    ]) {
      expect(isValidTonAddressFormat(bad)).toBe(false);
      expect(() => canonicalizeOwner(bad)).toThrow();
    }

    // decodePoolState enforces u16 marketId / u128 fields.
    const poolStack = (marketId: number, sTotal = 0n): TupleItem[] => [
      intItem(marketId), boolItem(false), boolItem(false), intItem(sTotal),
      ...Array.from({ length: 9 }, () => intItem(0n)),
    ];
    expect(decodePoolState(poolStack(2)).marketId).toBe(2);
    expect(() => decodePoolState(poolStack(70_000))).toThrow(/u16|out of range/);
    expect(() => decodePoolState(poolStack(0, 1n << 128n))).toThrow(/u128|out of range/);

    // decodePositionState: TVM -1 bool is true; pool_addr must be Basechain.
    const posStack = (poolAddr: Address, kind = 3): TupleItem[] => [
      intItem(-1), addrItem(poolAddr), intItem(0n), intItem(0n), intItem(0n),
      intItem(0n), intItem(0n), intItem(0n), intItem(0n), intItem(kind),
      intItem(1_766_260_000),
    ];
    const pos = decodePositionState(posStack(new Address(0, Buffer.alloc(32, 0))));
    expect(pos.initialized).toBe(true);
    expect(pos.poolAddr.workChain).toBe(0);
    expect(() => decodePositionState(posStack(new Address(-1, Buffer.alloc(32, 0x44)))))
      .toThrow(/Basechain|workchain/);
    expect(() => decodePositionState(posStack(new Address(0, Buffer.alloc(32, 0)), 256)))
      .toThrow(/u8|out of range/);

    // decodePqState: i32 networkId accepts -0xef == -239; slot fields bounded.
    const pqStack = (networkId: number, nextLeaf = 14, bitmap = 0xffffn): TupleItem[] => [
      intItem(1n), intItem(2n), intItem(12), intItem(networkId), intItem(3n),
      intItem(nextLeaf), intItem(bitmap), intItem(3), intItem(1n),
      intItem(0), intItem(0n), intItem(0), intItem(0n),
    ];
    const pq = decodePqState(pqStack(-0xef));
    expect(pq.networkId).toBe(-239);
    expect(pq.xmssHeight).toBe(12);
    expect(pq.slots[0].nextLeaf).toBe(14);
    expect(pq.slots[0].bitmap).toBe(0xffffn);
    expect(() => decodePqState(pqStack(-239, 70_000))).toThrow(/u16|out of range/);
    expect(() => decodePqState(pqStack(-239, 14, 1n << 64n))).toThrow(/u64|out of range/);
  });
});
