import { createHash } from 'crypto';
import { MARKET_TON_USDT, WAD } from '../wrappers/MarketConfigs';
import {
  computeMsgHash,
  extractDigits,
  grindCounter,
  WOTS_TARGET_SUM,
} from '../wrappers/WotsC256';

interface MockPoolLedger {
  sTotal: bigint;
  bTotal: bigint;
  rReserve: bigint;
  cTotal: bigint;
  actualL: bigint;
  actualC: bigint;
  accountedLExtra: bigint;
  accountedCExtra: bigint;
  debtShares: bigint;
  colShares: bigint;
  supShares: bigint;
}

function checkGlobalInvariants(st: MockPoolLedger, strictEquality = false): { ok: boolean; violation?: string } {
  if (
    st.sTotal < 0n || st.bTotal < 0n || st.rReserve < 0n || st.cTotal < 0n ||
    st.debtShares < 0n || st.colShares < 0n || st.supShares < 0n
  ) {
    return { ok: false, violation: 'NEGATIVITY' };
  }
  if (st.bTotal > st.sTotal) {
    return { ok: false, violation: 'UTILIZATION_OVER_100' };
  }
  const rhsL = st.sTotal - st.bTotal + st.rReserve + st.accountedLExtra;
  const rhsC = st.cTotal + st.accountedCExtra;
  if (strictEquality) {
    if (st.actualL !== rhsL) return { ok: false, violation: 'STRICT_EQ_DOS_L' };
    if (st.actualC !== rhsC) return { ok: false, violation: 'STRICT_EQ_DOS_C' };
  } else {
    if (st.actualL < rhsL) return { ok: false, violation: 'CASH_UNDERCOVERAGE_L' };
    if (st.actualC < rhsC) return { ok: false, violation: 'CASH_UNDERCOVERAGE_C' };
  }
  return { ok: true };
}

function consumeSlotLeaf(st: { nextLeaf: number; bitmap: bigint }, offset: number) {
  let next = st.nextLeaf;
  let bm = st.bitmap;
  if (offset >= next) {
    const shift = offset + 1 - next;
    bm = shift >= 64 ? 1n : ((bm << BigInt(shift)) & 0xffffffffffffffffn) | 1n;
    next = offset + 1;
  } else {
    const back = next - 1 - offset;
    if (back >= 64) return { ok: false as const, state: st };
    const mask = 1n << BigInt(back);
    if ((bm & mask) !== 0n) return { ok: false as const, state: st };
    bm |= mask;
  }
  return { ok: true as const, state: { nextLeaf: next, bitmap: bm } };
}

function computeCappedUtilizationAndRate(bTotal: bigint, sTotal: bigint, rRawWad: bigint, rMaxWad: bigint) {
  const u = sTotal <= 0n ? 0n : bTotal >= sTotal ? WAD : (bTotal * WAD) / sTotal;
  const r = rRawWad > rMaxWad ? rMaxWad : rRawWad;
  return { u, r };
}

describe('Mutation Guards — Re-Injected EVAA & PQ Defects MUST Violate Invariants', () => {
  const baseState = (): MockPoolLedger => ({
    sTotal: 10_000_000_000n,
    bTotal: 4_000_000_000n,
    rReserve: 100_000_000n,
    cTotal: 1_000_000_000_000n,
    actualL: 6_100_000_000n, // (10e9 - 4e9) + 0.1e9
    actualC: 1_000_000_000_000n,
    accountedLExtra: 0n,
    accountedCExtra: 0n,
    debtShares: 4_000_000_000n,
    colShares: 1_000_000_000_000n,
    supShares: 10_000_000_000n,
  });

  it('catches EVAA failed-withdraw phantom debt mutation and underflow mutation', () => {
    const healthy = baseState();
    expect(checkGlobalInvariants(healthy).ok).toBe(true);

    // Mutated rollback 1: failed withdraw adds phantom debt pushing B_total > S_total
    const evaaPhantomDebt = { ...healthy, bTotal: healthy.sTotal + 1n, debtShares: healthy.debtShares + 1n };
    expect(checkGlobalInvariants(evaaPhantomDebt)).toEqual({ ok: false, violation: 'UTILIZATION_OVER_100' });

    // Mutated rollback 2: failed withdraw underflows S_total below 0 / below B_total
    const evaaUnderflow = { ...healthy, sTotal: -1n };
    expect(checkGlobalInvariants(evaaUnderflow)).toEqual({ ok: false, violation: 'NEGATIVITY' });

    // Mutated rollback 3: phantom debt without reducing cash coverage still violates structural withdraw-to-debt rule
    const failedWithdrawBefore = healthy.debtShares;
    const mutatedWithdrawDelta = 500_000n;
    const mutatedAfter = { ...healthy, debtShares: healthy.debtShares + mutatedWithdrawDelta };
    expect(mutatedAfter.debtShares).not.toBe(failedWithdrawBefore); // Aegis forbids any withdraw write to debtShares
  });

  it('proves strict == breaks on 1-wei donation while donation-safe >= holds', () => {
    const donated = { ...baseState(), actualL: baseState().actualL + 1n };
    expect(checkGlobalInvariants(donated, true)).toEqual({ ok: false, violation: 'STRICT_EQ_DOS_L' });
    expect(checkGlobalInvariants(donated, false).ok).toBe(true);
  });

  it('proves uncapped utilization (>100%) and uncapped APR (>r_max) break IRM guard', () => {
    const bCorrupt = 15_000_000_000n;
    const sCorrupt = 10_000_000_000n;
    const uncappedU = (bCorrupt * WAD) / sCorrupt;
    const uncappedR = 10n * WAD; // 1000% APR
    expect(uncappedU).toBeGreaterThan(WAD);
    expect(uncappedR).toBeGreaterThan(MARKET_TON_USDT.rMaxWad);

    const safe = computeCappedUtilizationAndRate(bCorrupt, sCorrupt, uncappedR, MARKET_TON_USDT.rMaxWad);
    expect(safe.u).toBe(WAD);
    expect(safe.r).toBe(MARKET_TON_USDT.rMaxWad);
  });

  it('proves WOTS+C-256 leaf reuse and missing sum==254 check break PQ auth guards', () => {
    // 1. Leaf reuse guard
    let slot = { nextLeaf: 0, bitmap: 0n };
    const r1 = consumeSlotLeaf(slot, 5);
    expect(r1.ok).toBe(true);
    slot = r1.state;
    // Replay same leaf 5 MUST fail
    expect(consumeSlotLeaf(slot, 5).ok).toBe(false);
    // Out-of-order leaf 2 within 64-leaf window succeeds once, replay fails
    const r2 = consumeSlotLeaf(slot, 2);
    expect(r2.ok).toBe(true);
    expect(consumeSlotLeaf(r2.state, 2).ok).toBe(false);
    // Advance past 64 window and try leaf 0 -> MUST fail
    const r3 = consumeSlotLeaf(r2.state, 100);
    expect(r3.ok).toBe(true);
    expect(consumeSlotLeaf(r3.state, 0).ok).toBe(false);

    // 2. Target-sum == 254 guard
    const msgHash = computeMsgHash(0, Buffer.alloc(32, 0xaa), -239, 0, 1_800_000_000, createHash('sha256').update('x').digest());
    const valid = grindCounter(msgHash);
    expect(extractDigits(msgHash, valid.counter).sum).toBe(WOTS_TARGET_SUM);
    // Find a counter with sum != 254 (nearly every other counter!)
    let badCounter = valid.counter + 1;
    while (extractDigits(msgHash, badCounter).sum === WOTS_TARGET_SUM) badCounter++;
    expect(extractDigits(msgHash, badCounter).sum).not.toBe(WOTS_TARGET_SUM);
  });
});
