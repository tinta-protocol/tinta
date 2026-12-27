import { readFileSync } from 'fs';
import { join } from 'path';
import { runTolkCompiler } from '@ton/tolk-js';
import { Blockchain } from '@ton/sandbox';
import { Address, beginCell, Cell, contractAddress, Contract, ContractProvider } from '@ton/core';
import { ALL_MARKETS, RAY, WAD } from '../wrappers/MarketConfigs';

async function compileTolk(entry: string): Promise<Cell> {
  const res = await runTolkCompiler({
    entrypointFileName: entry,
    fsReadCallback: (p) => readFileSync(join(__dirname, '..', p), 'utf8'),
  });
  if (res.status === 'error') throw new Error(res.message);
  return Cell.fromBoc(Buffer.from(res.codeBoc64, 'base64'))[0];
}

class MathBench implements Contract {
  constructor(readonly address: Address) {}
  async getPade(provider: ContractProvider, xRay: bigint) {
    return (await provider.get('getPade33M6', [{ type: 'int', value: xRay }])).stack.readBigNumber();
  }
  async getExpNeg(provider: ContractProvider, xRay: bigint) {
    return (await provider.get('getExpNegRay', [{ type: 'int', value: xRay }])).stack.readBigNumber();
  }
  async getIrm(provider: ContractProvider, args: bigint[]) {
    const r = await provider.get('getIrmAccrual', args.map((v) => ({ type: 'int' as const, value: v })));
    return [
      r.stack.readBigNumber(),
      r.stack.readBigNumber(),
      r.stack.readBigNumber(),
      r.stack.readBigNumber(),
      r.stack.readBigNumber(),
    ];
  }
  async getExactLiq(provider: ContractProvider, args: bigint[]) {
    const r = await provider.get('getExactLiq', args.map((v) => ({ type: 'int' as const, value: v })));
    return {
      repayVal: r.stack.readBigNumber(),
      isFull: r.stack.readBoolean(),
      lif: r.stack.readBigNumber(),
    };
  }
}

describe('TVM v12 Math, Pade33_m6, Bounded Adaptive IRM & Exact-to-Target-HF', () => {
  it('matches high-precision exp(x), caps IRM strictly, and restores HF >= HF_target for all 3 markets', async () => {
    const code = await compileTolk('contracts/bench_harness.tolk');
    const emptySlots = beginCell()
      .storeUint(0, 16).storeUint(0, 64)
      .storeUint(0, 16).storeUint(0, 64)
      .storeUint(0, 16).storeUint(0, 64)
      .storeUint(0, 16).storeUint(0, 64)
      .endCell();
    const data = beginCell()
      .storeUint(0, 256).storeUint(0, 256).storeUint(12, 8).storeUint(0, 256)
      .storeUint(0, 32)
      .storeRef(emptySlots)
      .endCell();
    const addr = contractAddress(0, { code, data });
    const bc = await Blockchain.create();
    const m = bc.openContract(new MathBench(addr));
    const deployer = await bc.treasury('deployer');
    await deployer.send({ to: addr, value: 1_000_000_000n, init: { code, data } });

    // 1. Pade33_m6 accuracy check in real TVM
    const cases: [number, number][] = [
      [0.0, 1.0],
      [0.01, Math.exp(0.01)],
      [0.5, Math.exp(0.5)],
      [1.0, Math.exp(1.0)],
      [3.0, Math.exp(3.0)],
      [4.0, Math.exp(4.0)],
    ];
    for (const [x, expected] of cases) {
      const xRay = BigInt(Math.round(x * 1e9)) * 1_000_000_000_000_000_000n;
      const got = await m.getPade(xRay);
      expect(got >= RAY + xRay).toBe(true);
      const gotFloat = Number(got) / 1e27;
      expect(Math.abs(gotFloat - expected) / expected).toBeLessThan(1e-11);
    }

    // 2. expNegRay check
    const neg1 = await m.getExpNeg(RAY);
    expect(Math.abs(Number(neg1) / 1e27 - Math.exp(-1))).toBeLessThan(1e-11);

    // 3. IRM cap across all 3 markets even at 100% utilization for 10 years
    for (const cfg of ALL_MARKETS) {
      const [newRStar, avgRate, instRate, dBorrow, dRes] = await m.getIrm([
        1_000_000_000n, // supply
        1_000_000_000n, // borrow (100% util)
        cfg.rStarMaxWad,
        86400n * 30n, // 30 days
        cfg.uStarWad,
        cfg.kDWad,
        cfg.kUWad,
        cfg.kPWad,
        cfg.dzMaxWad,
        cfg.rStarMinWad,
        cfg.rStarMaxWad,
        cfg.rMinWad,
        cfg.rMaxWad,
        cfg.reserveFactorWad,
      ]);
      expect(newRStar).toBeLessThanOrEqual(cfg.rStarMaxWad);
      expect(avgRate).toBeLessThanOrEqual(cfg.rMaxWad);
      expect(instRate).toBeLessThanOrEqual(cfg.rMaxWad);
      expect(dBorrow).toBeGreaterThan(0n);
      expect(dRes).toBeGreaterThanOrEqual(0n);
      expect(dRes).toBeLessThanOrEqual(dBorrow);
    }

    // 3b. IRM chunked >4*RAY path: O(log k) powRay, saturation at k>=23, and rem > 0.
    const SECONDS_PER_YEAR = 31_557_600n;
    const MAX_UINT128 = (1n << 128n) - 1n;
    const irmArgs = (totalSupply: bigint, totalBorrow: bigint, dtSec: bigint) => [
      totalSupply,
      totalBorrow,
      WAD,
      dtSec,
      WAD / 2n,
      2n * WAD,
      3n * WAD,
      2n * WAD,
      WAD / 5n,
      0n,
      10n * WAD,
      0n,
      10n * WAD,
      WAD / 10n,
    ];
    const k1 = await m.getIrm(irmArgs(2n, 1n, 4n * SECONDS_PER_YEAR));
    expect(k1[3]).toBe(53n);
    expect(k1[4]).toBe(5n);
    const k22 = await m.getIrm(irmArgs(2n, 1n, 22n * 4n * SECONDS_PER_YEAR));
    expect(k22[3]).toBe(165163625507995912746796853097512233403n);
    expect(k22[4]).toBe(16516362550799591274679685309751223340n);
    const k22Rem = await m.getIrm(
      irmArgs(2n, 1n, 22n * 4n * SECONDS_PER_YEAR + SECONDS_PER_YEAR / 2n)
    );
    expect(k22Rem[3]).toBe(272308782520983119779548806095862238006n);
    expect(k22Rem[4]).toBe(27230878252098311977954880609586223800n);
    const k10Rem = await m.getIrm(irmArgs(2n, 1n, 10n * 4n * SECONDS_PER_YEAR + SECONDS_PER_YEAR));
    expect(k10Rem[3]).toBe(639843493545191324n);
    expect(k10Rem[4]).toBe(63984349354519132n);
    const k23 = await m.getIrm(irmArgs(2n, 1n, 23n * 4n * SECONDS_PER_YEAR));
    expect(k23[3]).toBe(MAX_UINT128);
    expect(k23[4]).toBe(MAX_UINT128 / 10n);

    // 4. Exact-to-target-HF check across all 3 markets
    for (const cfg of ALL_MARKETS) {
      const debtVal = 1000n * WAD;
      const targetHf = 990_000_000_000_000_000n; // 0.99
      const colVal = (debtVal * targetHf) / cfg.lltvWad;
      const res = await m.getExactLiq([
        colVal,
        debtVal,
        targetHf,
        cfg.lltvWad,
        cfg.hfTargetWad,
        cfg.hfCritWad,
        cfg.lifMinWad,
        cfg.lifMaxWad,
        cfg.epsilonWad,
        50n * WAD,
      ]);
      expect(res.isFull).toBe(false);
      const remDebt = debtVal - res.repayVal;
      const seizedCol = (res.repayVal * res.lif) / WAD;
      const remCol = colVal - seizedCol;
      const hfAfter = ((remCol * cfg.lltvWad) / WAD) * WAD / remDebt;
      expect(hfAfter >= cfg.hfTargetWad - 10_000n).toBe(true); // exact to rounding
      expect(hfAfter > targetHf).toBe(true);
    }
  });
});
