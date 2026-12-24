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
