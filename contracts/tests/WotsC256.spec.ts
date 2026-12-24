import { createHash } from 'crypto';
import { readFileSync } from 'fs';
import { join } from 'path';
import { runTolkCompiler } from '@ton/tolk-js';
import { Blockchain } from '@ton/sandbox';
import { Address, beginCell, Cell, contractAddress, Contract, ContractProvider } from '@ton/core';
import {
  computeMsgHashForAddress,
  packWotsSignatureCell,
  verifyWotsSignatureLocal,
  XmssKeypair,
} from '../wrappers/WotsC256';
import { OracleMerkleTree, packOracleProofCell } from '../wrappers/OracleMerkle';

async function compileTolk(entry: string): Promise<Cell> {
  const res = await runTolkCompiler({
    entrypointFileName: entry,
    fsReadCallback: (p) => readFileSync(join(__dirname, '..', p), 'utf8'),
  });
  if (res.status === 'error') {
    throw new Error(`Tolk compile error (${entry}): ${res.message}`);
  }
  return Cell.fromBoc(Buffer.from(res.codeBoc64, 'base64'))[0];
}

class BenchContract implements Contract {
  constructor(readonly address: Address, readonly init?: { code: Cell; data: Cell }) {}
  async getVerifiedCount(provider: ContractProvider) {
    const res = await provider.get('getVerifiedCount', []);
    return res.stack.readNumber();
  }
  async getVerifyOracle(provider: ContractProvider, proof: Cell, root: bigint) {
    const res = await provider.get('getVerifyOracle', [
      { type: 'cell', cell: proof },
      { type: 'int', value: root },
    ]);
    return [
      res.stack.readBigNumber(),
      res.stack.readBigNumber(),
      res.stack.readBigNumber(),
      res.stack.readBigNumber(),
    ];
  }
}

function txGasUsed(tx: any): bigint {
  return tx.description.computePhase.gasUsed as bigint;
}

describe('WOTS+C-256-Fast & OracleMerkle on real TVM v12', () => {
  const masterSeed = createHash('sha256').update('aegis-test-master-seed-v1').digest();
  const pkSeed = createHash('sha256').update('aegis-test-pk-seed-v1').digest();
  const height = 12; // Full production H=12 (4,096 leaves, 4 device slots of 1,024 leaves)

  it('verifies single WOTS+C-256, 3-of-5 quorum, rejects replay, and measures exact gas', async () => {
    const code = await compileTolk('contracts/bench_harness.tolk');
    const fast = XmssKeypair.createFastForTesting(masterSeed, pkSeed, height, [0, 1024, 2048]);

    const oracleTree = new OracleMerkleTree([
      { feedId: 0, priceWad: 5_200_000_000_000_000_000n, sigmaWad: 10_000_000_000_000_000n, sampleTs: 1_766_200_000 },
      { feedId: 1, priceWad: 1_000_000_000_000_000_000n, sigmaWad: 1_000_000_000_000_000n, sampleTs: 1_766_200_000 },
      { feedId: 2, priceWad: 5_600_000_000_000_000_000n, sigmaWad: 15_000_000_000_000_000n, sampleTs: 1_766_200_000 },
      { feedId: 3, priceWad: 1_077_000_000_000_000_000n, sigmaWad: 2_000_000_000_000_000n, sampleTs: 1_766_200_000 },
    ]);

    const emptySlots = beginCell()
      .storeUint(0, 16).storeUint(0, 64)
      .storeUint(0, 16).storeUint(0, 64)
      .storeUint(0, 16).storeUint(0, 64)
      .storeUint(0, 16).storeUint(0, 64)
      .endCell();

    const data = beginCell()
      .storeUint(BigInt('0x' + fast.root.toString('hex')), 256)
      .storeUint(BigInt('0x' + pkSeed.toString('hex')), 256)
      .storeUint(height, 8)
      .storeUint(BigInt('0x' + oracleTree.root.toString('hex')), 256)
      .storeUint(0, 32)
      .storeRef(emptySlots)
      .endCell();

    const addr = contractAddress(0, { code, data });
    const bc = await Blockchain.create();
    const bench = bc.openContract(new BenchContract(addr, { code, data }));
    const sender = await bc.treasury('sender');

    // Deploy
    await sender.send({ to: addr, value: 1_000_000_000n, init: { code, data } });

    // 1. Single WOTS+C-256 (leaf 0 in device slot 0)
    const payloadHash = createHash('sha256').update('withdraw-col-100-TON').digest();
    const msgHash0 = computeMsgHashForAddress(addr, -239, 0, 1_800_000_000, payloadHash);
    const sig0 = fast.sign(0, 1_800_000_000, msgHash0);
    expect(verifyWotsSignatureLocal(sig0, msgHash0, pkSeed, fast.root)).toBe(true);

    const body0 = beginCell()
      .storeUint(0x01, 32)
      .storeUint(0, 32)
      .storeUint(1_800_000_000, 32)
      .storeUint(BigInt('0x' + payloadHash.toString('hex')), 256)
      .storeRef(packWotsSignatureCell(sig0))
      .endCell();

    const res0 = await sender.send({ to: addr, value: 200_000_000n, body: body0 });
    const addrHash = BigInt('0x' + addr.hash.toString('hex'));
    const tx0 = res0.transactions.find((t) => t.address === addrHash)!;
    const singleGas = txGasUsed(tx0);
    console.log(`[GAS BENCH] Single WOTS+C-256 (H=12, V=154, +4-slot update) = ${singleGas} gas`);
    expect((tx0.description as any).computePhase.exitCode).toBe(0);
    expect(await bench.getVerifiedCount()).toBe(1);

    // 2. Replay rejection (leaf 0 again MUST fail with ERR_PQ_LEAF_REUSED = 105)
    const replayRes = await sender.send({ to: addr, value: 200_000_000n, body: body0 });
    const replayTx = replayRes.transactions.find((t) => t.address === addrHash)!;
    expect((replayTx.description as any).computePhase.exitCode).toBe(105);

    // 3. Second disjoint device slot (leaf 1024 in slot 1) succeeds independently!
    const msgHash1024 = computeMsgHashForAddress(addr, -239, 1024, 1_800_000_000, payloadHash);
    const sig1024 = fast.sign(1024, 1_800_000_000, msgHash1024);
    const body1024 = beginCell()
      .storeUint(0x01, 32)
      .storeUint(1024, 32)
      .storeUint(1_800_000_000, 32)
      .storeUint(BigInt('0x' + payloadHash.toString('hex')), 256)
      .storeRef(packWotsSignatureCell(sig1024))
      .endCell();
    const res1024 = await sender.send({ to: addr, value: 200_000_000n, body: body1024 });
    const tx1024 = res1024.transactions.find((t) => t.address === addrHash)!;
    expect((tx1024.description as any).computePhase.exitCode).toBe(0);
    expect(await bench.getVerifiedCount()).toBe(2);

    // 4. Tampered signature MUST fail with ERR_PQ_ROOT_MISMATCH = 104
    const badChains = [...sig1024.chains];
    badChains[0] = Buffer.from(badChains[0]);
    badChains[0][0] ^= 0x01;
    const badSig = { ...sig1024, chains: badChains };
    const msgHash2048 = computeMsgHashForAddress(addr, -239, 2048, 1_800_000_000, payloadHash);
    const sig2048 = fast.sign(2048, 1_800_000_000, msgHash2048);
    const badBody = beginCell()
      .storeUint(0x01, 32)
      .storeUint(2048, 32)
      .storeUint(1_800_000_000, 32)
      .storeUint(BigInt('0x' + payloadHash.toString('hex')), 256)
      .storeRef(packWotsSignatureCell({ ...sig2048, chains: badChains }))
      .endCell();
    const badRes = await sender.send({ to: addr, value: 200_000_000n, body: badBody });
    const badTx = badRes.transactions.find((t) => t.address === addrHash)!;
    expect((badTx.description as any).computePhase.exitCode).toBe(104);

    // 5. 3-of-5 quorum in ONE single TVM transaction!
    const qPayload = createHash('sha256').update('oracle-epoch-1').digest();
    const qsigs = [0, 1024, 2048].map((li) =>
      fast.sign(li, 1_800_000_000, computeMsgHashForAddress(addr, -239, li, 1_800_000_000, qPayload))
    );
    const tail2 = beginCell().storeUint(2048, 32).storeUint(1_800_000_000, 32).storeRef(packWotsSignatureCell(qsigs[2])).endCell();
    const tail1 = beginCell().storeUint(1024, 32).storeUint(1_800_000_000, 32).storeRef(packWotsSignatureCell(qsigs[1])).storeRef(tail2).endCell();
    const head0 = beginCell().storeUint(0, 32).storeUint(1_800_000_000, 32).storeRef(packWotsSignatureCell(qsigs[0])).storeRef(tail1).endCell();

    const qBody = beginCell()
      .storeUint(0x02, 32)
      .storeUint(BigInt('0x' + qPayload.toString('hex')), 256)
      .storeRef(head0)
      .endCell();

    const qRes = await sender.send({ to: addr, value: 500_000_000n, body: qBody });
    const qTx = qRes.transactions.find((t) => t.address === addrHash)!;
    const quorumGas = txGasUsed(qTx);
    console.log(`[GAS BENCH] 3-of-5 WOTS+C-256 Quorum (H=12, single tx) = ${quorumGas} gas`);
    expect((qTx.description as any).computePhase.exitCode).toBe(0);

    // 6. Oracle Merkle proof verification gas
    const proof = oracleTree.proofForFeed(2);
    const proofCell = packOracleProofCell(proof);
    const verified = await bench.getVerifyOracle(proofCell, BigInt('0x' + oracleTree.root.toString('hex')));
    expect(verified[0]).toBe(2n);
    expect(verified[1]).toBe(5_600_000_000_000_000_000n);

    const oBody = beginCell().storeUint(0x03, 32).storeRef(proofCell).endCell();
    const oRes = await sender.send({ to: addr, value: 50_000_000n, body: oBody });
    const oTx = oRes.transactions.find((t) => t.address === addrHash)!;
    const oracleGas = txGasUsed(oTx);
    console.log(`[GAS BENCH] Oracle Merkle Proof (4 feeds) = ${oracleGas} gas`);
    expect((oTx.description as any).computePhase.exitCode).toBe(0);

    // 7. Pade33_m6 tx gas
    const pBody = beginCell().storeUint(0x04, 32).storeInt(3_000_000_000_000_000_000_000_000_000n, 256).endCell();
    const pRes = await sender.send({ to: addr, value: 50_000_000n, body: pBody });
    const pTx = pRes.transactions.find((t) => t.address === addrHash)!;
    console.log(`[GAS BENCH] Pade33_m6(3.0 * RAY) (incl. dispatch) = ${txGasUsed(pTx)} gas`);
    expect((pTx.description as any).computePhase.exitCode).toBe(0);

    // Verify gas targets from plan
    expect(singleGas).toBeLessThan(200_000n);
    expect(quorumGas).toBeLessThan(750_000n);
    expect(oracleGas).toBeLessThan(10_000n);
  });
});
