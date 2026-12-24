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
import { hashOracleEpochPayload, OracleMerkleTree, packDualOracleProofCell, packOracleProofCell } from '../wrappers/OracleMerkle';
import {
  buildOracleUpdateEpochBody,
  hashOracleEpochPayloadWithInlinePools,
  OracleEpoch,
  sha256OracleEpochPayload,
} from '../wrappers/OracleEpoch';
import {
  buildGovPauseNowBody,
  DEFAULT_TIMELOCK_DELAY,
  GuardianTimelock,
  hashGovPausePayload,
} from '../wrappers/GuardianTimelock';
import {
  deriveMockJettonWalletAddress,
  MockJettonMaster,
  MockJettonWallet,
} from '../wrappers/MockJetton';
import {
  IsolatedPool,
  packDepositColForwardPayload,
  packJettonDerivation,
  packLiquidateForwardPayload,
  packSupplyForwardPayload,
} from '../wrappers/IsolatedPool';
import {
  addrHashBigInt,
  bufToUint256,
  hashBorrowPayload,
  UserPosition,
} from '../wrappers/UserPosition';
import { ErrorCodes, MARKET_TON_USDT, Opcodes, RAY, WAD } from '../wrappers/MarketConfigs';

// LOCKED BASELINES (Phase 0 calibration on deterministic HillClimbBench fixtures — DO NOT WEAKEN!)
const BASELINE = {
  singleWotsH12: 160_065n,
  quorum3of5Bench: 467_144n,
  userPosBorrow: 167_257n,      // LendingLifecycle fixture: 166,551 (also verified on every KEEP)
  poolBrwReq: 49_514n,          // LendingLifecycle fixture: 50,776 (also verified on every KEEP)
  poolBrwRelease: 24_595n,
  poolLiqSettle: 28_422n,
  oracle2of3: 325_922n,         // OracleAndGuardian fixture: 326,210 (also verified on every KEEP)
  oracle3of5: 489_462n,         // OracleAndGuardian fixture: 489,000 (also verified on every KEEP)
  guardian2of3Pause: 329_874n,  // OracleAndGuardian fixture: 330,710 (also verified on every KEEP)
  oracleMerkle4Feeds: 4_242n,
  pade33M6Tx: 3_316n,
} as const;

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

function makeSeed(label: string): Buffer {
  return createHash('sha256').update(label).digest();
}

function pow10(d: number): bigint {
  return 10n ** BigInt(d);
}

function txByAddrOp(txs: any[], addr: Address, op?: number): any {
  const h = BigInt('0x' + addr.hash.toString('hex'));
  for (const tx of txs) {
    if (tx.address !== h) continue;
    if (op !== undefined) {
      const body = tx.inMessage?.body;
      if (!body) continue;
      const s = body.beginParse();
      if (s.remainingBits < 32 || s.loadUint(32) !== op) continue;
    }
    return tx;
  }
  throw new Error(`Tx not found for ${addr.toString()} op=${op?.toString(16)}`);
}

function gasOf(tx: any): bigint {
  return tx.description.computePhase.gasUsed as bigint;
}

function exitCodeOf(tx: any): number {
  return tx.description.computePhase.exitCode as number;
}

function emptySlotsCell(): Cell {
  return beginCell()
    .storeUint(0, 16).storeUint(0, 64)
    .storeUint(0, 16).storeUint(0, 64)
    .storeUint(0, 16).storeUint(0, 64)
    .storeUint(0, 16).storeUint(0, 64)
    .endCell();
}

class BenchContract implements Contract {
  constructor(readonly address: Address, readonly init?: { code: Cell; data: Cell }) {}
  async getVerifiedCount(provider: ContractProvider) {
    return (await provider.get('getVerifiedCount', [])).stack.readNumber();
  }
  async getPade(provider: ContractProvider, xRay: bigint) {
    return (await provider.get('getPade33M6', [{ type: 'int', value: xRay }])).stack.readBigNumber();
  }
  async getExpNeg(provider: ContractProvider, xRay: bigint) {
    return (await provider.get('getExpNegRay', [{ type: 'int', value: xRay }])).stack.readBigNumber();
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

describe('HillClimbBench (LOCKED Phase 0 harness — DO NOT WEAKEN)', () => {
  jest.setTimeout(120_000);

  let benchCode: Cell;
  let oracleCode: Cell;
  let guardianCode: Cell;
  let poolCode: Cell;
  let posCode: Cell;
  let jettonMasterCode: Cell;
  let jettonWalletCode: Cell;

  beforeAll(async () => {
    [benchCode, oracleCode, guardianCode, poolCode, posCode, jettonMasterCode, jettonWalletCode] =
      await Promise.all([
        compileTolk('contracts/bench_harness.tolk'),
        compileTolk('contracts/oracle_epoch.tolk'),
        compileTolk('contracts/guardian_timelock.tolk'),
        compileTolk('contracts/isolated_pool.tolk'),
        compileTolk('contracts/user_position.tolk'),
        compileTolk('contracts/test/mock_jetton_master.tolk'),
        compileTolk('contracts/test/mock_jetton_wallet.tolk'),
      ]);
  });

  it('enforces all primary metrics and non-regression gas guardrails', async () => {
    const bc = await Blockchain.create();
    const baseNow = 1_766_200_000;
    bc.now = baseNow;
    const networkId = -239;
    const height = 12;

    const deployer = await bc.treasury('deployer');
    const guardianTreasury = await bc.treasury('guardianTreasury');
    const relayer = await bc.treasury('relayer');
    const supplier = await bc.treasury('supplier');
    const alice = await bc.treasury('alice');
    const liq = await bc.treasury('liq');
    const poolDummy0 = await bc.treasury('pool0');
    const poolDummy1 = await bc.treasury('pool1');
    const poolDummy2 = await bc.treasury('pool2');
    const inlinePool = await bc.treasury('inlinePool');

    // --- 1. BenchHarness metrics: Single, 3-of-5, Oracle Merkle, Pade33 ---
    const masterSeed = createHash('sha256').update('aegis-test-master-seed-v1').digest();
    const pkSeed = createHash('sha256').update('aegis-test-pk-seed-v1').digest();
    const fast = XmssKeypair.createFastForTesting(masterSeed, pkSeed, height, [0, 1024, 2048]);
    const oracleTree = new OracleMerkleTree([
      { feedId: 0, priceWad: 5_200_000_000_000_000_000n, sigmaWad: 10_000_000_000_000_000n, sampleTs: baseNow },
      { feedId: 1, priceWad: 1_000_000_000_000_000_000n, sigmaWad: 1_000_000_000_000_000n, sampleTs: baseNow },
      { feedId: 2, priceWad: 5_600_000_000_000_000_000n, sigmaWad: 15_000_000_000_000_000n, sampleTs: baseNow },
      { feedId: 3, priceWad: 1_077_000_000_000_000_000n, sigmaWad: 2_000_000_000_000_000n, sampleTs: baseNow },
    ]);
    const bData = beginCell()
      .storeUint(bufToUint256(fast.root), 256)
      .storeUint(bufToUint256(pkSeed), 256)
      .storeUint(height, 8)
      .storeUint(bufToUint256(oracleTree.root), 256)
      .storeUint(0, 32)
      .storeRef(emptySlotsCell())
      .endCell();
    const bAddr = contractAddress(0, { code: benchCode, data: bData });
    const bench = bc.openContract(new BenchContract(bAddr, { code: benchCode, data: bData }));
    await relayer.send({ to: bAddr, value: 1_000_000_000n, init: { code: benchCode, data: bData } });

    const payloadHash = createHash('sha256').update('withdraw-col-100-TON').digest();
    const sig0 = fast.sign(0, 1_800_000_000, computeMsgHashForAddress(bAddr, networkId, 0, 1_800_000_000, payloadHash));
    const singleRes = await relayer.send({
      to: bAddr,
      value: 200_000_000n,
      body: beginCell()
        .storeUint(0x01, 32)
        .storeUint(0, 32)
        .storeUint(1_800_000_000, 32)
        .storeUint(bufToUint256(payloadHash), 256)
        .storeRef(packWotsSignatureCell(sig0))
        .endCell(),
    });
    const singleTx = txByAddrOp(singleRes.transactions, bAddr, 0x01);
    expect(exitCodeOf(singleTx)).toBe(0);
    const singleWotsH12 = gasOf(singleTx);

    const qPayload = createHash('sha256').update('oracle-epoch-1').digest();
    const qsigs = [0, 1024, 2048].map((li) =>
      fast.sign(li, 1_800_000_000, computeMsgHashForAddress(bAddr, networkId, li, 1_800_000_000, qPayload))
    );
    const qTail2 = beginCell().storeUint(2048, 32).storeUint(1_800_000_000, 32).storeRef(packWotsSignatureCell(qsigs[2])).endCell();
    const qTail1 = beginCell().storeUint(1024, 32).storeUint(1_800_000_000, 32).storeRef(packWotsSignatureCell(qsigs[1])).storeRef(qTail2).endCell();
    const qHead0 = beginCell().storeUint(0, 32).storeUint(1_800_000_000, 32).storeRef(packWotsSignatureCell(qsigs[0])).storeRef(qTail1).endCell();
    const qRes = await relayer.send({
      to: bAddr,
      value: 500_000_000n,
      body: beginCell().storeUint(0x02, 32).storeUint(bufToUint256(qPayload), 256).storeRef(qHead0).endCell(),
    });
    const qTx = txByAddrOp(qRes.transactions, bAddr, 0x02);
    expect(exitCodeOf(qTx)).toBe(0);
    const quorum3of5Bench = gasOf(qTx);

    const proofCell = packOracleProofCell(oracleTree.proofForFeed(2));
    const verified = await bench.getVerifyOracle(proofCell, bufToUint256(oracleTree.root));
    expect(verified[0]).toBe(2n);
    expect(verified[1]).toBe(5_600_000_000_000_000_000n);
    const oRes = await relayer.send({
      to: bAddr,
      value: 50_000_000n,
      body: beginCell().storeUint(0x03, 32).storeRef(proofCell).endCell(),
    });
    const oTx = txByAddrOp(oRes.transactions, bAddr, 0x03);
    expect(exitCodeOf(oTx)).toBe(0);
    const oracleMerkle4Feeds = gasOf(oTx);

    const pRes = await relayer.send({
      to: bAddr,
      value: 50_000_000n,
      body: beginCell().storeUint(0x04, 32).storeInt(3n * RAY, 256).endCell(),
    });
    const pTx = txByAddrOp(pRes.transactions, bAddr, 0x04);
    expect(exitCodeOf(pTx)).toBe(0);
    const pade33M6Tx = gasOf(pTx);

    // --- 2. Oracle 2-of-3 & 3-of-5 ---
    const makeSigner = (tag: string, leaves: number[]) => {
      const ms = makeSeed(`aegis-master-${tag}`);
      const ps = makeSeed(`aegis-pkseed-${tag}`);
      return { pkSeed: ps, ...XmssKeypair.createFastForTesting(ms, ps, height, leaves) };
    };
    const sKeys = [0, 1, 2, 3, 4].map((i) => makeSigner(`oracle-${i}`, [0, 1, 1024]));
    const signOracle = (addr: Address, sid: number, li: number, vu: number, ep: bigint, ts: number, root: Buffer, inlinePools?: Address[]) => ({
      signerId: sid,
      signature: sKeys[sid].sign(
        li,
        vu,
        computeMsgHashForAddress(
          addr,
          networkId,
          li,
          vu,
          inlinePools && inlinePools.length > 0
            ? hashOracleEpochPayloadWithInlinePools(ep, ts, root, inlinePools)
            : hashOracleEpochPayload(ep, ts, root)
        )
      ),
    });
    const oracle23 = bc.openContract(
      OracleEpoch.createFromConfig(
        {
          guardianAddr: guardianTreasury.address,
          networkId,
          threshold: 2,
          signers: [0, 1, 2].map((i) => ({ signerId: i, xmssRoot: sKeys[i].root, pkSeed: sKeys[i].pkSeed, height })),
          pools: [
            { marketId: 0, address: poolDummy0.address },
            { marketId: 1, address: poolDummy1.address },
          ],
        },
        oracleCode
      )
    );
    await oracle23.sendDeploy(guardianTreasury.getSender(), 200_000_000n);
    const res23 = await relayer.send({
      to: oracle23.address,
      value: 700_000_000n,
      body: buildOracleUpdateEpochBody({
        opId: 104n,
        newEpoch: 1n,
        epochTs: baseNow,
        epochPriceRoot: oracleTree.root,
        sigs: [
          signOracle(oracle23.address, 0, 0, baseNow + 300, 1n, baseNow, oracleTree.root),
          signOracle(oracle23.address, 1, 0, baseNow + 300, 1n, baseNow, oracleTree.root),
        ],
      }),
    });
    const tx23 = txByAddrOp(res23.transactions, oracle23.address, Opcodes.ORACLE_UPDATE_EPOCH);
    expect(exitCodeOf(tx23)).toBe(0);
    const oracle2of3 = gasOf(tx23);

    const oracle35 = bc.openContract(
      OracleEpoch.createFromConfig(
        {
          guardianAddr: guardianTreasury.address,
          networkId,
          threshold: 3,
          signers: [0, 1, 2, 3, 4].map((i) => ({ signerId: i, xmssRoot: sKeys[i].root, pkSeed: sKeys[i].pkSeed, height })),
          pools: [
            { marketId: 0, address: poolDummy0.address },
            { marketId: 1, address: poolDummy1.address },
            { marketId: 2, address: poolDummy2.address },
          ],
        },
        oracleCode
      )
    );
    await oracle35.sendDeploy(guardianTreasury.getSender(), 200_000_000n);
    const res35 = await relayer.send({
      to: oracle35.address,
      value: 1_000_000_000n,
      body: buildOracleUpdateEpochBody({
        opId: 300n,
        newEpoch: 10n,
        epochTs: baseNow,
        epochPriceRoot: oracleTree.root,
        sigs: [0, 2, 4].map((sid) => signOracle(oracle35.address, sid, 1024, baseNow + 300, 10n, baseNow, oracleTree.root, [inlinePool.address])),
        inlinePools: [inlinePool.address],
      }),
    });
    const tx35 = txByAddrOp(res35.transactions, oracle35.address, Opcodes.ORACLE_UPDATE_EPOCH);
    expect(exitCodeOf(tx35)).toBe(0);
    const oracle3of5 = gasOf(tx35);

    // --- 3. Guardian 2-of-3 instant pause ---
    const gKeys = [0, 1, 2].map((i) => makeSigner(`guardian-${i}`, [0]));
    const guardian = bc.openContract(
      GuardianTimelock.createFromConfig(
        {
          networkId,
          threshold: 2,
          delaySec: DEFAULT_TIMELOCK_DELAY,
          signers: gKeys.map((k, i) => ({ signerId: i, xmssRoot: k.root, pkSeed: k.pkSeed, height })),
        },
        guardianCode
      )
    );
    await guardian.sendDeploy(deployer.getSender(), 300_000_000n);
    const pauseHash = hashGovPausePayload(1n, poolDummy0.address);
    const pauseRes = await relayer.send({
      to: guardian.address,
      value: 700_000_000n,
      body: buildGovPauseNowBody(
        1n,
        poolDummy0.address,
        [0, 1].map((sid) => ({
          signerId: sid,
          signature: gKeys[sid].sign(0, baseNow + 600, computeMsgHashForAddress(guardian.address, networkId, 0, baseNow + 600, pauseHash)),
        }))
      ),
    });
    const pauseTx = txByAddrOp(pauseRes.transactions, guardian.address, Opcodes.GOV_PAUSE_NOW);
    expect(exitCodeOf(pauseTx)).toBe(0);
    const guardian2of3Pause = gasOf(pauseTx);

    // --- 4. Market 0 Lending: UserPos OP_POS_BORROW, Pool OP_BRW_REQ, OP_BRW_RELEASE, OP_LIQ_SETTLE ---
    const oSeeds = [0, 1, 2].map((i) => ({ m: makeSeed(`o-master-${i}`), pk: makeSeed(`o-pk-${i}`) }));
    const oKeys = oSeeds.map((s) => XmssKeypair.createFastForTesting(s.m, s.pk, height, [0, 1, 2]));
    const mOracle = bc.openContract(
      OracleEpoch.createFromConfig(
        {
          guardianAddr: guardian.address,
          networkId,
          threshold: 2,
          signers: oKeys.map((k, i) => ({ signerId: i, xmssRoot: k.root, pkSeed: oSeeds[i].pk, height })),
        },
        oracleCode
      )
    );
    await mOracle.sendDeploy(deployer.getSender(), 500_000_000n);

    const wTON = bc.openContract(
      MockJettonMaster.createFromConfig(
        { admin: deployer.address, content: beginCell().storeStringTail('wTON').endCell(), walletCode: jettonWalletCode },
        jettonMasterCode
      )
    );
    const usdt = bc.openContract(
      MockJettonMaster.createFromConfig(
        { admin: deployer.address, content: beginCell().storeStringTail('USDT').endCell(), walletCode: jettonWalletCode },
        jettonMasterCode
      )
    );
    await wTON.sendDeploy(deployer.getSender(), 200_000_000n);
    await usdt.sendDeploy(deployer.getSender(), 200_000_000n);

    const pool = bc.openContract(
      IsolatedPool.createFromConfig(
        {
          market: MARKET_TON_USDT,
          guardianAddr: guardian.address,
          oracleAddr: mOracle.address,
          deployerAddr: deployer.address,
          userPosCode: posCode,
          initialLastAccrualTs: baseNow,
          initialRStarWad: 100_000_000_000_000_000n,
        },
        poolCode
      )
    );
    await pool.sendDeploy(deployer.getSender(), 300_000_000n);
    await pool.sendSetJettonWallets(deployer.getSender(), 50_000_000n, {
      opId: 100n,
      loanJettonWallet: deriveMockJettonWalletAddress(pool.address, usdt.address, jettonWalletCode),
      colJettonWallet: deriveMockJettonWalletAddress(pool.address, wTON.address, jettonWalletCode),
      derivation: packJettonDerivation({
        loanJettonMaster: usdt.address,
        colJettonMaster: wTON.address,
        loanWalletCode: jettonWalletCode,
        colWalletCode: jettonWalletCode,
        hasSilentBounceFlag: true,
      }),
    });

    const pushEpoch = async (epochId: bigint, leaves: any[], li: number) => {
      const t = new OracleMerkleTree(leaves);
      const pHash = hashOracleEpochPayloadWithInlinePools(epochId, bc.now!, t.root, [pool.address]);
      const r = await mOracle.sendUpdateEpoch(deployer.getSender(), 600_000_000n, {
        opId: 1000n + epochId,
        newEpoch: epochId,
        epochTs: bc.now!,
        epochPriceRoot: t.root,
        sigs: [0, 1].map((id) => ({
          signerId: id,
          signature: oKeys[id].sign(li, bc.now! + 300, computeMsgHashForAddress(mOracle.address, networkId, li, bc.now! + 300, pHash)),
        })),
        inlinePools: [pool.address],
      });
      expect(exitCodeOf(txByAddrOp(r.transactions, mOracle.address, Opcodes.ORACLE_UPDATE_EPOCH))).toBe(0);
      return t;
    };

    const t1 = await pushEpoch(1n, [
      { feedId: 0, priceWad: 5_200_000_000_000_000_000n, sigmaWad: 10_000_000_000_000_000n, sampleTs: bc.now! },
      { feedId: 1, priceWad: 1_000_000_000_000_000_000n, sigmaWad: 1_000_000_000_000_000n, sampleTs: bc.now! },
    ], 0);

    await usdt.sendMint(deployer.getSender(), 100_000_000n, { queryId: 1n, toAddress: supplier.address, jettonAmount: 100_000n * pow10(6) });
    await wTON.sendMint(deployer.getSender(), 100_000_000n, { queryId: 2n, toAddress: alice.address, jettonAmount: 1_000n * pow10(9) });
    const supJW = bc.openContract(MockJettonWallet.createFromAddress(deriveMockJettonWalletAddress(supplier.address, usdt.address, jettonWalletCode)));
    await supJW.sendTransfer(supplier.getSender(), 250_000_000n, {
      queryId: 3n, amount: 100_000n * pow10(6), destination: pool.address,
      responseDestination: supplier.address, forwardTonAmount: 150_000_000n,
      forwardPayload: packSupplyForwardPayload(3n, supplier.address),
    });
    const colJW = bc.openContract(MockJettonWallet.createFromAddress(deriveMockJettonWalletAddress(alice.address, wTON.address, jettonWalletCode)));
    await colJW.sendTransfer(alice.getSender(), 250_000_000n, {
      queryId: 4n, amount: 1_000n * pow10(9), destination: pool.address,
      responseDestination: alice.address, forwardTonAmount: 150_000_000n,
      forwardPayload: packDepositColForwardPayload(4n, alice.address),
    });

    const alicePkSeed = makeSeed('alice-pk-0');
    const alicePq = XmssKeypair.createFastForTesting(makeSeed('alice-ms-0'), alicePkSeed, height, [0, 1]);
    const alicePos = bc.openContract(UserPosition.createFromConfig({ poolAddr: pool.address, ownerHash: addrHashBigInt(alice.address) }, posCode));
    await alicePos.sendInit(alice.getSender(), 80_000_000n, {
      opId: 5n, xmssRoot: bufToUint256(alicePq.root), pkSeed: bufToUint256(alicePkSeed),
      height, networkId, tep911BackupHash: bufToUint256(makeSeed('tep911-0')),
    });

    const brwAmt = 2_500n * pow10(6);
    const brwRes = await alicePos.sendBorrow(alice.getSender(), 400_000_000n, {
      opId: 6n, amount: brwAmt, recipient: alice.address, maxDebtShares: 0n,
      sig: alicePq.sign(0, bc.now! + 120, computeMsgHashForAddress(alicePos.address, networkId, 0, bc.now! + 120, hashBorrowPayload(6n, brwAmt, alice.address, 0n))),
      oracleDualProof: packDualOracleProofCell(t1.proofForFeed(0), t1.proofForFeed(1)),
    });
    const brwPosTx = txByAddrOp(brwRes.transactions, alicePos.address, Opcodes.POS_BORROW);
    const brwReqTx = txByAddrOp(brwRes.transactions, pool.address, Opcodes.BRW_REQ);
    const brwRelTx = txByAddrOp(brwRes.transactions, pool.address, Opcodes.BRW_RELEASE);
    expect(exitCodeOf(brwPosTx)).toBe(0);
    expect(exitCodeOf(brwReqTx)).toBe(0);
    expect(exitCodeOf(brwRelTx)).toBe(0);
    const userPosBorrow = gasOf(brwPosTx);
    const poolBrwReq = gasOf(brwReqTx);
    const poolBrwRelease = gasOf(brwRelTx);

    // Trigger partial liquidation
    const t2 = await pushEpoch(2n, [
      { feedId: 0, priceWad: 3_180_000_000_000_000_000n, sigmaWad: 10_000_000_000_000_000n, sampleTs: bc.now! },
      { feedId: 1, priceWad: 1_000_000_000_000_000_000n, sigmaWad: 1_000_000_000_000_000n, sampleTs: bc.now! },
    ], 1);
    await usdt.sendMint(deployer.getSender(), 100_000_000n, { queryId: 7n, toAddress: liq.address, jettonAmount: 10_000n * pow10(6) });
    const liqJW = bc.openContract(MockJettonWallet.createFromAddress(deriveMockJettonWalletAddress(liq.address, usdt.address, jettonWalletCode)));
    const liqRes = await liqJW.sendTransfer(liq.getSender(), 300_000_000n, {
      queryId: 8n, amount: 2_500n * pow10(6), destination: pool.address,
      responseDestination: liq.address, forwardTonAmount: 200_000_000n,
      forwardPayload: packLiquidateForwardPayload(8n, alice.address, 1n, packDualOracleProofCell(t2.proofForFeed(0), t2.proofForFeed(1))),
    });
    const liqSettleTx = txByAddrOp(liqRes.transactions, pool.address, Opcodes.LIQ_SETTLE);
    expect(exitCodeOf(liqSettleTx)).toBe(0);
    const poolLiqSettle = gasOf(liqSettleTx);

    const report = {
      singleWotsH12,
      quorum3of5Bench,
      userPosBorrow,
      poolBrwReq,
      poolBrwRelease,
      poolLiqSettle,
      oracle2of3,
      oracle3of5,
      guardian2of3Pause,
      oracleMerkle4Feeds,
      pade33M6Tx,
    };
    console.log(
      '[HILL_CLIMB_METRICS]',
      JSON.stringify(Object.fromEntries(Object.entries(report).map(([k, v]) => [k, v.toString()])))
    );

    // Hard anti-regression checks (ALL <= Phase 0 baseline)
    expect(singleWotsH12).toBeLessThanOrEqual(BASELINE.singleWotsH12);
    expect(quorum3of5Bench).toBeLessThanOrEqual(BASELINE.quorum3of5Bench);
    expect(userPosBorrow).toBeLessThanOrEqual(BASELINE.userPosBorrow);
    expect(poolBrwReq).toBeLessThanOrEqual(BASELINE.poolBrwReq);
    expect(poolBrwRelease).toBeLessThanOrEqual(BASELINE.poolBrwRelease);
    expect(poolLiqSettle).toBeLessThanOrEqual(BASELINE.poolLiqSettle);
    expect(oracle2of3).toBeLessThanOrEqual(BASELINE.oracle2of3);
    expect(oracle3of5).toBeLessThanOrEqual(BASELINE.oracle3of5);
    expect(guardian2of3Pause).toBeLessThanOrEqual(BASELINE.guardian2of3Pause);
    expect(oracleMerkle4Feeds).toBeLessThanOrEqual(BASELINE.oracleMerkle4Feeds);
    expect(pade33M6Tx).toBeLessThanOrEqual(BASELINE.pade33M6Tx);
  });

  it('passes heavy edge cases: H=16 all slots, sliding windows, Pade33 50 pts, expNegRay, and tamper rejections', async () => {
    const bc = await Blockchain.create();
    const baseNow = 1_766_200_000;
    bc.now = baseNow;
    const networkId = -239;
    const sender = await bc.treasury('sender');

    // --- 1. H=16 (65,536 leaves) across all 4 slots + boundary leaves ---
    const h16Leaves = [
      0, 1, 2, 63, 64, 128, // slot 0 (0..16383)
      16383,                // slot 0 end
      16384, 16384 + 63,    // slot 1 start (back=63 ok!)
      32768, 32768 + 64, 32768 + 1, // slot 2 (shift=64 evicts 0!)
      49152, 49152 + 1, 49152 + 64, 49152 + 65, 65535, // slot 3 (shift=63 keeps old + end leaf!)
    ];
    const ms16 = makeSeed('h16-master');
    const pk16 = makeSeed('h16-pk');
    const kp16 = XmssKeypair.createFastForTesting(ms16, pk16, 16, h16Leaves);
    const data16 = beginCell()
      .storeUint(bufToUint256(kp16.root), 256)
      .storeUint(bufToUint256(pk16), 256)
      .storeUint(16, 8)
      .storeUint(0, 256)
      .storeUint(0, 32)
      .storeRef(emptySlotsCell())
      .endCell();
    const addr16 = contractAddress(0, { code: benchCode, data: data16 });
    const bench16 = bc.openContract(new BenchContract(addr16, { code: benchCode, data: data16 }));
    await sender.send({ to: addr16, value: 2_000_000_000n, init: { code: benchCode, data: data16 } });

    const payload = makeSeed('edge-payload');
    const sendLeaf = async (leafIdx: number, opts?: { tamperChain?: boolean; tamperCounter?: boolean; tamperAuth?: boolean; overrideMsgLeaf?: number }) => {
      const msgLeaf = opts?.overrideMsgLeaf ?? leafIdx;
      const sig = kp16.sign(leafIdx, baseNow + 600, computeMsgHashForAddress(addr16, networkId, msgLeaf, baseNow + 600, payload));
      expect(opts ? true : verifyWotsSignatureLocal(sig, computeMsgHashForAddress(addr16, networkId, msgLeaf, baseNow + 600, payload), pk16, kp16.root)).toBe(true);
      let chains = sig.chains;
      let authPath = sig.authPath;
      let counter = sig.counter;
      if (opts?.tamperChain) {
        chains = [...chains];
        chains[135] = Buffer.from(chains[135]);
        chains[135][31] ^= 0x01;
      }
      if (opts?.tamperCounter) {
        counter = (counter + 1) >>> 0;
      }
      if (opts?.tamperAuth) {
        authPath = [...authPath];
        authPath[15] = Buffer.from(authPath[15]);
        authPath[15][0] ^= 0x80;
      }
      const res = await sender.send({
        to: addr16,
        value: 300_000_000n,
        body: beginCell()
          .storeUint(0x01, 32)
          .storeUint(leafIdx, 32)
          .storeUint(baseNow + 600, 32)
          .storeUint(bufToUint256(payload), 256)
          .storeRef(packWotsSignatureCell({ ...sig, chains, authPath, counter }))
          .endCell(),
      });
      return txByAddrOp(res.transactions, addr16, 0x01);
    };

    // All 4 slot boundaries: 0, 16383, 16384, 65535
    expect(exitCodeOf(await sendLeaf(0))).toBe(0);
    // Duplicate reject on leaf 0
    expect(exitCodeOf(await sendLeaf(0))).toBe(ErrorCodes.ERR_PQ_LEAF_REUSED);
    // Slot 0 end (16383): shift >= 64 evicts leaf 0; back = 64+ must reject with 105
    expect(exitCodeOf(await sendLeaf(16383))).toBe(0);
    expect(exitCodeOf(await sendLeaf(128))).toBe(ErrorCodes.ERR_PQ_LEAF_REUSED);

    // Slot 1: unused leaf with back == 63 MUST succeed!
    expect(exitCodeOf(await sendLeaf(16384 + 63))).toBe(0); // next=64, bm=1
    expect(exitCodeOf(await sendLeaf(16384))).toBe(0);      // back = 64 - 1 - 0 = 63 < 64 => OK!
    expect(exitCodeOf(await sendLeaf(16384))).toBe(ErrorCodes.ERR_PQ_LEAF_REUSED); // duplicate => 105

    // Slot 2: shift == 64 evicts old leaf (back == 64 rejected, unused back == 63 ok)
    expect(exitCodeOf(await sendLeaf(32768))).toBe(0);      // next=1, bm=1
    expect(exitCodeOf(await sendLeaf(32768 + 64))).toBe(0); // shift = 65 - 1 = 64 => bm=1, next=65
    expect(exitCodeOf(await sendLeaf(32768))).toBe(ErrorCodes.ERR_PQ_LEAF_REUSED); // back=64 => reject 105
    expect(exitCodeOf(await sendLeaf(32768 + 1))).toBe(0);  // back=63, unused => OK!

    // Slot 3: shift == 63 keeps old leaf bit set (duplicate rejected!), back == 64 rejected, 65535 ok!
    expect(exitCodeOf(await sendLeaf(49152 + 1))).toBe(0);  // next=2, bm=1
    expect(exitCodeOf(await sendLeaf(49152 + 64))).toBe(0); // shift = 65 - 2 = 63 => bm=(1<<63)|1, next=65
    expect(exitCodeOf(await sendLeaf(49152 + 1))).toBe(ErrorCodes.ERR_PQ_LEAF_REUSED); // bit 63 still 1!
    expect(exitCodeOf(await sendLeaf(49152))).toBe(ErrorCodes.ERR_PQ_LEAF_REUSED);     // back=64 => reject!

    // Tampered chain, auth, wrong sum (counter+1), wrong msgHash binding
    const tamperChainTx = await sendLeaf(49152 + 65, { tamperChain: true });
    expect(exitCodeOf(tamperChainTx)).toBe(ErrorCodes.ERR_PQ_ROOT_MISMATCH);
    const tamperAuthTx = await sendLeaf(49152 + 65, { tamperAuth: true });
    expect(exitCodeOf(tamperAuthTx)).toBe(ErrorCodes.ERR_PQ_ROOT_MISMATCH);
    const tamperCounterTx = await sendLeaf(49152 + 65, { tamperCounter: true });
    expect([ErrorCodes.ERR_PQ_SUM_INVALID, ErrorCodes.ERR_PQ_ROOT_MISMATCH]).toContain(exitCodeOf(tamperCounterTx));
    const wrongMsgLeafTx = await sendLeaf(49152 + 65, { overrideMsgLeaf: 1 });
    expect([ErrorCodes.ERR_PQ_SUM_INVALID, ErrorCodes.ERR_PQ_ROOT_MISMATCH]).toContain(exitCodeOf(wrongMsgLeafTx));

    // Valid leaf 65535 (max H=16 leaf)
    expect(exitCodeOf(await sendLeaf(65535))).toBe(0);
    // Out-of-range leafIdx == 65536 rejected with 105
    const oobRes = await sender.send({
      to: addr16,
      value: 100_000_000n,
      body: beginCell()
        .storeUint(0x01, 32).storeUint(65536, 32).storeUint(baseNow + 600, 32)
        .storeUint(bufToUint256(payload), 256)
        .storeRef(beginCell().storeUint(0, 32).storeRef(beginCell().endCell()).endCell())
        .endCell(),
    });
    expect(exitCodeOf(txByAddrOp(oobRes.transactions, addr16, 0x01))).toBe(ErrorCodes.ERR_PQ_LEAF_REUSED);
    expect(await bench16.getVerifiedCount()).toBe(10);

    // --- 2. Pade33_m6 across 50 edge values + expNegRay edges ---
    const padeInputs: bigint[] = [
      0n, 1n, 2n, 63n, 64n, 65n, 127n, 128n,
      1_000_000_000n,                 // 1e-18 * RAY
      1_000_000_000_000n,             // 1e-15 * RAY
      1_000_000_000_000_000n,         // 1e-12 * RAY
      1_000_000_000_000_000_000n,     // 1e-9 * RAY
      1_000_000_000_000_000_000_000n, // 1e-6 * RAY
      ...Array.from({ length: 37 }, (_, i) => ((BigInt(i + 1) * 4n * RAY) / 37n)),
    ];
    expect(padeInputs.length).toBe(50);

    let prev = 0n;
    for (const xRay of padeInputs) {
      const got = await bench16.getPade(xRay);
      expect(got >= RAY + xRay).toBe(true);
      expect(got >= prev).toBe(true);
      prev = got;
      const xFloat = Number(xRay) / 1e27;
      const expected = Math.exp(xFloat);
      const gotFloat = Number(got) / 1e27;
      const relErr = Math.abs(gotFloat - expected) / expected;
      expect(relErr).toBeLessThan(3e-12);
    }
    // Check 1-year accuracy bound specifically (x = 1.0 * RAY => rel_err < 3.2e-13)
    const pade1 = await bench16.getPade(RAY);
    const relErr1 = Math.abs(Number(pade1) / 1e27 - Math.E) / Math.E;
    expect(relErr1).toBeLessThan(3.2e-13);

    // Clamping above 4*RAY
    expect(await bench16.getPade(5n * RAY)).toBe(await bench16.getPade(4n * RAY));

    // expNegRay edges
    expect(await bench16.getExpNeg(0n)).toBe(RAY);
    const neg4 = await bench16.getExpNeg(4n * RAY);
    expect(Math.abs(Number(neg4) / 1e27 - Math.exp(-4)) / Math.exp(-4)).toBeLessThan(3e-12);
    expect(await bench16.getExpNeg(40n * RAY)).toBe(0n);
    expect(await bench16.getExpNeg(41n * RAY)).toBe(0n);

    // --- 3. Expired valid_until rejection on UserPosition (ERR_EXPIRED = 102) ---
    const poolDummy = await bc.treasury('poolDummy');
    const uPk = makeSeed('exp-user-pk');
    const uPq = XmssKeypair.createFastForTesting(makeSeed('exp-user-ms'), uPk, 12, [0]);
    const uPos = bc.openContract(UserPosition.createFromConfig({ poolAddr: poolDummy.address, ownerHash: addrHashBigInt(sender.address) }, posCode));
    await uPos.sendInit(sender.getSender(), 100_000_000n, {
      opId: 1n, xmssRoot: bufToUint256(uPq.root), pkSeed: bufToUint256(uPk),
      height: 12, networkId, tep911BackupHash: 0n,
    });
    const expSig = uPq.sign(0, baseNow - 1, computeMsgHashForAddress(uPos.address, networkId, 0, baseNow - 1, hashBorrowPayload(2n, 1n, sender.address, 0n)));
    const expRes = await uPos.sendBorrow(sender.getSender(), 300_000_000n, {
      opId: 2n, amount: 1n, recipient: sender.address, maxDebtShares: 0n,
      sig: expSig,
      oracleDualProof: beginCell().endCell(),
    });
    expect(exitCodeOf(txByAddrOp(expRes.transactions, uPos.address, Opcodes.POS_BORROW))).toBe(ErrorCodes.ERR_EXPIRED);
  });
});
