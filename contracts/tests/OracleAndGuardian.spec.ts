import { createHash } from 'crypto';
import { readFileSync } from 'fs';
import { join } from 'path';
import { runTolkCompiler } from '@ton/tolk-js';
import { Blockchain } from '@ton/sandbox';
import { Address, beginCell, Cell } from '@ton/core';
import { computeMsgHashForAddress, XmssKeypair } from '../wrappers/WotsC256';
import { hashOracleEpochPayload, OracleMerkleTree } from '../wrappers/OracleMerkle';
import {
  buildOracleRotateSetPoolBody,
  buildOracleRotateSetSignerBody,
  buildOracleRotateSetThresholdBody,
  hashOracleEpochPayloadWithInlinePools,
  OracleEpoch,
} from '../wrappers/OracleEpoch';
import {
  buildGovRotateGuardianBody,
  buildGovRotateSetDelayPayload,
  buildGovRotateSetThresholdPayload,
  DEFAULT_TIMELOCK_DELAY,
  GOV_ROTATE_SUBOP,
  GuardianTimelock,
  hashGovCancelPayload,
  hashGovPausePayload,
  hashGovQueuePayload,
  hashGovRegisterMarketPayload,
  hashGovRotateGuardianPayload,
  hashGovUnpausePayload,
} from '../wrappers/GuardianTimelock';
import {
  deriveMockJettonWalletAddress,
  MockJettonMaster,
  MockJettonWallet,
} from '../wrappers/MockJetton';
import { ErrorCodes, Opcodes, SubOps } from '../wrappers/MarketConfigs';

async function compileTolk(entry: string): Promise<{ code: Cell; bocBytes: number }> {
  const res = await runTolkCompiler({
    entrypointFileName: entry,
    fsReadCallback: (p) => readFileSync(join(__dirname, '..', p), 'utf8'),
  });
  if (res.status === 'error') {
    throw new Error(`Tolk compile error (${entry}): ${res.message}`);
  }
  const buf = Buffer.from(res.codeBoc64, 'base64');
  return { code: Cell.fromBoc(buf)[0], bocBytes: buf.length };
}

function addrHash(addr: Address): bigint {
  return BigInt('0x' + addr.hash.toString('hex'));
}

function findTx(txs: any[], addr: Address): any {
  const h = addrHash(addr);
  const found = txs.find((t) => t.address === h);
  if (!found) {
    throw new Error(`Transaction to ${addr.toString()} not found`);
  }
  return found;
}

function exitCodeOf(tx: any): number {
  return tx.description.computePhase.exitCode as number;
}

function gasOf(tx: any): bigint {
  return tx.description.computePhase.gasUsed as bigint;
}

function makeSigner(tag: string, height: number, activeLeaves: number[]) {
  const masterSeed = createHash('sha256').update(`aegis-master-${tag}`).digest();
  const pkSeed = createHash('sha256').update(`aegis-pkseed-${tag}`).digest();
  return {
    pkSeed,
    ...XmssKeypair.createFastForTesting(masterSeed, pkSeed, height, activeLeaves),
  };
}

function bodyOpcode(msg: any): number | null {
  const s = msg.body?.beginParse();
  if (!s || s.remainingBits < 32) return null;
  return s.loadUint(32);
}

describe('OracleEpochVerifier, GuardianTimelock, and MockJetton (TVM v12 Sandbox)', () => {
  const networkId = -239;
  const height = 12; // Full production H=12 (4,096 leaves, 4 device slots)
  const baseNow = 1_766_200_000;

  let oracleCode: Cell;
  let guardianCode: Cell;
  let jettonMasterCode: Cell;
  let jettonWalletCode: Cell;

  beforeAll(async () => {
    const [o, g, jm, jw] = await Promise.all([
      compileTolk('contracts/oracle_epoch.tolk'),
      compileTolk('contracts/guardian_timelock.tolk'),
      compileTolk('contracts/test/mock_jetton_master.tolk'),
      compileTolk('contracts/test/mock_jetton_wallet.tolk'),
    ]);
    oracleCode = o.code;
    guardianCode = g.code;
    jettonMasterCode = jm.code;
    jettonWalletCode = jw.code;
    console.log(
      `[BOC SIZES] oracle_epoch=${o.bocBytes}B, guardian_timelock=${g.bocBytes}B, mock_jetton_master=${jm.bocBytes}B, mock_jetton_wallet=${jw.bocBytes}B`
    );
  });

  describe('OracleEpochVerifier', () => {
    it('supports 2-of-3 and 3-of-5 WOTS+C-256 quorum updates, enforces replay/expiry/staleness/auth, and pushes roots to pools', async () => {
      const bc = await Blockchain.create();
      bc.now = baseNow;

      const guardian = await bc.treasury('guardian');
      const relayer = await bc.treasury('relayer');
      const attacker = await bc.treasury('attacker');
      const pool0 = await bc.treasury('pool0');
      const pool1 = await bc.treasury('pool1');
      const pool2 = await bc.treasury('pool2');
      const inlinePool = await bc.treasury('inlinePool');

      const sKeys = [0, 1, 2, 3, 4].map((i) => makeSigner(`oracle-${i}`, height, [0, 1, 2, 1024]));
      const altKey = makeSigner('oracle-0-rotated', height, [0, 1]);

      const tree1 = new OracleMerkleTree([
        { feedId: 0, priceWad: 5_200_000_000_000_000_000n, sigmaWad: 10_000_000_000_000_000n, sampleTs: baseNow },
        { feedId: 1, priceWad: 1_000_000_000_000_000_000n, sigmaWad: 1_000_000_000_000_000n, sampleTs: baseNow },
        { feedId: 2, priceWad: 5_600_000_000_000_000_000n, sigmaWad: 15_000_000_000_000_000n, sampleTs: baseNow },
      ]);

      // --- Part 1: 2-of-3 Oracle deployment & update ---
      const oracle23 = bc.openContract(
        OracleEpoch.createFromConfig(
          {
            guardianAddr: guardian.address,
            networkId,
            threshold: 2,
            signers: [0, 1, 2].map((i) => ({
              signerId: i,
              xmssRoot: sKeys[i].root,
              pkSeed: sKeys[i].pkSeed,
              height,
            })),
            pools: [
              { marketId: 0, address: pool0.address },
              { marketId: 1, address: pool1.address },
            ],
          },
          oracleCode
        )
      );

      await oracle23.sendDeploy(guardian.getSender(), 200_000_000n);
      expect(await oracle23.getThreshold()).toBe(2);
      expect((await oracle23.getRegisteredPool(0))?.equals(pool0.address)).toBe(true);
      expect((await oracle23.getGuardianAddress()).equals(guardian.address)).toBe(true);

      // External message MUST be rejected with ERR_EXTERNAL_FORBIDDEN (107)
      await expect(
        bc.sendMessage({
          info: {
            type: 'external-in',
            src: null,
            dest: oracle23.address,
            importFee: 0n,
          },
          body: beginCell().storeUint(Opcodes.ORACLE_UPDATE_EPOCH, 32).endCell(),
        } as any)
      ).rejects.toThrow(/Exit code: 107/);

      const signOracle = (
        addr: Address,
        signerId: number,
        leafIdx: number,
        validUntil: number,
        epochId: bigint,
        epochTs: number,
        root: Buffer,
        key = sKeys[signerId],
        inlinePools?: Address[]
      ) => {
        const payloadHash = inlinePools && inlinePools.length > 0
          ? hashOracleEpochPayloadWithInlinePools(epochId, epochTs, root, inlinePools)
          : hashOracleEpochPayload(epochId, epochTs, root);
        const msgHash = computeMsgHashForAddress(addr, networkId, leafIdx, validUntil, payloadHash);
        return { signerId, signature: key.sign(leafIdx, validUntil, msgHash) };
      };

      const validUntil = baseNow + 300;
      const sig0 = signOracle(oracle23.address, 0, 0, validUntil, 1n, baseNow, tree1.root);
      const sig1 = signOracle(oracle23.address, 1, 0, validUntil, 1n, baseNow, tree1.root);

      // Reject insufficient quorum (1 sig < threshold 2)
      const { buildOracleUpdateEpochBody } = await import('../wrappers/OracleEpoch');
      const underSend = await relayer.send({
        to: oracle23.address,
        value: 600_000_000n,
        body: buildOracleUpdateEpochBody({
          opId: 100n,
          newEpoch: 1n,
          epochTs: baseNow,
          epochPriceRoot: tree1.root,
          sigs: [sig0],
        }),
      });
      expect(exitCodeOf(findTx(underSend.transactions, oracle23.address))).toBe(
        ErrorCodes.ERR_PQ_QUORUM_INSUFFICIENT
      );

      // Reject duplicate signer (signer 0 twice, even with distinct leaves 0 and 1!)
      const sig0Leaf1 = signOracle(oracle23.address, 0, 1, validUntil, 1n, baseNow, tree1.root);
      const dupRes = await relayer.send({
        to: oracle23.address,
        value: 700_000_000n,
        body: buildOracleUpdateEpochBody({
          opId: 101n,
          newEpoch: 1n,
          epochTs: baseNow,
          epochPriceRoot: tree1.root,
          sigs: [sig0, sig0Leaf1],
        }),
      });
      expect(exitCodeOf(findTx(dupRes.transactions, oracle23.address))).toBe(
        ErrorCodes.ERR_PQ_QUORUM_INSUFFICIENT
      );

      // Reject expired valid_until
      const expiredSig0 = signOracle(oracle23.address, 0, 0, baseNow - 1, 1n, baseNow, tree1.root);
      const expiredSig1 = signOracle(oracle23.address, 1, 0, baseNow - 1, 1n, baseNow, tree1.root);
      const expRes = await relayer.send({
        to: oracle23.address,
        value: 700_000_000n,
        body: buildOracleUpdateEpochBody({
          opId: 102n,
          newEpoch: 1n,
          epochTs: baseNow,
          epochPriceRoot: tree1.root,
          sigs: [expiredSig0, expiredSig1],
        }),
      });
      expect(exitCodeOf(findTx(expRes.transactions, oracle23.address))).toBe(ErrorCodes.ERR_EXPIRED);

      // Reject tampered signature (and verify signer 0 leaf NOT consumed on rollback!)
      const badChains = [...sig1.signature.chains];
      badChains[0] = Buffer.from(badChains[0]);
      badChains[0][0] ^= 0x80;
      const tamperRes = await relayer.send({
        to: oracle23.address,
        value: 700_000_000n,
        body: buildOracleUpdateEpochBody({
          opId: 103n,
          newEpoch: 1n,
          epochTs: baseNow,
          epochPriceRoot: tree1.root,
          sigs: [sig0, { signerId: 1, signature: { ...sig1.signature, chains: badChains } }],
        }),
      });
      expect(exitCodeOf(findTx(tamperRes.transactions, oracle23.address))).toBe(ErrorCodes.ERR_PQ_ROOT_MISMATCH);
      expect((await oracle23.getSignerInfo(0)).slots?.s0.nextLeaf).toBe(0);

      // Valid 2-of-3 update succeeds and pushes OP_POOL_UPDATE_ORACLE_ROOT to pool0 & pool1
      const ok23 = await relayer.send({
        to: oracle23.address,
        value: 700_000_000n,
        body: buildOracleUpdateEpochBody({
          opId: 104n,
          newEpoch: 1n,
          epochTs: baseNow,
          epochPriceRoot: tree1.root,
          sigs: [sig0, sig1],
        }),
      });
      const tx23 = findTx(ok23.transactions, oracle23.address);
      expect(exitCodeOf(tx23)).toBe(0);
      console.log(`[GAS BENCH] Oracle 2-of-3 WOTS+C-256 (H=12, push 2 pools) = ${gasOf(tx23)} gas`);

      const state1 = await oracle23.getEpochState();
      expect(state1.epochId).toBe(1n);
      expect(state1.epochTs).toBe(baseNow);
      expect(state1.epochPriceRoot).toBe(BigInt('0x' + tree1.root.toString('hex')));
      expect((await oracle23.getSignerInfo(0)).slots?.s0.nextLeaf).toBe(1);
      expect((await oracle23.getSignerInfo(1)).slots?.s0.nextLeaf).toBe(1);

      // Verify exact pushed message wire format on pool0 and pool1
      for (const pAddr of [pool0.address, pool1.address]) {
        const pTx = findTx(ok23.transactions, pAddr);
        const s = pTx.inMessage.body.beginParse();
        expect(s.loadUint(32)).toBe(Opcodes.POOL_UPDATE_ORACLE_ROOT);
        expect(s.loadUintBig(64)).toBe(104n);
        expect(s.loadUintBig(64)).toBe(1n);
        expect(s.loadUint(32)).toBe(baseNow);
        expect(s.loadUintBig(256)).toBe(BigInt('0x' + tree1.root.toString('hex')));
      }

      // Reject stale epoch (newEpoch == currentEpoch == 1)
      const staleSig0 = signOracle(oracle23.address, 0, 1, validUntil, 1n, baseNow, tree1.root);
      const staleSig1 = signOracle(oracle23.address, 1, 1, validUntil, 1n, baseNow, tree1.root);
      const staleRes = await relayer.send({
        to: oracle23.address,
        value: 700_000_000n,
        body: buildOracleUpdateEpochBody({
          opId: 105n,
          newEpoch: 1n,
          epochTs: baseNow,
          epochPriceRoot: tree1.root,
          sigs: [staleSig0, staleSig1],
        }),
      });
      expect(exitCodeOf(findTx(staleRes.transactions, oracle23.address))).toBe(ErrorCodes.ERR_ORACLE_EPOCH_OLD);

      // Reject replayed leaf (signer 0 leaf 0 already consumed!)
      const replaySig0 = signOracle(oracle23.address, 0, 0, validUntil, 2n, baseNow, tree1.root);
      const freshSig1 = signOracle(oracle23.address, 1, 1, validUntil, 2n, baseNow, tree1.root);
      const replayRes = await relayer.send({
        to: oracle23.address,
        value: 700_000_000n,
        body: buildOracleUpdateEpochBody({
          opId: 106n,
          newEpoch: 2n,
          epochTs: baseNow,
          epochPriceRoot: tree1.root,
          sigs: [replaySig0, freshSig1],
        }),
      });
      expect(exitCodeOf(findTx(replayRes.transactions, oracle23.address))).toBe(ErrorCodes.ERR_PQ_LEAF_REUSED);

      // Reject unauthorized ROTATE_SIGNER from attacker
      const unauthRot = await attacker.send({
        to: oracle23.address,
        value: 100_000_000n,
        body: buildOracleRotateSetSignerBody({
          opId: 200n,
          signerId: 0,
          xmssRoot: altKey.root,
          pkSeed: altKey.pkSeed,
          height,
        }),
      });
      expect(exitCodeOf(findTx(unauthRot.transactions, oracle23.address))).toBe(ErrorCodes.ERR_UNAUTHORIZED);

      // Authorized ROTATE_SIGNER from guardian rotates signer 0 and resets slots
      const authRot = await guardian.send({
        to: oracle23.address,
        value: 100_000_000n,
        body: buildOracleRotateSetSignerBody({
          opId: 201n,
          signerId: 0,
          xmssRoot: altKey.root,
          pkSeed: altKey.pkSeed,
          height,
        }),
      });
      expect(exitCodeOf(findTx(authRot.transactions, oracle23.address))).toBe(0);
      const rotInfo = await oracle23.getSignerInfo(0);
      expect(rotInfo.xmssRoot).toBe(BigInt('0x' + altKey.root.toString('hex')));
      expect(rotInfo.slots?.s0.nextLeaf).toBe(0);

      // Register pool2 and verify rotated signer 0 leaf 0 now works for epoch 2
      const addPoolRes = await guardian.send({
        to: oracle23.address,
        value: 100_000_000n,
        body: buildOracleRotateSetPoolBody(202n, 2, pool2.address),
      });
      expect(exitCodeOf(findTx(addPoolRes.transactions, oracle23.address))).toBe(0);

      const newSig0 = signOracle(oracle23.address, 0, 0, validUntil, 2n, baseNow, tree1.root, altKey);
      const newSig1 = signOracle(oracle23.address, 1, 1, validUntil, 2n, baseNow, tree1.root);
      const epoch2Res = await relayer.send({
        to: oracle23.address,
        value: 700_000_000n,
        body: buildOracleUpdateEpochBody({
          opId: 203n,
          newEpoch: 2n,
          epochTs: baseNow,
          epochPriceRoot: tree1.root,
          sigs: [newSig0, newSig1],
        }),
      });
      expect(exitCodeOf(findTx(epoch2Res.transactions, oracle23.address))).toBe(0);
      expect((await oracle23.getEpochState()).epochId).toBe(2n);
      expect(findTx(epoch2Res.transactions, pool2.address).inMessage.body.beginParse().loadUint(32)).toBe(
        Opcodes.POOL_UPDATE_ORACLE_ROOT
      );

      // --- Part 2: 3-of-5 Oracle deployment & update (with inline pool push!) ---
      const oracle35 = bc.openContract(
        OracleEpoch.createFromConfig(
          {
            guardianAddr: guardian.address,
            networkId,
            threshold: 3,
            signers: [0, 1, 2, 3, 4].map((i) => ({
              signerId: i,
              xmssRoot: sKeys[i].root,
              pkSeed: sKeys[i].pkSeed,
              height,
            })),
            pools: [
              { marketId: 0, address: pool0.address },
              { marketId: 1, address: pool1.address },
              { marketId: 2, address: pool2.address },
            ],
          },
          oracleCode
        )
      );
      await oracle35.sendDeploy(guardian.getSender(), 200_000_000n);

      const q35Sigs = [0, 2, 4].map((sid) =>
        signOracle(oracle35.address, sid, 1024, validUntil, 10n, baseNow, tree1.root, sKeys[sid], [inlinePool.address])
      );
      const ok35 = await relayer.send({
        to: oracle35.address,
        value: 1_000_000_000n,
        body: buildOracleUpdateEpochBody({
          opId: 300n,
          newEpoch: 10n,
          epochTs: baseNow,
          epochPriceRoot: tree1.root,
          sigs: q35Sigs,
          inlinePools: [inlinePool.address],
        }),
      });
      const tx35 = findTx(ok35.transactions, oracle35.address);
      expect(exitCodeOf(tx35)).toBe(0);
      console.log(
        `[GAS BENCH] Oracle 3-of-5 WOTS+C-256 (H=12, push 3 reg + 1 inline pool) = ${gasOf(tx35)} gas`
      );
      expect((await oracle35.getEpochState()).epochId).toBe(10n);
      expect((await oracle35.getSignerInfo(2)).slots?.s1.nextLeaf).toBe(1); // leaf 1024 is offset 0 in slot 1
      expect((await oracle35.getSignerInfo(4)).slots?.s1.nextLeaf).toBe(1);
      // Registered + inline pools all received OP_POOL_UPDATE_ORACLE_ROOT
      for (const pAddr of [pool0.address, pool1.address, pool2.address, inlinePool.address]) {
        const pTx = findTx(ok35.transactions, pAddr);
        expect(bodyOpcode(pTx.inMessage)).toBe(Opcodes.POOL_UPDATE_ORACLE_ROOT);
      }

      // Authorized threshold bump via guardian works, and removing below threshold rejected
      const setThrRes = await guardian.send({
        to: oracle35.address,
        value: 100_000_000n,
        body: buildOracleRotateSetThresholdBody(301n, 4),
      });
      expect(exitCodeOf(findTx(setThrRes.transactions, oracle35.address))).toBe(0);
      expect(await oracle35.getThreshold()).toBe(4);
    });
  });

  describe('GuardianTimelock', () => {
    it('supports instant pause, 24h timelock queue/execute/cancel, unpause, market registry, and Oracle signer rotation', async () => {
      const bc = await Blockchain.create();
      bc.now = baseNow;

      const deployer = await bc.treasury('deployer');
      const randomRelayer = await bc.treasury('randomRelayer');
      const pool0 = await bc.treasury('pool0');
      const pool1 = await bc.treasury('pool1');
      const pool2 = await bc.treasury('pool2');

      // Allocate 16 active leaves per signer across slot 0
      const activeLeaves = Array.from({ length: 16 }, (_, i) => i);
      const gKeys = [0, 1, 2].map((i) => makeSigner(`gov-${i}`, height, activeLeaves));
      const newOracleKey = makeSigner('oracle-new', height, [0]);

      const guardian = bc.openContract(
        GuardianTimelock.createFromConfig(
          {
            networkId,
            threshold: 2,
            delaySec: DEFAULT_TIMELOCK_DELAY,
            signers: [0, 1, 2].map((i) => ({
              signerId: i,
              xmssRoot: gKeys[i].root,
              pkSeed: gKeys[i].pkSeed,
              height,
            })),
          },
          guardianCode
        )
      );
      await guardian.sendDeploy(deployer.getSender(), 300_000_000n);

      const oracle = bc.openContract(
        OracleEpoch.createFromConfig(
          {
            guardianAddr: guardian.address,
            networkId,
            threshold: 2,
            signers: [0, 1, 2].map((i) => ({
              signerId: i,
              xmssRoot: gKeys[i].root,
              pkSeed: gKeys[i].pkSeed,
              height,
            })),
          },
          oracleCode
        )
      );
      await oracle.sendDeploy(deployer.getSender(), 200_000_000n);

      // External messages forbidden (107)
      await expect(
        bc.sendMessage({
          info: { type: 'external-in', src: null, dest: guardian.address, importFee: 0n },
          body: beginCell().storeUint(Opcodes.GOV_PAUSE_NOW, 32).endCell(),
        } as any)
      ).rejects.toThrow(/Exit code: 107/);

      let nextLeaf = 0;
      const signGov = (payloadHash: Buffer, signerIds = [0, 1]) => {
        const li = nextLeaf++;
        const vu = (bc.now ?? baseNow) + 600;
        return signerIds.map((sid) => ({
          signerId: sid,
          signature: gKeys[sid].sign(
            li,
            vu,
            computeMsgHashForAddress(guardian.address, networkId, li, vu, payloadHash)
          ),
        }));
      };

      const {
        buildGovPauseNowBody,
        buildGovUnpauseBody,
        buildGovQueueBody,
        buildGovExecuteBody,
        buildGovCancelBody,
        buildGovRegisterMarketBody,
      } = await import('../wrappers/GuardianTimelock');

      // 1. Instant Emergency Pause (zero delay!)
      const pauseSigs = signGov(hashGovPausePayload(1n, pool0.address));
      // Reject duplicate signer on Guardian (signer 0 twice)
      const dupPausePayload = hashGovPausePayload(999n, pool0.address);
      const dupVu = (bc.now ?? baseNow) + 600;
      const dupPauseRes = await randomRelayer.send({
        to: guardian.address,
        value: 700_000_000n,
        body: buildGovPauseNowBody(999n, pool0.address, [
          { signerId: 0, signature: gKeys[0].sign(14, dupVu, computeMsgHashForAddress(guardian.address, networkId, 14, dupVu, dupPausePayload)) },
          { signerId: 0, signature: gKeys[0].sign(15, dupVu, computeMsgHashForAddress(guardian.address, networkId, 15, dupVu, dupPausePayload)) },
        ]),
      });
      expect(exitCodeOf(findTx(dupPauseRes.transactions, guardian.address))).toBe(ErrorCodes.ERR_PQ_QUORUM_INSUFFICIENT);

      const pauseRes = await randomRelayer.send({
        to: guardian.address,
        value: 700_000_000n,
        body: buildGovPauseNowBody(1n, pool0.address, pauseSigs),
      });
      const pauseTx = findTx(pauseRes.transactions, guardian.address);
      expect(exitCodeOf(pauseTx)).toBe(0);
      console.log(`[GAS BENCH] Guardian 2-of-3 instant pause (H=12) = ${gasOf(pauseTx)} gas`);
      const p0Msg = findTx(pauseRes.transactions, pool0.address).inMessage.body.beginParse();
      expect(p0Msg.loadUint(32)).toBe(Opcodes.POOL_SET_PAUSE);
      expect(p0Msg.loadUintBig(64)).toBe(1n);
      expect(p0Msg.loadBit()).toBe(true);

      // Reject replayed leaf (leaf 0 already consumed by pauseSigs!)
      const replayPauseRes = await randomRelayer.send({
        to: guardian.address,
        value: 700_000_000n,
        body: buildGovPauseNowBody(1n, pool0.address, pauseSigs),
      });
      expect(exitCodeOf(findTx(replayPauseRes.transactions, guardian.address))).toBe(ErrorCodes.ERR_PQ_LEAF_REUSED);

      // 2. Timelock Queue -> early execute rejected (400) -> advance 86400s -> permissionless execute succeeds
      const rotateOraclePayload = buildOracleRotateSetSignerBody({
        opId: 2n,
        signerId: 0,
        xmssRoot: newOracleKey.root,
        pkSeed: newOracleKey.pkSeed,
        height,
      });
      const queueHash = hashGovQueuePayload({
        opId: 2n,
        target: oracle.address,
        valueCoins: 80_000_000n,
        delayOverride: 0,
        opPayload: rotateOraclePayload,
      });
      const queueRes = await randomRelayer.send({
        to: guardian.address,
        value: 700_000_000n,
        body: buildGovQueueBody({
          opId: 2n,
          target: oracle.address,
          valueCoins: 80_000_000n,
          opPayload: rotateOraclePayload,
          sigs: signGov(queueHash),
        }),
      });
      expect(exitCodeOf(findTx(queueRes.transactions, guardian.address))).toBe(0);

      const q1 = await guardian.getQueuedTx(1n);
      expect(q1.found).toBe(true);
      expect(q1.eta).toBe(baseNow + DEFAULT_TIMELOCK_DELAY);
      expect(q1.executed).toBe(false);
      expect(q1.cancelled).toBe(false);

      // Early execute MUST fail with ERR_TIMELOCK_NOT_READY = 400
      bc.now = baseNow + DEFAULT_TIMELOCK_DELAY - 1;
      const earlyRes = await randomRelayer.send({
        to: guardian.address,
        value: 150_000_000n,
        body: buildGovExecuteBody(3n, 1n),
      });
      expect(exitCodeOf(findTx(earlyRes.transactions, guardian.address))).toBe(ErrorCodes.ERR_TIMELOCK_NOT_READY);

      // Advance bc.now to exact eta (baseNow + 86400) -> permissionless execute succeeds & rotates Oracle signer 0!
      bc.now = baseNow + DEFAULT_TIMELOCK_DELAY;
      const execRes = await randomRelayer.send({
        to: guardian.address,
        value: 150_000_000n,
        body: buildGovExecuteBody(4n, 1n),
      });
      expect(exitCodeOf(findTx(execRes.transactions, guardian.address))).toBe(0);
      expect(exitCodeOf(findTx(execRes.transactions, oracle.address))).toBe(0);
      expect((await oracle.getSignerInfo(0)).xmssRoot).toBe(BigInt('0x' + newOracleKey.root.toString('hex')));
      expect((await guardian.getQueuedTx(1n)).executed).toBe(true);

      // Double execute rejected (ERR_DUPLICATE_OP = 207)
      const dupExec = await randomRelayer.send({
        to: guardian.address,
        value: 150_000_000n,
        body: buildGovExecuteBody(5n, 1n),
      });
      expect(exitCodeOf(findTx(dupExec.transactions, guardian.address))).toBe(ErrorCodes.ERR_DUPLICATE_OP);

      // 3. Unpause MUST be timelocked (txId = 2)
      const unpauseSigs = signGov(hashGovUnpausePayload(6n, pool0.address));
      const unpauseQueueRes = await randomRelayer.send({
        to: guardian.address,
        value: 700_000_000n,
        body: buildGovUnpauseBody(6n, pool0.address, unpauseSigs),
      });
      expect(exitCodeOf(findTx(unpauseQueueRes.transactions, guardian.address))).toBe(0);
      // Verify pool0 was NOT immediately unpaused
      expect(unpauseQueueRes.transactions.find((t: any) => t.address === addrHash(pool0.address))).toBeUndefined();
      // Early execute fails with 400
      const unpauseEarly = await randomRelayer.send({
        to: guardian.address,
        value: 150_000_000n,
        body: buildGovExecuteBody(7n, 2n),
      });
      expect(exitCodeOf(findTx(unpauseEarly.transactions, guardian.address))).toBe(ErrorCodes.ERR_TIMELOCK_NOT_READY);

      // 4. Cancel blocks execute (cancel txId = 2!)
      const cancelSigs = signGov(hashGovCancelPayload(8n, 2n), [1, 2]);
      const cancelRes = await randomRelayer.send({
        to: guardian.address,
        value: 700_000_000n,
        body: buildGovCancelBody(8n, 2n, cancelSigs),
      });
      expect(exitCodeOf(findTx(cancelRes.transactions, guardian.address))).toBe(0);
      expect((await guardian.getQueuedTx(2n)).cancelled).toBe(true);

      // Advance past eta -> execute still rejected (207)
      bc.now = (bc.now ?? baseNow) + DEFAULT_TIMELOCK_DELAY + 10;
      const execCancelled = await randomRelayer.send({
        to: guardian.address,
        value: 150_000_000n,
        body: buildGovExecuteBody(9n, 2n),
      });
      expect(exitCodeOf(findTx(execCancelled.transactions, guardian.address))).toBe(ErrorCodes.ERR_DUPLICATE_OP);

      // 5. Register all 3 markets (TON/USDT=0, tsTON/USDT=1, tsTON/TON=2) via timelock
      const marketEntries = [
        { marketId: 0, pool: pool0.address },
        { marketId: 1, pool: pool1.address },
        { marketId: 2, pool: pool2.address },
      ];
      const marketTxIds: bigint[] = [];
      for (const m of marketEntries) {
        const opId = BigInt(100 + m.marketId);
        const regSigs = signGov(hashGovRegisterMarketPayload(opId, m.marketId, m.pool));
        const r = await randomRelayer.send({
          to: guardian.address,
          value: 700_000_000n,
          body: buildGovRegisterMarketBody(opId, m.marketId, m.pool, regSigs),
        });
        expect(exitCodeOf(findTx(r.transactions, guardian.address))).toBe(0);
        marketTxIds.push((await guardian.getGovState()).nextTxId - 1n);
      }

      // Not registered before timelock elapses
      expect(await guardian.getMarketAddress(0)).toBeNull();
      bc.now = (bc.now ?? baseNow) + DEFAULT_TIMELOCK_DELAY;
      for (const tid of marketTxIds) {
        const ex = await randomRelayer.send({
          to: guardian.address,
          value: 150_000_000n,
          body: buildGovExecuteBody(200n + tid, tid),
        });
        expect(exitCodeOf(findTx(ex.transactions, guardian.address))).toBe(0);
      }
      expect((await guardian.getMarketAddress(0))?.equals(pool0.address)).toBe(true);
      expect((await guardian.getMarketAddress(1))?.equals(pool1.address)).toBe(true);
      expect((await guardian.getMarketAddress(2))?.equals(pool2.address)).toBe(true);

      // 6. Reject out-of-bounds delay rotation (< 86400s -> ERR_INVALID_PARAM = 401)
      const badDelayPayload = buildGovRotateSetDelayPayload(100);
      const badDelayRes = await randomRelayer.send({
        to: guardian.address,
        value: 700_000_000n,
        body: buildGovRotateGuardianBody(
          300n,
          GOV_ROTATE_SUBOP.SET_DELAY,
          badDelayPayload,
          signGov(hashGovRotateGuardianPayload(300n, GOV_ROTATE_SUBOP.SET_DELAY, badDelayPayload))
        ),
      });
      expect(exitCodeOf(findTx(badDelayRes.transactions, guardian.address))).toBe(0);
      const badDelayTxId = (await guardian.getGovState()).nextTxId - 1n;
      bc.now = (bc.now ?? baseNow) + DEFAULT_TIMELOCK_DELAY;
      const badDelayExec = await randomRelayer.send({
        to: guardian.address,
        value: 150_000_000n,
        body: buildGovExecuteBody(301n, badDelayTxId),
      });
      expect(exitCodeOf(findTx(badDelayExec.transactions, guardian.address))).toBe(ErrorCodes.ERR_INVALID_PARAM);

      // Valid threshold rotation (2 -> 3)
      const thrPayload = buildGovRotateSetThresholdPayload(3);
      const thrRes = await randomRelayer.send({
        to: guardian.address,
        value: 700_000_000n,
        body: buildGovRotateGuardianBody(
          302n,
          GOV_ROTATE_SUBOP.SET_THRESHOLD,
          thrPayload,
          signGov(hashGovRotateGuardianPayload(302n, GOV_ROTATE_SUBOP.SET_THRESHOLD, thrPayload))
        ),
      });
      expect(exitCodeOf(findTx(thrRes.transactions, guardian.address))).toBe(0);
      const thrTxId = (await guardian.getGovState()).nextTxId - 1n;
      bc.now = (bc.now ?? baseNow) + DEFAULT_TIMELOCK_DELAY;
      const thrExec = await randomRelayer.send({
        to: guardian.address,
        value: 150_000_000n,
        body: buildGovExecuteBody(303n, thrTxId),
      });
      expect(exitCodeOf(findTx(thrExec.transactions, guardian.address))).toBe(0);
      expect((await guardian.getGovState()).threshold).toBe(3);
    });
  });

  describe('MockJetton (TEP-74 + silent-bounce quarantine mode)', () => {
    it('derives deterministic wallets, gates transfer_notification on forward_ton_amount, sends excesses, and simulates silent bounce', async () => {
      const bc = await Blockchain.create();
      const admin = await bc.treasury('admin');
      const alice = await bc.treasury('alice');
      const bob = await bc.treasury('bob');
      const pool = await bc.treasury('pool');

      const master = bc.openContract(
        MockJettonMaster.createFromConfig(
          { admin: admin.address, walletCode: jettonWalletCode },
          jettonMasterCode
        )
      );
      await master.sendDeploy(admin.getSender(), 200_000_000n);

      const aliceJwDerived = deriveMockJettonWalletAddress(alice.address, master.address, jettonWalletCode);
      const aliceJwOnchain = await master.getWalletAddress(alice.address);
      expect(aliceJwOnchain.equals(aliceJwDerived)).toBe(true);

      const bobJwAddr = deriveMockJettonWalletAddress(bob.address, master.address, jettonWalletCode);
      expect((await master.getWalletAddress(bob.address)).equals(bobJwAddr)).toBe(true);

      // Mint 1,000 USDT (6 decimals) to Alice
      await master.sendMint(admin.getSender(), 200_000_000n, {
        queryId: 1n,
        toAddress: alice.address,
        jettonAmount: 1_000_000_000n,
        tonAmount: 100_000_000n,
        responseDestination: admin.address,
      });

      const aliceJw = bc.openContract(MockJettonWallet.createFromAddress(aliceJwDerived));
      const bobJw = bc.openContract(MockJettonWallet.createFromAddress(bobJwAddr));

      expect((await aliceJw.getWalletData()).balance).toBe(1_000_000_000n);
      expect((await master.getJettonData()).totalSupply).toBe(1_000_000_000n);

      // 1. Transfer WITH forward_ton_amount > 0 triggers OP_JETTON_TRANSFER_NOTIFICATION + OP_JETTON_EXCESSES
      const fwdPayload = beginCell()
        .storeUint(SubOps.SUPPLY, 8)
        .storeUint(77n, 64)
        .storeAddress(alice.address)
        .endCell();

      const { buildJettonTransferBody } = await import('../wrappers/MockJetton');
      const resNotif = await alice.send({
        to: aliceJw.address,
        value: 200_000_000n,
        body: buildJettonTransferBody({
          queryId: 77n,
          amount: 250_000_000n,
          destination: bob.address,
          responseDestination: pool.address,
          forwardTonAmount: 50_000_000n,
          forwardPayload: fwdPayload,
        }),
      });
      expect((await aliceJw.getWalletData()).balance).toBe(750_000_000n);
      expect((await bobJw.getWalletData()).balance).toBe(250_000_000n);

      const bobTxNotif = findTx(resNotif.transactions, bob.address);
      const ns = bobTxNotif.inMessage.body.beginParse();
      expect(ns.loadUint(32)).toBe(Opcodes.JETTON_TRANSFER_NOTIFICATION);
      expect(ns.loadUintBig(64)).toBe(77n);
      expect(ns.loadCoins()).toBe(250_000_000n);
      expect(ns.loadAddress().equals(alice.address)).toBe(true);
      expect(ns.loadBit()).toBe(true);
      const innerFwd = ns.loadRef().beginParse();
      expect(innerFwd.loadUint(8)).toBe(SubOps.SUPPLY);
      expect(innerFwd.loadUintBig(64)).toBe(77n);

      const poolTxExc1 = findTx(resNotif.transactions, pool.address);
      const es1 = poolTxExc1.inMessage.body.beginParse();
      expect(es1.loadUint(32)).toBe(Opcodes.JETTON_EXCESSES);
      expect(es1.loadUintBig(64)).toBe(77n);

      // 2. Transfer WITH forward_ton_amount = 0 skips notification AND still sends OP_JETTON_EXCESSES
      const resNoNotif = await alice.send({
        to: aliceJw.address,
        value: 100_000_000n,
        body: buildJettonTransferBody({
          queryId: 88n,
          amount: 100_000_000n,
          destination: bob.address,
          responseDestination: pool.address,
          forwardTonAmount: 0n,
          forwardPayload: null,
        }),
      });
      expect((await aliceJw.getWalletData()).balance).toBe(650_000_000n);
      expect((await bobJw.getWalletData()).balance).toBe(350_000_000n);
      expect(
        resNoNotif.transactions.find(
          (t: any) => t.address === addrHash(bob.address) && bodyOpcode(t.inMessage) === Opcodes.JETTON_TRANSFER_NOTIFICATION
        )
      ).toBeUndefined();
      const poolTxExc2 = findTx(resNoNotif.transactions, pool.address);
      const es2 = poolTxExc2.inMessage.body.beginParse();
      expect(es2.loadUint(32)).toBe(Opcodes.JETTON_EXCESSES);
      expect(es2.loadUintBig(64)).toBe(88n);

      // 3. Silent-bounce test mode: Bob's wallet rejects internal_transfer -> Alice's wallet restores balance silently with ZERO excesses!
      await bobJw.sendSetSilentBounce(admin.getSender(), true);
      expect(await bobJw.getSilentBounceMode()).toBe(true);

      const resBounce = await alice.send({
        to: aliceJw.address,
        value: 100_000_000n,
        body: buildJettonTransferBody({
          queryId: 99n,
          amount: 200_000_000n,
          destination: bob.address,
          responseDestination: pool.address,
          forwardTonAmount: 0n,
        }),
      });
      // Bob rejected internal_transfer with exitCode 709
      expect(exitCodeOf(findTx(resBounce.transactions, bobJw.address))).toBe(709);
      // Balances restored identically (silent rollback on Alice's wallet)
      expect((await aliceJw.getWalletData()).balance).toBe(650_000_000n);
      expect((await bobJw.getWalletData()).balance).toBe(350_000_000n);
      // ZERO excesses sent to pool, ZERO notification sent to bob!
      expect(
        resBounce.transactions.find((t: any) => t.address === addrHash(pool.address))
      ).toBeUndefined();
      expect(
        resBounce.transactions.find(
          (t: any) => t.address === addrHash(bob.address) && bodyOpcode(t.inMessage) === Opcodes.JETTON_TRANSFER_NOTIFICATION
        )
      ).toBeUndefined();
    });
  });
});
